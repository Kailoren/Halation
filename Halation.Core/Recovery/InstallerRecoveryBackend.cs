using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;

using SharpCompress.Archives;
using SharpCompress.Readers;

using Halation.Core.Artifacts;
using Halation.Core.Model;

namespace Halation.Core.Recovery;

/// <summary>
/// Recovers the application packed inside a Windows installer.
/// </summary>
/// <remarks>
/// The download-and-check case as it actually arrives, since almost nothing ships as a bare
/// executable. For an Electron build the chain is installer, nested archive, asar, and only the
/// last holds anything a rule can read. Each layer is opened in memory and bounded
/// independently: an installer is a program whose purpose is to modify the machine, and the
/// point is to read it without running it.
/// </remarks>
public sealed class InstallerRecoveryBackend : IRecoveryBackend
{
    /// <summary>
    /// Budgets for the nested path, which are necessarily larger than
    /// <see cref="ArchiveLimits.Default"/>. The intermediate container routinely runs past
    /// 100 MB while the asar inside it is a fraction of that, so the default per-file ceiling
    /// would reject the wrapper and recover nothing.
    /// </summary>
    private static readonly ArchiveLimits Limits = new()
    {
        MaxFileBytes = 192L * 1024 * 1024,
        MaxTotalBytes = 512L * 1024 * 1024,
    };

    public bool CanHandle(ArtifactKind kind) => kind is ArtifactKind.WindowsInstaller;

    public Task<RecoveryResult> RecoverAsync(
        ArtifactDescriptor artifact,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(artifact);

        var warnings = new List<string>();
        var files = new List<RecoveredFile>();
        var findings = new List<Finding>();
        var electron = new List<BundledElectron>();
        var budget = new DecompilationBudget();

        // No dependency manifest arrives with a loose payload, so assemblies are separated from
        // their framework by name until one turns up inside a bundle.
        var ownership = AssemblyOwnership.VendorList;
        var considered = 0;
        var payloads = 0;

        var blobs = NsisArchive.ReadBlobs(artifact.Path, warnings, cancellationToken);

        if (blobs.Count > 0)
        {
            using var installer = File.OpenRead(artifact.Path);

            foreach (var blob in blobs)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var format = Identify(installer, blob);

                if (format is null)
                {
                    continue;
                }

                var found = Read(
                    installer, blob, format, files, findings, electron, warnings, budget,
                    ref ownership, cancellationToken);

                // Counts payloads that actually held source, not every blob we looked at.
                // Most of them are installer plugins and the uninstaller, and saying an
                // application was read "across 8 payloads" when seven were DLLs overstates
                // what the scan touched.
                if (found > 0)
                {
                    payloads++;
                }

                considered += found;
            }
        }

        return Task.FromResult(new RecoveryResult
        {
            Files = files,
            Findings = AssemblyInspector.Collapse(findings),
            Electron = [.. electron.DistinctBy(e => e.Version)],
            Coverage = BuildCoverage(files, considered, payloads, blobs.Count, budget, warnings),
        });
    }

    /// <summary>
    /// Identifies a payload by its leading bytes. NSIS keeps file names in bytecode rather
    /// than a table, so content is the only thing available to go on.
    /// </summary>
    private static string? Identify(Stream installer, NsisArchive.Blob blob)
    {
        var head = new byte[8];

        try
        {
            using var stream = NsisArchive.Open(installer, blob, leaveOpen: true);
            var read = stream.ReadAtLeast(head, head.Length, throwOnEndOfStream: false);

            return read < head.Length ? null : NsisArchive.SniffFormat(head);
        }
        catch (InvalidDataException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    private static int Read(
        Stream installer,
        NsisArchive.Blob blob,
        string format,
        List<RecoveredFile> files,
        List<Finding> findings,
        List<BundledElectron> electron,
        List<string> warnings,
        DecompilationBudget budget,
        ref AssemblyOwnership ownership,
        CancellationToken cancellationToken)
    {
        switch (format)
        {
            case "asar":
                return ReadAsarPayload(installer, blob, files, warnings, cancellationToken);

            case "7z" or "zip":
                return ReadNestedArchive(installer, blob, files, electron, warnings, cancellationToken);

            case "pe":
                return ReadManagedPayload(
                    installer, blob, files, findings, warnings, budget, ref ownership,
                    cancellationToken);

            default:
                return 0;
        }
    }

    /// <summary>
    /// Reads an asar stored as a payload in its own right, rather than inside a nested archive.
    /// </summary>
    /// <remarks>
    /// Buffered rather than passed straight through, which is a fix rather than a preference:
    /// the reader asks the stream for its length, and a compressed payload arrives as a deflate
    /// stream, which answers by throwing. electron-builder nests the asar inside an archive and
    /// that path already buffers, so the crash sat behind a layout nothing here tested.
    /// </remarks>
    private static int ReadAsarPayload(
        Stream installer,
        NsisArchive.Blob blob,
        List<RecoveredFile> files,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        using var payload = Unpack(installer, blob, cancellationToken);

        if (payload is null)
        {
            warnings.Add("An asar archive inside the installer could not be unpacked.");
            return 0;
        }

        return ElectronRecoveryBackend.ReadAsarInto(
            payload, "the installer's asar archive", files, warnings, cancellationToken);
    }

    /// <summary>
    /// Copies one payload out of the installer into memory, or null when it cannot be read or
    /// runs past the budget.
    /// </summary>
    private static MemoryStream? Unpack(
        Stream installer,
        NsisArchive.Blob blob,
        CancellationToken cancellationToken)
    {
        try
        {
            using var source = NsisArchive.Open(installer, blob, leaveOpen: true);
            return Buffer(source, cancellationToken);
        }
        catch (InvalidDataException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads a .NET payload: either a single-file bundle carrying the whole application, or one
    /// assembly of a framework-dependent publish, which NSIS stores as its own payload per file.
    /// </summary>
    /// <remarks>
    /// An installer wrapping a .NET application used to report nothing readable while the same
    /// executable dropped in alone was decompiled in full: the recovery existed, the installer
    /// never reached it, and the report could not distinguish that from a native payload.
    /// Buffered into memory because both readers seek and the payload arrives through a
    /// decompressing stream that cannot; it stays in memory, as everything here does.
    /// </remarks>
    private static int ReadManagedPayload(
        Stream installer,
        NsisArchive.Blob blob,
        List<RecoveredFile> files,
        List<Finding> findings,
        List<string> warnings,
        DecompilationBudget budget,
        ref AssemblyOwnership ownership,
        CancellationToken cancellationToken)
    {
        if (budget.Exhausted)
        {
            return 0;
        }

        var payload = Unpack(installer, blob, cancellationToken);

        if (payload is null)
        {
            return 0;
        }

        using (payload)
        {
            var before = files.Count;

            if (SingleFileBundle.IsBundle(payload))
            {
                payload.Position = 0;
                var entries = SingleFileBundle.Read(payload, warnings, cancellationToken);

                ownership = SingleFileRecoveryBackend.RecoverBundle(
                    entries, resolverBasePath: null, ownership, budget, files, findings, warnings,
                    cancellationToken);

                return files.Count - before;
            }

            if (ManagedName(payload) is not { } name)
            {
                // A native binary or an installer plugin. Not worth a warning of its own:
                // saying so for every helper DLL would bury the real limitations in noise.
                return 0;
            }

            // Named as the assembly names itself, so findings point at MyApp.dll rather than at
            // the position a blob happened to occupy in the installer.
            var label = name + ".dll";

            if (!ownership.IsApplicationCode(label))
            {
                return 0;
            }

            try
            {
                payload.Position = 0;

                ManagedAssemblyDecompiler.Decompile(
                    label, payload, resolverBasePath: null, budget, files, findings, warnings,
                    cancellationToken);
            }
            catch (BadImageFormatException)
            {
                warnings.Add($"{label} inside the installer is not a readable managed assembly.");
            }
            catch (InvalidDataException)
            {
                warnings.Add($"{label} inside the installer could not be unpacked.");
            }

            return files.Count - before;
        }
    }

    /// <summary>
    /// The assembly's own name, or null when the payload carries no managed metadata. Read
    /// before decompiling so a native payload costs one header read rather than a thrown
    /// exception per file.
    /// </summary>
    private static string? ManagedName(Stream payload)
    {
        try
        {
            payload.Position = 0;

            using var reader = new PEReader(payload, PEStreamOptions.LeaveOpen);

            if (!reader.HasMetadata)
            {
                return null;
            }

            var metadata = reader.GetMetadataReader();

            return metadata.IsAssembly
                ? metadata.GetString(metadata.GetAssemblyDefinition().Name)
                : null;
        }
        catch (BadImageFormatException)
        {
            return null;
        }
        catch (InvalidDataException)
        {
            return null;
        }
    }

    /// <summary>
    /// Reads the archive an installer wraps its payload in, looking for an asar.
    /// </summary>
    private static int ReadNestedArchive(
        Stream installer,
        NsisArchive.Blob blob,
        List<RecoveredFile> files,
        List<BundledElectron> electron,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        IArchive archive;

        // Opened outside the try so a failure to parse the archive still closes the window
        // onto the installer; ownership only transfers once OpenArchive succeeds.
        var inner = NsisArchive.Open(installer, blob, leaveOpen: true);

        try
        {
            archive = ArchiveFactory.OpenArchive(inner, new ReaderOptions { LeaveStreamOpen = false });
        }
        catch (InvalidOperationException)
        {
            inner.Dispose();
            warnings.Add("A packed archive inside the installer was in an unsupported format.");
            return 0;
        }
        catch (InvalidDataException)
        {
            inner.Dispose();
            warnings.Add("A packed archive inside the installer is corrupt.");
            return 0;
        }
        catch (IOException)
        {
            inner.Dispose();
            warnings.Add("A packed archive inside the installer could not be read.");
            return 0;
        }

        using (archive)
        {
            var considered = 0;
            var sawAsar = false;

            foreach (var entry in archive.Entries)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (entry.IsDirectory || entry.Key is not { } key)
                {
                    continue;
                }

                if (!key.EndsWith(".asar", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (entry.Size > Limits.MaxFileBytes)
                {
                    warnings.Add(
                        $"An asar archive inside the installer exceeds "
                        + $"{Limits.MaxFileBytes / (1024 * 1024)} MB and was not read.");
                    continue;
                }

                if (Buffer(entry, cancellationToken) is not { } buffered)
                {
                    warnings.Add("An asar archive inside the installer could not be unpacked.");
                    continue;
                }

                using (buffered)
                {
                    sawAsar = true;
                    considered += ElectronRecoveryBackend.ReadAsarInto(
                        buffered, key, files, warnings, cancellationToken);
                }
            }

            if (!sawAsar)
            {
                warnings.Add(
                    "The installer's payload holds no application source this scanner can "
                    + "read. It is most likely a native application, which cannot be "
                    + "decompiled to anything analysable.");
            }
            else if (!ReadElectron(archive, electron, cancellationToken))
            {
                warnings.Add(ElectronRecoveryBackend.ElectronVersionUnknown);
            }

            return considered;
        }
    }

    /// <summary>
    /// Ceiling on a launcher read out of an installer. Twice the largest one measured.
    /// </summary>
    private const long MaxLauncherBytes = 512L * 1024 * 1024;

    /// <summary>
    /// Reads the Electron version from the launcher packed beside the asar.
    /// </summary>
    /// <remarks>
    /// Streamed through rather than buffered, so the launcher is never held: it is larger than
    /// everything else in the installer together. Only programs at the archive's own root are
    /// opened, largest first, because that is where Electron puts the launcher and because each
    /// one opened costs decompressing it.
    /// </remarks>
    private static bool ReadElectron(
        IArchive archive,
        List<BundledElectron> electron,
        CancellationToken cancellationToken)
    {
        var launchers = archive.Entries
            .Where(e => !e.IsDirectory
                        && e.Key is { } key
                        && key.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                        && !key.Contains('/')
                        && !key.Contains('\\')
                        && e.Size <= MaxLauncherBytes)
            .OrderByDescending(e => e.Size)
            .Take(2)
            .ToList();

        foreach (var launcher in launchers)
        {
            try
            {
                using var stream = launcher.OpenEntryStream();

                if (ElectronRuntime.Read(stream, launcher.Key!, MaxLauncherBytes, cancellationToken)
                    is { } found)
                {
                    electron.Add(found);
                    return true;
                }
            }
            catch (InvalidDataException) { }
            catch (IOException) { }
            catch (NotSupportedException)
            {
                // SharpCompress raises this for codecs it does not implement.
            }
        }

        return false;
    }

    /// <summary>
    /// Copies an entry into memory so the asar reader can seek within it, enforcing the
    /// budget during decompression rather than trusting the declared size.
    /// </summary>
    private static MemoryStream? Buffer(IArchiveEntry entry, CancellationToken cancellationToken)
    {
        try
        {
            using var source = entry.OpenEntryStream();
            return Buffer(source, cancellationToken);
        }
        catch (InvalidDataException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (NotSupportedException)
        {
            // SharpCompress raises this for codecs it does not implement.
            return null;
        }
    }

    /// <summary>
    /// Copies a stream into memory, enforcing the budget during the copy rather than trusting
    /// a declared size.
    /// </summary>
    private static MemoryStream? Buffer(Stream source, CancellationToken cancellationToken)
    {
        try
        {
            var buffer = new MemoryStream();

            var chunk = new byte[81920];
            long written = 0;

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var read = source.Read(chunk, 0, chunk.Length);
                if (read == 0)
                {
                    break;
                }

                written += read;

                if (written > Limits.MaxFileBytes)
                {
                    buffer.Dispose();
                    return null;
                }

                buffer.Write(chunk, 0, read);
            }

            buffer.Position = 0;
            return buffer;
        }
        catch (InvalidDataException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (NotSupportedException)
        {
            // SharpCompress raises this for codecs it does not implement.
            return null;
        }
    }

    /// <summary>
    /// Builds the coverage figure, keeping the distinction between "an installer we could not
    /// open", "an installer holding a native application", and "an installer we read".
    /// Collapsing those into one zero would be the coverage-honesty failure this tool exists
    /// to avoid.
    /// </summary>
    private static CoverageReport BuildCoverage(
        List<RecoveredFile> files,
        int considered,
        int payloads,
        int blobs,
        DecompilationBudget budget,
        List<string> warnings)
    {
        var limitations = warnings.Distinct(StringComparer.Ordinal).Take(50).ToList();

        limitations.Add(
            "The installer's own script was not analysed. What it does to the machine during "
            + "installation, including any files it fetches, is outside what this scan covers.");

        // One file per decompiled type, so what came back unreadable subtracts exactly. An
        // obfuscated payload must not report as covered here either; see DecompilationBudget.
        var readable = Math.Max(0, files.Count - budget.TypesUnreadable);

        string basis;

        if (blobs == 0)
        {
            basis = "This installer's payload could not be unpacked, so nothing inside it was read.";
        }
        else if (considered == 0)
        {
            basis = $"Unpacked {blobs} payload(s) from the installer, none of which contained "
                    + "readable application source.";
        }
        else
        {
            basis = $"Read {readable:N0} of {considered:N0} application files from inside the "
                    + $"installer, across {payloads} packed payload(s).";

            if (budget.TypesUnreadable > 0)
            {
                basis += $" {budget.TypesUnreadable:N0} of them decompiled with the names "
                         + "stripped by an obfuscator and are not counted as covered.";
            }
        }

        return new CoverageReport
        {
            Percent = considered == 0
                ? 0
                : Math.Clamp((int)Math.Round(readable / (double)considered * 100), 0, 100),
            Basis = basis,
            RecoveredFileCount = files.Count,
            RecoveredBytes = files.Sum(f => (long)f.Content.Length),
            ChecksNotPossible = limitations,
        };
    }
}
