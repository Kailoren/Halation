using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;

using Halation.Core.Recovery;

namespace Halation.Core.Dependencies;

/// <summary>
/// One resolved dependency, at the exact version shipped.
/// </summary>
public sealed record DependencyRef
{
    /// <summary>Ecosystem name as OSV expects it: NuGet, npm, PyPI, Maven, Go, crates.io.</summary>
    public required string Ecosystem { get; init; }

    public required string Name { get; init; }

    /// <summary>The exact resolved version. Ranges are never recorded here.</summary>
    public required string Version { get; init; }

    /// <summary>Manifest the dependency was read from, for the report.</summary>
    public required string DeclaredIn { get; init; }

    /// <summary>
    /// True when this is the runtime the application carries inside itself, .NET or Electron,
    /// rather than a package it referenced.
    /// </summary>
    /// <remarks>
    /// Looked up exactly like a package, because NuGet and npm publish the runtimes as packages
    /// and OSV answers for them by those names. What differs is the fix. Nobody can bump the
    /// .NET runtime in a package reference: it is whichever patch the SDK that built the
    /// application bundled, so a finding against it has to give advice about the build rather
    /// than about a package. Electron is a package, but the copy that matters is the one already
    /// built into the launcher, so its advice is to rebuild as well.
    /// </remarks>
    public bool IsBundledRuntime { get; init; }

    /// <summary>True when the bundled runtime is Electron rather than .NET.</summary>
    public bool IsElectron => IsBundledRuntime && Ecosystem == "npm";

    public string Coordinate => $"{Ecosystem}:{Name}@{Version}";
}

/// <summary>What an inventory pass found, including what it could not resolve.</summary>
public sealed record DependencyInventoryResult
{
    public required IReadOnlyList<DependencyRef> Dependencies { get; init; }

    /// <summary>
    /// Manifests that declared ranges rather than resolved versions, so the report can say
    /// which dependencies went unchecked instead of implying they passed.
    /// </summary>
    public IReadOnlyList<string> Unresolved { get; init; } = [];

    /// <summary>
    /// Libraries a bundler compiled into the application's own files, named and unversioned.
    /// </summary>
    /// <remarks>
    /// These are dependencies by every meaning except the one a manifest records. An Electron
    /// build whose <c>package.json</c> declares nothing because everything was inlined used to
    /// read as an application with no dependencies at all, which is the strongest possible
    /// statement about its supply chain and was made on no evidence. They are counted here and
    /// reported as unchecked: see <see cref="Recovery.BundleMarkers"/> for why no version can be
    /// recovered for them.
    /// </remarks>
    public IReadOnlyList<string> Bundled { get; init; } = [];

    public IReadOnlyList<string> Notes { get; init; } = [];

    public static DependencyInventoryResult Empty { get; } = new() { Dependencies = [] };
}

/// <summary>
/// Builds the list of third-party packages an application ships, for vulnerability lookup.
/// </summary>
/// <remarks>
/// <para>
/// Only exactly-resolved versions are collected. A range such as <c>^4.17.0</c> cannot be
/// matched against an advisory, because which version actually shipped depends on when the
/// install ran. Recording a guess would produce findings that are wrong in both directions,
/// so ranges are reported as unresolved instead.
/// </para>
/// <para>
/// This runs over recovered files, so it works identically whether the manifests came from a
/// source tree, a published folder, an asar archive, or a single-file bundle.
/// </para>
/// </remarks>
public static class DependencyInventory
{
    /// <summary>Ceiling on packages collected, to bound both memory and lookup batches.</summary>
    private const int MaxDependencies = 5_000;

    /// <param name="files">What recovery could read.</param>
    /// <param name="electron">
    /// The Electron builds recovery found in the application's launchers, which no file names.
    /// </param>
    /// <param name="built">
    /// Whether the files came out of a built application, where a manifest's development
    /// dependencies describe the machine that built it rather than anything inside.
    /// </param>
    public static DependencyInventoryResult Extract(
        IReadOnlyList<RecoveredFile> files,
        IReadOnlyList<BundledElectron>? electron = null,
        bool built = false)
    {
        ArgumentNullException.ThrowIfNull(files);

        var found = new Dictionary<string, DependencyRef>(StringComparer.OrdinalIgnoreCase);

        foreach (var runtime in electron ?? [])
        {
            var dependency = new DependencyRef
            {
                Ecosystem = "npm",
                Name = "electron",
                Version = runtime.Version,
                DeclaredIn = runtime.FoundIn,
                IsBundledRuntime = true,
            };

            found.TryAdd(dependency.Coordinate, dependency);
        }

        var unresolved = new List<string>();
        var notes = new List<string>();
        var vendoredLocks = new List<string>();
        var bundled = new List<string>();
        var locked = LockedFolders.In(files);
        var pinned = new List<DependencyRef>();

        foreach (var file in files)
        {
            // Read from the file's own text rather than from a manifest, because that is the
            // only place it is recorded once a bundler has flattened everything into one file.
            foreach (var package in Recovery.BundleMarkers.PackagesIn(file.Content))
            {
                if (!bundled.Contains(package, StringComparer.Ordinal))
                {
                    bundled.Add(package);
                }
            }

            if (found.Count >= MaxDependencies)
            {
                notes.Add($"Stopped after {MaxDependencies:N0} dependencies.");
                break;
            }

            var name = Path.GetFileName(file.RelativePath);

            // A lock file inside an installed package is that package's own build record,
            // usually years stale, and npm never reads it downstream. Counting it pins
            // someone else's abandoned toolchain on this application. A nested package.json
            // is a different thing and is still read: it gives the name and exact version of
            // the package it sits in.
            if (IsVendored(file.RelativePath)
                && LockFileNames.Contains(name, StringComparer.OrdinalIgnoreCase))
            {
                vendoredLocks.Add(file.RelativePath);
                continue;
            }

            try
            {
                foreach (var dependency in ReadManifest(name, file))
                {
                    found.TryAdd(dependency.Coordinate, dependency);
                }

                // A vendored manifest's ranges are not a gap. Every package it names is itself
                // sitting in node_modules with its own exact manifest, so counting these
                // resolved 149 packages and then reported the same 149 as unchecked. Neither is
                // a manifest with a lock file over it, which has already answered for it.
                if (IsVendored(file.RelativePath)
                    || Declarations.In(name, file.Content, built) is not { } declared
                    || locked.Cover(file.RelativePath, declared.Ecosystem))
                {
                    continue;
                }

                pinned.AddRange(declared.Exact.Select(pin => new DependencyRef
                {
                    Ecosystem = declared.Ecosystem,
                    Name = pin.Name,
                    Version = pin.Version,
                    DeclaredIn = file.RelativePath,
                }));

                if (declared.HasRanges)
                {
                    unresolved.Add(file.RelativePath);
                }
            }
            catch (JsonException)
            {
                notes.Add($"{file.RelativePath} is not valid JSON and was skipped.");
            }
            catch (XmlException)
            {
                notes.Add($"{file.RelativePath} is not valid XML and was skipped.");
            }
            catch (RegexMatchTimeoutException)
            {
                notes.Add($"{file.RelativePath} took too long to read, so the packages it names were not checked.");
            }
        }

        if (unresolved.Count > 0 && found.Count == 0)
        {
            notes.Add(
                "Only version ranges were found, with no lock file to say what actually "
                + "shipped, so no dependency could be checked.");
        }

        // Added last, so a package that is also present in its own right is reported where it is
        // rather than where it was asked for.
        var fromProjectFiles = pinned.Count(pin => found.TryAdd(pin.Coordinate, pin));

        // An exact pin with no lock file says what one package resolved to and nothing about what
        // that package brought with it, which is usually the longer list.
        if (fromProjectFiles > 0)
        {
            notes.Add(
                "Some packages were read from a project file that pins them exactly, with no lock "
                + "file beside it. The packages those bring in with them are not named anywhere, "
                + "so they were not checked.");
        }

        // Dropping these is a call about what counts as evidence rather than something the
        // scan failed to reach, but it still has to say which files it dropped.
        if (vendoredLocks.Count > 0)
        {
            var shown = string.Join(", ", vendoredLocks.Take(3));
            var rest = vendoredLocks.Count > 3 ? $", and {vendoredLocks.Count - 3} more" : "";
            var opening = vendoredLocks.Count == 1
                ? "One lock file inside an installed package was not counted"
                : $"{vendoredLocks.Count} lock files inside installed packages were not counted";

            notes.Add(
                $"{opening}, because a lock file records how the package holding it was "
                + $"built rather than what this application installs: {shown}{rest}.");
        }

        // Both of these bound what the resolved list means, and neither is visible from the
        // list itself, so they are stated rather than left for the reader to infer.
        if (found.Values.Any(d => IsVendored(d.DeclaredIn)))
        {
            notes.Add(
                "Package versions were read from the bundled node_modules tree, which shows "
                + "what the application ships rather than what it loads. A package that is "
                + "bundled but never required is still listed.");

            notes.Add(
                "Any dependency moved out of the archive at build time, by asarUnpack or "
                + "similar, was not seen and is not included in this list.");
        }

        // The advisories that exist for Electron are about Electron. The browser inside it has far
        // more, published by Google against Chromium versions, and no package database lists them.
        foreach (var runtime in electron ?? [])
        {
            notes.Add(
                $"Electron {runtime.Version} is built on Chromium {runtime.ChromiumVersion}. "
                + "Published flaws in Electron were checked, but flaws in Chromium itself are not "
                + "listed there, so an old Chromium can have known holes this report does not show.");
        }

        // Named rather than counted. "Some libraries are bundled" is a sentence a reader cannot
        // act on; a list of them is one they can look up themselves, which is the only check
        // available once the version is gone.
        if (bundled.Count > 0)
        {
            var shown = string.Join(", ", bundled.Take(10).Order(StringComparer.Ordinal));
            var rest = bundled.Count > 10 ? $", and {bundled.Count - 10:N0} more" : "";

            notes.Add(
                $"{bundled.Count:N0} librar{(bundled.Count == 1 ? "y is" : "ies are")} compiled "
                + "into this application's own files by its build tool, and could not be checked "
                + "against published advisories because a bundle records the package but not the "
                + $"version: {shown}{rest}.");
        }

        return new DependencyInventoryResult
        {
            Dependencies = [.. found.Values.OrderBy(d => d.Coordinate, StringComparer.Ordinal)],
            Unresolved = unresolved,
            Bundled = [.. bundled.Order(StringComparer.Ordinal)],
            Notes = notes,
        };
    }

    /// <summary>
    /// The lock files recovery lets through from inside a vendored tree. The other manifests
    /// <see cref="ReadManifest"/> handles never turn up in one, so they are not listed here.
    /// </summary>
    private static readonly string[] LockFileNames =
    [
        "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pipfile.lock", "poetry.lock",
        "composer.lock", "cargo.lock", "gemfile.lock", "gradle.lockfile", "go.sum",
        "npm-shrinkwrap.json", "bun.lock", "uv.lock", "pdm.lock",
    ];

    /// <summary>
    /// Whether a path sits inside an installed dependency rather than the application itself.
    /// </summary>
    private static bool IsVendored(string relativePath) =>
        relativePath.Replace('\\', '/').Contains("node_modules/", StringComparison.Ordinal);

    private static IEnumerable<DependencyRef> ReadManifest(string fileName, RecoveredFile file) =>
        fileName.ToLowerInvariant() switch
        {
            var n when n.EndsWith(".deps.json", StringComparison.Ordinal) =>
                ReadDotNetDeps(file),
            "packages.lock.json" => ReadNuGetLock(file),
            "package-lock.json" or "npm-shrinkwrap.json" => ReadNpmLock(file),
            "package.json" => ReadVendoredPackage(file),
            "requirements.txt" => ReadRequirements(file),

            // Lock files from the other ecosystems OSV already answers for. Each records what
            // was actually installed rather than what was asked for, which is the whole
            // difference between a dependency that can be checked and one that cannot.
            "pipfile.lock" => ReadPipfileLock(file),
            "yarn.lock" => ReadYarnLock(file),
            "pnpm-lock.yaml" => ReadPnpmLock(file),
            "bun.lock" => ReadBunLock(file),
            "uv.lock" => ReadUvLock(file),
            "go.sum" => ReadGoSum(file),
            "cargo.lock" => ReadTomlPackages(file, "crates.io"),
            "poetry.lock" or "pdm.lock" => ReadTomlPackages(file, "PyPI"),
            "composer.lock" => ReadComposerLock(file),
            "gemfile.lock" => ReadGemfileLock(file),
            "gradle.lockfile" => ReadGradleLock(file),
            _ => [],
        };

    /// <summary>
    /// Strips the leading <c>v</c> some ecosystems carry and OSV does not want.
    /// </summary>
    /// <remarks>
    /// Go and Packagist both write <c>v1.2.3</c> in their lock files while OSV indexes them as
    /// <c>1.2.3</c>. Sent unstripped, every query returns nothing and the report says the
    /// packages are clean, which is the worst way for this to fail.
    /// </remarks>
    private static string NormaliseVersion(string version)
    {
        var trimmed = version.Trim().Trim('"');

        return trimmed.Length > 1 && trimmed[0] is 'v' or 'V' && char.IsDigit(trimmed[1])
            ? trimmed[1..]
            : trimmed;
    }

    /// <summary>
    /// Reads a Pipenv lock file.
    /// </summary>
    /// <remarks>
    /// Both sections, since a development dependency still ships in a great many projects.
    /// Versions are written as requirement specifiers, so an exact pin arrives as
    /// <c>"==2.25.1"</c>; anything looser, and any package pinned to a git reference rather
    /// than a release, names no version that can be checked and is skipped rather than guessed
    /// at. The <c>_meta</c> section is not a package list and is passed over by name.
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadPipfileLock(RecoveredFile file)
    {
        using var document = JsonDocument.Parse(file.Content);

        foreach (var section in new[] { "default", "develop" })
        {
            if (!document.RootElement.TryGetProperty(section, out var packages)
                || packages.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            foreach (var package in packages.EnumerateObject())
            {
                if (package.Value.ValueKind != JsonValueKind.Object
                    || !package.Value.TryGetProperty("version", out var version)
                    || version.GetString() is not { Length: > 0 } specifier)
                {
                    continue;
                }

                var pinned = specifier.Trim();

                if (!pinned.StartsWith("==", StringComparison.Ordinal))
                {
                    continue;
                }

                pinned = pinned[2..].Trim();

                if (pinned.Length == 0)
                {
                    continue;
                }

                yield return new DependencyRef
                {
                    Ecosystem = "PyPI",
                    Name = package.Name,
                    Version = pinned,
                    DeclaredIn = file.RelativePath,
                };
            }
        }
    }

    /// <summary>
    /// Splits an npm specifier into its package name and the rest.
    /// </summary>
    /// <remarks>
    /// The separator is the last <c>@</c> rather than the first, because a scoped package
    /// begins with one: <c>@babel/core@^7.0.0</c> is the package <c>@babel/core</c>. Splitting
    /// on the first would query OSV for a package called nothing at version
    /// <c>babel/core@^7.0.0</c>.
    /// </remarks>
    private static string? NpmNameOf(string specifier)
    {
        var trimmed = specifier.Trim().Trim('"', '\'');
        var separator = trimmed.LastIndexOf('@');

        return separator > 0 ? trimmed[..separator] : null;
    }

    /// <summary>
    /// Reads a Yarn lock file, both the classic format and the Berry one.
    /// </summary>
    /// <remarks>
    /// The two differ in punctuation rather than in shape: classic writes
    /// <c>version "4.17.21"</c> and Berry writes <c>version: 4.17.21</c>, both indented under a
    /// header naming one or more specifiers. Taking the name from the header rather than from
    /// the resolution line keeps one reader for both.
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadYarnLock(RecoveredFile file)
    {
        string? name = null;

        foreach (var raw in file.Content.Split('\n'))
        {
            var line = raw.TrimEnd('\r');

            if (line.Length == 0 || line.TrimStart().StartsWith('#'))
            {
                continue;
            }

            // A header sits at the left margin and ends the previous entry.
            if (!char.IsWhiteSpace(line[0]))
            {
                // Several specifiers can share one entry; they resolve to the same package, so
                // the first names it.
                name = line.TrimEnd(':').Split(',')[0] is { Length: > 0 } specifier
                    ? NpmNameOf(specifier)
                    : null;

                continue;
            }

            var indented = line.Trim();

            if (name is null || !indented.StartsWith("version", StringComparison.Ordinal))
            {
                continue;
            }

            var version = indented["version".Length..].TrimStart(':', ' ').Trim().Trim('"');

            if (version.Length == 0 || !char.IsDigit(version[0]))
            {
                continue;
            }

            yield return new DependencyRef
            {
                Ecosystem = "npm",
                Name = name,
                Version = version,
                DeclaredIn = file.RelativePath,
            };

            name = null;
        }
    }

    /// <summary>
    /// Reads a pnpm lock file.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The package list is keyed by the package itself, so there is no version line to find:
    /// the key is the whole record. Its spelling has changed across versions, from
    /// <c>/lodash/4.17.21</c> through <c>/lodash@4.17.21</c> to a bare <c>lodash@4.17.21</c>,
    /// and a key can carry the peers it was built against in brackets. All four shapes are
    /// accepted, since a lock file in a project is whichever pnpm wrote it.
    /// </para>
    /// <para>
    /// Only the <c>packages</c> section is read. Later versions repeat everything under
    /// <c>snapshots</c>, which would double the list.
    /// </para>
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadPnpmLock(RecoveredFile file)
    {
        var inPackages = false;

        foreach (var raw in file.Content.Split('\n'))
        {
            var line = raw.TrimEnd('\r');

            if (line.Length == 0 || line.TrimStart().StartsWith('#'))
            {
                continue;
            }

            if (!char.IsWhiteSpace(line[0]))
            {
                inPackages = line.StartsWith("packages:", StringComparison.Ordinal);
                continue;
            }

            // Only the section's own keys, which sit one level in. Anything deeper is a
            // property of the package rather than another package.
            if (!inPackages || !line.EndsWith(':') || line.Length - line.TrimStart().Length != 2)
            {
                continue;
            }

            var key = line.Trim().TrimEnd(':').Trim('\'', '"');

            // Peer suffixes describe how it was built, not what it is.
            var bracket = key.IndexOf('(');
            if (bracket > 0)
            {
                key = key[..bracket];
            }

            key = key.TrimStart('/');

            // The v5 spelling separates with a slash; everything later uses an @.
            var separator = key.LastIndexOf('@');
            var name = separator > 0 ? key[..separator] : null;
            var version = separator > 0 ? key[(separator + 1)..] : null;

            if (name is null || version is null || version.Length == 0 || !char.IsDigit(version[0]))
            {
                var slash = key.LastIndexOf('/');

                if (slash <= 0 || slash == key.Length - 1 || !char.IsDigit(key[slash + 1]))
                {
                    continue;
                }

                name = key[..slash];
                version = key[(slash + 1)..];
            }

            yield return new DependencyRef
            {
                Ecosystem = "npm",
                Name = name,
                Version = version,
                DeclaredIn = file.RelativePath,
            };
        }
    }

    /// <summary>
    /// Trailing commas and comments, which Bun writes and strict JSON refuses.
    /// </summary>
    private static readonly JsonDocumentOptions RelaxedJson = new()
    {
        AllowTrailingCommas = true,
        CommentHandling = JsonCommentHandling.Skip,
    };

    /// <summary>
    /// Reads a Bun lock file, the text format that replaced <c>bun.lockb</c>.
    /// </summary>
    /// <remarks>
    /// Each entry is an array that opens with <c>name@version</c>. That is used rather than the
    /// key it sits under, because the key is an install path (<c>execa/cross-spawn</c>) and, for
    /// an aliased package, is a name of the project's own choosing. Anything resolved to a
    /// workspace, a folder or a git reference has no version there to check.
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadBunLock(RecoveredFile file)
    {
        using var document = JsonDocument.Parse(file.Content, RelaxedJson);

        if (document.RootElement.ValueKind != JsonValueKind.Object
            || !document.RootElement.TryGetProperty("packages", out var packages)
            || packages.ValueKind != JsonValueKind.Object)
        {
            yield break;
        }

        foreach (var entry in packages.EnumerateObject())
        {
            if (entry.Value.ValueKind != JsonValueKind.Array
                || entry.Value.GetArrayLength() == 0
                || entry.Value[0].ValueKind != JsonValueKind.String
                || entry.Value[0].GetString() is not { } resolved
                || NpmNameOf(resolved) is not { } name
                || resolved[(name.Length + 1)..] is not { Length: > 0 } version
                || !IsExactVersion(version))
            {
                continue;
            }

            yield return new DependencyRef
            {
                Ecosystem = "npm",
                Name = name,
                Version = version,
                DeclaredIn = file.RelativePath,
            };
        }
    }

    /// <summary>
    /// Reads a uv lock file.
    /// </summary>
    /// <remarks>
    /// The same tables Poetry writes, with one difference that needs its own reader: the project
    /// itself is listed among its dependencies, marked <c>source = { virtual = "." }</c>. Asking
    /// PyPI about that would look up a stranger's package that happens to share the name, so only
    /// entries that came from PyPI are kept.
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadUvLock(RecoveredFile file)
    {
        string? name = null;
        string? version = null;
        var published = false;
        var inPackage = false;

        foreach (var raw in file.Content.Split('\n').Append("[end]"))
        {
            var line = raw.Trim();

            if (line.StartsWith('['))
            {
                if (published && name is { Length: > 0 } && version is { Length: > 0 })
                {
                    yield return new DependencyRef
                    {
                        Ecosystem = "PyPI",
                        Name = name,
                        Version = version,
                        DeclaredIn = file.RelativePath,
                    };
                }

                (name, version, published) = (null, null, false);
                inPackage = line.StartsWith("[[package]]", StringComparison.Ordinal);
                continue;
            }

            // Indented lines belong to a list inside the package, and those name other packages.
            if (!inPackage || raw.Length == 0 || char.IsWhiteSpace(raw[0]))
            {
                continue;
            }

            if (line.StartsWith("name = ", StringComparison.Ordinal))
            {
                name = line["name = ".Length..].Trim('"');
            }
            else if (line.StartsWith("version = ", StringComparison.Ordinal))
            {
                version = line["version = ".Length..].Trim('"');
            }
            else if (line.StartsWith("source = ", StringComparison.Ordinal))
            {
                published = line.Contains("registry = \"https://pypi.org/", StringComparison.Ordinal);
            }
        }
    }

    /// <summary>
    /// Reads a Go checksum file.
    /// </summary>
    /// <remarks>
    /// Lines are <c>module version hash</c>, with a second line per module ending
    /// <c>/go.mod</c> that hashes the manifest rather than the code. Only the first names a
    /// version that was built into the binary. go.sum rather than go.mod because it lists the
    /// full transitive set, which is where the vulnerable package usually is.
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadGoSum(RecoveredFile file)
    {
        foreach (var raw in file.Content.Split('\n'))
        {
            var parts = raw.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);

            // Three fields is not enough to call something a checksum line: any sentence has
            // three words. The version has to look like one and the hash has to be labelled,
            // or a line of prose in the middle of the file becomes a package named "not"
            // at version "a".
            if (parts.Length < 3
                || parts[1].EndsWith("/go.mod", StringComparison.Ordinal)
                || parts[1].Length < 2
                || parts[1][0] != 'v'
                || !char.IsDigit(parts[1][1])
                || !parts[2].StartsWith("h1:", StringComparison.Ordinal))
            {
                continue;
            }

            yield return new DependencyRef
            {
                Ecosystem = "Go",
                Name = parts[0],
                Version = NormaliseVersion(parts[1]),
                DeclaredIn = file.RelativePath,
            };
        }
    }

    /// <summary>
    /// Reads the <c>[[package]]</c> tables that Cargo and Poetry both use.
    /// </summary>
    /// <remarks>
    /// One reader for two ecosystems because the file shape is identical: a repeated table with
    /// a name and a version. Parsed by hand rather than with a TOML library, since this is the
    /// only TOML either of them needs and a dependency added to read a dependency list is a
    /// poor trade.
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadTomlPackages(RecoveredFile file, string ecosystem)
    {
        string? name = null;

        foreach (var raw in file.Content.Split('\n'))
        {
            var line = raw.Trim();

            if (line.StartsWith("[[", StringComparison.Ordinal))
            {
                // A new table starts, so anything half-read belongs to the previous one.
                name = null;
                continue;
            }

            if (line.StartsWith("name", StringComparison.Ordinal) && Value(line) is { } read)
            {
                name = read;
                continue;
            }

            if (name is null
                || !line.StartsWith("version", StringComparison.Ordinal)
                || Value(line) is not { Length: > 0 } version)
            {
                continue;
            }

            yield return new DependencyRef
            {
                Ecosystem = ecosystem,
                Name = name,
                Version = NormaliseVersion(version),
                DeclaredIn = file.RelativePath,
            };

            name = null;
        }

        static string? Value(string line)
        {
            var separator = line.IndexOf('=');

            return separator < 0 ? null : line[(separator + 1)..].Trim().Trim('"');
        }
    }

    /// <summary>Reads a Composer lock file, both the runtime and development sets.</summary>
    private static IEnumerable<DependencyRef> ReadComposerLock(RecoveredFile file)
    {
        using var document = JsonDocument.Parse(file.Content);

        foreach (var section in new[] { "packages", "packages-dev" })
        {
            if (!document.RootElement.TryGetProperty(section, out var packages)
                || packages.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var package in packages.EnumerateArray())
            {
                if (package.ValueKind != JsonValueKind.Object
                    || package.TryGetProperty("name", out var name) is false
                    || package.TryGetProperty("version", out var version) is false
                    || name.GetString() is not { Length: > 0 } packageName
                    || version.GetString() is not { Length: > 0 } packageVersion)
                {
                    continue;
                }

                yield return new DependencyRef
                {
                    Ecosystem = "Packagist",
                    Name = packageName,
                    Version = NormaliseVersion(packageVersion),
                    DeclaredIn = file.RelativePath,
                };
            }
        }
    }

    /// <summary>
    /// Reads a Bundler lock file.
    /// </summary>
    /// <remarks>
    /// Indentation carries the meaning here. Under <c>specs:</c>, a gem installed at an exact
    /// version sits at four spaces; its own requirements are listed under it at six, as ranges.
    /// Reading both would report <c>rspec-core (~&gt; 3.10.0)</c> as an installed version.
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadGemfileLock(RecoveredFile file)
    {
        var inSpecs = false;

        foreach (var raw in file.Content.Split('\n'))
        {
            var line = raw.TrimEnd('\r');

            if (line.TrimEnd().EndsWith("specs:", StringComparison.Ordinal))
            {
                inSpecs = true;
                continue;
            }

            // Any line back at the left margin ends the section.
            if (line.Length > 0 && !char.IsWhiteSpace(line[0]))
            {
                inSpecs = false;
                continue;
            }

            if (!inSpecs)
            {
                continue;
            }

            var match = GemSpec.Match(line);

            if (match.Success)
            {
                yield return new DependencyRef
                {
                    Ecosystem = "RubyGems",
                    Name = match.Groups["name"].Value,
                    Version = NormaliseVersion(match.Groups["version"].Value),
                    DeclaredIn = file.RelativePath,
                };
            }
        }
    }

    /// <summary>Exactly four spaces, so a gem's own requirements at six are not read as installs.</summary>
    private static readonly Regex GemSpec = new(
        @"^ {4}(?<name>[A-Za-z0-9_.\-]+) \((?<version>\d[^)~><=,]*)\)\s*$",
        RegexOptions.Compiled,
        TimeSpan.FromSeconds(2));

    /// <summary>
    /// Reads a Gradle lock file: <c>group:artifact:version=configurations</c> per line.
    /// </summary>
    private static IEnumerable<DependencyRef> ReadGradleLock(RecoveredFile file)
    {
        foreach (var raw in file.Content.Split('\n'))
        {
            var line = raw.Trim();

            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            var coordinate = line.Split('=')[0];
            var parts = coordinate.Split(':');

            if (parts.Length < 3 || parts[2].Length == 0 || !char.IsDigit(parts[2][0]))
            {
                continue;
            }

            yield return new DependencyRef
            {
                // OSV names a Maven package by its group and artifact together.
                Ecosystem = "Maven",
                Name = $"{parts[0]}:{parts[1]}",
                Version = NormaliseVersion(parts[2]),
                DeclaredIn = file.RelativePath,
            };
        }
    }

    /// <summary>Reads an installed package's own manifest.</summary>
    /// <remarks>
    /// <para>
    /// A package.json in a source tree declares ranges and says nothing about what shipped,
    /// which is why it is otherwise treated as unresolved. One vendored under node_modules is
    /// a different document: it is the published manifest of the package actually sitting in
    /// the bundle, so its version is exact. For a shipped application that is stronger
    /// evidence than a lock file, which records only what was meant to be installed. It is
    /// also the only evidence there is, because electron-builder does not put a lock file
    /// inside the asar.
    /// </para>
    /// <para>
    /// The name is taken from the manifest rather than the directory so a scoped package
    /// keeps its <c>@scope/</c> prefix, but it must still agree with where the file sits.
    /// Packages ship internal manifests in subdirectories, and one real application vendors
    /// <c>node_modules/fast-uri/benchmark/package.json</c>, which declares the name
    /// "benchmark". Trusting the name alone would have reported a vulnerability in an npm
    /// package the application does not ship.
    /// </para>
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadVendoredPackage(RecoveredFile file)
    {
        var normalised = file.RelativePath.Replace('\\', '/');
        var marker = normalised.LastIndexOf("node_modules/", StringComparison.Ordinal);

        // The application's own manifest is not one of its own dependencies.
        if (marker < 0)
        {
            yield break;
        }

        var afterMarker = normalised[(marker + "node_modules/".Length)..];
        var slash = afterMarker.LastIndexOf('/');

        if (slash <= 0)
        {
            yield break;
        }

        var installedAs = afterMarker[..slash];

        using var document = JsonDocument.Parse(file.Content);

        if (!document.RootElement.TryGetProperty("name", out var nameElement)
            || nameElement.GetString() is not { Length: > 0 } name
            || !document.RootElement.TryGetProperty("version", out var versionElement)
            || versionElement.GetString() is not { Length: > 0 } version
            || !string.Equals(installedAs, name, StringComparison.Ordinal)
            || !IsExactVersion(version))
        {
            yield break;
        }

        yield return new DependencyRef
        {
            Ecosystem = "npm",
            Name = name,
            Version = version,
            DeclaredIn = file.RelativePath,
        };
    }

    /// <summary>
    /// A published manifest should always carry a single concrete version, but this is
    /// untrusted input, and a range reaching OSV would be matched as though it were exact.
    /// </summary>
    private static bool IsExactVersion(string version) =>
        char.IsAsciiDigit(version[0])
        && !version.Any(c => c is '^' or '~' or '>' or '<' or '=' or '*' or '|' or ' ');

    /// <summary>
    /// What a .NET dependency manifest puts in front of a runtime pack's name. It marks the
    /// entry rather than naming anything NuGet or OSV knows.
    /// </summary>
    private const string RuntimePackPrefix = "runtimepack.";

    /// <summary>
    /// Reads the .NET dependency manifest. Entries typed "package" came from NuGet at a
    /// resolved version; "project" entries are the application's own code; "runtimepack"
    /// entries are the .NET runtime a self-contained build carries with it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The runtime is listed as, for example,
    /// <c>runtimepack.Microsoft.NETCore.App.Runtime.win-x64/10.0.10</c>, with a second entry for
    /// the Windows Desktop or ASP.NET Core runtime when the application uses one. Reading only
    /// packages left it out altogether: Halation's own 0.1.6-beta release carries runtime
    /// 10.0.10, with seven published advisories against its two packs, and its dependency
    /// check came back clean.
    /// </para>
    /// <para>
    /// The prefix is stripped because NuGet publishes the pack, and OSV indexes advisories
    /// against it, as <c>Microsoft.NETCore.App.Runtime.win-x64</c>. Asked for the prefixed
    /// name, OSV returns nothing, which would read as a runtime with no known flaws.
    /// </para>
    /// </remarks>
    private static IEnumerable<DependencyRef> ReadDotNetDeps(RecoveredFile file)
    {
        using var document = JsonDocument.Parse(file.Content);

        if (!document.RootElement.TryGetProperty("libraries", out var libraries)
            || libraries.ValueKind != JsonValueKind.Object)
        {
            yield break;
        }

        foreach (var library in libraries.EnumerateObject())
        {
            // Shapes checked before reading: asking a number for a property, or reading one as
            // a string, throws something other than the JsonException the caller turns into a
            // note, and would fail the whole scan over one malformed manifest.
            if (library.Value.ValueKind != JsonValueKind.Object
                || !library.Value.TryGetProperty("type", out var type)
                || type.ValueKind != JsonValueKind.String)
            {
                continue;
            }

            var isRuntime = string.Equals(
                type.GetString(), "runtimepack", StringComparison.OrdinalIgnoreCase);

            if (!isRuntime
                && !string.Equals(type.GetString(), "package", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var slash = library.Name.LastIndexOf('/');
            if (slash <= 0 || slash == library.Name.Length - 1)
            {
                continue;
            }

            var name = library.Name[..slash];

            if (isRuntime && name.StartsWith(RuntimePackPrefix, StringComparison.OrdinalIgnoreCase))
            {
                name = name[RuntimePackPrefix.Length..];
            }

            if (name.Length == 0)
            {
                continue;
            }

            yield return new DependencyRef
            {
                Ecosystem = "NuGet",
                Name = name,
                Version = library.Name[(slash + 1)..],
                DeclaredIn = file.RelativePath,
                IsBundledRuntime = isRuntime,
            };
        }
    }

    /// <summary>Reads a NuGet lock file, which pins every transitive dependency.</summary>
    private static IEnumerable<DependencyRef> ReadNuGetLock(RecoveredFile file)
    {
        using var document = JsonDocument.Parse(file.Content);

        if (!document.RootElement.TryGetProperty("dependencies", out var frameworks)
            || frameworks.ValueKind != JsonValueKind.Object)
        {
            yield break;
        }

        foreach (var framework in frameworks.EnumerateObject())
        {
            if (framework.Value.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            foreach (var package in framework.Value.EnumerateObject())
            {
                if (package.Value.TryGetProperty("resolved", out var resolved)
                    && resolved.GetString() is { Length: > 0 } version)
                {
                    yield return new DependencyRef
                    {
                        Ecosystem = "NuGet",
                        Name = package.Name,
                        Version = version,
                        DeclaredIn = file.RelativePath,
                    };
                }
            }
        }
    }

    /// <summary>
    /// Reads an npm lock file. Lockfile v2 and v3 use a flat "packages" map keyed by install
    /// path; v1 uses a nested "dependencies" tree.
    /// </summary>
    private static IEnumerable<DependencyRef> ReadNpmLock(RecoveredFile file)
    {
        using var document = JsonDocument.Parse(file.Content);
        var root = document.RootElement;

        if (root.TryGetProperty("packages", out var packages)
            && packages.ValueKind == JsonValueKind.Object)
        {
            foreach (var entry in packages.EnumerateObject())
            {
                // The empty key is the root project itself, not a dependency.
                if (entry.Name.Length == 0
                    || !entry.Value.TryGetProperty("version", out var version)
                    || version.GetString() is not { Length: > 0 } resolved)
                {
                    continue;
                }

                var marker = entry.Name.LastIndexOf("node_modules/", StringComparison.Ordinal);
                var name = marker >= 0
                    ? entry.Name[(marker + "node_modules/".Length)..]
                    : entry.Name;

                // A package installed under an alias sits in a folder named after the alias, and
                // npm records what it really is beside the version. Looked up by folder name,
                // malware installed as "my-colours": "npm:chalk@5.6.1" was asked about as
                // my-colours, and came back clean.
                if (entry.Value.TryGetProperty("name", out var actual)
                    && actual.ValueKind == JsonValueKind.String
                    && actual.GetString() is { Length: > 0 } published)
                {
                    name = published;
                }

                yield return new DependencyRef
                {
                    Ecosystem = "npm",
                    Name = name,
                    Version = resolved,
                    DeclaredIn = file.RelativePath,
                };
            }

            yield break;
        }

        if (root.TryGetProperty("dependencies", out var tree)
            && tree.ValueKind == JsonValueKind.Object)
        {
            foreach (var dependency in WalkLegacyNpmTree(tree, file.RelativePath))
            {
                yield return dependency;
            }
        }
    }

    /// <summary>Walks the nested v1 lock tree, bounded so a crafted file cannot recurse away.</summary>
    private static IEnumerable<DependencyRef> WalkLegacyNpmTree(JsonElement node, string declaredIn)
    {
        var pending = new Stack<(JsonElement Element, int Depth)>();
        pending.Push((node, 0));

        while (pending.Count > 0)
        {
            var (element, depth) = pending.Pop();

            if (depth > 32)
            {
                continue;
            }

            foreach (var entry in element.EnumerateObject())
            {
                if (entry.Value.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                if (entry.Value.TryGetProperty("version", out var version)
                    && version.GetString() is { Length: > 0 } resolved)
                {
                    yield return new DependencyRef
                    {
                        Ecosystem = "npm",
                        Name = entry.Name,
                        Version = resolved,
                        DeclaredIn = declaredIn,
                    };
                }

                if (entry.Value.TryGetProperty("dependencies", out var nested)
                    && nested.ValueKind == JsonValueKind.Object)
                {
                    pending.Push((nested, depth + 1));
                }
            }
        }
    }

    /// <summary>
    /// Reads pinned Python requirements. Only <c>==</c> pins are usable; anything looser
    /// leaves the installed version undetermined.
    /// </summary>
    private static IEnumerable<DependencyRef> ReadRequirements(RecoveredFile file)
    {
        foreach (var raw in file.Content.Split('\n'))
        {
            var line = raw.Trim();

            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith('-'))
            {
                continue;
            }

            var match = PinnedRequirement.Match(line);
            if (match.Success)
            {
                yield return new DependencyRef
                {
                    Ecosystem = "PyPI",
                    Name = match.Groups["name"].Value,
                    Version = match.Groups["version"].Value,
                    DeclaredIn = file.RelativePath,
                };
            }
        }
    }

    private static readonly Regex PinnedRequirement = new(
        """^(?<name>[A-Za-z0-9._-]+)\s*(?:\[[^\]]*\])?\s*==\s*(?<version>[A-Za-z0-9._+!-]+)""",
        RegexOptions.Compiled,
        TimeSpan.FromSeconds(2));
}
