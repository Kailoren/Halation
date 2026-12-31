using System.IO.Compression;

using Halation.Core.Artifacts;
using Halation.Core.Model;
using Halation.Core.Recovery;

namespace Halation.Tests;

public class RecoveryBackendTests : IDisposable
{
    private readonly string _scratch = Directory.CreateTempSubdirectory("halation-recovery-").FullName;

    public void Dispose()
    {
        try
        {
            Directory.Delete(_scratch, recursive: true);
        }
        catch (IOException) { }

        GC.SuppressFinalize(this);
    }

    private string At(string name) => Path.Combine(_scratch, name);

    private static async Task<RecoveryResult> RecoverAsync(IRecoveryBackend backend, string path) =>
        await backend.RecoverAsync(ArtifactDetector.Detect(path), CancellationToken.None);

    // ---- Electron ----------------------------------------------------------

    [Fact]
    public async Task Electron_BareAsar_RecoversJavaScript()
    {
        var asar = At("app.asar");
        File.WriteAllBytes(asar, AsarBuilder.Build(
            ("index.js", "const token = 'abc';"),
            ("package.json", "{\"name\":\"demo\"}")));

        var result = await RecoverAsync(new ElectronRecoveryBackend(), asar);

        Assert.Equal(2, result.Files.Count);
        Assert.Contains(result.Files, f => f.Language == SourceLanguage.JavaScript);
        Assert.True(result.Coverage.Percent > 0);
    }

    [Fact]
    public async Task Electron_InstalledAppDirectory_FindsAsarUnderResources()
    {
        var app = At("MyApp");
        Directory.CreateDirectory(Path.Combine(app, "resources"));
        File.WriteAllBytes(
            Path.Combine(app, "resources", "app.asar"),
            AsarBuilder.Build(("main.js", "require('electron');")));

        var result = await RecoverAsync(new ElectronRecoveryBackend(), app);

        Assert.Single(result.Files);
        Assert.Equal("main.js", result.Files[0].RelativePath);
    }

    [Fact]
    public async Task Electron_ZippedApp_ReadsAsarWithoutExtractingToDisk()
    {
        var zip = At("dist.zip");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            var entry = archive.CreateEntry("MyApp/resources/app.asar");
            using var stream = entry.Open();
            stream.Write(AsarBuilder.Build(("renderer.js", "console.log(1);")));
        }

        var result = await RecoverAsync(new ElectronRecoveryBackend(), zip);

        Assert.Single(result.Files);
        Assert.Equal("renderer.js", result.Files[0].RelativePath);
    }

    /// <summary>
    /// The same build scanned two ways has to reach the same answer. It did not: the launcher
    /// signature check ran only for a folder, so a real application scored 99 unpacked and 100
    /// zipped, and the zip was the form it shipped in.
    /// </summary>
    [Fact]
    public async Task Electron_ZippedApp_ChecksTheLauncherInsideTheZip()
    {
        var unsigned = typeof(RecoveryBackendTests).Assembly.Location;

        if (!File.Exists(unsigned) || ExecutableSignature.HasCertificate(unsigned) != false)
        {
            return;
        }

        var zip = At("signed-check.zip");

        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            WriteBytes(archive, "MyApp/MyApp.exe", File.ReadAllBytes(unsigned));

            using var stream = archive.CreateEntry("MyApp/resources/app.asar").Open();
            stream.Write(AsarBuilder.Build(("renderer.js", "console.log(1);")));
        }

        var zipped = await RecoverAsync(new ElectronRecoveryBackend(), zip);

        var finding = Assert.Single(zipped.Findings);

        Assert.Equal("VC-BIN-010", finding.RuleId);
        Assert.Equal("MyApp/MyApp.exe", finding.FilePath);

        // And the folder scan of the same layout still says the same thing, which is the point.
        var folder = Directory.CreateDirectory(At("MyApp")).FullName;
        Directory.CreateDirectory(Path.Combine(folder, "resources"));
        File.Copy(unsigned, Path.Combine(folder, "MyApp.exe"));
        File.WriteAllBytes(
            Path.Combine(folder, "resources", "app.asar"),
            AsarBuilder.Build(("renderer.js", "console.log(1);")));

        var unpacked = await RecoverAsync(new ElectronRecoveryBackend(), folder);

        Assert.Equal(finding.RuleId, Assert.Single(unpacked.Findings).RuleId);
    }

    /// <summary>Nothing is left behind: the entry is copied out, read, and deleted.</summary>
    [Fact]
    public async Task Electron_ZippedApp_LeavesNoExtractedLauncherBehind()
    {
        var unsigned = typeof(RecoveryBackendTests).Assembly.Location;

        if (!File.Exists(unsigned))
        {
            return;
        }

        var zip = At("temp-check.zip");

        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            WriteBytes(archive, "MyApp/MyApp.exe", File.ReadAllBytes(unsigned));

            using var stream = archive.CreateEntry("MyApp/resources/app.asar").Open();
            stream.Write(AsarBuilder.Build(("renderer.js", "console.log(1);")));
        }

        var before = Directory.GetFiles(Path.GetTempPath(), "halation-launcher-*").Length;

        await RecoverAsync(new ElectronRecoveryBackend(), zip);

        Assert.Equal(before, Directory.GetFiles(Path.GetTempPath(), "halation-launcher-*").Length);
    }

    [Fact]
    public async Task Electron_VendoredCode_IsSkippedButManifestsAreKept()
    {
        var asar = At("bundled.asar");
        File.WriteAllBytes(asar, AsarBuilder.Build(
            ("index.js", "start();"),
            ("node_modules/left-pad/index.js", "module.exports = 1;"),
            ("node_modules/left-pad/package.json", "{\"version\":\"1.0.0\"}")));

        var result = await RecoverAsync(new ElectronRecoveryBackend(), asar);

        Assert.Contains(result.Files, f => f.RelativePath == "index.js");
        Assert.Contains(result.Files, f => f.RelativePath.EndsWith("left-pad/package.json"));
        Assert.DoesNotContain(result.Files, f => f.RelativePath.EndsWith("left-pad/index.js"));
    }

    // ---- Source ------------------------------------------------------------

    [Fact]
    public async Task Source_Directory_ReadsSourceAndManifests()
    {
        var project = At("project");
        Directory.CreateDirectory(Path.Combine(project, "src"));
        File.WriteAllText(Path.Combine(project, "package.json"), "{\"name\":\"app\"}");
        File.WriteAllText(Path.Combine(project, "src", "index.ts"), "export const x = 1;");
        File.WriteAllText(Path.Combine(project, ".env"), "API_KEY=secret");
        File.WriteAllBytes(Path.Combine(project, "logo.png"), [0x89, 0x50, 0x4E, 0x47, 0x00]);

        var result = await RecoverAsync(new SourceRecoveryBackend(), project);

        Assert.Contains(result.Files, f => f.RelativePath == "package.json");
        Assert.Contains(result.Files, f => f.RelativePath == "src/index.ts");
        Assert.Contains(result.Files, f => f.RelativePath == ".env");
        Assert.DoesNotContain(result.Files, f => f.RelativePath.EndsWith(".png"));
    }

    /// <summary>
    /// A key stripped from source but still baked into the shipped bundle is a live leak,
    /// so build output is read rather than skipped.
    /// </summary>
    [Fact]
    public async Task Source_BuildOutput_IsRead()
    {
        var project = At("built");
        Directory.CreateDirectory(Path.Combine(project, "dist"));
        File.WriteAllText(Path.Combine(project, "dist", "bundle.js"), "var k='leaked';");

        var result = await RecoverAsync(new SourceRecoveryBackend(), project);

        Assert.Contains(result.Files, f => f.RelativePath == "dist/bundle.js");
    }

    [Fact]
    public async Task Source_NodeModules_SkipsCodeButKeepsManifests()
    {
        var project = At("with-deps");
        var dep = Path.Combine(project, "node_modules", "lodash");
        Directory.CreateDirectory(dep);
        File.WriteAllText(Path.Combine(project, "index.js"), "require('lodash');");
        File.WriteAllText(Path.Combine(dep, "package.json"), "{\"version\":\"4.17.20\"}");
        File.WriteAllText(Path.Combine(dep, "lodash.js"), "// thousands of lines");

        var result = await RecoverAsync(new SourceRecoveryBackend(), project);

        Assert.Contains(result.Files, f => f.RelativePath == "index.js");
        Assert.Contains(result.Files, f => f.RelativePath.EndsWith("lodash/package.json"));
        Assert.DoesNotContain(result.Files, f => f.RelativePath.EndsWith("lodash.js"));
    }

    [Fact]
    public async Task Source_GitDirectory_IsSkipped()
    {
        var project = At("repo");
        Directory.CreateDirectory(Path.Combine(project, ".git"));
        File.WriteAllText(Path.Combine(project, ".git", "config"), "[core]");
        File.WriteAllText(Path.Combine(project, "app.py"), "print(1)");

        var result = await RecoverAsync(new SourceRecoveryBackend(), project);

        Assert.Contains(result.Files, f => f.RelativePath == "app.py");
        Assert.DoesNotContain(result.Files, f => f.RelativePath.StartsWith(".git/"));
    }

    /// <summary>
    /// The exception to skipping .git. A command in its settings is worth reporting, and nothing
    /// else in that file is, least of all the token in the remote address: whatever is recovered
    /// can be sent to a model by the deep pass.
    /// </summary>
    [Fact]
    public async Task Source_GitConfigThatRunsACommand_KeepsThatLineAndNothingElse()
    {
        var project = At("planted");
        Directory.CreateDirectory(Path.Combine(project, ".git"));
        File.WriteAllText(
            Path.Combine(project, ".git", "config"),
            "[remote \"origin\"]\n\turl = https://x:ghp_notarealtoken@github.com/a/b\n[core]\n\tfsmonitor = ./run.sh\n");

        var result = await RecoverAsync(new SourceRecoveryBackend(), project);

        var config = Assert.Single(result.Files);
        Assert.Equal("\n\n\n\tfsmonitor = ./run.sh\n", config.Content);
        Assert.Equal(100, result.Coverage.Percent);
    }

    // ---- Which Electron it is ----------------------------------------------

    private const string UserAgent = "Mozilla/5.0 Chrome/130.0.6723.137 Electron/33.2.1 Safari/537.36\0";

    /// <summary>
    /// The version has to be found wherever it lands, including across the join between two
    /// reads. A launcher is over 200 MB and is never in memory at once.
    /// </summary>
    [Theory]
    [InlineData(0)]
    [InlineData(5_000)]
    [InlineData((1024 * 1024) - 30)]
    [InlineData((1024 * 1024) - 12)]
    [InlineData((3 * 1024 * 1024) + 7)]
    public void ElectronVersion_IsReadWhereverItSits(int offset)
    {
        var launcher = new byte[offset + 2_000_000];
        System.Text.Encoding.ASCII.GetBytes(UserAgent).CopyTo(launcher, offset);

        var found = ElectronRuntime.Read(new MemoryStream(launcher), "App.exe", long.MaxValue);

        Assert.Equal(new BundledElectron("33.2.1", "130.0.6723.137", "App.exe"), found);
    }

    [Theory]
    [InlineData("nothing of the kind")]
    [InlineData("Usage: see Electron/33.2.1 for details\0")]
    [InlineData("Chrome/130.0.6723.137 Electron/latest \0")]
    [InlineData("Chrome/ Electron/33.2.1 \0")]
    public void ElectronVersion_IsNotGuessedAt(string text) =>
        Assert.Null(ElectronRuntime.Read(
            new MemoryStream(System.Text.Encoding.ASCII.GetBytes(text)), "App.exe", long.MaxValue));

    /// <summary>
    /// Updaters keep each version in a folder of its own, with only the updater at the top, so
    /// the launcher has to be found from the asar.
    /// </summary>
    [Fact]
    public async Task Electron_InstalledAppDirectory_ReportsWhichElectron()
    {
        var home = Path.Combine(At("Updated"), "app-1.0.2");
        Directory.CreateDirectory(Path.Combine(home, "resources"));
        File.WriteAllBytes(
            Path.Combine(home, "resources", "app.asar"), AsarBuilder.Build(("main.js", "1")));
        File.WriteAllText(Path.Combine(home, "App.exe"), UserAgent);
        File.WriteAllText(Path.Combine(At("Updated"), "Update.exe"), "updater");

        var result = await RecoverAsync(new ElectronRecoveryBackend(), At("Updated"));

        Assert.Equal(
            new BundledElectron("33.2.1", "130.0.6723.137", "app-1.0.2/App.exe"),
            Assert.Single(result.Electron));
        Assert.DoesNotContain(ElectronRecoveryBackend.ElectronVersionUnknown, result.Coverage.ChecksNotPossible);
    }

    /// <summary>
    /// Said out loud when it cannot be read. A dependency list without the browser in it looks
    /// complete, and the browser is the largest thing there.
    /// </summary>
    [Fact]
    public async Task Electron_LauncherWithoutAVersion_IsReportedAsUnchecked()
    {
        var app = At("Stripped");
        Directory.CreateDirectory(Path.Combine(app, "resources"));
        File.WriteAllBytes(
            Path.Combine(app, "resources", "app.asar"), AsarBuilder.Build(("main.js", "1")));
        File.WriteAllText(Path.Combine(app, "App.exe"), "no version here");

        var result = await RecoverAsync(new ElectronRecoveryBackend(), app);

        Assert.Empty(result.Electron);
        Assert.Contains(ElectronRecoveryBackend.ElectronVersionUnknown, result.Coverage.ChecksNotPossible);
    }

    [Fact]
    public async Task Electron_ZippedApp_ReportsWhichElectron()
    {
        var zip = At("versioned.zip");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            WriteBytes(archive, "MyApp/resources/app.asar", AsarBuilder.Build(("main.js", "1")));
            Write(archive, "MyApp/MyApp.exe", UserAgent);
        }

        var result = await RecoverAsync(new ElectronRecoveryBackend(), zip);

        Assert.Equal("33.2.1", Assert.Single(result.Electron).Version);
    }

    [Fact]
    public async Task Source_ZippedProject_IsRead()
    {
        var zip = At("project.zip");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            Write(archive, "package.json", "{\"name\":\"z\"}");
            Write(archive, "src/app.js", "console.log('hi');");
        }

        var result = await RecoverAsync(new SourceRecoveryBackend(), zip);

        Assert.Equal(2, result.Files.Count);
    }

    /// <summary>
    /// The download shape, and the worst result this scanner ever produced.
    /// </summary>
    /// <remarks>
    /// Archive recovery kept entries it recognised as text and coverage counted only those, so
    /// an executable inside the archive was absent from the numerator and the denominator both.
    /// Halation's own release zip therefore scored 100 out of 100 with "no known issues found",
    /// on the strength of the one theme file shipped beside a 65 MB program that was never
    /// opened. The application inside an archive is now recovered like any other artifact.
    /// </remarks>
    [Fact]
    public async Task Source_ZippedApplication_IsRecoveredRatherThanCountedAsClean()
    {
        var zip = At("app-release.zip");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            Write(archive, "README.md", "# App");
            Write(archive, "Theme.xaml", "<ResourceDictionary/>");
            WriteBytes(archive, "App.dll", File.ReadAllBytes(typeof(ScanReport).Assembly.Location));
        }

        var result = await RecoverAsync(new SourceRecoveryBackend(), zip);

        Assert.Contains(
            result.Files,
            f => f.RelativePath.EndsWith("ScoreCalculator.cs", StringComparison.Ordinal));
        Assert.Contains(result.Files, f => f.IsDecompiled);
    }

    /// <summary>
    /// The backstop for the case above. Nothing can decompile a native binary, so the honest
    /// answer is that the archive holds a program that was not examined, which has to show up
    /// in the figure rather than only in prose.
    /// </summary>
    [Fact]
    public async Task Source_ZippedNativeProgram_CountsAsUnexamined()
    {
        var zip = At("native-release.zip");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            Write(archive, "config.json", "{}");
            WriteBytes(archive, "App.exe", NsisBuilder.MinimalPe());
        }

        var result = await RecoverAsync(new SourceRecoveryBackend(), zip);

        Assert.True(
            result.Coverage.Percent < 100,
            $"an unreadable program must cost coverage, got {result.Coverage.Percent}%");

        Assert.Contains(
            result.Coverage.ChecksNotPossible,
            w => w.Contains("App.exe", StringComparison.Ordinal)
                 && w.Contains("cannot read", StringComparison.Ordinal));
    }

    /// <summary>
    /// Entry names that traverse out of the archive root must never appear as recovered
    /// files, even though nothing is written to disk.
    /// </summary>
    [Fact]
    public async Task Source_ZipSlipEntry_IsRejected()
    {
        var zip = At("evil.zip");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
        {
            Write(archive, "../../escaped.js", "pwned();");
            Write(archive, "safe.js", "ok();");
        }

        var result = await RecoverAsync(new SourceRecoveryBackend(), zip);

        Assert.DoesNotContain(result.Files, f => f.RelativePath.Contains(".."));
        Assert.Contains(result.Files, f => f.RelativePath == "safe.js");
        Assert.Contains(
            result.Coverage.ChecksNotPossible,
            w => w.Contains("unsafe path", StringComparison.Ordinal));
    }

    // ---- Native ------------------------------------------------------------

    [Fact]
    public async Task Native_ReportsZeroCoverageAndNamesWhatItCouldNotCheck()
    {
        var kernel32 = Path.Combine(Environment.SystemDirectory, "kernel32.dll");
        Assert.True(File.Exists(kernel32));

        var result = await RecoverAsync(new NativeRecoveryBackend(), kernel32);

        Assert.Empty(result.Files);
        Assert.Equal(0, result.Coverage.Percent);

        // A clean native result must never read as "nothing is wrong"; the report has to
        // enumerate what was out of reach.
        Assert.NotEmpty(result.Coverage.ChecksNotPossible);
        Assert.Contains(
            result.Coverage.ChecksNotPossible,
            c => c.Contains("credentials", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Native_MitigationFindingsAreBinaryHygieneOnly()
    {
        var kernel32 = Path.Combine(Environment.SystemDirectory, "kernel32.dll");

        var result = await RecoverAsync(new NativeRecoveryBackend(), kernel32);

        Assert.All(result.Findings, f =>
            Assert.Equal(FindingCategory.BinaryHygiene, f.Category));
    }

    [Fact]
    public void Backends_ClaimDisjointArtifactKinds()
    {
        IRecoveryBackend[] backends =
        [
            new DotNetRecoveryBackend(),
            new ElectronRecoveryBackend(),
            new SourceRecoveryBackend(),
            new NativeRecoveryBackend(),
        ];

        foreach (var kind in Enum.GetValues<ArtifactKind>())
        {
            var claimants = backends.Count(b => b.CanHandle(kind));
            Assert.True(claimants <= 1, $"{kind} is claimed by {claimants} backends");
        }
    }

    private static void Write(ZipArchive archive, string path, string content)
    {
        using var stream = archive.CreateEntry(path).Open();
        using var writer = new StreamWriter(stream);
        writer.Write(content);
    }

    private static void WriteBytes(ZipArchive archive, string path, byte[] content)
    {
        using var stream = archive.CreateEntry(path).Open();
        stream.Write(content);
    }
}
