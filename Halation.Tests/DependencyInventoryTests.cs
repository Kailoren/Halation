using Halation.Core.Dependencies;
using Halation.Core.Recovery;

namespace Halation.Tests;

public class DependencyInventoryTests
{
    private static DependencyInventoryResult Extract(params (string Path, string Content)[] files) =>
        DependencyInventory.Extract([.. files.Select(f => new RecoveredFile
        {
            RelativePath = f.Path,
            Content = f.Content,
            Language = RecoveredFile.LanguageOf(f.Path),
        })]);

    private static string Manifest(string name, string version) =>
        $$"""{"name":"{{name}}","version":"{{version}}"}""";

    /// <summary>
    /// The case that made an application with a supply chain look like one without. A bundled
    /// Electron build ships a package.json declaring no dependencies at all, because the build
    /// tool compiled them into the code, and the report read that as an application that
    /// genuinely has none.
    /// </summary>
    [Fact]
    public void Libraries_a_bundler_inlined_are_found_and_reported_as_unchecked()
    {
        var result = Extract(
            ("package.json", """{"name":"app","version":"1.0.0"}"""),
            ("dist/main/index.cjs", """
                //#region node_modules/lossless-json/lib/esm/index.js
                function parse() { }
                //#endregion
                //#region node_modules/@scope/fflate/esm/browser.js
                function inflate() { }
                //#endregion
                """));

        Assert.Empty(result.Dependencies);
        Assert.Equal(["@scope/fflate", "lossless-json"], result.Bundled);

        var note = result.Notes.Single(n => n.Contains("compiled into", StringComparison.Ordinal));

        // Named, because a count is not something a reader can look up, and said to be
        // unchecked rather than absent.
        Assert.Contains("lossless-json", note, StringComparison.Ordinal);
        Assert.Contains("not the version", note, StringComparison.Ordinal);
    }

    /// <summary>A file with no markers costs nothing and claims nothing.</summary>
    [Fact]
    public void Ordinary_code_reports_no_bundled_libraries()
    {
        var result = Extract(("src/app.js", "const x = require('fs');"));

        Assert.Empty(result.Bundled);
    }

    [Fact]
    public void Vendored_manifest_resolves_to_an_exact_package()
    {
        var result = Extract(
            ("node_modules/lodash/package.json", Manifest("lodash", "4.17.21")));

        var dependency = Assert.Single(result.Dependencies);
        Assert.Equal("npm:lodash@4.17.21", dependency.Coordinate);
    }

    /// <summary>
    /// The application's own manifest declares ranges and says nothing about what shipped,
    /// so it must keep counting as unresolved rather than being read as a dependency.
    /// </summary>
    [Fact]
    public void Root_manifest_is_still_unresolved_and_is_not_a_dependency()
    {
        var result = Extract(
            ("package.json", """{"name":"app","version":"1.0.0","dependencies":{"lodash":"^4.17.0"}}"""));

        Assert.Empty(result.Dependencies);
        Assert.Equal(["package.json"], result.Unresolved);
    }

    /// <summary>
    /// A vendored manifest's ranges are covered by the packages themselves, which are all
    /// present with exact versions. Counting them resolved 149 packages in a real
    /// application and then reported the same 149 as unchecked.
    /// </summary>
    [Fact]
    public void Vendored_manifest_ranges_are_not_reported_as_unresolved()
    {
        var result = Extract(
            ("node_modules/express/package.json",
                """{"name":"express","version":"4.18.2","dependencies":{"accepts":"~1.3.8"}}"""));

        Assert.Single(result.Dependencies);
        Assert.Empty(result.Unresolved);
    }

    [Fact]
    public void Scoped_package_keeps_its_scope()
    {
        var result = Extract(
            ("node_modules/@babel/runtime/package.json", Manifest("@babel/runtime", "7.24.0")));

        var dependency = Assert.Single(result.Dependencies);
        Assert.Equal("npm:@babel/runtime@7.24.0", dependency.Coordinate);
    }

    [Fact]
    public void Nested_dependency_resolves_under_its_own_name()
    {
        var result = Extract(
            ("node_modules/a/node_modules/b/package.json", Manifest("b", "2.0.0")));

        var dependency = Assert.Single(result.Dependencies);
        Assert.Equal("npm:b@2.0.0", dependency.Coordinate);
    }

    /// <summary>
    /// This is untrusted input, and a range reaching OSV would be matched as though it were
    /// an exact version.
    /// </summary>
    [Theory]
    [InlineData("^4.17.0")]
    [InlineData("~1.2.3")]
    [InlineData(">=1.0.0")]
    [InlineData("*")]
    [InlineData("1.0.0 || 2.0.0")]
    [InlineData("latest")]
    public void Range_valued_version_is_rejected(string version)
    {
        var result = Extract(("node_modules/x/package.json", Manifest("x", version)));

        Assert.Empty(result.Dependencies);
    }

    /// <summary>
    /// Packages ship internal manifests in subdirectories. One real application vendors
    /// node_modules/fast-uri/benchmark/package.json, whose declared name is "benchmark", a
    /// real npm package the application does not ship. Trusting the name alone would report
    /// a vulnerability in something that is not there.
    /// </summary>
    [Fact]
    public void Manifest_in_a_package_subdirectory_is_not_treated_as_an_installed_package()
    {
        var result = Extract(
            ("node_modules/fast-uri/benchmark/package.json", Manifest("benchmark", "2.1.4")));

        Assert.Empty(result.Dependencies);
    }

    /// <summary>Subdirectory marker manifests carry neither a name nor a version.</summary>
    [Fact]
    public void Manifest_without_a_name_or_version_is_skipped()
    {
        var result = Extract(
            ("node_modules/pkg/dist/package.json", """{"type":"module"}"""));

        Assert.Empty(result.Dependencies);
    }

    /// <summary>
    /// uri-js ships its own build-time yarn.lock as a package file. A real scan read that as
    /// the application's dependency graph and produced 23 findings, two of them Critical,
    /// against a rollup and babel toolchain that was installed nowhere in the tree.
    /// </summary>
    [Fact]
    public void Lock_file_inside_an_installed_package_is_not_counted()
    {
        var result = Extract(
            ("node_modules/uri-js/yarn.lock", """
                # yarn lockfile v1

                rollup@^0.41.6:
                  version "0.41.6"
                """));

        Assert.Empty(result.Dependencies);
    }

    /// <summary>Dropping it without saying so would just be a quieter wrong answer.</summary>
    [Fact]
    public void Skipped_vendored_lock_file_is_named_in_the_notes()
    {
        var result = Extract(
            ("node_modules/uri-js/yarn.lock", "# yarn lockfile v1\n\nrollup@^0.41.6:\n  version \"0.41.6\""));

        Assert.Contains(
            result.Notes,
            n => n.Contains("node_modules/uri-js/yarn.lock", StringComparison.Ordinal));
    }

    /// <summary>
    /// What gets it dropped is sitting inside an installed package. Key it on the file name
    /// instead and the application's own lock file goes too, leaving nothing to check.
    /// </summary>
    [Fact]
    public void The_applications_own_lock_file_is_still_read()
    {
        var result = Extract(
            ("package-lock.json", """
                {
                  "lockfileVersion": 3,
                  "packages": { "node_modules/nanoid": { "version": "3.3.15" } }
                }
                """));

        var dependency = Assert.Single(result.Dependencies);
        Assert.Equal("npm:nanoid@3.3.15", dependency.Coordinate);
    }

    /// <summary>Skipping the lock file must not cost us the package sitting next to it.</summary>
    [Fact]
    public void Vendored_manifest_is_still_read_alongside_a_skipped_lock_file()
    {
        var result = Extract(
            ("node_modules/uri-js/yarn.lock", "# yarn lockfile v1\n\nrollup@^0.41.6:\n  version \"0.41.6\""),
            ("node_modules/uri-js/package.json", Manifest("uri-js", "4.4.1")));

        var dependency = Assert.Single(result.Dependencies);
        Assert.Equal("npm:uri-js@4.4.1", dependency.Coordinate);
    }

    [Fact]
    public void Bundled_packages_carry_a_note_about_what_the_list_means()
    {
        var result = Extract(
            ("node_modules/lodash/package.json", Manifest("lodash", "4.17.21")));

        Assert.Contains(result.Notes, n => n.Contains("ships rather than what it loads", StringComparison.Ordinal));
        Assert.Contains(result.Notes, n => n.Contains("asarUnpack", StringComparison.Ordinal));
    }

    [Fact]
    public void DotNetDeps_CollectsPackagesButNotProjects()
    {
        var result = Extract(("MyApp.deps.json", """
            {
              "libraries": {
                "MyApp/1.0.0":            { "type": "project" },
                "Newtonsoft.Json/13.0.3": { "type": "package" },
                "Serilog/3.1.1":          { "type": "package" }
              }
            }
            """));

        Assert.Equal(2, result.Dependencies.Count);
        Assert.Contains(result.Dependencies, d => d.Coordinate == "NuGet:Newtonsoft.Json@13.0.3");
        Assert.Contains(result.Dependencies, d => d.Coordinate == "NuGet:Serilog@3.1.1");
        Assert.DoesNotContain(result.Dependencies, d => d.Name == "MyApp");
    }

    [Fact]
    public void DotNetDeps_HandlesDottedPackageNames()
    {
        var result = Extract(("app.deps.json", """
            {"libraries": {"System.Text.Encodings.Web/8.0.0": {"type": "package"}}}
            """));

        var dependency = Assert.Single(result.Dependencies);
        Assert.Equal("System.Text.Encodings.Web", dependency.Name);
        Assert.Equal("8.0.0", dependency.Version);
    }

    /// <summary>
    /// A self-contained build lists the runtime it carries as "runtimepack" entries, which
    /// used to be passed over with the projects, so the runtime never reached the advisory
    /// lookup. Halation's own 0.1.6-beta release carries 10.0.10, with seven advisories against
    /// its two packs, and its dependency check came back clean.
    /// </summary>
    [Fact]
    public void DotNetDeps_CollectsTheBundledRuntimeUnderItsNuGetName()
    {
        var result = Extract(("Halation.deps.json", """
            {
              "libraries": {
                "Halation/0.1.6-beta": { "type": "project", "serviceable": false, "sha512": "" },
                "runtimepack.Microsoft.NETCore.App.Runtime.win-x64/10.0.10": {
                  "type": "runtimepack", "serviceable": false, "sha512": ""
                },
                "runtimepack.Microsoft.WindowsDesktop.App.Runtime.win-x64/10.0.10": {
                  "type": "runtimepack", "serviceable": false, "sha512": ""
                },
                "runtimepack.Microsoft.AspNetCore.App.Runtime.win-x64/10.0.10": {
                  "type": "runtimepack", "serviceable": false, "sha512": ""
                },
                "SharpCompress/0.50.3": { "type": "package", "serviceable": true }
              }
            }
            """));

        // The prefix is the manifest's marker, not part of the name: OSV indexes the pack as
        // Microsoft.NETCore.App.Runtime.win-x64 and answers nothing for the prefixed form.
        var runtimes = result.Dependencies.Where(d => d.IsBundledRuntime).ToList();
        Assert.Equal(
            [
                "NuGet:Microsoft.AspNetCore.App.Runtime.win-x64@10.0.10",
                "NuGet:Microsoft.NETCore.App.Runtime.win-x64@10.0.10",
                "NuGet:Microsoft.WindowsDesktop.App.Runtime.win-x64@10.0.10",
            ],
            runtimes.Select(d => d.Coordinate).Order(StringComparer.Ordinal));
        Assert.All(runtimes, d => Assert.Equal("Halation.deps.json", d.DeclaredIn));

        // An ordinary package is still read, and is not mistaken for the runtime.
        var package = Assert.Single(result.Dependencies, d => d.Name == "SharpCompress");
        Assert.False(package.IsBundledRuntime);

        Assert.DoesNotContain(result.Dependencies, d => d.Name.StartsWith("runtimepack.", StringComparison.Ordinal));
        Assert.DoesNotContain(result.Dependencies, d => d.Name == "Halation");
    }

    /// <summary>
    /// A framework-dependent build lists no runtime pack, because it carries no runtime: the
    /// machine's installed one is used and is serviced by its own updates.
    /// </summary>
    [Fact]
    public void DotNetDeps_FindsNoRuntimeInAFrameworkDependentBuild()
    {
        var result = Extract(("MyApp.deps.json", """
            {
              "libraries": {
                "MyApp/1.0.0":            { "type": "project" },
                "Newtonsoft.Json/13.0.3": { "type": "package" }
              }
            }
            """));

        Assert.DoesNotContain(result.Dependencies, d => d.IsBundledRuntime);
    }

    /// <summary>
    /// A library entry of the wrong shape is skipped rather than allowed to throw something
    /// other than a JsonException, which nothing above would catch and which would fail the
    /// whole scan over one malformed manifest.
    /// </summary>
    [Fact]
    public void DotNetDeps_SkipsLibraryEntriesOfTheWrongShape()
    {
        var result = Extract(("MyApp.deps.json", """
            {
              "libraries": {
                "Broken/1.0.0":  5,
                "Numbered/1.0.0": { "type": 3 },
                "runtimepack./1.0.0": { "type": "runtimepack" },
                "Serilog/3.1.1": { "type": "package" }
              }
            }
            """));

        Assert.Equal("NuGet:Serilog@3.1.1", Assert.Single(result.Dependencies).Coordinate);
    }

    [Fact]
    public void NuGetLockFile_UsesResolvedVersions()
    {
        var result = Extract(("packages.lock.json", """
            {
              "version": 1,
              "dependencies": {
                "net8.0": {
                  "Polly":    { "type": "Direct",     "resolved": "8.2.0" },
                  "Serilog":  { "type": "Transitive", "resolved": "3.1.1" }
                }
              }
            }
            """));

        Assert.Equal(2, result.Dependencies.Count);
        Assert.All(result.Dependencies, d => Assert.Equal("NuGet", d.Ecosystem));
    }

    [Fact]
    public void NpmLockV3_ReadsFlatPackageMap()
    {
        var result = Extract(("package-lock.json", """
            {
              "lockfileVersion": 3,
              "packages": {
                "":                              { "name": "my-app", "version": "1.0.0" },
                "node_modules/lodash":           { "version": "4.17.20" },
                "node_modules/@babel/core":      { "version": "7.23.0" }
              }
            }
            """));

        Assert.Equal(2, result.Dependencies.Count);
        Assert.Contains(result.Dependencies, d => d.Coordinate == "npm:lodash@4.17.20");

        // Scoped packages keep their scope, which is part of the name OSV matches on.
        Assert.Contains(result.Dependencies, d => d.Coordinate == "npm:@babel/core@7.23.0");
    }

    [Fact]
    public void NpmLockV3_NestedPathsResolveToTheInnerPackageName()
    {
        var result = Extract(("package-lock.json", """
            {
              "lockfileVersion": 3,
              "packages": {
                "node_modules/foo/node_modules/bar": { "version": "2.0.0" }
              }
            }
            """));

        Assert.Equal("npm:bar@2.0.0", Assert.Single(result.Dependencies).Coordinate);
    }

    [Fact]
    public void NpmLockV1_ReadsNestedTree()
    {
        var result = Extract(("package-lock.json", """
            {
              "lockfileVersion": 1,
              "dependencies": {
                "express": {
                  "version": "4.17.1",
                  "dependencies": {
                    "cookie": { "version": "0.4.0" }
                  }
                }
              }
            }
            """));

        Assert.Contains(result.Dependencies, d => d.Coordinate == "npm:express@4.17.1");
        Assert.Contains(result.Dependencies, d => d.Coordinate == "npm:cookie@0.4.0");
    }

    [Fact]
    public void PinnedRequirements_AreCollected()
    {
        var result = Extract(("requirements.txt", """
            # comment
            requests==2.28.1
            urllib3[secure]==1.26.5

            -r other.txt
            """));

        Assert.Equal(2, result.Dependencies.Count);
        Assert.Contains(result.Dependencies, d => d.Coordinate == "PyPI:requests@2.28.1");
        Assert.Contains(result.Dependencies, d => d.Coordinate == "PyPI:urllib3@1.26.5");
    }

    /// <summary>
    /// A range cannot be matched against an advisory, because which version shipped depends
    /// on when the install ran. Guessing would produce findings wrong in both directions.
    /// </summary>
    [Theory]
    [InlineData("requests>=2.0.0")]
    [InlineData("django~=4.1")]
    [InlineData("flask")]
    public void UnpinnedRequirements_AreNotCollected(string line) =>
        Assert.Empty(Extract(("requirements.txt", line)).Dependencies);

    [Fact]
    public void PackageJsonAlone_IsReportedAsUnresolved()
    {
        var result = Extract(("package.json", """
            { "name": "app", "dependencies": { "lodash": "^4.17.0" } }
            """));

        Assert.Empty(result.Dependencies);
        Assert.Contains("package.json", result.Unresolved);
        Assert.Contains(result.Notes, n => n.Contains("ranges", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// A project with a complete lock file had every package checked and was then told its
    /// package.json had none. Above as well as beside, for workspaces.
    /// </summary>
    [Theory]
    [InlineData("package.json", "package-lock.json")]
    [InlineData("package.json", "bun.lock")]
    [InlineData("packages/ui/package.json", "pnpm-lock.yaml")]
    [InlineData("web/package.json", "web/yarn.lock")]
    public void ManifestCoveredByALockFile_IsNotUnresolved(string manifest, string lockFile) =>
        Assert.Empty(Extract(
            (manifest, """{ "dependencies": { "lodash": "^4.17.0" } }"""),
            (lockFile, "{}")).Unresolved);

    /// <summary>A lock file answers for its own folder and below, in its own language.</summary>
    [Theory]
    [InlineData("web/package.json", "api/package-lock.json")]
    [InlineData("package.json", "web/package-lock.json")]
    [InlineData("package.json", "uv.lock")]
    public void LockFileElsewhere_DoesNotCoverAManifest(string manifest, string lockFile) =>
        Assert.Equal([manifest], Extract(
            (manifest, """{ "dependencies": { "lodash": "^4.17.0" } }"""),
            (lockFile, "{}")).Unresolved);

    /// <summary>
    /// create-next-app pins the framework exactly, so with no lock file it is still the one
    /// package whose version is certain. The ranges beside it stay unresolved.
    /// </summary>
    [Fact]
    public void ExactPinsInPackageJson_AreReadWithoutALockFile()
    {
        var result = Extract(("package.json", """
            { "dependencies": { "next": "15.0.3", "react": "^18.0.0", "colours": "npm:chalk@5.6.1",
              "shared": "workspace:*", "partial": "15.0" } }
            """));

        Assert.Equal(
            ["npm:chalk@5.6.1", "npm:next@15.0.3"],
            result.Dependencies.Select(d => d.Coordinate).Order(StringComparer.Ordinal));
        Assert.Equal(["package.json"], result.Unresolved);
        Assert.Contains(result.Notes, n => n.Contains("no lock file beside it", StringComparison.Ordinal));
    }

    /// <summary>
    /// Vortex pins packages it also carries. The copy that is there is the better evidence, and
    /// having it means nothing was missed.
    /// </summary>
    [Fact]
    public void PinnedPackageThatIsAlsoInstalled_IsReportedWhereItIsInstalled()
    {
        var result = Extract(
            ("package.json", """{ "dependencies": { "ws": "7.5.10" } }"""),
            ("node_modules/ws/package.json", """{ "name": "ws", "version": "7.5.10" }"""));

        Assert.Equal("node_modules/ws/package.json", Assert.Single(result.Dependencies).DeclaredIn);
        Assert.DoesNotContain(result.Notes, n => n.Contains("no lock file beside it", StringComparison.Ordinal));
    }

    /// <summary>
    /// Electron Forge ships package.json as it stands, so a built application still lists the
    /// tools that built it. Those are worth checking in a project and are not in the application.
    /// </summary>
    [Fact]
    public void DevelopmentPins_CountInAProjectAndNotInABuiltApplication()
    {
        RecoveredFile[] files =
        [
            new()
            {
                RelativePath = "package.json",
                Content = """{ "dependencies": { "ui": "../ui" }, "devDependencies": { "vite": "6.0.0", "x": "^1.0.0" } }""",
                Language = SourceLanguage.Json,
            },
        ];

        var project = DependencyInventory.Extract(files);
        Assert.Equal("npm:vite@6.0.0", Assert.Single(project.Dependencies).Coordinate);
        Assert.Equal(["package.json"], project.Unresolved);

        var application = DependencyInventory.Extract(files, built: true);
        Assert.Empty(application.Dependencies);
        Assert.Empty(application.Unresolved);
    }

    [Fact]
    public void DotNetProjectFile_IsReadForItsPackages()
    {
        var result = Extract(("src/App.csproj", """
            <Project Sdk="Microsoft.NET.Sdk">
              <ItemGroup>
                <PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
                <PackageReference Include="Exact" Version="[2.1.0]" />
                <PackageReference Include="Nested"><Version>3.0.0</Version></PackageReference>
                <PackageReference Include="Central" />
                <PackageReference Include="Floating" Version="4.*" />
                <PackageReference Include="Property" Version="$(SomeVersion)" />
              </ItemGroup>
            </Project>
            """));

        Assert.Equal(
            ["NuGet:Exact@2.1.0", "NuGet:Nested@3.0.0", "NuGet:Newtonsoft.Json@12.0.1"],
            result.Dependencies.Select(d => d.Coordinate).Order(StringComparer.Ordinal));
        Assert.Equal(["src/App.csproj"], result.Unresolved);
    }

    /// <summary>
    /// Where a project keeps every version in one place, the project files name none of them.
    /// </summary>
    [Fact]
    public void CentralPackageVersions_AreRead()
    {
        var result = Extract(
            ("Directory.Packages.props", """
                <Project><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>
                """),
            ("src/App.csproj", """
                <Project><ItemGroup><PackageReference Include="Newtonsoft.Json" /></ItemGroup></Project>
                """));

        Assert.Equal("NuGet:Newtonsoft.Json@12.0.1", Assert.Single(result.Dependencies).Coordinate);
        Assert.Empty(result.Unresolved);
    }

    /// <summary>
    /// A project file is somebody else's input. One that declares entities is refused rather
    /// than expanded, and the refusal is reported.
    /// </summary>
    [Fact]
    public void ProjectFileWithADoctype_IsRefused()
    {
        var result = Extract(("App.csproj", """
            <!DOCTYPE x [<!ENTITY a SYSTEM "file:///c:/windows/win.ini">]>
            <Project><ItemGroup><PackageReference Include="X" Version="1.0.0" /></ItemGroup></Project>
            """));

        Assert.Empty(result.Dependencies);
        Assert.Contains(result.Notes, n => n.Contains("not valid XML", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("requirements.txt", "requests>=2.0\nflask==3.0.0\n", true)]
    [InlineData("requirements.txt", "flask\n", true)]
    [InlineData("requirements.txt", "# notes\nflask==3.0.0 ; python_version > '3.8'\n-r other.txt\n", false)]
    [InlineData("pyproject.toml", "[project]\nname = \"a\"\ndependencies = [\n  \"flask>=3\",\n]\n", true)]
    [InlineData("pyproject.toml", "[project]\nname = \"a\"\ndependencies = []\n", false)]
    [InlineData("pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.12\"\nflask = \"^3\"\n", true)]
    [InlineData("pyproject.toml", "[tool.poetry.dependencies]\npython = \"^3.12\"\n\n[tool.black]\nline-length = 88\n", false)]
    [InlineData("pyproject.toml", "[tool.ruff]\nline-length = 88\n", false)]
    public void PythonManifest_SaysWhenItLeavesVersionsOpen(string name, string content, bool open) =>
        Assert.Equal(open ? [name] : [], Extract((name, content)).Unresolved);

    /// <summary>
    /// No file in a packaged application names Electron, so it arrives from the launcher and is
    /// looked up under the name npm gives it.
    /// </summary>
    [Fact]
    public void BundledElectron_IsADependency()
    {
        var result = DependencyInventory.Extract([], [new BundledElectron("33.2.1", "130.0.6723.137", "App.exe")]);

        var electron = Assert.Single(result.Dependencies);
        Assert.Equal("npm:electron@33.2.1", electron.Coordinate);
        Assert.True(electron.IsElectron);
        Assert.Contains(result.Notes, n => n.Contains("Chromium 130.0.6723.137", StringComparison.Ordinal));
    }

    [Fact]
    public void LockFileBesidePackageJson_ResolvesTheVersions()
    {
        var result = Extract(
            ("package.json", """{ "dependencies": { "lodash": "^4.17.0" } }"""),
            ("package-lock.json", """
                {"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.21"}}}
                """));

        Assert.Equal("npm:lodash@4.17.21", Assert.Single(result.Dependencies).Coordinate);
    }

    [Fact]
    public void DuplicatesAcrossManifests_AreCollapsed()
    {
        var result = Extract(
            ("a.deps.json", """{"libraries": {"Serilog/3.1.1": {"type": "package"}}}"""),
            ("b.deps.json", """{"libraries": {"Serilog/3.1.1": {"type": "package"}}}"""));

        Assert.Single(result.Dependencies);
    }

    [Fact]
    public void DifferentVersionsOfOnePackage_AreBothKept()
    {
        var result = Extract(("package-lock.json", """
            {
              "lockfileVersion": 3,
              "packages": {
                "node_modules/lodash":           { "version": "4.17.20" },
                "node_modules/a/node_modules/lodash": { "version": "3.10.1" }
              }
            }
            """));

        Assert.Equal(2, result.Dependencies.Count);
    }

    [Fact]
    public void MalformedManifest_IsNotedRatherThanThrowing()
    {
        var result = Extract(("MyApp.deps.json", "{ not json"));

        Assert.Empty(result.Dependencies);
        Assert.NotEmpty(result.Notes);
    }

    [Fact]
    public void UnrelatedFiles_AreIgnored()
    {
        var result = Extract(
            ("src/app.js", "console.log(1);"),
            ("README.md", "# hello"));

        Assert.Empty(result.Dependencies);
        Assert.Empty(result.Notes);
    }

    [Fact]
    public void Results_AreDeterministicallyOrdered()
    {
        var manifest = ("app.deps.json", """
            {
              "libraries": {
                "Zed/1.0.0":   { "type": "package" },
                "Alpha/2.0.0": { "type": "package" },
                "Mid/3.0.0":   { "type": "package" }
              }
            }
            """);

        var first = Extract(manifest).Dependencies.Select(d => d.Coordinate);
        var second = Extract(manifest).Dependencies.Select(d => d.Coordinate);

        Assert.Equal(first, second);
        Assert.Equal(first.Order(StringComparer.Ordinal), first);
    }
}
