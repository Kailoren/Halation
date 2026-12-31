using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;

using Halation.Core.Rules;

namespace Halation.Core.Dependencies;

/// <summary>
/// What a manifest asks for, split into the versions it settles and the ones it leaves open.
/// </summary>
/// <remarks>
/// Consulted only when no lock file covers the manifest. A range cannot be matched against an
/// advisory, because which version it became depends on the day somebody ran the install. An exact
/// pin can: <c>"next": "15.0.3"</c> is 15.0.3 on every machine, and that is how
/// <c>create-next-app</c> writes it, so throwing pins away with the ranges left the framework
/// itself unchecked in exactly the projects most likely to have no lock file.
/// </remarks>
internal sealed record Declarations
{
    public required string Ecosystem { get; init; }

    /// <summary>Packages pinned to one version.</summary>
    public IReadOnlyList<(string Name, string Version)> Exact { get; init; } = [];

    /// <summary>Whether anything was asked for without settling its version.</summary>
    public bool HasRanges { get; init; }

    /// <summary>Reads a manifest, or returns null for a file that is not one.</summary>
    /// <param name="built">
    /// Whether this came out of a built application rather than a project. Electron Forge ships
    /// the whole package.json, build tools and all, and those were never put in the application.
    /// </param>
    public static Declarations? In(string fileName, string content, bool built)
    {
        var name = fileName.ToLowerInvariant();

        return name switch
        {
            "package.json" => InPackageJson(content, built),
            "requirements.txt" => InRequirements(content),
            "pyproject.toml" => InPyProject(content),
            "directory.packages.props" => InProjectFile(content),
            _ when Path.GetExtension(name) is ".csproj" or ".vbproj" or ".fsproj" =>
                InProjectFile(content),
            _ => null,
        };
    }

    private static Declarations? InPackageJson(string content, bool built)
    {
        using var document = JsonDocument.Parse(content);

        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            return null;
        }

        var exact = new List<(string, string)>();
        var ranges = false;

        string[] sections = built ? ["dependencies"] : ["dependencies", "devDependencies"];

        foreach (var section in sections)
        {
            if (!document.RootElement.TryGetProperty(section, out var element)
                || element.ValueKind != JsonValueKind.Object)
            {
                continue;
            }

            foreach (var entry in element.EnumerateObject())
            {
                var name = entry.Name;
                var version = entry.Value.ValueKind == JsonValueKind.String
                    ? entry.Value.GetString()!.Trim()
                    : string.Empty;

                // The project's own code, or a folder beside it. Nothing was published, so there
                // is nothing to look up and nothing went unchecked.
                if (LocalSpecifiers.Any(prefix => version.StartsWith(prefix, StringComparison.Ordinal)))
                {
                    continue;
                }

                // "my-colours": "npm:chalk@5.6.1" installs chalk, whatever the project calls it.
                if (version.StartsWith("npm:", StringComparison.Ordinal)
                    && version.LastIndexOf('@') is var at and > 4)
                {
                    (name, version) = (version[4..at], version[(at + 1)..]);
                }

                if (NpmExactVersion.IsMatch(version))
                {
                    exact.Add((name, version));
                }
                else
                {
                    ranges = true;
                }
            }
        }

        return new Declarations { Ecosystem = "npm", Exact = exact, HasRanges = ranges };
    }

    /// <summary>
    /// Only whether anything is unpinned. The pins themselves are read with the lock files,
    /// since a requirements file is used as one.
    /// </summary>
    private static Declarations InRequirements(string content) => new()
    {
        Ecosystem = "PyPI",
        HasRanges = content.Split('\n').Any(line => UnpinnedRequirement.IsMatch(line)),
    };

    private static Declarations InPyProject(string content) => new()
    {
        Ecosystem = "PyPI",
        HasRanges = ProjectDependencies.IsMatch(content) || PoetryDependency.IsMatch(content),
    };

    /// <summary>
    /// Reads the packages a .NET project references.
    /// </summary>
    /// <remarks>
    /// <c>Version="13.0.1"</c> means that version or later, and NuGet takes the lowest that fits,
    /// so for a direct reference it is the version that gets built. Brackets around one version
    /// demand exactly it. Anything with a comma or a star in it, or a property whose value lives
    /// somewhere else, is left as unknown.
    /// </remarks>
    private static Declarations InProjectFile(string content)
    {
        var exact = new List<(string, string)>();
        var ranges = false;

        // A project file is untrusted like everything else here, and has no use for a DTD.
        using var reader = XmlReader.Create(
            new StringReader(content),
            new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });

        foreach (var element in XDocument.Load(reader).Descendants())
        {
            if (element.Name.LocalName is not ("PackageReference" or "PackageVersion")
                || (element.Attribute("Include") ?? element.Attribute("Update"))?.Value.Trim()
                    is not { Length: > 0 } name)
            {
                continue;
            }

            var version = (element.Attribute("Version")?.Value
                           ?? element.Attribute("VersionOverride")?.Value
                           ?? element.Elements().FirstOrDefault(e => e.Name.LocalName == "Version")?.Value)
                ?.Trim();

            // No version here means it is set centrally, and Directory.Packages.props is read
            // in its own right.
            if (string.IsNullOrEmpty(version))
            {
                continue;
            }

            if (version.StartsWith('[') && version.EndsWith(']') && !version.Contains(','))
            {
                version = version[1..^1].Trim();
            }

            if (ExactVersion.IsMatch(version) && !name.Contains("$(", StringComparison.Ordinal))
            {
                exact.Add((name, version));
            }
            else
            {
                ranges = true;
            }
        }

        return new Declarations { Ecosystem = "NuGet", Exact = exact, HasRanges = ranges };
    }

    private static readonly string[] LocalSpecifiers = ["workspace:", "file:", "link:", "./", "../", "~/"];

    /// <summary>
    /// npm's idea of one version, which needs all three numbers. <c>15.0</c> is a range there.
    /// </summary>
    private static readonly Regex NpmExactVersion = new(
        """^\d+\.\d+\.\d+(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        PatternRule.MatchTimeout);

    /// <summary>One whole version and nothing else: no operator, wildcard, tag or URL.</summary>
    private static readonly Regex ExactVersion = new(
        """^\d+\.\d+(?:\.\d+){0,2}(?:-[0-9A-Za-z.\-]+)?(?:\+[0-9A-Za-z.\-]+)?$""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        PatternRule.MatchTimeout);

    /// <summary>A requirement line that names a package without an <c>==</c> pin.</summary>
    private static readonly Regex UnpinnedRequirement = new(
        """^\s*[A-Za-z0-9][A-Za-z0-9._-]*\s*(?:\[[^\]]*\])?\s*(?:(?:>=|<=|~=|!=|>|<)[^=]|[;\#@]|$)""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        PatternRule.MatchTimeout);

    /// <summary>A standard <c>dependencies</c> list with something in it.</summary>
    private static readonly Regex ProjectDependencies = new(
        """^dependencies\s*=\s*\[\s*(?:\#[^\n]*\n\s*)*["']""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.Multiline,
        PatternRule.MatchTimeout);

    /// <summary>A Poetry dependency table naming something other than Python itself.</summary>
    private static readonly Regex PoetryDependency = new(
        """^\[tool\.poetry\.dependencies\]\s*\n(?:[^\[\n]*\n)*?(?!python\s*=)[A-Za-z0-9][\w.-]*\s*=""",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.Multiline,
        PatternRule.MatchTimeout);
}
