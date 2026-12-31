using Halation.Core.Recovery;

namespace Halation.Core.Dependencies;

/// <summary>
/// Which folders have a lock file answering for the manifests in and below them.
/// </summary>
/// <remarks>
/// A manifest and its lock file say the same thing twice, once as a wish and once as a fact. The
/// report used to look only at the wish: a project with a complete <c>package-lock.json</c> had
/// every package checked, and was then told that its <c>package.json</c> had no lock file and its
/// dependencies could not be. Below as well as beside, because a workspace keeps one lock file at
/// the top for every package in it.
/// </remarks>
internal sealed class LockedFolders
{
    private readonly HashSet<(string Folder, string Ecosystem)> _locks = [];

    public static LockedFolders In(IReadOnlyList<RecoveredFile> files)
    {
        var folders = new LockedFolders();

        foreach (var file in files)
        {
            if (EcosystemOf(Path.GetFileName(file.RelativePath)) is { } ecosystem)
            {
                folders._locks.Add((FolderOf(file.RelativePath), ecosystem));
            }
        }

        return folders;
    }

    /// <summary>Whether a lock file for this ecosystem sits beside a file or above it.</summary>
    public bool Cover(string relativePath, string ecosystem)
    {
        if (_locks.Count == 0)
        {
            return false;
        }

        for (var folder = FolderOf(relativePath); ; folder = FolderOf(folder))
        {
            if (_locks.Contains((folder, ecosystem)))
            {
                return true;
            }

            if (folder.Length == 0)
            {
                return false;
            }
        }
    }

    private static string? EcosystemOf(string fileName) => fileName.ToLowerInvariant() switch
    {
        "package-lock.json" or "npm-shrinkwrap.json" or "yarn.lock" or "pnpm-lock.yaml"
            or "bun.lock" => "npm",
        "uv.lock" or "poetry.lock" or "pdm.lock" or "pipfile.lock" => "PyPI",
        "packages.lock.json" => "NuGet",
        _ => null,
    };

    private static string FolderOf(string path)
    {
        var normalised = path.Replace('\\', '/');
        var slash = normalised.LastIndexOf('/');

        return slash < 0 ? string.Empty : normalised[..slash];
    }
}
