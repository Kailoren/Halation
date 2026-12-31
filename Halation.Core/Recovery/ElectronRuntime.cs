using System.Buffers;
using System.Text;

namespace Halation.Core.Recovery;

/// <summary>
/// A runtime an application carries inside itself, identified from the binary rather than from
/// any manifest.
/// </summary>
/// <param name="Version">The runtime's own version, exactly as the binary states it.</param>
/// <param name="ChromiumVersion">The Chromium release it was built on.</param>
/// <param name="FoundIn">The file it was read from, for the report.</param>
public sealed record BundledElectron(string Version, string ChromiumVersion, string FoundIn);

/// <summary>
/// Reads which Electron an application is built on, from its launcher.
/// </summary>
/// <remarks>
/// <para>
/// A packaged Electron application is a renamed copy of Electron with the application's code in
/// an asar beside it, so it ships a whole browser. Nothing in the asar says which one: Electron
/// is a development dependency, and packagers strip those out of the manifest. The dependency
/// check therefore covered every small library in the archive and never the browser underneath
/// them, and an application on a two-year-old Electron came back with no known flaws.
/// </para>
/// <para>
/// The launcher's version resource is no help, because packagers overwrite it with the
/// application's own. What survives is the user agent, which is compiled in as one literal,
/// <c>Chrome/130.0.6723.137 Electron/33.2.1</c>. It was present exactly once in every launcher
/// checked, across Electron 33 to 44.
/// </para>
/// </remarks>
public static class ElectronRuntime
{
    private const int ChunkBytes = 1024 * 1024;

    /// <summary>
    /// How much of each chunk is seen again with the next, so a literal lying across the join is
    /// whole in one of them. Several times longer than the literal can be.
    /// </summary>
    private const int OverlapBytes = 256;

    /// <summary>
    /// Searches a launcher for the user agent, or returns null when it holds none.
    /// </summary>
    /// <remarks>
    /// Streamed rather than loaded, since a launcher runs past 200 MB and only a few bytes of it
    /// are wanted. The limit is applied to what is read rather than to a declared length, because
    /// inside an archive the declared length is a number its author chose.
    /// </remarks>
    public static BundledElectron? Read(
        Stream launcher,
        string foundIn,
        long maxBytes,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(launcher);

        var buffer = ArrayPool<byte>.Shared.Rent(ChunkBytes + OverlapBytes);

        try
        {
            var held = 0;
            long total = 0;

            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();

                var read = launcher.ReadAtLeast(
                    buffer.AsSpan(held, ChunkBytes), ChunkBytes, throwOnEndOfStream: false);

                total += read;

                if (Find(buffer.AsSpan(0, held + read), foundIn) is { } found)
                {
                    return found;
                }

                if (read < ChunkBytes || total >= maxBytes)
                {
                    return null;
                }

                var end = held + read;
                held = OverlapBytes;
                buffer.AsSpan(end - held, held).CopyTo(buffer);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static BundledElectron? Find(ReadOnlySpan<byte> window, string foundIn)
    {
        var marker = " Electron/"u8;
        var prefix = "Chrome/"u8;
        var from = 0;

        while (window[from..].IndexOf(marker) is var offset and >= 0)
        {
            var at = from + offset;
            from = at + marker.Length;

            // Backwards over the Chromium version to the word that has to precede it. Anchoring
            // on both halves is what separates this from a help string that mentions Electron.
            var start = at;
            while (start > 0 && at - start < 32 && (char.IsAsciiDigit((char)window[start - 1]) || window[start - 1] == '.'))
            {
                start--;
            }

            if (start == at || !window[..start].EndsWith(prefix))
            {
                continue;
            }

            var end = from;
            while (end < window.Length && end - from < 48 && IsVersionByte(window[end]))
            {
                end++;
            }

            // Ran into the edge of the window, so the version may go on in the next one, which
            // sees this stretch again.
            if (end == window.Length)
            {
                continue;
            }

            var version = Encoding.ASCII.GetString(window[from..end]);

            if (System.Version.TryParse(version.Split('-')[0], out var parsed) && parsed.Build >= 0)
            {
                return new BundledElectron(
                    version, Encoding.ASCII.GetString(window[start..at]), foundIn);
            }
        }

        return null;
    }

    private static bool IsVersionByte(byte value) =>
        char.IsAsciiLetterOrDigit((char)value) || value is (byte)'.' or (byte)'-';
}
