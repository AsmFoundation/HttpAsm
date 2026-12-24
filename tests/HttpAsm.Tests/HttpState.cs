using System.Formats.Tar;
using System.IO.Compression;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The test suite of RFC 6265's own author (github.com/abarth/http-state, pinned by tests/tools.sh at commit 155e45c), with which the RFC's
/// algorithms were found by trying browsers: 222 cases of Set-Cookie fields with the Cookie field that must come back, and 70 dates.
/// Read from its archive, never unpacked.
/// </summary>
internal static class HttpState
{
    /// <summary>The archive, as tests/tools.sh names it.</summary>
    private const string Archive = "http-state-155e45c.tar.gz";

    /// <summary>Its data by path, below tests/data/, read once.</summary>
    private static readonly Lazy<Dictionary<string, byte[]>> Files = new(Load);

    /// <summary>One case of the parser's.</summary>
    /// <param name="Name">Its name, as "path0032".</param>
    /// <param name="SetCookies">The Set-Cookie fields' values, as they follow the colon, Latin-1.</param>
    /// <param name="Location">Where the client asks next; null: at the usual place.</param>
    /// <param name="Cookie">The Cookie field's value then; empty: there is none.</param>
    internal sealed record Case(string Name, List<string> SetCookies, string? Location, string Cookie);

    /// <summary>One of the suite's files as text. Without the archive the test is skipped, or fails (<see cref="Vectors.Path"/>).</summary>
    /// <param name="path">Its path below tests/data/.</param>
    /// <returns>Its octets, Latin-1.</returns>
    public static string Text(string path)
    {
        Vectors.Path(Archive);
        return Encoding.Latin1.GetString(Files.Value[path]);
    }

    /// <summary>The parser's cases, but for the four the suite's author disabled, and 0028, whose expectation is a copy of its question.</summary>
    /// <returns>The cases, by name.</returns>
    /// <exception cref="InvalidDataException">A case holds a line this does not know.</exception>
    public static List<Case> Cases()
    {
        Vectors.Path(Archive);
        var cases = new List<Case>();
        foreach (string file in Files.Value.Keys.Where(k => k.StartsWith("parser/", StringComparison.Ordinal) && k.EndsWith("-test", StringComparison.Ordinal)).Order(StringComparer.Ordinal))
        {
            string name = file["parser/".Length..^"-test".Length];
            if (name.StartsWith("disabled-", StringComparison.Ordinal) || name == "0028")
            {
                continue;
            }

            var set = new List<string>();
            string? location = null;
            foreach (string line in Text(file).Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                if (line.StartsWith("Set-Cookie:", StringComparison.Ordinal))
                {
                    set.Add(line["Set-Cookie:".Length..]);
                }
                else if (line.StartsWith("Location: ", StringComparison.Ordinal))
                {
                    location = line["Location: ".Length..];
                }
                else
                {
                    throw new InvalidDataException($"{name}: {line}");
                }
            }

            string expected = Text($"parser/{name}-expected").TrimEnd('\n');
            if (expected.Length > 0 && !expected.StartsWith("Cookie: ", StringComparison.Ordinal))
            {
                throw new InvalidDataException($"{name}: {expected}");
            }

            cases.Add(new Case(name, set, location, expected.Length == 0 ? "" : expected["Cookie: ".Length..]));
        }

        return cases;
    }

    /// <summary>Reads the archive's data into memory.</summary>
    /// <returns>Each file's octets by its path below tests/data/.</returns>
    private static Dictionary<string, byte[]> Load()
    {
        var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        using FileStream file = File.OpenRead(Vectors.Path(Archive));
        using var gzip = new GZipStream(file, CompressionMode.Decompress);
        using var tar = new TarReader(gzip);
        const string below = "/tests/data/";
        for (TarEntry? entry = tar.GetNextEntry(); entry is not null; entry = tar.GetNextEntry())
        {
            int at = entry.Name.IndexOf(below, StringComparison.Ordinal);
            if (at < 0 || entry.EntryType is not (TarEntryType.RegularFile or TarEntryType.V7RegularFile))
            {
                continue;
            }

            using var memory = new MemoryStream();
            entry.DataStream?.CopyTo(memory);           // (an empty file has no stream: many cases expect nothing)
            files[entry.Name[(at + below.Length)..]] = memory.ToArray();
        }

        return files;
    }
}
