using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace HttpAsm.Tests;

/// <summary>
/// The test vectors of QUIC's documents, read from the pinned RFCXML files under specs/rfc (so no
/// octet is typed by hand, as RFC 8439's and RFC 8448's are read): RFC 9001 Appendix A (QUIC
/// version 1) and RFC 9369 Appendix A (version 2) - keys, the client's and the server's
/// Initial packets, a Retry, a ChaCha20-Poly1305 short header packet - and the examples RFC 9000
/// Appendix A states in its prose (variable-length integers, packet numbers).
/// </summary>
/// <remarks>
/// Both appendices name their sections with the same anchors (keys, sample-client-initial,
/// server-initial, retry, chacha20-poly1305-short-header-packet), though RFC 9001 numbers them
/// "section-a.N" and RFC 9369 "section-appendix.a.N": sections are found by anchor. An artwork is
/// either a bare hex dump (whitespace between groups) or assignments, "name = hex" with the hex
/// possibly on the following "= ..." line and continued on indented lines; an assignment's value
/// is the last hex run written for it (an intermediate "= HKDF-Expand-Label(...)" line is not
/// hex and is skipped).
/// </remarks>
internal static partial class QuicVectors
{
    /// <summary>A pinned RFC's XML, loaded once per document.</summary>
    private static readonly Dictionary<string, XDocument> Documents = [];

    /// <summary>The artworks of one section of a pinned RFC, in document order.</summary>
    /// <param name="rfc">The RFC's number, e.g. 9001.</param>
    /// <param name="anchor">The section's anchor attribute.</param>
    /// <returns>Each artwork's text.</returns>
    /// <exception cref="InvalidDataException">The section is not in the file.</exception>
    public static List<string> Artworks(int rfc, string anchor)
    {
        XElement section = Load(rfc).Descendants("section").FirstOrDefault(s => (string?)s.Attribute("anchor") == anchor)
            ?? throw new InvalidDataException($"RFC {rfc} has no section anchored '{anchor}' in the pinned XML");
        // Only the section's own artworks, not those of a nested section.
        return [.. section.Elements().Where(e => e.Name.LocalName == "artwork").Select(e => e.Value)];
    }

    /// <summary>Every hex digit of an artwork that is a bare dump, as octets.</summary>
    /// <param name="artwork">The artwork's text.</param>
    /// <returns>Its octets.</returns>
    /// <exception cref="InvalidDataException">The artwork holds something other than hex and whitespace.</exception>
    public static byte[] Hex(string artwork)
    {
        string digits = WhitespaceRegex().Replace(artwork, "");
        if (!HexOnlyRegex().IsMatch(digits))
        {
            throw new InvalidDataException($"not a hex dump: {artwork.Trim()[..Math.Min(40, artwork.Trim().Length)]}");
        }

        return Convert.FromHexString(digits);
    }

    /// <summary>
    /// The assignments of an artwork: name to octets. A line "name = ..." or a bare "name" line
    /// opens a value; a following "= hex" line sets it (an "= formula" line keeps the name open
    /// and adds nothing); a line of hex alone continues it. Any other line - "header[0] ^= mask[0]
    /// &amp; 0x0f" - closes the open name, so the "= c0" under it, that statement's result, is
    /// nobody's value.
    /// </summary>
    /// <param name="artwork">The artwork's text.</param>
    /// <returns>The values by name; a name assigned twice keeps its last value.</returns>
    public static Dictionary<string, byte[]> Assignments(string artwork)
    {
        var values = new Dictionary<string, string>();
        string? name = null;
        foreach (string raw in artwork.Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            if (line.StartsWith('='))
            {
                string body = line[1..].Trim();
                if (name is not null && HexRunRegex().IsMatch(body))
                {
                    values[name] = WhitespaceRegex().Replace(body, "");
                }

                continue;                                       // a formula, or nobody's result
            }

            Match named = NamedLineRegex().Match(line);
            if (named.Success)
            {
                name = named.Groups["name"].Value.Trim();
                string rest = named.Groups["rest"].Value.Trim();
                values[name] = HexRunRegex().IsMatch(rest) ? WhitespaceRegex().Replace(rest, "") : "";
                continue;
            }

            if (HexRunRegex().IsMatch(line))
            {
                if (name is not null)
                {
                    values[name] += WhitespaceRegex().Replace(line, "");
                }

                continue;
            }

            if (BareNameRegex().IsMatch(line))
            {
                name = line;                                    // "secret" on its own line
                values[name] = "";
                continue;
            }

            name = null;                                        // any other statement
        }

        return values.Where(p => p.Value.Length > 0).ToDictionary(p => p.Key, p => Convert.FromHexString(p.Value));
    }

    /// <summary>A paragraph of a pinned RFC by its pn attribute (e.g. "section-a.1-3"), its text.</summary>
    /// <param name="rfc">The RFC's number.</param>
    /// <param name="pn">The paragraph's pn.</param>
    /// <returns>The paragraph's text.</returns>
    /// <exception cref="InvalidDataException">No element has that pn.</exception>
    public static string Paragraph(int rfc, string pn) =>
        Load(rfc).Descendants().FirstOrDefault(e => (string?)e.Attribute("pn") == pn)?.Value
            ?? throw new InvalidDataException($"RFC {rfc} has no element pn='{pn}'");

    /// <summary>The pinned XML of an RFC (specs/rfc/rfcN.xml, copied beside the tests).</summary>
    /// <param name="rfc">The RFC's number.</param>
    /// <returns>The parsed document.</returns>
    private static XDocument Load(int rfc)
    {
        lock (Documents)
        {
            if (!Documents.TryGetValue($"{rfc}", out XDocument? document))
            {
                document = XDocument.Load(Path.Combine(AppContext.BaseDirectory, "specs", "rfc", $"rfc{rfc}.xml"));
                Documents[$"{rfc}"] = document;
            }

            return document;
        }
    }

    /// <summary>Whitespace of any kind.</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"\s+")]
    private static partial Regex WhitespaceRegex();

    /// <summary>A string of hex digits only.</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex("^([0-9a-fA-F]{2})+$")]
    private static partial Regex HexOnlyRegex();

    /// <summary>Hex digits in groups separated by spaces (one run of a dump's line).</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex("^[0-9a-fA-F]+( [0-9a-fA-F]+)*$")]
    private static partial Regex HexRunRegex();

    /// <summary>"name = rest", the name a word with spaces allowed (unprotected header).</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"^(?<name>[A-Za-z_][A-Za-z0-9_ ]*?)\s*=\s*(?<rest>.*)$")]
    private static partial Regex NamedLineRegex();

    /// <summary>A name alone on its line.</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex("^[A-Za-z_][A-Za-z0-9_]*$")]
    private static partial Regex BareNameRegex();
}
