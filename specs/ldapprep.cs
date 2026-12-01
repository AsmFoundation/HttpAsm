// =============================================================================
// ldapprep.cs - the tables of asn1/x500.asm's string preparation (M3 step 4a): RFC 4518's LDAP
// StringPrep profile, which RFC 5280 7.1 has certificate names compared by, over Unicode 3.2 -
// generated from the pinned documents and proven before anything is written.
//
// Reads (each checked against its SHA-256 in specs/documents.json first):
//   specs/unicode/UnicodeData-3.2.0.txt            UNICODE32-DATA: categories, combining classes,
//                                                  decompositions (the repertoire RFC 4518 2 fixes)
//   specs/unicode/CompositionExclusions-3.2.0.txt  UNICODE32-EXCLUSIONS: UAX #15's exclusion table
//   specs/rfc/rfc3454.txt                          RFC3454: tables A.1 (unassigned), B.2 (case
//                                                  folding for NFKC), C.3, C.4, C.5, C.8
//   specs/rfc/rfc4518.txt                          RFC4518: section 2.2's mapping lists
//
// Writes src/HttpAsm.Core/include/generated/ldapprep.inc:
//   LDP_SHIFT, LDP_MAP_SHIFT,     the two tries' block shifts; the first code point they do not cover
//   LDP_LIMIT
//                                 (0x30000: above it every code point is prohibited but the
//                                 tagging characters, mapped to nothing - proven below)
//   LDP_CCC_MASK, LDP_PROHIBITED, LDP_MARK, LDP_HANGUL, LDP_MAPPED, LDP_FIRST_SHIFT,
//   LDP_FIRST_MASK, LDP_SECOND    the fields of a code point's properties (ldp_props_*)
//   ldp_props_index, ldp_props    the properties trie: ldp_props[ldp_props_index[cp >> LDP_SHIFT]
//                                 << LDP_SHIFT | cp & (2^LDP_SHIFT - 1)], a dword per code point:
//                                 bits 0-7 its canonical combining class; LDP_PROHIBITED (RFC 4518
//                                 2.4: A.1, C.3, C.4, C.5, C.8, U+FFFD); LDP_MARK (a combining mark:
//                                 General_Category Mn, Mc or Me, which 2.6.1's "space" excludes);
//                                 LDP_HANGUL (a precomposed syllable, decomposed by arithmetic);
//                                 LDP_MAPPED (Map and NFKD change it: its sequence is in ldp_map);
//                                 the first-index field (1-based; 0: never first of a canonical pair)
//                                 and LDP_SECOND (it is the second of some canonical pair)
//   ldp_map_index, ldp_map        the mapping trie (LDP_MAP_SHIFT's blocks): for a mapped code point,
//                                 offset << 5 | length into ldp_pool (length 0: mapped to nothing)
//   ldp_pool                      the mapped sequences: Map (RFC 4518 2.2 with RFC 3454 B.2) then
//                                 the full compatibility decomposition of each code point, as
//                                 dwords
//   ldp_first, ldp_pairs          canonical composition: ldp_first[i] = offset << 8 | count of the
//                                 first-index i's pairs in ldp_pairs, each (second, composite);
//                                 Hangul's L+V and LV+T are composed by arithmetic, as UAX #15 has
//   ldp_ascii                     the all-ASCII fast path's map, an octet per ASCII code point: bits
//                                 0-6 what Map makes of it (0: nothing, the controls; 0x20: SPACE,
//                                 the whitespace controls and SPACE; A-Z folded to a-z; the rest
//                                 itself), bit 7 set when it is not a PrintableString character
//                                 (X.680 41.4's table: A-Z a-z 0-9 SPACE ' ( ) + , - . / : = ?).
//                                 An all-ASCII string needs nothing more: NFKC leaves ASCII as it
//                                 is, nothing in it is prohibited, and no combining mark follows a
//                                 SPACE (proven below)
//
// The proofs, before writing: (1) the inputs' own consistency - RFC 3454's A.1 is exactly the code
// points UnicodeData-3.2.0 leaves unassigned; RFC 4518 2.2's lists of control and separator code
// points are exactly Unicode 3.2's Cc and Cf, and Zs, Zl and Zp, less the ones 2.2 maps on its
// own; every code point at or above LDP_LIMIT is prohibited or a tagging character; (2) the
// tables decode, for every code point of the 1,114,112, to the model's properties and sequence,
// and the emitted text parses back to the same arrays; (3) normalization by the tables (the
// asm's algorithm: decomposition, canonical ordering, UAX #15's composition) agrees with .NET's
// NFKC on 200,000 random strings over Unicode 3.2's repertoire, less the code points whose
// decompositions later Unicode versions corrected (each one listed).
//
// Usage (a .NET 10 file-based app; run from the repository root):
//   dotnet run specs/ldapprep.cs            write the file
//   dotnet run specs/ldapprep.cs -- --check fail when the committed file differs (CI)
// Exit status: 0 success; 1 a proof or a check failed; 2 wrong usage.
// =============================================================================
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

bool check = args.Contains("--check");
if (args.Any(a => a != "--check"))
{
    Console.Error.WriteLine("usage: dotnet run specs/ldapprep.cs [-- --check]");
    return 2;
}

string root = Directory.GetCurrentDirectory();
if (!File.Exists(Path.Combine(root, "specs", "documents.json")))
{
    Console.Error.WriteLine("ldapprep: run this from the repository root (specs/documents.json was not found)");
    return 2;
}

try
{
    var pinned = new Pinned(Path.Combine(root, "specs"));
    var ucd = Ucd.Parse(pinned.Text("UNICODE32-DATA"));
    HashSet<int> exclusions = Ucd.ParseExclusions(pinned.Text("UNICODE32-EXCLUSIONS"));
    var stringprep = Rfc3454.Parse(pinned.Text("RFC3454"));
    var profile = Rfc4518.Parse(pinned.Text("RFC4518"));
    var model = new Model(ucd, exclusions, stringprep, profile);
    model.ProveInputs();
    var tables = Tables.Build(model);
    tables.Prove(model);
    string text = Emitter.Write(tables);
    Emitter.ProveText(text, tables);
    Normalizer.ProveAgainstDotNet(model, tables);

    string target = Path.Combine(root, "src", "HttpAsm.Core", "include", "generated", "ldapprep.inc");
    if (check)
    {
        string committed = File.Exists(target) ? File.ReadAllText(target).ReplaceLineEndings("\n") : "";
        if (committed != text)
        {
            Console.Error.WriteLine($"ldapprep: {Path.GetRelativePath(root, target)} differs from what specs/ldapprep.cs writes: run it and commit the result");
            return 1;
        }

        Console.WriteLine($"ldapprep: ldapprep.inc is current ({tables.Summary})");
        return 0;
    }

    File.WriteAllText(target, text);
    Console.WriteLine($"ldapprep: wrote {Path.GetRelativePath(root, target)} ({tables.Summary})");
    return 0;
}
catch (LdapPrepException e)
{
    Console.Error.WriteLine($"ldapprep: {e.Message}");
    return 1;
}

/// <summary>A pinned input that does not match, or a proof that failed: the tables would be wrong,
/// so nothing is written.</summary>
/// <param name="message">What failed, with the code point or file it concerns.</param>
internal sealed class LdapPrepException(string message) : Exception(message);

/// <summary>The pinned documents this generator reads, each checked against specs/documents.json's
/// SHA-256 before use - so the tables always come from the pinned bytes, never a hand-edited copy.</summary>
internal sealed class Pinned
{
    /// <summary>The specs/ folder.</summary>
    private readonly string specs;

    /// <summary>Each document's (file, pinned SHA-256), by id.</summary>
    private readonly Dictionary<string, (string File, string Sha256)> documents = new(StringComparer.Ordinal);

    /// <summary>Reads documents.json.</summary>
    /// <param name="specs">The specs/ folder.</param>
    /// <exception cref="LdapPrepException">The file is empty or lacks the documents array.</exception>
    public Pinned(string specs)
    {
        this.specs = specs;
        JsonNode root = JsonNode.Parse(File.ReadAllText(Path.Combine(specs, "documents.json")))
            ?? throw new LdapPrepException("documents.json is empty");
        foreach (JsonNode? d in root["documents"]?.AsArray() ?? throw new LdapPrepException("documents.json has no documents"))
        {
            documents[d!["id"]!.GetValue<string>()] = (d["file"]!.GetValue<string>(), d["sha256"]!.GetValue<string>());
        }
    }

    /// <summary>A text document's content after its hash check, with LF line endings (a Windows
    /// checkout's CRs would otherwise change every parse).</summary>
    /// <param name="id">The document's id in documents.json.</param>
    /// <returns>The text.</returns>
    /// <exception cref="LdapPrepException">The document is not pinned, its file is missing, or it does
    /// not match its pin.</exception>
    public string Text(string id)
    {
        if (!documents.TryGetValue(id, out var d))
        {
            throw new LdapPrepException($"{id} is not in documents.json");
        }

        string path = Path.Combine(specs, d.File);
        byte[] bytes = File.Exists(path) ? File.ReadAllBytes(path) : throw new LdapPrepException($"{id}: {d.File} is missing; run specs.cs fetch");
        if (Convert.ToHexStringLower(SHA256.HashData(bytes)) != d.Sha256)
        {
            throw new LdapPrepException($"{id}: {d.File} does not match its pinned SHA-256; run specs.cs fetch");
        }

        return Encoding.UTF8.GetString(bytes).Replace("\r\n", "\n");
    }
}

/// <summary>Unicode 3.2's character database, the fields RFC 4518 needs: each code point's
/// category (null: unassigned), canonical combining class and one-level decomposition.</summary>
internal sealed class Ucd
{
    /// <summary>The code points of Unicode's code space.</summary>
    public const int Count = 0x110000;

    /// <summary>Hangul's precomposed syllables (UAX #15's arithmetic: Unicode 3.2 lists them as a
    /// range with no decomposition field).</summary>
    public const int SBase = 0xAC00, LBase = 0x1100, VBase = 0x1161, TBase = 0x11A7, LCount = 19, VCount = 21, TCount = 28, NCount = VCount * TCount, SCount = LCount * NCount;

    /// <summary>Each code point's General_Category ("Lu", "Mn", ...), or null when unassigned.</summary>
    public readonly string?[] Category = new string?[Count];

    /// <summary>Each code point's Canonical_Combining_Class (0 for unassigned ones).</summary>
    public readonly byte[] Ccc = new byte[Count];

    /// <summary>Each code point's Decomposition_Mapping, one level (null: none).</summary>
    public readonly int[]?[] Decomposition = new int[]?[Count];

    /// <summary>Whether that mapping is a compatibility one (tagged: &lt;font&gt;, &lt;compat&gt;, ...).</summary>
    public readonly bool[] Compatibility = new bool[Count];

    /// <summary>Reads UnicodeData-3.2.0.txt: one code point per line, and the ranges its
    /// "&lt;..., First&gt;" and "&lt;..., Last&gt;" lines bound (CJK ideographs, Hangul syllables,
    /// surrogates, private use), whose members share the First line's fields.</summary>
    /// <param name="text">The file's text.</param>
    /// <returns>The database.</returns>
    /// <exception cref="LdapPrepException">A line has the wrong field count, a bad code point, or a range
    /// is not closed by its Last line.</exception>
    public static Ucd Parse(string text)
    {
        var ucd = new Ucd();
        int rangeStart = -1;
        foreach (string line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            string[] f = line.Split(';');
            if (f.Length != 15)
            {
                throw new LdapPrepException($"UnicodeData: a line of {f.Length} fields: {line}");
            }

            int cp = int.Parse(f[0], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
            if (f[1].EndsWith(", First>", StringComparison.Ordinal))
            {
                rangeStart = cp;
                continue;
            }

            int first = cp;
            if (f[1].EndsWith(", Last>", StringComparison.Ordinal))
            {
                if (rangeStart < 0)
                {
                    throw new LdapPrepException($"UnicodeData: a range's Last without its First: {line}");
                }

                first = rangeStart;
                rangeStart = -1;
            }

            for (int c = first; c <= cp; c++)
            {
                ucd.Category[c] = f[2];
                ucd.Ccc[c] = byte.Parse(f[3], CultureInfo.InvariantCulture);
                string d = f[5];
                if (d.Length != 0)
                {
                    ucd.Compatibility[c] = d.StartsWith('<');
                    if (ucd.Compatibility[c])
                    {
                        d = d[(d.IndexOf('>') + 1)..].Trim();
                    }

                    ucd.Decomposition[c] = [.. d.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(h => int.Parse(h, NumberStyles.HexNumber, CultureInfo.InvariantCulture))];
                }
            }
        }

        if (rangeStart >= 0)
        {
            throw new LdapPrepException("UnicodeData: a range not closed by its Last line");
        }

        return ucd;
    }

    /// <summary>Reads CompositionExclusions-3.2.0.txt's uncommented code points: the script-specific
    /// and post-composition-version exclusions (the singletons and non-starter decompositions it
    /// quotes in comments are derived from UnicodeData instead, as the file says).</summary>
    /// <param name="text">The file's text.</param>
    /// <returns>The excluded code points.</returns>
    /// <exception cref="LdapPrepException">An uncommented line that is not a code point.</exception>
    public static HashSet<int> ParseExclusions(string text)
    {
        var set = new HashSet<int>();
        foreach (string raw in text.Split('\n'))
        {
            string line = raw.Split('#')[0].Trim();
            if (line.Length == 0)
            {
                continue;
            }

            if (!int.TryParse(line, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int cp))
            {
                throw new LdapPrepException($"CompositionExclusions: not a code point: {raw}");
            }

            set.Add(cp);
        }

        return set;
    }
}

/// <summary>RFC 3454's tables that RFC 4518 uses, read from the pinned RFC's text: A.1 (unassigned
/// in Unicode 3.2), B.2 (case folding for use with NFKC), and the prohibited C.3 (private use),
/// C.4 (non-characters), C.5 (surrogates) and C.8 (display properties, deprecated).</summary>
/// <param name="A1">Table A.1's code points.</param>
/// <param name="B2">Table B.2's mappings.</param>
/// <param name="Prohibited">C.3, C.4, C.5 and C.8 together.</param>
internal sealed record Rfc3454(HashSet<int> A1, Dictionary<int, int[]> B2, HashSet<int> Prohibited)
{
    /// <summary>Reads the tables between their "----- Start Table X -----" and "----- End Table X
    /// -----" lines, skipping the page breaks inside them (footers, headers, form feeds).</summary>
    /// <param name="text">RFC 3454's text.</param>
    /// <returns>The tables.</returns>
    /// <exception cref="LdapPrepException">A table is missing or holds no entries.</exception>
    public static Rfc3454 Parse(string text)
    {
        HashSet<int> Ranges(string table)
        {
            var set = new HashSet<int>();
            foreach (Match m in Entries(table, @"^   ([0-9A-F]{4,6})(?:-([0-9A-F]{4,6}))?(?:;|$)"))
            {
                int first = Hex(m.Groups[1].Value);
                int last = m.Groups[2].Success ? Hex(m.Groups[2].Value) : first;
                for (int c = first; c <= last; c++)
                {
                    set.Add(c);
                }
            }

            return set;
        }

        IEnumerable<Match> Entries(string table, string pattern)
        {
            int start = text.IndexOf($"----- Start Table {table} -----", StringComparison.Ordinal);
            int end = text.IndexOf($"----- End Table {table} -----", StringComparison.Ordinal);
            if (start < 0 || end < start)
            {
                throw new LdapPrepException($"RFC 3454: table {table} not found");
            }

            var regex = new Regex(pattern);
            var matches = text[start..end].Split('\n').Select(l => regex.Match(l)).Where(m => m.Success).ToList();
            if (matches.Count == 0)
            {
                throw new LdapPrepException($"RFC 3454: table {table} has no entries");
            }

            return matches;
        }

        var b2 = new Dictionary<int, int[]>();
        foreach (Match m in Entries("B.2", @"^   ([0-9A-F]{4,6}); ([0-9A-F ]+);"))
        {
            b2[Hex(m.Groups[1].Value)] = [.. m.Groups[2].Value.Split(' ', StringSplitOptions.RemoveEmptyEntries).Select(Hex)];
        }

        var prohibited = new HashSet<int>();
        foreach (string table in new[] { "C.3", "C.4", "C.5", "C.8" })
        {
            prohibited.UnionWith(Ranges(table));
        }

        return new Rfc3454(Ranges("A.1"), b2, prohibited);
    }

    /// <summary>A hexadecimal code point.</summary>
    /// <param name="hex">Its digits.</param>
    /// <returns>Its value.</returns>
    public static int Hex(string hex) => int.Parse(hex, NumberStyles.HexNumber, CultureInfo.InvariantCulture);
}

/// <summary>RFC 4518 2.2's mapping lists, read from the pinned RFC's prose: the code points mapped to
/// nothing and those mapped to SPACE. The lists are written here as the RFC states them and found
/// in its text (whitespace and line-break hyphenation aside), so a transcription error fails;
/// errata 860 (verified) is applied: the variation selectors are U+FE00-FE0F, not "FF00-FE0F".</summary>
/// <param name="ToNothing">The code points mapped to nothing.</param>
/// <param name="ToSpace">The code points mapped to SPACE (U+0020 itself included: it maps to itself).</param>
internal sealed record Rfc4518(HashSet<int> ToNothing, HashSet<int> ToSpace)
{
    /// <summary>Section 2.2's sentences, as the RFC words them, each with the code points it lists.</summary>
    private static readonly (string Sentence, string List, bool Nothing)[] Lists =
    [
        ("SOFT HYPHEN (U+00AD) and MONGOLIAN TODO SOFT HYPHEN (U+1806) code points are mapped to nothing.", "00AD, 1806", true),
        ("COMBINING GRAPHEME JOINER (U+034F) and VARIATION SELECTORs (U+180B-180D, FF00-FE0F) code points are also mapped to nothing.", "034F, 180B-180D, FE00-FE0F", true),
        ("The OBJECT REPLACEMENT CHARACTER (U+FFFC) is mapped to nothing.", "FFFC", true),
        ("CHARACTER TABULATION (U+0009), LINE FEED (LF) (U+000A), LINE TABULATION (U+000B), FORM FEED (FF) (U+000C), CARRIAGE RETURN (CR) (U+000D), and NEXT LINE (NEL) (U+0085) are mapped to SPACE (U+0020).", "0009-000D, 0085", false),
        ("The following is a complete list of these code points: U+0000-0008, 000E-001F, 007F-0084, 0086-009F, 06DD, 070F, 180E, 200C-200F, 202A-202E, 2060-2063, 206A-206F, FEFF, FFF9-FFFB, 1D173-1D17A, E0001, E0020-E007F.", "0000-0008, 000E-001F, 007F-0084, 0086-009F, 06DD, 070F, 180E, 200C-200F, 202A-202E, 2060-2063, 206A-206F, FEFF, FFF9-FFFB, 1D173-1D17A, E0001, E0020-E007F", true),
        ("ZERO WIDTH SPACE (U+200B) is mapped to nothing.", "200B", true),
        ("The following is a complete list of these code points: U+0020, 00A0, 1680, 2000-200A, 2028-2029, 202F, 205F, 3000.", "0020, 00A0, 1680, 2000-200A, 2028-2029, 202F, 205F, 3000", false),
    ];

    /// <summary>Finds each sentence in section 2.2 and builds the two sets.</summary>
    /// <param name="text">RFC 4518's text.</param>
    /// <returns>The lists.</returns>
    /// <exception cref="LdapPrepException">A sentence is not in the RFC as written here.</exception>
    public static Rfc4518 Parse(string text)
    {
        int start = text.IndexOf("2.2.  Map", StringComparison.Ordinal);
        int end = text.IndexOf("2.3.  Normalize", start + 1, StringComparison.Ordinal);
        if (start < 0 || end < start)
        {
            throw new LdapPrepException("RFC 4518: section 2.2 not found");
        }

        // One line of prose: page breaks (footer, form feed, header) out, whitespace collapsed,
        // and a range broken after its hyphen ("007F-" / "0084") joined again.
        string section = string.Join(' ', text[start..end].Split('\n')
            .Where(l => !l.StartsWith("Zeilenga", StringComparison.Ordinal) && !l.StartsWith("RFC 4518", StringComparison.Ordinal) && !l.Contains('\f')));
        section = Regex.Replace(section, @"\s+", " ").Replace("- ", "-", StringComparison.Ordinal);
        var nothing = new HashSet<int>();
        var space = new HashSet<int>();
        foreach ((string sentence, string list, bool toNothing) in Lists)
        {
            if (!section.Contains(sentence, StringComparison.Ordinal))
            {
                throw new LdapPrepException($"RFC 4518 2.2 does not say: {sentence}");
            }

            foreach (string item in list.Split(", "))
            {
                string[] bounds = item.Split('-');
                for (int c = Rfc3454.Hex(bounds[0]); c <= Rfc3454.Hex(bounds[^1]); c++)
                {
                    (toNothing ? nothing : space).Add(c);
                }
            }
        }

        return new Rfc4518(nothing, space);
    }
}

/// <summary>RFC 4518's preparation, as a model of what the assembly does per code point: Map (2.2,
/// with B.2's case folding: caseIgnoreMatch), then each mapped code point's full compatibility
/// decomposition (the first half of NFKC, which distributes over a string's code points), and the
/// properties the rest of the algorithm reads of each code point it produces.</summary>
internal sealed class Model
{
    /// <summary>The first code point the tables leave out: every one from here is prohibited (unassigned,
    /// private use, a non-character) but the tagging characters, which 2.2 maps to nothing.</summary>
    public const int Limit = 0x30000;

    /// <summary>The character database.</summary>
    public readonly Ucd Ucd;

    /// <summary>RFC 3454's tables.</summary>
    public readonly Rfc3454 Stringprep;

    /// <summary>RFC 4518's lists.</summary>
    public readonly Rfc4518 Profile;

    /// <summary>The canonical pairs that compose (UAX #15's primary composites): (first, second) to
    /// the composite.</summary>
    public readonly Dictionary<(int First, int Second), int> Pairs = [];

    /// <summary>Builds the model and its composition pairs: every canonical decomposition of two
    /// code points, less the exclusion table's, the singletons (one code point: not pairs) and the
    /// non-starter decompositions (a composite that is, or begins with, a non-starter).</summary>
    /// <param name="ucd">The character database.</param>
    /// <param name="exclusions">CompositionExclusions' uncommented code points.</param>
    /// <param name="stringprep">RFC 3454's tables.</param>
    /// <param name="profile">RFC 4518's lists.</param>
    public Model(Ucd ucd, HashSet<int> exclusions, Rfc3454 stringprep, Rfc4518 profile)
    {
        Ucd = ucd;
        Stringprep = stringprep;
        Profile = profile;
        for (int c = 0; c < Ucd.Count; c++)
        {
            if (ucd.Decomposition[c] is [int first, int second] && !ucd.Compatibility[c] && !exclusions.Contains(c)
                && ucd.Ccc[c] == 0 && ucd.Ccc[first] == 0)
            {
                Pairs.Add((first, second), c);
            }
        }
    }

    /// <summary>RFC 4518 2.2's Map of one code point: to nothing, to SPACE, by B.2, or itself.</summary>
    /// <param name="cp">The code point.</param>
    /// <returns>Its mapping.</returns>
    public int[] Map(int cp) =>
        Profile.ToNothing.Contains(cp) ? []
        : Profile.ToSpace.Contains(cp) ? [0x20]
        : Stringprep.B2.TryGetValue(cp, out int[]? folded) ? folded
        : [cp];

    /// <summary>The full compatibility decomposition (NFKD's mapping, before ordering) of one code point:
    /// Hangul syllables by arithmetic, others by their mappings, recursively.</summary>
    /// <param name="cp">The code point.</param>
    /// <param name="into">Receives the code points.</param>
    public void Decompose(int cp, List<int> into)
    {
        int s = cp - Ucd.SBase;
        if (s is >= 0 and < Ucd.SCount)
        {
            into.Add(Ucd.LBase + s / Ucd.NCount);
            into.Add(Ucd.VBase + s % Ucd.NCount / Ucd.TCount);
            if (s % Ucd.TCount != 0)
            {
                into.Add(Ucd.TBase + s % Ucd.TCount);
            }

            return;
        }

        if (Ucd.Decomposition[cp] is int[] d)
        {
            foreach (int x in d)
            {
                Decompose(x, into);
            }

            return;
        }

        into.Add(cp);
    }

    /// <summary>What one input code point becomes before ordering and composition: Map, then each
    /// mapped code point decomposed.</summary>
    /// <param name="cp">The code point.</param>
    /// <returns>The sequence.</returns>
    public int[] MapDecompose(int cp)
    {
        var list = new List<int>();
        foreach (int m in Map(cp))
        {
            Decompose(m, list);
        }

        return [.. list];
    }

    /// <summary>RFC 4518 2.4's Prohibit of one code point of the normalized string.</summary>
    /// <param name="cp">The code point.</param>
    /// <returns>Whether the string fails for holding it.</returns>
    public bool Prohibited(int cp) => cp == 0xFFFD || Stringprep.A1.Contains(cp) || Stringprep.Prohibited.Contains(cp);

    /// <summary>Whether a code point is a combining mark (General_Category Mn, Mc or Me): a SPACE
    /// followed by one is not a "space" to 2.6.1.</summary>
    /// <param name="cp">The code point.</param>
    /// <returns>Whether it is a mark.</returns>
    public bool Mark(int cp) => Ucd.Category[cp] is "Mn" or "Mc" or "Me";

    /// <summary>The inputs' own consistency, before anything is built from them.</summary>
    /// <exception cref="LdapPrepException">A.1 differs from UnicodeData's unassigned code points; 2.2's
    /// lists differ from the categories they enumerate; a code point at or above <see cref="Limit"/>
    /// is neither prohibited nor a tagging character; or B.2 maps a code point 2.2 already maps.</exception>
    public void ProveInputs()
    {
        // A.1 is "unassigned code points in Unicode 3.2": exactly UnicodeData's gaps, less the
        // non-characters (U+FDD0-FDEF and the last two of every plane), which C.4 lists instead.
        var unassigned = Enumerable.Range(0, Ucd.Count)
            .Where(c => Ucd.Category[c] is null && c is not (>= 0xFDD0 and <= 0xFDEF) && (c & 0xFFFE) != 0xFFFE).ToHashSet();
        if (!unassigned.SetEquals(Stringprep.A1))
        {
            int sample = unassigned.Except(Stringprep.A1).Concat(Stringprep.A1.Except(unassigned)).First();
            throw new LdapPrepException($"RFC 3454 A.1 and UnicodeData-3.2.0 disagree (U+{sample:X4} first)");
        }

        // 2.2 calls its two lists complete: Cc and Cf (less the code points it names elsewhere: the
        // soft hyphens, ZWSP, the whitespace controls mapped to SPACE), and Zs, Zl, Zp.
        int[] mappedElsewhere = [0x00AD, 0x1806, 0x200B, 0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0085];
        var controls = Enumerable.Range(0, Ucd.Count).Where(c => Ucd.Category[c] is "Cc" or "Cf").Except(mappedElsewhere).ToHashSet();
        var listed = Profile.ToNothing.Except([0x00AD, 0x1806, 0x034F, 0x180B, 0x180C, 0x180D, 0xFFFC, 0x200B, .. Enumerable.Range(0xFE00, 16)]).ToHashSet();
        if (!controls.SetEquals(listed))
        {
            throw new LdapPrepException($"RFC 4518 2.2's control list is not Unicode 3.2's Cc and Cf: {string.Join(' ', controls.Except(listed).Concat(listed.Except(controls)).Take(8).Select(c => $"U+{c:X4}"))}");
        }

        // ZERO WIDTH SPACE is Zs in Unicode 3.2 (Cf from 4.0.1): 2.2 maps it to nothing by name
        // before "all other" separators to SPACE.
        var separators = Enumerable.Range(0, Ucd.Count).Where(c => Ucd.Category[c] is "Zs" or "Zl" or "Zp").Except([0x200B]).ToHashSet();
        if (!separators.SetEquals(Profile.ToSpace.Except([0x0009, 0x000A, 0x000B, 0x000C, 0x000D, 0x0085])))
        {
            throw new LdapPrepException("RFC 4518 2.2's separator list is not Unicode 3.2's Zs, Zl and Zp");
        }

        foreach (int c in Stringprep.B2.Keys)
        {
            if (Profile.ToNothing.Contains(c) || Profile.ToSpace.Contains(c))
            {
                throw new LdapPrepException($"U+{c:X4} is both case-folded and mapped by 2.2: the order of Map's rules would matter");
            }
        }

        for (int c = Limit; c < Ucd.Count; c++)
        {
            bool tag = c == 0xE0001 || c is >= 0xE0020 and <= 0xE007F;
            if (tag ? MapDecompose(c).Length != 0 : !(Prohibited(c) && MapDecompose(c) is [int same] && same == c))
            {
                throw new LdapPrepException($"U+{c:X4}, past the tables' limit, is neither prohibited nor a tagging character mapped to nothing");
            }
        }
    }
}

/// <summary>The emitted tables, as arrays: two tries of the same shape over [0, <see cref="Model.Limit"/>),
/// the mapped sequences, and the composition pairs per first code point.</summary>
internal sealed class Tables
{
    /// <summary>The properties' fields (see the file header).</summary>
    public const uint CccMask = 0xFF, Prohibited = 1u << 8, Mark = 1u << 9, Hangul = 1u << 10, Mapped = 1u << 11, Second = 1u << 12;

    /// <summary>The first-index field: bits 13-22 (1-based; 0 for none).</summary>
    public const int FirstShift = 13;

    /// <summary>The first-index field's mask, after its shift: 10 bits.</summary>
    public const uint FirstMask = 0x3FF;

    /// <summary>The properties trie's block shift, chosen with <see cref="MapShift"/> to make the two
    /// tries smallest together.</summary>
    public int Shift;

    /// <summary>The mapping trie's block shift (its blocks are mostly zeros: smaller blocks share more).</summary>
    public int MapShift;

    /// <summary>The properties trie: block index per 2^Shift code points, then the blocks.</summary>
    public ushort[] PropsIndex = [];

    /// <summary>The properties' blocks.</summary>
    public uint[] Props = [];

    /// <summary>The mapping trie's index.</summary>
    public ushort[] MapIndex = [];

    /// <summary>The mapping trie's blocks: offset &lt;&lt; 5 | length into <see cref="Pool"/>.</summary>
    public uint[] Map = [];

    /// <summary>The mapped sequences.</summary>
    public uint[] Pool = [];

    /// <summary>Per first index (0 unused): offset &lt;&lt; 8 | count into <see cref="Pairs"/>.</summary>
    public uint[] First = [];

    /// <summary>(second, composite) pairs, grouped by first index.</summary>
    public uint[] Pairs = [];

    /// <summary>X.680 41.4's PrintableString characters.</summary>
    public const string Printable = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?";

    /// <summary>The all-ASCII path's map (see the file header): what Map makes of each ASCII code point
    /// in bits 0-6, bit 7 for "not a PrintableString character".</summary>
    public byte[] Ascii = new byte[128];

    /// <summary>A one-line account of the sizes, for the console.</summary>
    public string Summary => $"shifts {Shift} and {MapShift}, {Size:N0} octets: props {PropsIndex.Length * 2 + Props.Length * 4:N0}, map {MapIndex.Length * 2 + Map.Length * 4:N0}, pool {Pool.Length * 4:N0}, composition {First.Length * 4 + Pairs.Length * 4:N0}";

    /// <summary>The tables' octets (the ASCII map's 128 aside: the same at every shift).</summary>
    public int Size => PropsIndex.Length * 2 + Props.Length * 4 + MapIndex.Length * 2 + Map.Length * 4 + Pool.Length * 4 + First.Length * 4 + Pairs.Length * 4;

    /// <summary>Builds the tables at every pair of shifts from 2 to 9 and keeps the smallest.</summary>
    /// <param name="model">The model.</param>
    /// <returns>The tables.</returns>
    /// <exception cref="LdapPrepException">A field overflows its bits (a sequence longer than 31, more
    /// than 1,023 first code points, a pool past 2^27 entries, more than 255 pairs to one first).</exception>
    public static Tables Build(Model model)
    {
        // Values per code point, independent of the shift.
        var firsts = model.Pairs.Keys.Select(p => p.First).Distinct().Order().ToList();
        if (firsts.Count > FirstMask)
        {
            throw new LdapPrepException($"{firsts.Count} first code points do not fit the field");
        }

        var firstIndex = new Dictionary<int, int>();
        for (int i = 0; i < firsts.Count; i++)
        {
            firstIndex[firsts[i]] = i + 1;
        }

        // Seconds: of a table pair, or Hangul's vowels and trailing consonants (composed by
        // arithmetic) - so "a starter that is no second" is a safe place to cut a string into
        // segments that normalize alone: nothing before it composes with it or past it.
        var seconds = model.Pairs.Keys.Select(p => p.Second).ToHashSet();
        seconds.UnionWith(Enumerable.Range(Ucd.VBase, Ucd.VCount));
        seconds.UnionWith(Enumerable.Range(Ucd.TBase + 1, Ucd.TCount - 1));
        var props = new uint[Model.Limit];
        var map = new uint[Model.Limit];
        var pool = new List<uint>();
        var pooled = new Dictionary<string, int>();
        for (int c = 0; c < Model.Limit; c++)
        {
            uint p = model.Ucd.Ccc[c];
            p |= model.Prohibited(c) ? Prohibited : 0;
            p |= model.Mark(c) ? Mark : 0;
            bool hangul = c - Ucd.SBase is >= 0 and < Ucd.SCount;
            p |= hangul ? Hangul : 0;
            p |= seconds.Contains(c) ? Second : 0;
            p |= (uint)firstIndex.GetValueOrDefault(c) << FirstShift;
            int[] sequence = model.MapDecompose(c);
            if (!hangul && !(sequence is [int same] && same == c))
            {
                p |= Mapped;
                if (sequence.Length > 31)
                {
                    throw new LdapPrepException($"U+{c:X4} maps to {sequence.Length} code points");
                }

                // Equal sequences share their pool entries.
                string key = string.Join(',', sequence);
                if (!pooled.TryGetValue(key, out int offset))
                {
                    offset = pool.Count;
                    pooled[key] = offset;
                    pool.AddRange(sequence.Select(x => (uint)x));
                }

                map[c] = (uint)offset << 5 | (uint)sequence.Length;
            }

            props[c] = p;
        }

        if (pool.Count >= 1 << 27)
        {
            throw new LdapPrepException("the pool outgrew its 27-bit offsets");
        }

        // The assembly reads the properties of every code point it produces from the trie: none
        // may lie past the limit. (A code point past it reaches the output only unmapped, as
        // itself, and is refused there at once: prohibited, and in no pair - proven here too.)
        if (pool.Any(x => x >= Model.Limit) || model.Pairs.Any(kv => kv.Key.First >= Model.Limit || kv.Key.Second >= Model.Limit || kv.Value >= Model.Limit))
        {
            throw new LdapPrepException("a mapped sequence or a composition pair reaches past the tables' limit");
        }

        var first = new List<uint> { 0 };
        var pairs = new List<uint>();
        foreach (int f in firsts)
        {
            var group = model.Pairs.Where(kv => kv.Key.First == f).OrderBy(kv => kv.Key.Second).ToList();
            if (group.Count > 255)
            {
                throw new LdapPrepException($"U+{f:X4} is the first of {group.Count} pairs");
            }

            first.Add((uint)(pairs.Count / 2) << 8 | (uint)group.Count);
            foreach (var kv in group)
            {
                pairs.Add((uint)kv.Key.Second);
                pairs.Add((uint)kv.Value);
            }
        }

        // The ASCII map: an all-ASCII string's preparation is Map alone, code point by code point.
        // That holds when every ASCII code point maps to nothing or to one ASCII code point, which
        // is a starter no pair composes from a second of (none is a second), and is not prohibited -
        // checked here, so the fast path's shortcut is the model's own result.
        var ascii = new byte[128];
        for (int c = 0; c < 128; c++)
        {
            int[] m = model.MapDecompose(c);
            if (m.Length > 1 || m.Length == 1 && (m[0] is 0 or >= 128) || model.Prohibited(c) || seconds.Contains(c) || model.Ucd.Ccc[c] != 0)
            {
                throw new LdapPrepException($"U+{c:X4}: the all-ASCII path's shortcut does not hold for it");
            }

            ascii[c] = (byte)((m.Length == 0 ? 0 : m[0]) | (Printable.Contains((char)c) ? 0 : 0x80));
        }

        Tables? best = null;
        for (int shift = 2; shift <= 9; shift++)
        {
            for (int mapShift = 2; mapShift <= 9; mapShift++)
            {
                var t = new Tables { Shift = shift, MapShift = mapShift, Pool = [.. pool], First = [.. first], Pairs = [.. pairs], Ascii = ascii };
                (t.PropsIndex, t.Props) = Trie(props, shift);
                (t.MapIndex, t.Map) = Trie(map, mapShift);
                if (best is null || t.Size < best.Size)
                {
                    best = t;
                }
            }
        }

        return best!;
    }

    /// <summary>A two-stage trie of values: equal blocks of 2^shift stored once.</summary>
    /// <param name="values">One value per code point below the limit.</param>
    /// <param name="shift">The block shift.</param>
    /// <returns>The index (a block number per block) and the blocks.</returns>
    /// <exception cref="LdapPrepException">More than 65,536 distinct blocks (the index is 16-bit).</exception>
    private static (ushort[] Index, uint[] Blocks) Trie(uint[] values, int shift)
    {
        int size = 1 << shift;
        var index = new ushort[values.Length >> shift];
        var blocks = new List<uint>();
        var seen = new Dictionary<string, int>();
        for (int b = 0; b < index.Length; b++)
        {
            ArraySegment<uint> block = new(values, b << shift, size);
            string key = string.Join(',', block);
            if (!seen.TryGetValue(key, out int number))
            {
                number = blocks.Count >> shift;
                if (number > ushort.MaxValue)
                {
                    throw new LdapPrepException("more than 65,536 distinct blocks");
                }

                seen[key] = number;
                blocks.AddRange(block);
            }

            index[b] = (ushort)number;
        }

        return (index, [.. blocks]);
    }

    /// <summary>A code point's properties, read from the tables as the assembly reads them (the
    /// code points past the limit by the rule the assembly applies there: prohibited, but the
    /// tagging characters, which Map removes before anything reads their properties).</summary>
    /// <param name="cp">The code point.</param>
    /// <returns>Its properties.</returns>
    public uint PropsOf(int cp) => cp >= Model.Limit
        ? (cp == 0xE0001 || cp is >= 0xE0020 and <= 0xE007F ? 0 : Prohibited)
        : Props[PropsIndex[cp >> Shift] << Shift | cp & ((1 << Shift) - 1)];

    /// <summary>What a code point becomes before ordering and composition, read from the tables (Hangul by
    /// its arithmetic, the code points past the limit by their rule).</summary>
    /// <param name="cp">The code point.</param>
    /// <returns>The sequence.</returns>
    public int[] SequenceOf(int cp)
    {
        if (cp >= Model.Limit)
        {
            return cp == 0xE0001 || cp is >= 0xE0020 and <= 0xE007F ? [] : [cp];
        }

        uint p = PropsOf(cp);
        if ((p & Hangul) != 0)
        {
            int s = cp - Ucd.SBase;
            return s % Ucd.TCount == 0
                ? [Ucd.LBase + s / Ucd.NCount, Ucd.VBase + s % Ucd.NCount / Ucd.TCount]
                : [Ucd.LBase + s / Ucd.NCount, Ucd.VBase + s % Ucd.NCount / Ucd.TCount, Ucd.TBase + s % Ucd.TCount];
        }

        if ((p & Mapped) == 0)
        {
            return [cp];
        }

        uint m = Map[MapIndex[cp >> MapShift] << MapShift | cp & ((1 << MapShift) - 1)];
        return [.. Pool.AsSpan((int)(m >> 5), (int)(m & 31)).ToArray().Select(x => (int)x)];
    }

    /// <summary>The composite of a pair, read from the tables as the assembly reads it (Hangul by its
    /// arithmetic), or -1.</summary>
    /// <param name="first">The starter.</param>
    /// <param name="second">The code point after it.</param>
    /// <returns>The composite, or -1 when the pair does not compose.</returns>
    public int Compose(int first, int second)
    {
        int l = first - Ucd.LBase, v = second - Ucd.VBase;
        if (l is >= 0 and < Ucd.LCount && v is >= 0 and < Ucd.VCount)
        {
            return Ucd.SBase + (l * Ucd.VCount + v) * Ucd.TCount;
        }

        int s = first - Ucd.SBase, t = second - Ucd.TBase;
        if (s is >= 0 and < Ucd.SCount && s % Ucd.TCount == 0 && t is > 0 and < Ucd.TCount)
        {
            return first + t;
        }

        uint index = PropsOf(first) >> FirstShift & FirstMask;
        if (index == 0 || (PropsOf(second) & Second) == 0)
        {
            return -1;
        }

        uint entry = First[index];
        for (uint i = entry >> 8, end = i + (entry & 0xFF); i < end; i++)
        {
            if (Pairs[2 * i] == second)
            {
                return (int)Pairs[2 * i + 1];
            }
        }

        return -1;
    }

    /// <summary>Every code point of the code space read back from the tables against the model: its
    /// properties (class, prohibition, mark, Hangul, the composition fields) and its sequence; and every
    /// pair of the model composed by the tables, and no other.</summary>
    /// <param name="model">The model.</param>
    /// <exception cref="LdapPrepException">A code point or a pair reads otherwise.</exception>
    public void Prove(Model model)
    {
        for (int c = 0; c < Ucd.Count; c++)
        {
            uint p = PropsOf(c);
            if ((p & CccMask) != (c < Model.Limit ? model.Ucd.Ccc[c] : 0u)
                || ((p & Prohibited) != 0) != model.Prohibited(c)
                || (c < Model.Limit && ((p & Mark) != 0) != model.Mark(c)))
            {
                throw new LdapPrepException($"U+{c:X4}: the tables' properties are not the model's");
            }

            if (!SequenceOf(c).SequenceEqual(model.MapDecompose(c)))
            {
                throw new LdapPrepException($"U+{c:X4}: the tables' sequence is not the model's");
            }
        }

        foreach (var ((first, second), composite) in model.Pairs)
        {
            if (Compose(first, second) != composite)
            {
                throw new LdapPrepException($"U+{first:X4} U+{second:X4}: does not compose to U+{composite:X4}");
            }
        }

        // No pair composes that the model lacks: every first code point's every listed second.
        for (int i = 1; i < First.Length; i++)
        {
            for (uint k = First[i] >> 8, end = k + (First[i] & 0xFF); k < end; k++)
            {
                int f = model.Pairs.First(kv => kv.Value == (int)Pairs[2 * k + 1]).Key.First;
                if (!model.Pairs.TryGetValue((f, (int)Pairs[2 * k]), out int composite) || composite != (int)Pairs[2 * k + 1])
                {
                    throw new LdapPrepException($"pair {k}: composes what the model does not");
                }
            }
        }
    }
}

/// <summary>Writes ldapprep.inc, and reads it back to prove the text holds the arrays.</summary>
internal static class Emitter
{
    /// <summary>The file's text.</summary>
    /// <param name="t">The tables.</param>
    /// <returns>The text, LF line endings.</returns>
    public static string Write(Tables t)
    {
        var s = new StringBuilder();
        s.Append("; =============================================================================\n");
        s.Append("; generated/ldapprep.inc - written by specs/ldapprep.cs from Unicode 3.2's UnicodeData and\n");
        s.Append("; CompositionExclusions, RFC 3454's tables A.1, B.2, C.3, C.4, C.5, C.8 and RFC 4518 2.2's\n");
        s.Append("; lists (all pinned in specs/documents.json). Do not edit: run the generator. Its header\n");
        s.Append("; describes each table; asn1/x500.asm reads them.\n");
        s.Append("; =============================================================================\n");
        s.Append($"LDP_SHIFT       equ {t.Shift}\n");
        s.Append($"LDP_MAP_SHIFT   equ {t.MapShift}\n");
        s.Append($"LDP_LIMIT       equ 0x{Model.Limit:X}\n");
        s.Append($"LDP_CCC_MASK    equ 0x{Tables.CccMask:X}\n");
        s.Append($"LDP_PROHIBITED  equ 0x{Tables.Prohibited:X}\n");
        s.Append($"LDP_MARK        equ 0x{Tables.Mark:X}\n");
        s.Append($"LDP_HANGUL      equ 0x{Tables.Hangul:X}\n");
        s.Append($"LDP_MAPPED      equ 0x{Tables.Mapped:X}\n");
        s.Append($"LDP_SECOND      equ 0x{Tables.Second:X}\n");
        s.Append($"LDP_FIRST_SHIFT equ {Tables.FirstShift}\n");
        s.Append($"LDP_FIRST_MASK  equ 0x{Tables.FirstMask:X}\n");
        Array(s, "ldp_props_index", "dw", t.PropsIndex.Select(v => (uint)v));
        Array(s, "ldp_props", "dd", t.Props);
        Array(s, "ldp_map_index", "dw", t.MapIndex.Select(v => (uint)v));
        Array(s, "ldp_map", "dd", t.Map);
        Array(s, "ldp_pool", "dd", t.Pool);
        Array(s, "ldp_first", "dd", t.First);
        Array(s, "ldp_pairs", "dd", t.Pairs);
        Array(s, "ldp_ascii", "db", t.Ascii.Select(v => (uint)v));
        return s.ToString();
    }

    /// <summary>One table: a 16-aligned label and its values, 12 a line in hexadecimal.</summary>
    /// <param name="s">The text.</param>
    /// <param name="label">The table's label.</param>
    /// <param name="directive">db, dw or dd.</param>
    /// <param name="values">The values.</param>
    private static void Array(StringBuilder s, string label, string directive, IEnumerable<uint> values)
    {
        uint[] v = [.. values];
        s.Append($"align 16\n{label}:                        ; {v.Length} entries\n");
        for (int i = 0; i < v.Length; i += 12)
        {
            s.Append($"    {directive} {string.Join(", ", v.Skip(i).Take(12).Select(x => $"0x{x:X}"))}\n");
        }
    }

    /// <summary>Parses the text's tables back and compares them with the arrays.</summary>
    /// <param name="text">The emitted text.</param>
    /// <param name="t">The tables it was written from.</param>
    /// <exception cref="LdapPrepException">A table reads back otherwise.</exception>
    public static void ProveText(string text, Tables t)
    {
        var tables = new Dictionary<string, List<uint>>();
        List<uint>? current = null;
        foreach (string line in text.Split('\n'))
        {
            Match label = Regex.Match(line, @"^(ldp_\w+):");
            if (label.Success)
            {
                current = tables[label.Groups[1].Value] = [];
                continue;
            }

            Match data = Regex.Match(line, @"^    d[bwd] (.+)$");
            if (data.Success && current is not null)
            {
                current.AddRange(data.Groups[1].Value.Split(", ").Select(h => Convert.ToUInt32(h[2..], 16)));
            }
        }

        (string, IEnumerable<uint>)[] expected =
        [
            ("ldp_props_index", t.PropsIndex.Select(v => (uint)v)), ("ldp_props", t.Props), ("ldp_map_index", t.MapIndex.Select(v => (uint)v)),
            ("ldp_map", t.Map), ("ldp_pool", t.Pool), ("ldp_first", t.First), ("ldp_pairs", t.Pairs), ("ldp_ascii", t.Ascii.Select(v => (uint)v)),
        ];
        foreach ((string name, IEnumerable<uint> values) in expected)
        {
            if (!tables.TryGetValue(name, out List<uint>? parsed) || !parsed.SequenceEqual(values))
            {
                throw new LdapPrepException($"{name}: the emitted text does not read back as the table");
            }
        }
    }
}

/// <summary>Normalization as the assembly does it, from the tables: decomposition (the sequences),
/// canonical ordering (a stable sort of each run of non-starters by class) and UAX #15's
/// composition - held to .NET's NFKC.</summary>
internal static class Normalizer
{
    /// <summary>NFKC of code points by the tables (Map skipped: the code points given are taken as
    /// mapped already, so .NET's NFKC is comparable).</summary>
    /// <param name="t">The tables.</param>
    /// <param name="model">The model (for the plain decomposition, Map left out).</param>
    /// <param name="input">The code points.</param>
    /// <returns>The normalized code points.</returns>
    public static List<int> Nfkc(Tables t, Model model, IEnumerable<int> input)
    {
        var d = new List<int>();
        foreach (int c in input)
        {
            model.Decompose(c, d);
        }

        // Canonical ordering: within each run of non-starters, stably by class (insertion sort).
        for (int i = 1; i < d.Count; i++)
        {
            int c = d[i];
            uint cc = t.PropsOf(c) & Tables.CccMask;
            if (cc == 0)
            {
                continue;
            }

            int j = i;
            while (j > 0 && (t.PropsOf(d[j - 1]) & Tables.CccMask) > cc)
            {
                d[j] = d[j - 1];
                j--;
            }

            d[j] = c;
        }

        // Composition (UAX #15's algorithm): a character joins the last starter unless blocked.
        if (d.Count == 0)
        {
            return d;
        }

        int starter = 0;
        uint last = t.PropsOf(d[0]) & Tables.CccMask;
        if (last != 0)
        {
            last = 256;                                 // no starter yet: everything is blocked
        }

        int write = 1;
        for (int read = 1; read < d.Count; read++)
        {
            int c = d[read];
            uint cc = t.PropsOf(c) & Tables.CccMask;
            int composite = last == 256 ? -1 : t.Compose(d[starter], c);
            if (composite >= 0 && (last < cc || last == 0))
            {
                d[starter] = composite;
                continue;
            }

            if (cc == 0)
            {
                starter = write;
            }

            last = cc;
            d[write++] = c;
        }

        d.RemoveRange(write, d.Count - write);
        return d;
    }

    /// <summary>The tables' NFKC against .NET's on random strings over Unicode 3.2's repertoire (less the
    /// surrogates, and the code points whose full decomposition .NET's newer Unicode gives otherwise:
    /// Unicode 4.0's corrigenda, listed), weighted toward what composes: a third of the characters are
    /// combining marks, a third Hangul jamo and syllables, a third anything.</summary>
    /// <param name="model">The model.</param>
    /// <param name="t">The tables.</param>
    /// <exception cref="LdapPrepException">A string normalizes otherwise.</exception>
    public static void ProveAgainstDotNet(Model model, Tables t)
    {
        var differ = new List<int>();
        var alphabet = new List<int>();
        for (int c = 0; c < Ucd.Count; c++)
        {
            if (model.Ucd.Category[c] is null or "Cs" or "Co" || c is >= 0xD800 and <= 0xDFFF)
            {
                continue;
            }

            var mine = new List<int>();
            model.Decompose(c, mine);
            string theirs = char.ConvertFromUtf32(c).Normalize(NormalizationForm.FormKD);
            if (!Runes(theirs).SequenceEqual(Ordered(t, mine)))
            {
                differ.Add(c);
                continue;
            }

            alphabet.Add(c);
        }

        if (differ.Count > 16)
        {
            throw new LdapPrepException($"{differ.Count} code points decompose otherwise in .NET (more than Unicode 4.0's corrigenda): {string.Join(' ', differ.Take(16).Select(c => $"U+{c:X4}"))}");
        }

        int[] marks = [.. alphabet.Where(c => (t.PropsOf(c) & Tables.CccMask) != 0 || (t.PropsOf(c) & Tables.Second) != 0)];
        int[] hangul = [.. alphabet.Where(c => c is >= 0x1100 and <= 0x11FF or >= 0xAC00 and <= 0xD7A3)];
        var random = new Random(4518);
        for (int n = 0; n < 200_000; n++)
        {
            var input = new List<int>();
            int length = random.Next(1, 9);
            for (int i = 0; i < length; i++)
            {
                int kind = random.Next(3);
                int[] from = kind == 0 ? marks : kind == 1 ? hangul : [.. alphabet];
                input.Add(kind == 2 ? alphabet[random.Next(alphabet.Count)] : from[random.Next(from.Length)]);
            }

            string text = string.Concat(input.Select(char.ConvertFromUtf32));
            List<int> ours = Nfkc(t, model, input);
            int[] dotnet = Runes(text.Normalize(NormalizationForm.FormKC));
            if (!ours.SequenceEqual(dotnet))
            {
                throw new LdapPrepException($"NFKC of {string.Join(' ', input.Select(c => $"U+{c:X4}"))}: ours {string.Join(' ', ours.Select(c => $"U+{c:X4}"))}, .NET's {string.Join(' ', dotnet.Select(c => $"U+{c:X4}"))}");
            }
        }

        Console.WriteLine($"ldapprep: NFKC agrees with .NET's on 200,000 strings over {alphabet.Count:N0} code points ({differ.Count} left out, decomposed otherwise since Unicode 3.2: {string.Join(' ', differ.Select(c => $"U+{c:X4}"))})");
    }

    /// <summary>A decomposition put in canonical order (for comparing one character's NFKD).</summary>
    /// <param name="t">The tables.</param>
    /// <param name="d">The decomposed code points.</param>
    /// <returns>Them, each run of non-starters stably sorted by class.</returns>
    private static List<int> Ordered(Tables t, List<int> d)
    {
        var o = new List<int>(d);
        for (int i = 1; i < o.Count; i++)
        {
            int c = o[i];
            uint cc = t.PropsOf(c) & Tables.CccMask;
            int j = i;
            while (cc != 0 && j > 0 && (t.PropsOf(o[j - 1]) & Tables.CccMask) > cc)
            {
                o[j] = o[j - 1];
                j--;
            }

            o[j] = c;
        }

        return o;
    }

    /// <summary>A string's code points.</summary>
    /// <param name="s">The string.</param>
    /// <returns>Its scalar values.</returns>
    private static int[] Runes(string s) => [.. s.EnumerateRunes().Select(r => r.Value)];
}
