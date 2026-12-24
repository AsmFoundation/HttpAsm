// =============================================================================
// brotli.cs - Brotli's constant data (RFC 7932) for compress/brotli_decode.asm and
// compress/brotli_encode.asm, read from the pinned specs/rfc/rfc7932.txt and each proven by the
// check value the RFC gives for it before anything is written (M2 step 4g: TLS certificate
// compression's "brotli", RFC 8879); and for compress/coding_brotli.asm (C5: the content coding
// "br").
//
// Writes src/HttpAsm.Core/include/generated/brotli_tables.inc:
//   br_dictionary   the static dictionary, Appendix A's DICT: 122,784 octets, CRC-32 0x5136cb04
//   br_ndbits       NDBITS[0..24] (section 8): log2 of the words of each length (0 under 4)
//   br_doffset      DOFFSET[0..24] (dd): each length's first word's offset in br_dictionary
//                   (the sum of the shorter lengths' length << NDBITS), 122,784 after length 24
//   br_lut0..2      section 7.1's context lookup tables (256 octets each; CRC-32 0x8e91efb7,
//                   0xd01a32f4, 0x0dd7a0d6)
//   br_transforms   Appendix B's 121 transforms, 32 octets each: the prefix's length, the prefix
//                   (15 octets, zero-padded), the elementary transform (0 Identity, 1
//                   FermentFirst, 2 FermentAll, 3-11 OmitFirst1-9, 12-20 OmitLast1-9), the
//                   suffix's length, the suffix (14 octets, zero-padded); proven by Appendix B's
//                   own serialization (prefix, 0, type, suffix, 0 each: 648 octets, CRC-32
//                   0x3d965f81)
//   BR_DICTIONARY_SIZE, BR_TRANSFORMS
// and src/HttpAsm.Core/include/generated/brotli_literals.inc:
//   br_literals     for each context mode (section 7.1: LSB6, MSB6, UTF8, Signed) and each octet
//                   a table entry without its code's length: the octet in bits 16-23, and what it
//                   gives to the place of the literal right after it (bits 24-31) and of the one
//                   after that (bits 8-15) in a table of 80 contexts. The place is the sum of the
//                   two: below 64 the context ID itself; 64 + 4a + b stands for the ID a | b, for
//                   the last octets of UTF8 mode whose share is not a multiple of 4 (those from
//                   0x80 on). Proven against section 7.1's own expressions for every pair of octets.
//
// The CRC-32 is Appendix C's (the polynomial 0xedb88320 reflected, initial and final xor
// 0xffffffff), computed here apart from any library.
//
// Also proven, for the decoder's coverage (nothing written from it): walking every word as
// section 8's FermentAll does, no 2-octet UTF-8 step meets the word's end and 10 3-octet steps
// do - so .ferment's branch for the first is unreachable, and the second is tested.
//
// Usage (a .NET 10 file-based app; run from the repository root):
//   dotnet run specs/brotli.cs            write the file
//   dotnet run specs/brotli.cs -- --check fail when the committed file differs (CI)
// Exit status: 0 success; 1 a proof or a check failed; 2 wrong usage.
// =============================================================================
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

bool check = args.Contains("--check");
if (args.Any(a => a != "--check"))
{
    Console.Error.WriteLine("usage: dotnet run specs/brotli.cs [-- --check]");
    return 2;
}

string root = Directory.GetCurrentDirectory();
string rfc = Path.Combine(root, "specs", "rfc", "rfc7932.txt");
string target = Path.Combine(root, "src", "HttpAsm.Core", "include", "generated", "brotli_tables.inc");
string literalsTarget = Path.Combine(root, "src", "HttpAsm.Core", "include", "generated", "brotli_literals.inc");
if (!File.Exists(rfc) || !Directory.Exists(Path.GetDirectoryName(target)))
{
    Console.Error.WriteLine("brotli: run this from the repository root (specs/rfc/rfc7932.txt or the generated folder was not found)");
    return 2;
}

try
{
    string[] lines = File.ReadAllLines(rfc);
    byte[] dictionary = Rfc7932.Dictionary(lines);
    Proofs.Expect("the dictionary's length", dictionary.Length, 122_784);
    Proofs.Expect("the dictionary's CRC-32", Crc32.Of(dictionary), 0x5136cb04u);
    int[] ndbits = Rfc7932.Numbers(lines, "NDBITS :=", 25);
    int[] doffset = new int[25];
    int offset = 0;
    for (int length = 0; length < 25; length++)
    {
        doffset[length] = offset;
        if (length >= 4)
        {
            offset += length << ndbits[length];
        }
    }

    Proofs.Expect("the words' octets (the sum over NDBITS)", offset, dictionary.Length);
    byte[][] luts = [.. new[] { ("Lut0 :=", 0x8e91efb7u), ("Lut1 :=", 0xd01a32f4u), ("Lut2 :=", 0x0dd7a0d6u) }.Select(t =>
    {
        byte[] lut = [.. Rfc7932.Numbers(lines, t.Item1, 256).Select(v => checked((byte)v))];
        Proofs.Expect($"{t.Item1[..4]}'s CRC-32", Crc32.Of(lut), t.Item2);
        return lut;
    })];
    var transforms = Rfc7932.Transforms(lines);
    Proofs.Expect("the transforms' count", transforms.Count, 121);
    byte[] serialized = [.. transforms.SelectMany(t => (byte[])[.. t.Prefix, 0, (byte)t.Type, .. t.Suffix, 0])];
    Proofs.Expect("the transforms' serialization's length", serialized.Length, 648);
    Proofs.Expect("the transforms' serialization's CRC-32", Crc32.Of(serialized), 0x3d965f81u);
    // compress/brotli_decode.asm's .ferment (section 8's ToUpperCase, one UTF-8 sequence a step)
    // keeps a branch for a 2-octet lead (0xC0-0xDF) at a word's last octet, and one for a 3-octet
    // lead (0xE0 and up) within its last two: which of them the dictionary can meet, walking
    // every word as FermentAll does (FermentFirst's one step is at a word's first octet, with 3
    // more after it). The first never happens (tests/coverage/unreachable.tsv cites this); the
    // second does, in 10 words (BrotliTests.TakesUppercasedDictionaryWords sends one).
    (int twoCut, int threeCut) = Ferments.CutSteps(dictionary, ndbits, doffset);
    Proofs.Expect("FermentAll's 2-octet steps cut by a word's end", twoCut, 0);
    Proofs.Expect("FermentAll's 3-octet steps cut by a word's end", threeCut, 10);
    (byte[] First, byte[] Second)[] shares = Contexts.Shares(luts);
    Proofs.Expect("the pairs of octets whose shares do not lead to section 7.1's context ID", Contexts.Mismatches(luts, shares), 0);
    (string Path, string Text)[] files =
    [
        (target, Emitter.Write(dictionary, ndbits, doffset, luts, transforms)),
        (literalsTarget, Emitter.WriteLiterals(shares)),
    ];
    foreach ((string path, string text) in files)
    {
        if (!check)
        {
            File.WriteAllText(path, text);
            Console.WriteLine($"brotli: wrote {path}");
        }
        else if ((File.Exists(path) ? File.ReadAllText(path).Replace("\r\n", "\n") : "") != text)
        {
            Console.Error.WriteLine($"brotli: {path} differs from what the proofs produce: run dotnet run specs/brotli.cs");
            return 1;
        }
    }

    if (check)
    {
        Console.WriteLine("brotli: the committed tables are current and proven");
    }

    return 0;
}
catch (InvalidDataException e)
{
    Console.Error.WriteLine($"brotli: {e.Message}");
    return 1;
}

/// <summary>The dictionary's words walked as section 8's ToUpperCase walks them (FermentAll).</summary>
internal static class Ferments
{
    /// <summary>
    /// Walks every word (each length 4 to 24, each of its 2^NDBITS[length] words) one UTF-8 step
    /// at a time from its first octet - a lead under 0xC0 one octet, under 0xE0 two, else three -
    /// and counts the steps whose octets the word's end cuts: a 2-octet step at the last octet
    /// (the second is past the word: ToUpperCase changes nothing then) and a 3-octet step within
    /// the last two (its third octet past the word).
    /// </summary>
    /// <param name="dictionary">DICT.</param>
    /// <param name="ndbits">NDBITS[0..24].</param>
    /// <param name="doffset">DOFFSET[0..24].</param>
    /// <returns>(2-octet steps cut, 3-octet steps cut).</returns>
    public static (int TwoCut, int ThreeCut) CutSteps(byte[] dictionary, int[] ndbits, int[] doffset)
    {
        int twoCut = 0;
        int threeCut = 0;
        for (int length = 4; length <= 24; length++)
        {
            for (int index = 0; index < 1 << ndbits[length]; index++)
            {
                int start = doffset[length] + (index * length);
                for (int p = 0; p < length;)
                {
                    byte lead = dictionary[start + p];
                    int step = lead < 0xC0 ? 1 : lead < 0xE0 ? 2 : 3;
                    twoCut += step == 2 && p + 1 >= length ? 1 : 0;
                    threeCut += step == 3 && p + 2 >= length ? 1 : 0;
                    p += step;
                }
            }
        }

        return (twoCut, threeCut);
    }
}

/// <summary>Section 7.1's context IDs taken apart: what each of the last two octets gives to a literal's context.</summary>
internal static class Contexts
{
    /// <summary>
    /// For each context mode what an octet gives to the literal's place in a table of contexts when it is the
    /// last one before the literal, and what when it is the one before that. The place is the sum of the two,
    /// which lets a decoder keep them with each literal's table entry and add the second to an address long
    /// before the first is known. Section 7.1 or-s its shares; a sum does the same as long as they have no bit
    /// in common, which holds but in UTF8 mode after an octet from 0x80 on: those get places of their own.
    /// </summary>
    /// <param name="luts">Lut0, Lut1, Lut2.</param>
    /// <returns>LSB6, MSB6, UTF8 and Signed, in that order: 256 shares of the last octet, 256 of the one before.</returns>
    public static (byte[] First, byte[] Second)[] Shares(byte[][] luts) =>
    [
        ([.. Enumerable.Range(0, 256).Select(p1 => (byte)(p1 & 0x3F))], new byte[256]),
        ([.. Enumerable.Range(0, 256).Select(p1 => (byte)(p1 >> 2))], new byte[256]),
        ([.. luts[0].Select((v, p1) => (byte)(p1 < 0x80 ? v : 64 + (4 * v)))], luts[1]),
        ([.. luts[2].Select(v => (byte)(v << 3))], luts[2]),
    ];

    /// <summary>
    /// Counts the pairs of octets for which the place that the shares add up to does not stand for the context
    /// ID that section 7.1's own expression gives, over all four modes: 0, or the tables made from the shares
    /// would decode wrongly.
    /// </summary>
    /// <param name="luts">Lut0, Lut1, Lut2.</param>
    /// <param name="shares">What <see cref="Shares"/> made.</param>
    /// <returns>How many of the 4 x 65,536 differ, or pass 79, the last place there is.</returns>
    public static int Mismatches(byte[][] luts, (byte[] First, byte[] Second)[] shares)
    {
        int wrong = 0;
        for (int p1 = 0; p1 < 256; p1++)
        {
            for (int p2 = 0; p2 < 256; p2++)
            {
                int[] ids = [p1 & 0x3F, p1 >> 2, luts[0][p1] | luts[1][p2], (luts[2][p1] << 3) | luts[2][p2]];
                for (int mode = 0; mode < 4; mode++)
                {
                    int place = shares[mode].First[p1] + shares[mode].Second[p2];
                    int id = place < 64 ? place : ((place - 64) >> 2) | (place & 3);
                    wrong += id != ids[mode] || place > 79 ? 1 : 0;
                }
            }
        }

        return wrong;
    }
}

/// <summary>A transform of Appendix B: its prefix, its elementary transform's number, its suffix.</summary>
/// <param name="Prefix">The prefix's octets.</param>
/// <param name="Type">0 Identity, 1 FermentFirst, 2 FermentAll, 3-11 OmitFirst1-9, 12-20 OmitLast1-9.</param>
/// <param name="Suffix">The suffix's octets.</param>
internal sealed record Transform(byte[] Prefix, int Type, byte[] Suffix);

/// <summary>Readers of RFC 7932's text: the hex dictionary, comma-separated tables, the transforms.</summary>
internal static class Rfc7932
{
    /// <summary>Appendix A's DICT: the hex lines between its heading and Appendix B's, page
    /// headers and footers skipped.</summary>
    /// <param name="lines">The RFC's lines.</param>
    /// <returns>The octets.</returns>
    /// <exception cref="InvalidDataException">The appendix was not found.</exception>
    public static byte[] Dictionary(string[] lines)
    {
        int start = Array.FindIndex(lines, l => l.StartsWith("Appendix A.  Static Dictionary Data", StringComparison.Ordinal));
        int end = Array.FindIndex(lines, l => l.StartsWith("Appendix B.  List of Word Transformations", StringComparison.Ordinal));
        if (start < 0 || end < start)
        {
            throw new InvalidDataException("Appendix A was not found");
        }

        var hex = new StringBuilder();
        var pattern = new Regex("^ {6}([0-9a-f]+)$");
        for (int i = start; i < end; i++)
        {
            Match m = pattern.Match(lines[i]);
            if (m.Success)
            {
                hex.Append(m.Groups[1].Value);
            }
        }

        return Convert.FromHexString(hex.ToString());
    }

    /// <summary>A table of decimal numbers after its name ("NDBITS :=", "Lut0 :="), across lines
    /// and page breaks, as many as asked.</summary>
    /// <param name="lines">The RFC's lines.</param>
    /// <param name="name">The table's name as the RFC writes it.</param>
    /// <param name="count">Its numbers.</param>
    /// <returns>The numbers.</returns>
    /// <exception cref="InvalidDataException">The table was not found, or ended short.</exception>
    public static int[] Numbers(string[] lines, string name, int count)
    {
        int at = Array.FindIndex(lines, l => l.TrimStart().StartsWith(name, StringComparison.Ordinal));
        if (at < 0)
        {
            throw new InvalidDataException($"{name} was not found");
        }

        var numbers = new List<int>();
        string first = lines[at][(lines[at].IndexOf(name, StringComparison.Ordinal) + name.Length)..];
        foreach (string line in new[] { first }.Concat(lines.Skip(at + 1)))
        {
            if (numbers.Count == count)
            {
                break;
            }

            if (line.Contains("Alakuijala", StringComparison.Ordinal) || line.StartsWith("RFC 7932", StringComparison.Ordinal))
            {
                continue;                                       // a page's footer or header
            }

            foreach (Match m in Regex.Matches(line, @"\d+"))
            {
                numbers.Add(int.Parse(m.Value, CultureInfo.InvariantCulture));
            }
        }

        if (numbers.Count != count)
        {
            throw new InvalidDataException($"{name} holds {numbers.Count} numbers, not {count}");
        }

        return [.. numbers];
    }

    /// <summary>Appendix B's table: one row per transform (ID, "prefix", the elementary transform,
    /// "suffix"), the strings unescaped as C strings, in ID order.</summary>
    /// <param name="lines">The RFC's lines.</param>
    /// <returns>The transforms.</returns>
    /// <exception cref="InvalidDataException">A row out of order, or an unknown transform name.</exception>
    public static List<Transform> Transforms(string[] lines)
    {
        int start = Array.FindIndex(lines, l => l.StartsWith("Appendix B.  List of Word Transformations", StringComparison.Ordinal));
        int end = Array.FindIndex(lines, l => l.StartsWith("Appendix C.", StringComparison.Ordinal));
        var row = new Regex(@"^\s+(\d+)\s+(""(?:[^""\\]|\\.)*"")\s+(\w+)\s+(""(?:[^""\\]|\\.)*"")\s*$");
        var transforms = new List<Transform>();
        for (int i = start; i < end; i++)
        {
            Match m = row.Match(lines[i]);
            if (!m.Success)
            {
                continue;
            }

            if (int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture) != transforms.Count)
            {
                throw new InvalidDataException($"transform {m.Groups[1].Value} out of order");
            }

            transforms.Add(new Transform(Unescape(m.Groups[2].Value), Type(m.Groups[3].Value), Unescape(m.Groups[4].Value)));
        }

        return transforms;
    }

    /// <summary>An elementary transform's number (Appendix B's serialization).</summary>
    /// <param name="name">Its name.</param>
    /// <returns>Its number.</returns>
    /// <exception cref="InvalidDataException">An unknown name.</exception>
    private static int Type(string name) => name switch
    {
        "Identity" => 0,
        "FermentFirst" => 1,
        "FermentAll" => 2,
        _ when name.StartsWith("OmitFirst", StringComparison.Ordinal) && int.TryParse(name[9..], out int k) && k is >= 1 and <= 9 => 2 + k,
        _ when name.StartsWith("OmitLast", StringComparison.Ordinal) && int.TryParse(name[8..], out int k) && k is >= 1 and <= 9 => 11 + k,
        _ => throw new InvalidDataException($"an unknown transform {name}"),
    };

    /// <summary>A C string literal's octets: its quotes dropped, \", \\, \n, \t, \r and \xNN
    /// escapes read, every other character as its own octet (the table is ASCII).</summary>
    /// <param name="literal">The literal, quotes included.</param>
    /// <returns>The octets.</returns>
    /// <exception cref="InvalidDataException">An escape not known.</exception>
    private static byte[] Unescape(string literal)
    {
        var octets = new List<byte>();
        string s = literal[1..^1];
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] != '\\')
            {
                octets.Add(checked((byte)s[i]));
                continue;
            }

            char e = s[++i];
            switch (e)
            {
                case '"':
                case '\\':
                    octets.Add((byte)e);
                    break;
                case 'n':
                    octets.Add((byte)'\n');
                    break;
                case 't':
                    octets.Add((byte)'\t');
                    break;
                case 'r':
                    octets.Add((byte)'\r');
                    break;
                case 'x':
                    octets.Add(byte.Parse(s.AsSpan(i + 1, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                    i += 2;
                    break;
                default:
                    throw new InvalidDataException($"an unknown escape \\{e} in {literal}");
            }
        }

        return [.. octets];
    }
}

/// <summary>The check values' arithmetic.</summary>
internal static class Proofs
{
    /// <summary>Fails unless a value is the one expected.</summary>
    /// <typeparam name="T">The value's type.</typeparam>
    /// <param name="what">What it is, for the message.</param>
    /// <param name="actual">The value.</param>
    /// <param name="expected">The RFC's.</param>
    /// <exception cref="InvalidDataException">They differ.</exception>
    public static void Expect<T>(string what, T actual, T expected)
        where T : IEquatable<T>
    {
        if (!actual.Equals(expected))
        {
            throw new InvalidDataException($"{what} is {actual}, not {expected}");
        }
    }
}

/// <summary>CRC-32 as RFC 7932 Appendix C (and ISO 3309) define it.</summary>
internal static class Crc32
{
    /// <summary>The CRC-32 of octets.</summary>
    /// <param name="data">The octets.</param>
    /// <returns>The check value.</returns>
    public static uint Of(byte[] data)
    {
        uint crc = 0xFFFFFFFF;
        foreach (byte b in data)
        {
            crc ^= b;
            for (int k = 0; k < 8; k++)
            {
                crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
            }
        }

        return ~crc;
    }
}

/// <summary>The include file's text.</summary>
internal static class Emitter
{
    /// <summary>Writes every table.</summary>
    /// <param name="dictionary">DICT.</param>
    /// <param name="ndbits">NDBITS.</param>
    /// <param name="doffset">DOFFSET.</param>
    /// <param name="luts">Lut0, Lut1, Lut2.</param>
    /// <param name="transforms">The transforms.</param>
    /// <returns>The text (LF line ends).</returns>
    /// <exception cref="InvalidDataException">A transform's prefix or suffix past its slot.</exception>
    public static string Write(byte[] dictionary, int[] ndbits, int[] doffset, byte[][] luts, List<Transform> transforms)
    {
        var s = new StringBuilder();
        s.Append("; =============================================================================\n");
        s.Append("; generated/brotli_tables.inc - written by specs/brotli.cs from specs/rfc/rfc7932.txt, each table\n");
        s.Append("; proven by the RFC's own check value first (do not edit: run dotnet run specs/brotli.cs).\n");
        s.Append("; =============================================================================\n");
        s.Append($"BR_DICTIONARY_SIZE equ {dictionary.Length}\n");
        s.Append($"BR_TRANSFORMS equ {transforms.Count}\n\n");
        s.Append("; NDBITS[0..24] (RFC 7932 8)\n");
        s.Append("br_ndbits: db ").Append(string.Join(", ", ndbits)).Append('\n');
        s.Append("align 4\n; DOFFSET[0..24]: each length's first word in br_dictionary\n");
        s.Append("br_doffset: dd ").Append(string.Join(", ", doffset)).Append("\n\n");
        string[] names = ["br_lut0", "br_lut1", "br_lut2"];
        for (int t = 0; t < 3; t++)
        {
            s.Append($"; Lut{t} (RFC 7932 7.1)\n{names[t]}:\n");
            Octets(s, luts[t], 16);
        }

        s.Append("\n; the transforms (RFC 7932 Appendix B): 32 octets each - the prefix's length, the prefix (15),\n");
        s.Append("; the elementary transform, the suffix's length, the suffix (14)\n");
        s.Append("align 32\nbr_transforms:\n");
        foreach (Transform t in transforms)
        {
            if (t.Prefix.Length > 15 || t.Suffix.Length > 14)
            {
                throw new InvalidDataException("a transform's prefix or suffix is longer than its slot");
            }

            byte[] entry = [(byte)t.Prefix.Length, .. t.Prefix, .. new byte[15 - t.Prefix.Length], (byte)t.Type, (byte)t.Suffix.Length, .. t.Suffix, .. new byte[14 - t.Suffix.Length]];
            Octets(s, entry, 32);
        }

        s.Append("\n; the static dictionary (RFC 7932 Appendix A): 122,784 octets\nalign 16\nbr_dictionary:\n");
        Octets(s, dictionary, 32);
        return s.ToString();
    }

    /// <summary>Writes the literals' entries of each context mode.</summary>
    /// <param name="shares">What each octet gives to the next two literals' places in the table of contexts, by mode.</param>
    /// <returns>The text (LF line ends).</returns>
    public static string WriteLiterals((byte[] First, byte[] Second)[] shares)
    {
        var s = new StringBuilder();
        s.Append("; =============================================================================\n");
        s.Append("; generated/brotli_literals.inc - written by specs/brotli.cs from specs/rfc/rfc7932.txt, proven against\n");
        s.Append("; section 7.1's expressions (do not edit: run dotnet run specs/brotli.cs).\n");
        s.Append("; =============================================================================\n");
        s.Append("; By context mode and octet: the octet << 16, what it gives to the next literal's place in the table of\n");
        s.Append("; contexts << 24, and to that of the one after it << 8 (specs/brotli.cs says which places there are)\n");
        s.Append("align 64\nbr_literals:\n");
        string[] names = ["LSB6", "MSB6", "UTF8", "Signed"];
        for (int mode = 0; mode < 4; mode++)
        {
            s.Append($"; {names[mode]}\n");
            for (int i = 0; i < 256; i += 8)
            {
                s.Append("    dd ").Append(string.Join(",", Enumerable.Range(i, 8).Select(o => $"0x{(shares[mode].First[o] << 24) | (o << 16) | (shares[mode].Second[o] << 8):x8}"))).Append('\n');
            }
        }

        return s.ToString();
    }

    /// <summary>Octets as db lines of hex values.</summary>
    /// <param name="s">The text.</param>
    /// <param name="octets">The octets.</param>
    /// <param name="perLine">How many on each line.</param>
    private static void Octets(StringBuilder s, byte[] octets, int perLine)
    {
        for (int i = 0; i < octets.Length; i += perLine)
        {
            s.Append("    db ").Append(string.Join(",", octets.Skip(i).Take(perLine).Select(b => $"0x{b:x2}"))).Append('\n');
        }
    }
}
