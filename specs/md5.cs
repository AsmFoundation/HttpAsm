// =============================================================================
// md5.cs - MD5's 64 steps (RFC 1321) for crypto/md5.asm, made from the pinned specs/rfc/rfc1321.txt
// and proven before anything is written (M5's client, C5: HTTP Digest's oldest algorithm).
//
// Writes src/HttpAsm.Core/include/generated/md5.inc:
//   HA_MD5_STEPS step   a macro that expands `step` 64 times, once for each step of the algorithm, in
//                       order: step f, i, k, s, t
//                         f   F, G, H or I: the round's function (3.4)
//                         i   1 to 64, the step's number, as the RFC counts them
//                         k   0 to 15, the word of the block the step adds
//                         s   the bits it rotates left by
//                         t   T[i], "the integer part of 4294967296 times abs(sin(i)), where i is in
//                             radians" (3.4), as a hexadecimal number
//
// Where each comes from, and by which other route it is proven:
//   k, s   section 3.4's list ([ABCD k s i], its two verified errata, 551 and 585, being about that
//          list's legend alone): held to the calls of Appendix A.3's MD5Transform.
//   t      computed here from its definition, the sine summed as a series of integers with 256 bits
//          behind the point: held to the constants of Appendix A.3.
//   all    an MD5 run from the table alone gives the seven digests of Appendix A.5's test suite, and
//          .NET's digests of 2,000 random messages.
//
// Usage (a .NET 10 file-based app; run from the repository root):
//   dotnet run specs/md5.cs            write the file
//   dotnet run specs/md5.cs -- --check fail when the committed file differs (CI)
// Exit status: 0 success; 1 a proof or a check failed; 2 wrong usage.
// =============================================================================
using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

bool check = args.Contains("--check");
if (args.Any(a => a != "--check"))
{
    Console.Error.WriteLine("usage: dotnet run specs/md5.cs [-- --check]");
    return 2;
}

string root = Directory.GetCurrentDirectory();
string rfc = Path.Combine(root, "specs", "rfc", "rfc1321.txt");
string target = Path.Combine(root, "src", "HttpAsm.Core", "include", "generated", "md5.inc");
if (!File.Exists(rfc) || !Directory.Exists(Path.GetDirectoryName(target)))
{
    Console.Error.WriteLine("md5: run this from the repository root (specs/rfc/rfc1321.txt or the generated folder was not found)");
    return 2;
}

try
{
    string text = File.ReadAllText(rfc);
    Step[] steps = Rfc1321.Steps(text);
    Proofs.TheAppendixsTransform(steps, text);
    Proofs.TheTestSuite(steps, text);
    Proofs.DotNetsDigests(steps);
    string made = Emitter.Write(steps);
    if (check)
    {
        string committed = File.Exists(target) ? File.ReadAllText(target).Replace("\r\n", "\n") : "";
        if (committed != made)
        {
            Console.Error.WriteLine($"md5: {target} differs from what the proofs produce: run dotnet run specs/md5.cs");
            return 1;
        }

        Console.WriteLine("md5: the committed table is current and proven");
        return 0;
    }

    File.WriteAllText(target, made);
    Console.WriteLine($"md5: wrote {target}");
    return 0;
}
catch (InvalidDataException e)
{
    Console.Error.WriteLine($"md5: {e.Message}");
    return 1;
}

/// <summary>One of the algorithm's 64 steps: a = b + ((a + f(b, c, d) + X[k] + T[i]) &lt;&lt;&lt; s).</summary>
/// <param name="Function">F, G, H or I.</param>
/// <param name="Number">i, 1 to 64.</param>
/// <param name="Word">k, the block's word added, 0 to 15.</param>
/// <param name="Shift">s, the rotation.</param>
/// <param name="Constant">T[i].</param>
internal sealed record Step(char Function, int Number, int Word, int Shift, uint Constant);

/// <summary>Reads RFC 1321's text into its steps.</summary>
internal static class Rfc1321
{
    /// <summary>The bits behind the point in the sine's fixed-point sums: far more than the 32 the table keeps, for the
    /// terms of sin(64)'s series pass 2^90 before they fall.</summary>
    private const int Fraction = 256;

    /// <summary>The 64 steps: k and s from section 3.4's list, T from its definition.</summary>
    /// <param name="text">The RFC's text.</param>
    /// <returns>The steps, in order.</returns>
    /// <exception cref="InvalidDataException">The list is not 64 entries, numbered 1 to 64 in order and naming the four
    /// words in turn; or a T too near an integer to be told apart from it.</exception>
    public static Step[] Steps(string text)
    {
        MatchCollection found = Regex.Matches(text, @"\[(ABCD|DABC|CDAB|BCDA)\s+(\d+)\s+(\d+)\s+(\d+)\]", RegexOptions.CultureInvariant);
        if (found.Count != 64)
        {
            throw new InvalidDataException($"section 3.4 lists {found.Count} steps, not 64");
        }

        string[] turns = ["ABCD", "DABC", "CDAB", "BCDA"];
        var steps = new Step[64];
        for (int n = 0; n < 64; n++)
        {
            GroupCollection g = found[n].Groups;
            int number = int.Parse(g[4].Value, CultureInfo.InvariantCulture);
            // The rows are read across, as printed; each names its registers, which the assembly turns by itself: the list
            // must turn them the same way.
            if (number != n + 1 || g[1].Value != turns[n % 4])
            {
                throw new InvalidDataException($"section 3.4's entry {n + 1} is {found[n].Value}");
            }

            steps[n] = new Step("FGHI"[n / 16], number, int.Parse(g[2].Value, CultureInfo.InvariantCulture),
                int.Parse(g[3].Value, CultureInfo.InvariantCulture), Sine(number));
        }

        return steps;
    }

    /// <summary>T[i]: the integer part of 2^32 |sin(i)|, from the sine's series in integers.</summary>
    /// <param name="i">Radians, 1 to 64.</param>
    /// <returns>The constant.</returns>
    /// <exception cref="InvalidDataException">2^32 |sin(i)| lies within 2^-64 of an integer: this precision could not
    /// decide its integer part (never so for these 64).</exception>
    private static uint Sine(int i)
    {
        // sin x = x - x^3 / 3! + x^5 / 5! - ...; each term from the one before it, truncated: 200 terms' errors stay under
        // 2^8 units of 2^-256.
        BigInteger term = new BigInteger(i) << Fraction, sum = term, square = i * i;
        for (int n = 1; !term.IsZero; n++)
        {
            term = -term * square / (2 * n * ((2 * n) + 1));
            sum += term;
        }

        BigInteger scaled = BigInteger.Abs(sum) << 32, whole = scaled >> Fraction, rest = scaled - (whole << Fraction);
        BigInteger margin = BigInteger.One << (Fraction - 64);
        if (rest < margin || rest > (BigInteger.One << Fraction) - margin)
        {
            throw new InvalidDataException($"T[{i}] is too near an integer to be read");
        }

        return (uint)whole;
    }
}

/// <summary>What a table must agree with before it is written.</summary>
internal static class Proofs
{
    /// <summary>Holds the steps to Appendix A.3's MD5Transform: its 64 calls name the same function, word, rotation and
    /// constant, in the same order.</summary>
    /// <param name="steps">The steps.</param>
    /// <param name="text">The RFC's text.</param>
    /// <exception cref="InvalidDataException">A call that differs, or not 64 of them.</exception>
    public static void TheAppendixsTransform(Step[] steps, string text)
    {
        var shifts = Regex.Matches(text, @"^#define (S[1-4][1-4]) (\d+)", RegexOptions.Multiline)
            .ToDictionary(m => m.Groups[1].Value, m => int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture), StringComparer.Ordinal);
        MatchCollection calls = Regex.Matches(text, @"^\s+(FF|GG|HH|II) \(([abcd]), [abcd], [abcd], [abcd], x\[\s*(\d+)\], (S[1-4][1-4]),\s*0x\s*([0-9a-f]+)\); /\* (\d+) \*/",
            RegexOptions.Multiline);
        if (calls.Count != 64)
        {
            throw new InvalidDataException($"Appendix A.3's MD5Transform makes {calls.Count} calls, not 64");
        }

        foreach ((Step step, Match call) in steps.Zip(calls))
        {
            var said = new Step(call.Groups[1].Value[0], int.Parse(call.Groups[6].Value, CultureInfo.InvariantCulture),
                int.Parse(call.Groups[3].Value, CultureInfo.InvariantCulture), shifts[call.Groups[4].Value],
                uint.Parse(call.Groups[5].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture));
            if (said != step || call.Groups[2].Value[0] != "adcb"[(step.Number - 1) % 4])
            {
                throw new InvalidDataException($"step {step.Number} is {step}, and Appendix A.3 says {call.Value.Trim()}");
            }
        }
    }

    /// <summary>Holds an MD5 run from the steps alone to Appendix A.5's seven digests.</summary>
    /// <param name="steps">The steps.</param>
    /// <param name="text">The RFC's text.</param>
    /// <exception cref="InvalidDataException">A digest that differs, or not seven of them.</exception>
    public static void TheTestSuite(Step[] steps, string text)
    {
        // The two long lines are printed over two lines each: the breaks are the page's, not the message's.
        MatchCollection cases = Regex.Matches(text, "^MD5 \\(\"([^\"]*)\"\\) =\\s*([0-9a-f]{32})", RegexOptions.Multiline);
        if (cases.Count != 7)
        {
            throw new InvalidDataException($"Appendix A.5 lists {cases.Count} digests, not 7");
        }

        foreach (Match one in cases)
        {
            byte[] message = Encoding.ASCII.GetBytes(Regex.Replace(one.Groups[1].Value, @"\s*\n\s*", ""));
            string digest = Convert.ToHexStringLower(Digest(steps, message));
            if (digest != one.Groups[2].Value)
            {
                throw new InvalidDataException($"MD5 of \"{Encoding.ASCII.GetString(message)}\" is {digest}, and Appendix A.5 says {one.Groups[2].Value}");
            }
        }
    }

    /// <summary>Holds an MD5 run from the steps alone to .NET's own.</summary>
    /// <param name="steps">The steps.</param>
    /// <exception cref="InvalidDataException">A digest that differs.</exception>
    public static void DotNetsDigests(Step[] steps)
    {
        var random = new Random(1321);
        for (int n = 0; n < 2_000; n++)
        {
            byte[] message = new byte[n % 200];
            random.NextBytes(message);
            if (!Digest(steps, message).AsSpan().SequenceEqual(MD5.HashData(message)))
            {
                throw new InvalidDataException($"a message of {message.Length} octets has another digest than .NET's");
            }
        }
    }

    /// <summary>MD5 as sections 3.1 to 3.5 write it, step by step from the table: slow, and plain to read.</summary>
    /// <param name="steps">The steps.</param>
    /// <param name="message">The message.</param>
    /// <returns>Its digest.</returns>
    private static byte[] Digest(Step[] steps, byte[] message)
    {
        byte[] padded = new byte[(message.Length + 8) / 64 * 64 + 64];
        message.CopyTo(padded, 0);
        padded[message.Length] = 0x80;
        BinaryPrimitives.WriteUInt64LittleEndian(padded.AsSpan(padded.Length - 8), (ulong)message.Length * 8);
        uint[] state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
        for (int block = 0; block < padded.Length; block += 64)
        {
            (uint a, uint b, uint c, uint d) = (state[0], state[1], state[2], state[3]);
            foreach (Step step in steps)
            {
                uint f = step.Function switch
                {
                    'F' => (b & c) | (~b & d),
                    'G' => (b & d) | (c & ~d),
                    'H' => b ^ c ^ d,
                    _ => c ^ (b | ~d),
                };
                uint sum = a + f + BinaryPrimitives.ReadUInt32LittleEndian(padded.AsSpan(block + (4 * step.Word))) + step.Constant;
                (a, b, c, d) = (d, b + BitOperations.RotateLeft(sum, step.Shift), b, c);
            }

            state[0] += a;
            state[1] += b;
            state[2] += c;
            state[3] += d;
        }

        byte[] digest = new byte[16];
        for (int i = 0; i < 4; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(digest.AsSpan(4 * i), state[i]);
        }

        return digest;
    }
}

/// <summary>Writes the include file.</summary>
internal static class Emitter
{
    /// <summary>The file's text.</summary>
    /// <param name="steps">The proven steps.</param>
    /// <returns>NASM source, LF line ends.</returns>
    public static string Write(Step[] steps)
    {
        var text = new StringBuilder();
        text.Append("""
            ; =============================================================================
            ; md5.inc - GENERATED by specs/md5.cs (dotnet run specs/md5.cs): do not edit. MD5's 64 steps
            ; (RFC 1321 3.4) for crypto/md5.asm, each proven by the generator first (its header says how).
            ;
            ; HA_MD5_STEPS step: `step f, i, k, s, t` for each, in order: the round's function (F, G, H
            ; or I), the step's number (1 to 64), the block's word it adds (0 to 15), the bits it rotates
            ; left by, and T[i].
            ; =============================================================================
            %macro HA_MD5_STEPS 1

            """.ReplaceLineEndings("\n"));
        foreach (Step step in steps)
        {
            text.Append(CultureInfo.InvariantCulture, $"    %1 {step.Function}, {step.Number,2}, {step.Word,2}, {step.Shift,2}, 0x{step.Constant:x8}\n");
        }

        text.Append("%endmacro\n");
        return text.ToString();
    }
}
