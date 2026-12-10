using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_quic_varint_read/_size/_write (RFC 9000 16) and httpasm_quic_pn_length/_decode (RFC
/// 9000 17.1, A.2, A.3) through the C ABI (M4 step 2): RFC 9000 Appendix A's own examples, read
/// from the pinned XML's prose; every length's boundaries and the value past the largest; reads
/// that end at a guard page, so no octet past the input is touched; and C# models of the
/// encoding, of 17.1's "more than twice as large a range" and of A.3's decoder, on random
/// values. tests/run-linux.sh runs the suite at every CPU tier; these routines have one version.
/// </summary>
public sealed unsafe partial class QuicWireTests
{
    /// <summary>
    /// RFC 9000 A.1's examples, read from its prose ("the eight-byte sequence 0xc2197c5eff14e88c
    /// decodes to the decimal value 151,288,809,941,952,652; ..."): each sequence decodes to its
    /// value in its own length, the non-minimal 0x4025 included.
    /// </summary>
    [Fact]
    public void DecodesRfc9000sVarintExamples()
    {
        Platform.RequireLinuxX64();
        string prose = QuicVectors.Paragraph(9000, "section-a.1-3");
        MatchCollection examples = VarintExampleRegex().Matches(prose);
        Assert.Equal(4, examples.Count);
        var pairs = examples.Select(m => (Hex: m.Groups["hex"].Value, Value: ulong.Parse(m.Groups["value"].Value.Replace(",", ""), CultureInfo.InvariantCulture))).ToList();
        pairs.Add(("4025", 37));                                // "(as does the two-byte sequence 0x4025)"
        Assert.Contains("0x4025", prose);
        foreach ((string hex, ulong expected) in pairs)
        {
            byte[] octets = Convert.FromHexString(hex);
            (long taken, ulong value) = Read(octets);
            Assert.Equal(octets.Length, taken);
            Assert.Equal(expected, value);
        }
    }

    /// <summary>
    /// Each length's first and last value, and the largest: the writer takes the shortest
    /// encoding, the reader gives the value back in that many octets, and the size agrees; the
    /// value one past 2^62 - 1 has no encoding (size 0, nothing written).
    /// </summary>
    /// <param name="value">The value.</param>
    /// <param name="octets">Its shortest encoding's length.</param>
    [Theory]
    [InlineData(0UL, 1)]
    [InlineData(63UL, 1)]
    [InlineData(64UL, 2)]
    [InlineData(16383UL, 2)]
    [InlineData(16384UL, 4)]
    [InlineData(1073741823UL, 4)]
    [InlineData(1073741824UL, 8)]
    [InlineData(4611686018427387903UL, 8)]
    public void WritesTheShortestEncoding(ulong value, int octets)
    {
        Platform.RequireLinuxX64();
        Assert.Equal((nuint)octets, Native.QuicVarintSize(value));
        byte[] output = new byte[8];
        fixed (byte* o = output)
        {
            Assert.Equal((nuint)octets, Native.QuicVarintWrite(o, 8, value));
        }

        Assert.Equal(Model(value), output[..octets]);
        (long taken, ulong back) = Read(output[..octets]);
        Assert.Equal(octets, taken);
        Assert.Equal(value, back);
    }

    /// <summary>
    /// 2^62 and beyond have no encoding: size 0 and a write of nothing; and a value that does not
    /// fit the capacity writes nothing either, at each length's last capacity short of it.
    /// </summary>
    [Fact]
    public void RefusesWhatDoesNotFit()
    {
        Platform.RequireLinuxX64();
        byte[] output = Enumerable.Repeat((byte)0xAA, 8).ToArray();
        fixed (byte* o = output)
        {
            foreach (ulong tooLarge in new[] { 1UL << 62, ulong.MaxValue, (1UL << 62) + 1 })
            {
                Assert.Equal((nuint)0, Native.QuicVarintSize(tooLarge));
                Assert.Equal((nuint)0, Native.QuicVarintWrite(o, 8, tooLarge));
            }

            foreach ((ulong value, int octets) in new[] { (0UL, 1), (64UL, 2), (16384UL, 4), (1UL << 30, 8) })
            {
                Assert.Equal((nuint)0, Native.QuicVarintWrite(o, (nuint)(octets - 1), value));
            }
        }

        Assert.All(output, b => Assert.Equal(0xAA, b));
    }

    /// <summary>
    /// An encoding cut short - every prefix shorter than the length its first octet announces,
    /// placed so its last octet is a page's last and the next page is inaccessible - reads as 0
    /// with the value untouched, and touches no octet past the input (a read past would fault).
    /// </summary>
    [Fact]
    public void RefusesATruncatedEncodingWithoutReadingPastIt()
    {
        Platform.RequireLinuxX64();
        using var guarded = new GuardedBuffer();
        foreach (byte[] full in new[] { Model(64), Model(16384), Model(1UL << 40) })
        {
            for (int cut = 0; cut < full.Length; cut++)
            {
                byte* at = guarded.AtPageEnd(full.AsSpan(0, cut));
                ulong value = 0x1234;
                Assert.Equal(0, Native.QuicVarintRead(at, (nuint)cut, &value));
                Assert.Equal(0x1234UL, value);
            }

            byte* whole = guarded.AtPageEnd(full);
            ulong read = 0;
            Assert.Equal(full.Length, Native.QuicVarintRead(whole, (nuint)full.Length, &read));
        }
    }

    /// <summary>
    /// Any length may carry any value it can hold (RFC 9000 16: values "do not need to be encoded
    /// on the minimum number of bytes necessary"): random values in every longer encoding read
    /// back whole, the length taken being the encoding's.
    /// </summary>
    [Fact]
    public void ReadsLongerEncodingsThanNeeded()
    {
        Platform.RequireLinuxX64();
        var random = new Random(9000);
        for (int i = 0; i < 2000; i++)
        {
            ulong value = (ulong)random.NextInt64() >> random.Next(2, 64);
            int shortest = (int)Native.QuicVarintSize(value);
            foreach (int octets in new[] { 1, 2, 4, 8 }.Where(o => o >= shortest))
            {
                byte[] encoding = Model(value, octets);
                (long taken, ulong back) = Read(encoding);
                Assert.Equal(octets, taken);
                Assert.Equal(value, back);
            }
        }
    }

    /// <summary>
    /// The writer against the model on random values of every magnitude, the reader reading the
    /// writer's output back, and the size agreeing with both.
    /// </summary>
    [Fact]
    public void AgreesWithTheModelOnRandomValues()
    {
        Platform.RequireLinuxX64();
        var random = new Random(16);
        byte[] output = new byte[8];
        for (int i = 0; i < 20000; i++)
        {
            ulong value = (ulong)random.NextInt64() >> random.Next(2, 64);
            byte[] expected = Model(value);
            fixed (byte* o = output)
            {
                Assert.Equal((nuint)expected.Length, Native.QuicVarintWrite(o, 8, value));
            }

            Assert.Equal(expected, output[..expected.Length]);
            Assert.Equal((nuint)expected.Length, Native.QuicVarintSize(value));
        }
    }

    /// <summary>
    /// RFC 9000 A.2's examples, read from its prose: with 0xabe8b3 acknowledged, 0xac5c02 takes 16
    /// bits and 0xace8fe 24 - and "more than twice as large a range" in general
    /// (RFC9000-17.1-4#1): for differences around every power of two, the octets give a range
    /// 2^(8n) above twice the difference, and the octet fewer would not.
    /// (M4 step 12a) Large enough for a packet that arrives after later ones (RFC 9000 17.1-4#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.1-4#1")]
    [Requirement("RFC9000-17.1-4#2")]
    public void TakesMoreThanTwiceTheUnacknowledgedRange()
    {
        Platform.RequireLinuxX64();
        string five = QuicVectors.Paragraph(9000, "section-a.2-5");
        string six = QuicVectors.Paragraph(9000, "section-a.2-6");
        Assert.Contains("0xabe8b3", five);
        Assert.Contains("0xac5c02", five);
        Assert.Contains("16 bits are required", five);
        Assert.Contains("0xace8fe uses the 24-bit", six);
        Assert.Equal((nuint)2, Native.QuicPnLength(0xac5c02, 0xabe8b3));
        Assert.Equal((nuint)3, Native.QuicPnLength(0xace8fe, 0xabe8b3));

        const long largest = 1_000_000;
        for (int bit = 0; bit < 31; bit++)
        {
            foreach (long delta in new[] { (1L << bit) - 1, 1L << bit, (1L << bit) + 1 }.Where(d => d >= 1))
            {
                int octets = (int)Native.QuicPnLength((ulong)(largest + delta), largest);
                Assert.Equal(MorePnOctets(delta), octets);
            }
        }
    }

    /// <summary>
    /// Before any acknowledgment the whole number goes out, never truncated (RFC9000-17.1-3):
    /// the octets hold the full number itself for numbers up to 4 octets' reach.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.1-3")]
    public void SendsTheWholeNumberBeforeAnyAcknowledgment()
    {
        Platform.RequireLinuxX64();
        foreach (ulong full in new ulong[] { 0, 1, 127, 128, 255, 256, 65535, 65536, 0x7FFFFF, 0x800000, 0x7FFFFFFE })
        {
            int octets = (int)Native.QuicPnLength(full, -1);
            Assert.True(full < 1UL << (8 * octets), $"{full} needs more than {octets} octets");
            Assert.Equal(MorePnOctets((long)full + 1), octets);
        }
    }

    /// <summary>
    /// The two answers httpasm_quic_pn_length documents outside 17.1's rule. A number that is not
    /// past the largest acknowledged one is a caller's mistake (the transport only numbers new
    /// packets upwards), answered with 1 octet, the least harm, rather than a length computed
    /// from a negative difference. Past 4 octets' reach - more than 2^31 - 1 numbers
    /// unacknowledged, which the transport's congestion window never allows - the answer stays 4,
    /// the most a packet number has (RFC 9000 17.1), and never grows to 5 or more.
    /// </summary>
    [Fact]
    public void AnswersItsDocumentedLengthsOutsideTheRule()
    {
        Platform.RequireLinuxX64();
        // Equal, below, and the number 0 against an acknowledged 0: the signed comparison takes
        // all three, and also a full far below a largest near the top of the space.
        foreach ((ulong full, long largest) in new (ulong, long)[] { (5, 5), (3, 10), (0, 0), (1, (1L << 62) - 1) })
        {
            Assert.Equal((nuint)1, Native.QuicPnLength(full, largest));
        }

        // Differences of 2^31 and beyond would need 5 octets or more by the rule (4 octets'
        // range, 2^32, is then not more than twice the difference): capped at 4.
        foreach (long delta in new[] { 1L << 31, (1L << 31) + 1, 1L << 40, 1L << 61 })
        {
            Assert.True((Int128)1 << 32 <= (Int128)2 * delta, $"{delta} fits 4 octets by the rule");
            Assert.Equal((nuint)4, Native.QuicPnLength((ulong)(1000 + delta), 1000));
        }
    }

    /// <summary>RFC 9000 A.3's example, read from its prose: after 0xa82f30ea, a 16-bit 0x9b32 is 0xa82f9b32.</summary>
    [Fact]
    public void DecodesRfc9000sPacketNumberExample()
    {
        Platform.RequireLinuxX64();
        string prose = QuicVectors.Paragraph(9000, "section-a.3-5");
        Match m = PnExampleRegex().Match(prose);
        Assert.True(m.Success, prose);
        long largest = Convert.ToInt64(m.Groups["largest"].Value, 16);
        ulong truncated = Convert.ToUInt64(m.Groups["truncated"].Value, 16);
        int bits = int.Parse(m.Groups["bits"].Value, CultureInfo.InvariantCulture);
        ulong expected = Convert.ToUInt64(m.Groups["full"].Value, 16);
        Assert.Equal(expected, Native.QuicPnDecode(largest, truncated, (nuint)(bits / 8)));
    }

    /// <summary>
    /// The decoder against A.3's pseudocode in C# (unbounded integers: signed 128-bit math) on
    /// random largest numbers, truncated values and lengths, and at the edges: no packet yet
    /// (-1), the window's halves, and the numbers' top near 2^62 where the pseudocode refuses to
    /// step past.
    /// </summary>
    [Fact]
    public void DecodesAsRfc9000sPseudocode()
    {
        Platform.RequireLinuxX64();
        var random = new Random(62);
        var largests = new List<long> { -1, 0, 1, 127, 128, 255, 256, 32767, 32768, 65535, (1L << 62) - 1, (1L << 62) - 2, (1L << 62) - 256, (1L << 62) - 65536 };
        for (int i = 0; i < 4000; i++)
        {
            largests.Add(random.NextInt64(-1, 1L << 62));
        }

        foreach (long largest in largests)
        {
            for (int octets = 1; octets <= 4; octets++)
            {
                ulong window = 1UL << (8 * octets);
                ulong half = window / 2;
                ulong expected = (ulong)(largest + 1);
                // The window's edges exactly: a candidate equal to expected - half (the low test's
                // "<=") and to expected + half (the high test's ">"), and their neighbours.
                ulong[] edges = [.. new[] { expected - half - 1, expected - half, expected - half + 1, expected + half - 1, expected + half, expected + half + 1 }
                    .Select(e => e & (window - 1))];
                foreach (ulong truncated in new[] { 0UL, window - 1, half, half - 1, (ulong)random.NextInt64((long)window), expected & (window - 1) }.Concat(edges))
                {
                    Assert.Equal(Decode(largest, truncated, octets), Native.QuicPnDecode(largest, truncated, (nuint)octets));
                }
            }
        }

        // The top of the number space: from 2^62 - window back, where A.3 refuses to step up a
        // window (candidate < 2^62 - window) - each candidate around that bound.
        for (int octets = 1; octets <= 4; octets++)
        {
            long window = 1L << (8 * octets);
            for (long below = -3; below <= 3; below++)
            {
                long largest = (1L << 62) - window + below - 1;
                for (long t = -2; t <= 2; t++)
                {
                    ulong truncated = (ulong)(largest + 1 + t) & (ulong)(window - 1);
                    Assert.Equal(Decode(largest, truncated, octets), Native.QuicPnDecode(largest, truncated, (nuint)octets));
                    truncated = (ulong)(largest + 1 - window / 2 + t) & (ulong)(window - 1);
                    Assert.Equal(Decode(largest, truncated, octets), Native.QuicPnDecode(largest, truncated, (nuint)octets));
                }
            }
        }
    }

    /// <summary>
    /// What the encoder sends, the decoder recovers: for random numbers and acknowledgments, the
    /// low octets httpasm_quic_pn_length chose decode to the full number at any receiver whose
    /// largest lies between the acknowledged one and the number before it - the reordering 17.1
    /// provides for.
    /// </summary>
    [Fact]
    public void RecoversWhatTheEncoderSent()
    {
        Platform.RequireLinuxX64();
        var random = new Random(171);
        for (int i = 0; i < 20000; i++)
        {
            long acked = random.NextInt64(-1, 1L << 40);
            ulong full = (ulong)(acked + 1 + random.NextInt64(1L << random.Next(0, 30)));
            int octets = (int)Native.QuicPnLength(full, acked);
            ulong truncated = full & ((1UL << (8 * octets)) - 1);
            long receiver = random.NextInt64(acked, (long)full);
            Assert.Equal(full, Native.QuicPnDecode(receiver, truncated, (nuint)octets));
        }
    }

    /// <summary>One read of octets through the C ABI.</summary>
    /// <param name="octets">The encoding.</param>
    /// <returns>The octets taken and the value.</returns>
    private static (long Taken, ulong Value) Read(byte[] octets)
    {
        ulong value = 0;
        fixed (byte* p = octets)
        {
            long taken = Native.QuicVarintRead(p, (nuint)octets.Length, &value);
            return (taken, value);
        }
    }

    /// <summary>RFC 9000 16's encoding of value in exactly octets octets (the length bits, then the value big-endian).</summary>
    /// <param name="value">The value.</param>
    /// <param name="octets">1, 2, 4 or 8, enough for the value.</param>
    /// <returns>The encoding.</returns>
    private static byte[] Model(ulong value, int octets)
    {
        byte[] encoding = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(encoding, value);
        encoding = encoding[(8 - octets)..];
        encoding[0] |= (byte)(BitOperations.Log2((uint)octets) << 6);
        return encoding;
    }

    /// <summary>The shortest encoding of value.</summary>
    /// <param name="value">A value under 2^62.</param>
    /// <returns>The encoding.</returns>
    private static byte[] Model(ulong value) =>
        Model(value, value < 64 ? 1 : value < 16384 ? 2 : value < 1UL << 30 ? 4 : 8);

    /// <summary>The octets RFC 9000 17.1's MUST asks for a difference: the fewest n with 2^(8n) &gt; 2 * difference, 4 at most.</summary>
    /// <param name="difference">The unacknowledged numbers, the new one included.</param>
    /// <returns>1 to 4.</returns>
    private static int MorePnOctets(long difference)
    {
        for (int n = 1; n <= 4; n++)
        {
            if ((Int128)1 << (8 * n) > (Int128)2 * difference)
            {
                return n;
            }
        }

        return 4;
    }

    /// <summary>
    /// RFC 9000 A.3's DecodePacketNumber, in unbounded (128-bit) integers, with the one rule the
    /// library adds past the sample: an answer at or past 2^62 - which A.3 gives only when the
    /// largest is 2^62 - 1, the space's last number - steps down a window, since no packet
    /// number lies there (RFC 9000 12.3; tests/fuzz/quic_protect.c's finding of M4 step 2).
    /// </summary>
    /// <param name="largest">The largest number processed, -1 for none.</param>
    /// <param name="truncated">The received octets' value.</param>
    /// <param name="octets">How many octets carried it.</param>
    /// <returns>The full number.</returns>
    private static ulong Decode(long largest, ulong truncated, int octets)
    {
        Int128 expected = (Int128)largest + 1;
        Int128 window = (Int128)1 << (8 * octets);
        Int128 half = window / 2;
        Int128 mask = window - 1;
        Int128 candidate = (expected & ~mask) | ((Int128)truncated & mask);
        Int128 answer = candidate;
        if (candidate <= expected - half && candidate < ((Int128)1 << 62) - window)
        {
            answer = candidate + window;
        }
        else if (candidate > expected + half && candidate >= window)
        {
            answer = candidate - window;
        }

        return (ulong)(answer >= (Int128)1 << 62 ? answer - window : answer);
    }

    /// <summary>
    /// At the space's very top - the largest number processed 2^62 - 1 - every truncated value of
    /// every length decodes below 2^62 (A.3's sample alone would answer 2^62 + truncated for the
    /// half of them at or under the half window): the fuzzer's finding of M4 step 2 among them,
    /// a 2-octet 0x75d9 that came back as 2^62 + 30,169.
    /// </summary>
    [Fact]
    public void StaysInsideTheNumberSpaceAtItsTop()
    {
        Platform.RequireLinuxX64();
        const long last = (1L << 62) - 1;
        Assert.Equal((ulong)last - 65536 + 1 + 0x75d9, Native.QuicPnDecode(last, 0x75d9, 2));
        var random = new Random(123);
        for (int octets = 1; octets <= 4; octets++)
        {
            ulong window = 1UL << (8 * octets);
            foreach (ulong truncated in new[] { 0UL, 1UL, window / 2 - 1, window / 2, window / 2 + 1, window - 1, (ulong)random.NextInt64((long)window) })
            {
                ulong decoded = Native.QuicPnDecode(last, truncated, (nuint)octets);
                Assert.True(decoded < 1UL << 62, $"{octets} octets, {truncated}: {decoded}");
                Assert.Equal(truncated, decoded & (window - 1));
                Assert.Equal(Decode(last, truncated, octets), decoded);
            }
        }
    }

    /// <summary>One of A.1's "the N-byte sequence 0x... decodes to [the decimal value] V", or "the single byte 0x25 decodes to 37".</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"(?:sequence|byte)\s+0x(?<hex>[0-9a-f]+)\s+decodes\s+to\s+(?:the\s+decimal\s+value\s+)?(?<value>[0-9,]+[0-9])")]
    private static partial Regex VarintExampleRegex();

    /// <summary>A.3's example: "a packet number of 0x... ... a N-bit value of 0x... will be decoded as 0x...".</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"number\s+of\s+0x(?<largest>[0-9a-f]+).*?(?<bits>\d+)-bit\s+value\s+of\s+0x(?<truncated>[0-9a-f]+)\s+will\s+be\s+decoded\s+as\s+0x(?<full>[0-9a-f]+)", RegexOptions.Singleline)]
    private static partial Regex PnExampleRegex();
}
