using System.Runtime.InteropServices;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// ZLIB (RFC 1950) and DEFLATE (RFC 1951) decompression and Adler-32 (M2 step 4g:
/// compress/inflate.asm, compress/adler32.asm), against zlib itself (the system's libz.so.1,
/// zlib 1.3: what it takes, and what it writes at its levels), .NET's ZLibStream (zlib-ng: what
/// it writes) and the tests' own writer (<see cref="DeflateCraft"/>, apart from the library):
/// every stream zlib writes decompresses octet for octet; every rule
/// the decoder enforces refuses a crafted stream that breaks only it, which the reference refuses
/// too; the edges zlib takes are taken; the capacity holds (-2, nothing past it written); every
/// truncation is refused. The CPU tiers run this class each (tests/run-linux.sh: v1, v2, v3), so
/// each version of Adler-32 meets the same inputs.
/// </summary>
public sealed unsafe class ZlibTests
{
    /// <summary>Decompresses with the library.</summary>
    /// <param name="stream">The ZLIB stream.</param>
    /// <param name="capacity">The output's capacity.</param>
    /// <param name="output">The output: capacity octets (and 64 guard octets after, 0xA5, which
    /// must stay so).</param>
    /// <returns>The library's answer.</returns>
    private static long Decompress(byte[] stream, int capacity, out byte[] output)
    {
        byte[] buffer = new byte[capacity + 64];
        Array.Fill(buffer, (byte)0xA5);
        long answer;
        fixed (byte* o = buffer)
        fixed (byte* i = stream)
        {
            answer = Native.ZlibDecompress(capacity == 0 ? null : o, (nuint)capacity, stream.Length == 0 ? null : i, (nuint)stream.Length);
        }

        Assert.All(buffer[capacity..], b => Assert.Equal(0xA5, b));      // nothing past capacity
        output = buffer[..capacity];
        return answer;
    }

    /// <summary>What zlib itself (the system's libz.so.1, zlib 1.3: <see cref="SystemZlib"/>'s
    /// uncompress2) makes of a stream: its output, or null when it refuses it, or stops short of
    /// the stream's end (octets after the stream: uncompress2 takes the stream and reports the
    /// rest unread, which RFC 8879's whole message does not allow).</summary>
    /// <param name="stream">The ZLIB stream.</param>
    /// <param name="capacity">The output's room.</param>
    /// <returns>The output, or null.</returns>
    private static byte[]? Reference(byte[] stream, int capacity = 1 << 20)
    {
        byte[] output = new byte[Math.Max(capacity, 1)];
        byte[] input = stream.Length == 0 ? new byte[1] : stream;     // (a pointer to pass; 0 read)
        nuint written = (nuint)capacity;
        nuint read = (nuint)stream.Length;
        int status;
        fixed (byte* o = output)
        fixed (byte* i = input)
        {
            status = SystemZlib.Uncompress2(o, &written, i, &read);
        }

        return status == 0 && read == (nuint)stream.Length ? output[..(int)written] : null;
    }

    /// <summary>A compressor: .NET's (zlib-ng) at a level, or zlib's own (compress2) at 0 to 9.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="level">"net:" and a CompressionLevel's name, or "zlib:" and 0 to 9.</param>
    /// <returns>The ZLIB stream.</returns>
    /// <exception cref="InvalidOperationException">zlib's compress2 failed.</exception>
    internal static byte[] Compress(byte[] data, string level)
    {
        if (level.StartsWith("zlib:", StringComparison.Ordinal))
        {
            nuint bound = SystemZlib.CompressBound((nuint)data.Length);
            byte[] output = new byte[(int)bound];
            byte[] input = data.Length == 0 ? new byte[1] : data;       // (a pointer to pass; 0 read)
            nuint written = bound;
            fixed (byte* o = output)
            fixed (byte* i = input)
            {
                if (SystemZlib.Compress2(o, &written, i, (nuint)data.Length, int.Parse(level[5..], System.Globalization.CultureInfo.InvariantCulture)) != 0)
                {
                    throw new InvalidOperationException("compress2 failed");
                }
            }

            return output[..(int)written];
        }

        using var stream = new MemoryStream();
        using (var z = new ZLibStream(stream, Enum.Parse<CompressionLevel>(level[4..]), leaveOpen: true))
        {
            z.Write(data);
        }

        return stream.ToArray();
    }

    /// <summary>The inputs the round trips use, by name: empty, one octet, text, a certificate
    /// chain's DER (what RFC 8879 compresses), random octets (stored blocks), zeros (runs of
    /// distance 1), short periods (every distance under 16: the overlapping copies), a long text
    /// with far repeats, and 300 KiB mixing them (several stored blocks, a 32 KiB window
    /// full).</summary>
    /// <param name="name">The input's name.</param>
    /// <returns>Its octets.</returns>
    /// <exception cref="ArgumentException">A name not listed.</exception>
    internal static byte[] Input(string name)
    {
        var random = new Random(name.GetHashCode(StringComparison.Ordinal) & 0x7FFF);
        byte[] Bytes(int n)
        {
            byte[] b = new byte[n];
            random.NextBytes(b);
            return b;
        }

        byte[] text = Encoding.ASCII.GetBytes(string.Concat(Enumerable.Range(0, 400).Select(i => $"line {i % 37}: the quick brown fox {i * 7 % 13} jumps\n")));
        return name switch
        {
            "empty" => [],
            "one" => [0x42],
            "text" => text,
            "chain" => [.. TlsInteropTests.Make("rsa2048").Certificate, .. TlsInteropTests.Make("p256").Certificate, .. TlsInteropTests.Make("p384").Certificate],
            "random" => Bytes(70_000),
            "zeros" => new byte[100_000],
            "periods" => [.. Enumerable.Range(1, 15).SelectMany(p => Enumerable.Range(0, 4000).Select(i => (byte)(i % p * 17)))],
            "far" => [.. text, .. Bytes(20_000), .. text, .. Bytes(9_000), .. text],
            "mixed" => [.. Enumerable.Range(0, 6).SelectMany(i => (byte[])[.. Bytes(20_000), .. new byte[15_000], .. text])],
            "high" => [.. Enumerable.Range(0, 20).Select(i => (byte)(144 + (i * 37 % 112)))],
            _ => throw new ArgumentException(name, nameof(name)),
        };
    }

    /// <summary>Every input with every compressor: .NET's zlib-ng at its four levels, zlib's own
    /// at 0, 1, 6 and 9.</summary>
    /// <returns>(input, compressor).</returns>
    public static TheoryData<string, string> Streams()
    {
        var data = new TheoryData<string, string>();
        foreach (string name in new[] { "empty", "one", "high", "text", "chain", "random", "zeros", "periods", "far", "mixed" })
        {
            foreach (string level in new[] { "net:NoCompression", "net:Fastest", "net:Optimal", "net:SmallestSize", "zlib:0", "zlib:1", "zlib:6", "zlib:9" })
            {
                data.Add(name, level);
            }
        }

        return data;
    }

    /// <summary>
    /// What zlib writes, at each level, decompresses octet for octet: with the capacity exact (the
    /// length RFC 8879 announces), and with room to spare (the copies' slack); one octet short of
    /// it, -2 with nothing written past the capacity. A stream with octets after its end is
    /// refused (-1), though zlib's inflate would stop and leave them.
    /// </summary>
    /// <param name="name">The input.</param>
    /// <param name="level">The compressor.</param>
    [Theory]
    [MemberData(nameof(Streams))]
    public void DecompressesWhatZlibWrites(string name, string level)
    {
        Platform.RequireLinuxX64();
        byte[] data = Input(name);
        byte[] stream = Compress(data, level);
        if (stream.Length == 0)
        {
            // .NET on Linux writes no stream at all for no octets written: an empty input is no
            // ZLIB stream (a header and an Adler-32 at the least), refused
            Assert.Equal(-1, Decompress(stream, 0, out _));
            return;
        }

        Assert.Equal(data.Length, Decompress(stream, data.Length, out byte[] exact));
        Assert.Equal(data, exact);
        Assert.Equal(data.Length, Decompress(stream, data.Length + 1000, out byte[] roomy));
        Assert.Equal(data, roomy[..data.Length]);
        if (data.Length > 0)
        {
            Assert.Equal(-2, Decompress(stream, data.Length - 1, out _));
        }

        Assert.Equal(-1, Decompress([.. stream, 0], data.Length, out _));
    }

    /// <summary>
    /// Adler-32 against the plain sum at every length to 300 and around each version's chunk
    /// (5,536 octets: 16 and 32 a step) and step boundaries, over random octets and all 0xFF (the
    /// sums' largest), continued across any split (the answer is the running value: zlib's
    /// adler32 composition), and from a value that is not 1.
    /// </summary>
    [Fact]
    public void ChecksumsAsTheRfcSums()
    {
        Platform.RequireLinuxX64();
        int[] lengths = [.. Enumerable.Range(0, 301), 5535, 5536, 5537, 5568, 11071, 11072, 11073, 65536, 1 << 20];
        var random = new Random(8950);
        foreach (bool ones in new[] { false, true })
        {
            foreach (int n in lengths)
            {
                byte[] data = new byte[n];
                if (ones)
                {
                    Array.Fill(data, (byte)0xFF);
                }
                else
                {
                    random.NextBytes(data);
                }

                uint expected = DeflateCraft.Adler32(1, data);
                fixed (byte* p = data)
                {
                    Assert.True(expected == Native.Adler32(1, n == 0 ? null : p, (nuint)n), $"{n} octets{(ones ? " of 0xFF" : "")}");
                    int split = n / 3;
                    uint first = Native.Adler32(1, p, (nuint)split);
                    Assert.Equal(expected, Native.Adler32(first, p + split, (nuint)(n - split)));
                    Assert.Equal(DeflateCraft.Adler32(0x12345678 % 65521 | (0x0F0F << 16), data), Native.Adler32(0x12345678 % 65521 | (0x0F0F << 16), p, (nuint)n));
                }
            }
        }
    }

    /// <summary>The streams of the refusal theory, by name (each breaks one rule; the comment in
    /// <see cref="Malformed"/> names it).</summary>
    /// <returns>The names.</returns>
    public static TheoryData<string> MalformedNames() => [.. Malformed().Keys];

    /// <summary>
    /// Streams that break one rule each, crafted by <see cref="DeflateCraft"/>: the ZLIB header's
    /// (another method, a window over 32 KiB, FCHECK, FDICT), a stream under 6 octets, BTYPE 3, a
    /// stored block's NLEN not LEN's complement and its octets past the input, HLIT over 286 and
    /// HDIST over 30, an incomplete and an over-subscribed code length code, a repeat of the
    /// previous length with none before it and repeats past the lengths, no end-of-block code,
    /// an incomplete literal/length code of two codes and an over-subscribed one, an incomplete
    /// distance code of one 2-bit code, the other bit of a single 1-bit code read, literal/length
    /// 286 and 287 and distance 30 and 31 of the fixed codes, a distance past the output's start,
    /// a wrong Adler-32, and DEFLATE data that ends before its final block.
    /// </summary>
    /// <returns>Each stream, by name.</returns>
    internal static Dictionary<string, byte[]> Malformed()
    {
        (uint, int)[] fixedLit = DeflateCraft.Canonical(DeflateCraft.FixedLiterals);
        (uint, int)[] fixedDist = DeflateCraft.Canonical(DeflateCraft.FixedDistances);
        byte[] hello = "hello"u8.ToArray();
        byte[] FixedLiterals(byte[] data, Action<DeflateCraft>? after = null)
        {
            var w = new DeflateCraft().Bits(1, 1).Bits(1, 2);
            foreach (byte b in data)
            {
                w.Code(fixedLit[b]);
            }

            after?.Invoke(w);
            return w.Code(fixedLit[256]).ToArray();
        }

        int[] Literals(params int[] present) => DeflateCraft.EvenLengths(257, [.. present, 256]);
        static byte[] Flip(byte[] stream, int at)
        {
            // one bit of the octet at (from the end when negative) turned over
            int i = at < 0 ? stream.Length + at : at;
            stream[i] ^= 1;
            return stream;
        }

        var cases = new Dictionary<string, byte[]>
        {
            // the ZLIB header (RFC 1950 2.2)
            ["method 7"] = DeflateCraft.Zlib(FixedLiterals(hello), hello, cmf: 0x77),
            ["a 64 KiB window (CINFO 8)"] = DeflateCraft.Zlib(FixedLiterals(hello), hello, cmf: 0x88),
            ["FCHECK wrong"] = Flip(DeflateCraft.Zlib(FixedLiterals(hello), hello), 1),
            ["FDICT set"] = DeflateCraft.Zlib(FixedLiterals(hello), hello, flevel: 0xA0),
            ["5 octets"] = [0x78, 0x9C, 0x03, 0x00, 0x00],
            // block types and stored blocks (RFC 1951 3.2.3, 3.2.4)
            ["BTYPE 3"] = DeflateCraft.Zlib(new DeflateCraft().Bits(1, 1).Bits(3, 2).Bits(0, 13).ToArray(), []),
            ["NLEN not LEN's complement"] = DeflateCraft.Zlib(new DeflateCraft().Stored(hello, true, nlen: 0xFFFA ^ 1).ToArray(), hello),
            ["a stored block past the input"] = [.. DeflateCraft.Zlib(new DeflateCraft().Stored(hello, true).ToArray(), hello)[..^6], 0, 0, 0, 0],
            // dynamic headers (3.2.7)
            ["HLIT 287"] = DeflateCraft.Zlib(new DeflateCraft().Dynamic(true, [.. Literals('h'), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], [1]).ToArray(), []),
            ["HDIST 31"] = DeflateCraft.Zlib(new DeflateCraft().Dynamic(true, Literals('h'), [1, .. new int[30]]).ToArray(), []),
            ["an incomplete code length code"] = DeflateCraft.Zlib(new DeflateCraft().DynamicHeader(true, 257, 1, [.. Enumerable.Repeat(5, 16), 0, 0, 2], 19, []).ToArray(), []),
            ["an over-subscribed code length code"] = DeflateCraft.Zlib(new DeflateCraft().DynamicHeader(true, 257, 1, [.. Enumerable.Repeat(4, 16), 3, 3, 2], 19, []).ToArray(), []),
            ["a repeat with no length before it"] = DeflateCraft.Zlib(new DeflateCraft().DynamicHeader(true, 257, 1, DeflateCraft.PlainClen, 19, [(16, 0, 2)]).ToArray(), []),
            ["zeros past the lengths"] = DeflateCraft.Zlib(new DeflateCraft().DynamicHeader(true, 257, 1, DeflateCraft.PlainClen, 19, [(18, 127, 7), (18, 127, 7), (18, 127, 7)]).ToArray(), []),
            ["a previous length past the lengths"] = DeflateCraft.Zlib(new DeflateCraft().DynamicHeader(true, 257, 1, DeflateCraft.PlainClen, 19,
                [.. Enumerable.Repeat((8, 0u, 0), 255), (8, 0, 0), (16, 3, 2)]).ToArray(), []),
            ["no end-of-block code"] = DeflateCraft.Zlib(new DeflateCraft().Dynamic(true, [.. DeflateCraft.EvenLengths(256, ['h', 'i']), 0], [1]).ToArray(), []),
            ["an incomplete literal/length code"] = DeflateCraft.Zlib(new DeflateCraft().Dynamic(true, [.. new int[104], 2, .. new int[151], 2], [1]).ToArray(), []),
            ["an over-subscribed literal/length code"] = DeflateCraft.Zlib(new DeflateCraft().Dynamic(true, [.. new int[104], 1, 1, .. new int[150], 1], [1]).ToArray(), []),
            ["an incomplete distance code of 2 bits"] = DeflateCraft.Zlib(new DeflateCraft().Dynamic(true, Literals('h'), [2]).ToArray(), []),
            // symbols (3.2.5, 3.2.6)
            ["literal/length 286"] = DeflateCraft.Zlib(FixedLiterals(hello, w => w.Code(fixedLit[286])), hello),
            ["literal/length 287"] = DeflateCraft.Zlib(FixedLiterals(hello, w => w.Code(fixedLit[287])), hello),
            ["distance 30"] = DeflateCraft.Zlib(FixedLiterals(hello, w => w.Code(fixedLit[257]).Code(fixedDist[30])), hello),
            ["distance 31"] = DeflateCraft.Zlib(FixedLiterals(hello, w => w.Code(fixedLit[257]).Code(fixedDist[31])), hello),
            ["a distance past the output's start"] = DeflateCraft.Zlib(FixedLiterals(hello, w => w.Match(fixedLit, fixedDist, 3, 6)), hello),
            ["the other bit of a single 1-bit distance code"] = DeflateCraft.Zlib(SingleDistance(useOther: true), []),
            ["the other bit of a single 1-bit distance code, 16 octets before the end"] = DeflateCraft.Zlib(SingleDistance(useOther: true, padding: 16), []),
            // the ends (RFC 1950 2.2)
            ["a wrong Adler-32"] = Flip(DeflateCraft.Zlib(FixedLiterals(hello), hello), -1),
            ["no final block"] = DeflateCraft.Zlib(new DeflateCraft().Stored(hello, false).ToArray(), hello),
        };
        return cases;
    }

    /// <summary>A dynamic block whose distance code is one code of one bit (zlib's incomplete code
    /// that it takes): "abc", then a match of 3 at distance 3 sent with that code's bit (0), or
    /// with the other bit (1), which no code is.</summary>
    /// <param name="useOther">Whether the match's distance is sent with the bit no code has.</param>
    /// <param name="padding">Octets of zero bits after the distance, before end-of-block: with 8
    /// or more left, the decoder meets the distance in its fast path (one table load, the bits
    /// already in its buffer), whose walk for the missing code must refuse it as the careful
    /// path's does near the end.</param>
    /// <returns>The DEFLATE data.</returns>
    private static byte[] SingleDistance(bool useOther, int padding = 0)
    {
        int[] literals = DeflateCraft.EvenLengths(258, ['a', 'b', 'c', 256, 257]);
        int[] distances = [0, 0, 1];                    // distance symbol 2 (distance 3) alone
        (uint, int)[] lit = DeflateCraft.Canonical(literals);
        var w = new DeflateCraft().Dynamic(true, literals, distances);
        w.Code(lit['a']).Code(lit['b']).Code(lit['c']).Code(lit[257]);     // length 3
        w.Bits(useOther ? 1u : 0u, 1);
        for (int i = 0; i < padding; i++)
        {
            w.Bits(0, 8);
        }

        return w.Code(lit[256]).ToArray();
    }

    /// <summary>
    /// Each crafted stream that breaks one rule is refused (-1), nothing written past capacity,
    /// and zlib (libz.so.1's uncompress2) refuses it too - the rule is zlib's, not one of ours.
    /// </summary>
    /// <param name="name">The case.</param>
    [Theory]
    [MemberData(nameof(MalformedNames))]
    public void RefusesWhatZlibRefuses(string name)
    {
        Platform.RequireLinuxX64();
        byte[] stream = Malformed()[name];
        Assert.Null(Reference(stream));
        Assert.Equal(-1, Decompress(stream, 1000, out _));
    }

    /// <summary>
    /// The edges zlib takes, taken octet for octet as zlib reads them: a single 1-bit
    /// distance code (the incomplete code allowed) used; a block of literals with no distance
    /// code at all (one length of 0); an empty stored block, then fixed, dynamic and stored blocks
    /// in turn; the longest match (258, symbol 285) at the farthest distance (32,768) and runs at
    /// distance 1; a final empty fixed block after them.
    /// </summary>
    [Fact]
    public void TakesWhatZlibTakesAtTheEdges()
    {
        Platform.RequireLinuxX64();
        (uint, int)[] fixedLit = DeflateCraft.Canonical(DeflateCraft.FixedLiterals);
        (uint, int)[] fixedDist = DeflateCraft.Canonical(DeflateCraft.FixedDistances);
        var streams = new List<(string What, byte[] Deflate)>
        {
            ("a single 1-bit distance code", SingleDistance(useOther: false)),
        };

        // literals alone: HDIST 1 with a length of 0 (RFC 1951 3.2.7: no distance codes)
        int[] abc = DeflateCraft.EvenLengths(257, ['a', 'b', 'c', 256]);
        (uint, int)[] abcCodes = DeflateCraft.Canonical(abc);
        streams.Add(("no distance codes", new DeflateCraft().Dynamic(true, abc, [0]).Code(abcCodes['c']).Code(abcCodes['a']).Code(abcCodes[256]).ToArray()));

        // blocks of every type in turn
        byte[] random = RandomNumberGenerator.GetBytes(40_000);
        var w = new DeflateCraft().Stored([], false);
        w.Bits(0, 1).Bits(1, 2);
        foreach (byte b in "fixed "u8)
        {
            w.Code(fixedLit[b]);
        }

        w.Code(fixedLit[256]);
        w.Dynamic(false, abc, [0]).Code(abcCodes['a']).Code(abcCodes['b']).Code(abcCodes[256]);
        w.Stored(random, false);
        // the longest match at the farthest distance, runs at distance 1, then an empty final block
        w.Bits(0, 1).Bits(1, 2);
        for (int i = 0; i < 4; i++)
        {
            w.Match(fixedLit, fixedDist, 258, 32_768);
        }

        w.Code(fixedLit['z']).Match(fixedLit, fixedDist, 258, 1).Match(fixedLit, fixedDist, 3, 1);
        w.Code(fixedLit[256]);
        w.Bits(1, 1).Bits(1, 2).Code(fixedLit[256]);
        streams.Add(("every block type, the longest match at the farthest distance, runs", w.ToArray()));

        foreach ((string what, byte[] deflate) in streams)
        {
            // the output as .NET's zlib reads the raw data, then the ZLIB frame around it, which
            // zlib itself must take whole with the same output
            byte[] expected;
            using (var input = new MemoryStream(deflate))
            using (var d = new DeflateStream(input, CompressionMode.Decompress))
            using (var output = new MemoryStream())
            {
                d.CopyTo(output);
                expected = output.ToArray();
            }

            byte[] stream = DeflateCraft.Zlib(deflate, expected);
            Assert.True(Reference(stream)?.AsSpan().SequenceEqual(expected) == true, what);
            Assert.True(Decompress(stream, expected.Length, out byte[] got) == expected.Length, what);
            Assert.True(expected.AsSpan().SequenceEqual(got), what);
        }
    }

    /// <summary>
    /// Every strict prefix of a stream - fixed, dynamic and stored blocks - is refused (-1): the
    /// data ends inside a header, a code, extra bits, a stored block or the Adler-32.
    /// </summary>
    /// <param name="level">The compressor (stored, then dynamic codes at two levels).</param>
    [Theory]
    [InlineData("zlib:0")]
    [InlineData("zlib:1")]
    [InlineData("zlib:9")]
    public void RefusesEveryTruncation(string level)
    {
        Platform.RequireLinuxX64();
        byte[] data = Input("chain");
        byte[] stream = Compress(data, level);
        for (int n = 0; n < stream.Length; n++)
        {
            Assert.True(Decompress(stream[..n], data.Length, out _) == -1, $"{n} of {stream.Length} octets");
        }
    }

    /// <summary>
    /// The capacity bounds every write: for each capacity under the output's length, -2 and
    /// nothing written past it (Decompress's guard octets) - literals, matches near the end (no
    /// slack: octet by octet) and stored blocks alike; a capacity of 0 with a NULL output. What
    /// -2 leaves before capacity is the output so far, up to the symbol or stored block that did
    /// not fit (neither is copied in part).
    /// </summary>
    [Fact]
    public void WritesNothingPastCapacity()
    {
        Platform.RequireLinuxX64();
        byte[] data = [.. Input("text")[..2000], .. RandomNumberGenerator.GetBytes(300), .. new byte[500]];
        foreach (string level in new[] { "zlib:0", "zlib:6" })
        {
            byte[] stream = Compress(data, level);
            for (int capacity = 0; capacity < data.Length; capacity += capacity < 64 ? 1 : 37)
            {
                Assert.True(Decompress(stream, capacity, out _) == -2, $"{level}, capacity {capacity}");
            }
        }
    }

    /// <summary>
    /// A stored block both cut short and larger than the room gets the answer of the end a decoder copying octet by
    /// octet meets first, as zlib's does: -1 (cut) when the room holds every octet the input still has, -2 when the room
    /// ends inside them (CI's fuzzing on ci-m4 found the library answering -1 for both, 2026-12-06). Each cut of a
    /// 1,000-octet block behind a first stored block of 10, at capacities around the octets there are; and the fuzzer's
    /// own shape - LEN 1,863, 463 octets there, a room of 84 - is -2.
    /// </summary>
    [Fact]
    public void MeetsTheFirstEndOfACutStoredBlock()
    {
        Platform.RequireLinuxX64();
        byte[] first = RandomNumberGenerator.GetBytes(10), block = RandomNumberGenerator.GetBytes(1000);
        byte[] whole = DeflateCraft.Zlib(new DeflateCraft().Stored(first, false).Stored(block, true).ToArray(), [.. first, .. block]);
        int blockAt = whole.Length - 4 - block.Length;                  // the block's octets (the Adler-32's 4 after them)
        foreach (int kept in new[] { 0, 1, 2, 63, 500, 999 })
        {
            byte[] cut = whole[..(blockAt + kept)];
            Assert.Null(Reference(cut));                                    // zlib refuses it too
            for (int capacity = Math.Max(0, 10 + kept - 3); capacity <= 10 + kept + 3; capacity++)
            {
                // under 10 the first block does not fit (-2), as any capacity under the 10 + kept octets there are
                long want = 10 + kept <= capacity ? -1 : -2;
                Assert.True(Decompress(cut, capacity, out _) == want, $"{kept} octets kept, capacity {capacity}");
            }
        }

        byte[] text = RandomNumberGenerator.GetBytes(1863);
        byte[] finding = DeflateCraft.Zlib(new DeflateCraft().Stored(text, true).ToArray(), text)[..(2 + 5 + 463)];
        Assert.Equal(-2, Decompress(finding, 84, out _));
        Assert.Equal(-1, Decompress(finding, 463, out _));
    }

    /// <summary>Compresses with the library.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="capacity">The output's capacity (null: the stored form's bound).</param>
    /// <param name="stream">The stream written (the answer's octets; empty for -2).</param>
    /// <returns>The library's answer.</returns>
    private static long OurCompress(byte[] data, int? capacity, out byte[] stream)
    {
        int room = capacity ?? (data.Length + 11 + (5 * (data.Length / 65535 + 1)));
        byte[] buffer = new byte[room + 64];
        Array.Fill(buffer, (byte)0xA5);
        byte[] input = data.Length == 0 ? new byte[1] : data;
        long answer;
        fixed (byte* o = buffer)
        fixed (byte* i = input)
        {
            answer = Native.ZlibCompress(o, (nuint)room, data.Length == 0 ? null : i, (nuint)data.Length);
        }

        Assert.All(buffer[room..], b => Assert.Equal(0xA5, b));          // nothing past capacity
        stream = answer > 0 ? buffer[..(int)answer] : [];
        return answer;
    }

    /// <summary>The inputs of the compression round trips.</summary>
    /// <returns>Their names.</returns>
    public static TheoryData<string> Inputs() => ["empty", "one", "high", "text", "chain", "random", "zeros", "periods", "far", "mixed"];

    /// <summary>
    /// What the library writes, zlib reads back octet for octet (and so does the library): a
    /// ZLIB stream (78 9C), within the stored form's bound, smaller than the input for every
    /// input with repeats, the same stream for the same input. Its block's type is the smallest:
    /// stored for random octets, the fixed codes for one octet and for 20 octets of 9-bit codes
    /// (144-255: the codes past the fixed code's two unused 8-bit ones), coded (fixed or dynamic)
    /// for a certificate chain, dynamic codes for the rest.
    /// </summary>
    /// <param name="name">The input.</param>
    [Theory]
    [MemberData(nameof(Inputs))]
    public void CompressesWhatZlibReads(string name)
    {
        Platform.RequireLinuxX64();
        byte[] data = Input(name);
        long written = OurCompress(data, null, out byte[] stream);
        Assert.True(written > 0, $"{name}: {written}");
        Assert.Equal([0x78, 0x9C], stream[..2]);
        Assert.Equal(data, Reference(stream, data.Length));
        Assert.Equal(data.Length, Decompress(stream, data.Length, out byte[] back));
        Assert.Equal(data, back);
        OurCompress(data, null, out byte[] again);
        Assert.Equal(stream, again);
        int btype = (stream[2] >> 1) & 3;
        switch (name)
        {
            case "random":
                Assert.Equal(0, btype);
                Assert.Equal(data.Length + 6 + (5 * ((data.Length + 65534) / 65535)), stream.Length);
                break;
            case "one":
            case "empty":
            case "high":
                Assert.Equal(1, btype);
                break;
            case "chain":
                Assert.NotEqual(0, btype);
                Assert.True(stream.Length < data.Length, $"{name}: {stream.Length} of {data.Length}");
                break;
            default:
                Assert.Equal(2, btype);
                Assert.True(stream.Length < data.Length / 2, $"{name}: {stream.Length} of {data.Length}");
                break;
        }
    }

    /// <summary>
    /// The code-length limit (15 bits) holds where the counts would make deeper codes: 30 octet
    /// values counted as the Fibonacci numbers (a minimum-redundancy code 29 deep), shuffled so
    /// that few matches form, round-trip through zlib; a stream of codes past 15 bits would not
    /// read at all.
    /// </summary>
    [Fact]
    public void LimitsItsCodesTo15Bits()
    {
        Platform.RequireLinuxX64();
        var octets = new List<byte>();
        long a = 1;
        long b = 1;
        for (int symbol = 0; symbol < 30; symbol++)
        {
            octets.AddRange(Enumerable.Repeat((byte)(symbol * 7 + 3), (int)Math.Min(a, 200_000)));
            (a, b) = (b, a + b);
        }

        byte[] data = [.. octets];
        new Random(30).Shuffle(data);
        long written = OurCompress(data, null, out byte[] stream);
        Assert.True(written > 0);
        Assert.Equal(2, (stream[2] >> 1) & 3);
        Assert.Equal(data, Reference(stream, data.Length));
    }

    /// <summary>
    /// The capacity bounds the stream: for each capacity under the stream's length, -2 and nothing
    /// written past it (OurCompress's guard octets), whatever block the input makes; at the
    /// length, the same stream. Every capacity, one by one: the encoder checks the room at each
    /// symbol it puts (a literal, a match, a literal the lazy parse gave up a match for, the
    /// end-of-block code, the last octet), and only a capacity that ends there reaches that check.
    /// </summary>
    [Fact]
    public void CompressesWithinCapacity()
    {
        Platform.RequireLinuxX64();
        // (deterministic inputs only, as ZstdTests.CompressesWithinCapacity explains; "high"'s
        // first 17 octets put the fixed block's end-of-block code across a 32-bit word: 3 + 17 x 9
        // = 156 bits before it, 7 in it)
        foreach ((string name, int length) in new[] { ("one", 1), ("high", 20), ("high", 17), ("text", 1200), ("periods", 1200), ("random", 300) })
        {
            byte[] data = Input(name)[..length];
            OurCompress(data, null, out byte[] stream);
            for (int capacity = 0; capacity < stream.Length; capacity++)
            {
                Assert.True(OurCompress(data, capacity, out _) == -2, $"{name}, capacity {capacity}");
            }

            Assert.Equal(stream.Length, OurCompress(data, stream.Length, out byte[] exact));
            Assert.Equal(stream, exact);
        }
    }

    /// <summary>
    /// The encoder's chains keep a position as its low 16 bits plus 1: three octets met again
    /// exactly 65,536 octets later, with nothing between that hashes alike, find their own
    /// earlier place at a distance of 0 modulo 2^16 - read as no candidate (the chain's end), not
    /// as a match 65,536 back, which DEFLATE's 32 KiB window could not carry. "abc", 65,533
    /// zeros (matches of 258 at distance 1 that end exactly at 65,536), then "abc" again: zlib and
    /// the library read the stream back.
    /// </summary>
    [Fact]
    public void ReadsALinkOf65536BackAsTheChainsEnd()
    {
        Platform.RequireLinuxX64();
        byte[] data = [.. "abc"u8, .. new byte[65_533], .. "abcxyz"u8];
        Assert.True(OurCompress(data, null, out byte[] stream) > 0);
        Assert.Equal(data, Reference(stream, data.Length));
        Assert.Equal(data.Length, Decompress(stream, data.Length, out byte[] back));
        Assert.Equal(data, back);
    }

    /// <summary>
    /// A stream that ends inside a literal's 15-bit code is refused, every cut of it, as zlib
    /// refuses it: the decoder reads such a code past its 10-bit table bit by bit (the walk), and
    /// near the input's end it has fewer bits than the code - the walk runs out of input. The
    /// block's literal/length code is a Fibonacci-like chain of lengths (1 to 15, complete:
    /// 'a' to 'n' of 1 to 14 bits, 'o' and end-of-block of 15); its data three 'o's, then
    /// end-of-block. The whole stream decodes in zlib and the library to "ooo".
    /// </summary>
    [Fact]
    public void RefusesAStreamEndingInsideALongCode()
    {
        Platform.RequireLinuxX64();
        int[] literals = new int[257];
        for (int i = 0; i < 14; i++)
        {
            literals['a' + i] = i + 1;
        }

        literals['o'] = 15;
        literals[256] = 15;
        (uint, int)[] code = DeflateCraft.Canonical(literals);
        var w = new DeflateCraft().Dynamic(true, literals, [1]);
        w.Code(code['o']).Code(code['o']).Code(code['o']).Code(code[256]);
        byte[] stream = DeflateCraft.Zlib(w.ToArray(), "ooo"u8);
        Assert.Equal("ooo"u8.ToArray(), Reference(stream, 3));
        Assert.Equal(3, Decompress(stream, 3, out byte[] whole));
        Assert.Equal("ooo"u8.ToArray(), whole);
        for (int n = 0; n < stream.Length; n++)
        {
            Assert.Null(Reference(stream[..n], 3));
            Assert.True(Decompress(stream[..n], 3, out _) == -1, $"{n} of {stream.Length} octets");
        }
    }
}

/// <summary>
/// zlib itself, the system's libz.so.1 (zlib 1.3 on the tests' Ubuntu 24.04; zlib1g, which every
/// Ubuntu has), as the 4g tests' reference: uncompress2 (what zlib takes, and how much of the
/// input it read) and compress2 at levels 0 to 9 (what zlib writes). Separate from .NET's
/// bundled zlib-ng, so a test meets two encoders and the reference decoder.
/// </summary>
internal static unsafe partial class SystemZlib
{
    /// <summary>The library's name.</summary>
    private const string Library = "libz.so.1";

    /// <summary>int uncompress2(dest, destLen, source, sourceLen): Z_OK (0) when the stream
    /// decompressed whole into dest; *destLen the octets written, *sourceLen the octets read.</summary>
    /// <param name="dest">The output.</param>
    /// <param name="destLength">In: its room; out: the octets written.</param>
    /// <param name="source">The stream.</param>
    /// <param name="sourceLength">In: its octets; out: the octets read.</param>
    /// <returns>Z_OK, or a zlib error (Z_DATA_ERROR -3, Z_BUF_ERROR -5, Z_MEM_ERROR -4).</returns>
    [LibraryImport(Library, EntryPoint = "uncompress2")]
    internal static partial int Uncompress2(byte* dest, nuint* destLength, byte* source, nuint* sourceLength);

    /// <summary>int compress2(dest, destLen, source, sourceLen, level): a ZLIB stream of the
    /// source at the level.</summary>
    /// <param name="dest">The output (compressBound's octets suffice).</param>
    /// <param name="destLength">In: its room; out: the stream's octets.</param>
    /// <param name="source">The octets.</param>
    /// <param name="sourceLength">Their count.</param>
    /// <param name="level">0 (stored) to 9.</param>
    /// <returns>Z_OK, or a zlib error.</returns>
    [LibraryImport(Library, EntryPoint = "compress2")]
    internal static partial int Compress2(byte* dest, nuint* destLength, byte* source, nuint sourceLength, int level);

    /// <summary>uLong compressBound(sourceLen): the most compress2 writes.</summary>
    /// <param name="sourceLength">The source's octets.</param>
    /// <returns>The bound.</returns>
    [LibraryImport(Library, EntryPoint = "compressBound")]
    internal static partial nuint CompressBound(nuint sourceLength);
}
