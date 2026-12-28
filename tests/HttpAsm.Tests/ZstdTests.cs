using System.Runtime.InteropServices;
using System.Text;
using static HttpAsm.Tests.ZstdCraft;

namespace HttpAsm.Tests;

/// <summary>
/// Zstandard (RFC 8878) decompression and compression and XXH64 (M2 step 4g: TLS certificate
/// compression's "zstd", RFC 8879; compress/zstd_decode.asm, zstd_encode.asm, xxh64.asm): every
/// frame the system's zstd writes (levels, windows, checksums, content sizes, multi-block
/// frames, frames back to back) decompresses octet for octet; XXH64 equals the reference
/// algorithm written here and its published values; every rule the decoder enforces refuses a
/// frame built by hand (<see cref="ZstdCraft"/>) that breaks only it - and zstd refuses it too,
/// except where the RFC is stricter than zstd's one-shot ZSTD_decompress (named in each case);
/// the edges the format allows are taken; every truncation is refused; the capacity holds (-2,
/// nothing written past it); and the encoder's frames decompress in zstd and in the decoder, are
/// deterministic, fit their documented bound and stay within a few percent of zstd -19 on
/// certificate chains.
/// </summary>
public sealed unsafe class ZstdTests
{
    /// <summary>Decompresses with the library.</summary>
    /// <param name="frames">The frames.</param>
    /// <param name="capacity">The output's capacity.</param>
    /// <param name="output">The output: capacity octets (and 64 guard octets after, 0xA5, which
    /// must stay so).</param>
    /// <returns>The library's answer.</returns>
    private static long Decompress(byte[] frames, int capacity, out byte[] output)
    {
        byte[] buffer = new byte[capacity + 64];
        Array.Fill(buffer, (byte)0xA5);
        long answer;
        fixed (byte* o = buffer)
        fixed (byte* i = frames)
        {
            answer = Native.ZstdDecompress(capacity == 0 ? null : o, (nuint)capacity, frames.Length == 0 ? null : i, (nuint)frames.Length);
        }

        Assert.All(buffer[capacity..], b => Assert.Equal(0xA5, b));      // nothing past capacity
        output = buffer[..capacity];
        return answer;
    }

    /// <summary>Compresses with the library.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="capacity">The output's capacity (null: the documented bound,
    /// httpasm_zstd_compress_bound's 14 + length + 3 per 6,144 octets).</param>
    /// <returns>The frame.</returns>
    /// <exception cref="InvalidOperationException">The library answered -2.</exception>
    private static byte[] Compress(byte[] data, int? capacity = null)
    {
        int room = capacity ?? (int)Native.ZstdCompressBound((nuint)data.Length);
        byte[] output = new byte[room + 64];
        Array.Fill(output, (byte)0xA5);
        long n;
        fixed (byte* o = output)
        fixed (byte* i = data)
        {
            n = Native.ZstdCompress(o, (nuint)room, data.Length == 0 ? null : i, (nuint)data.Length);
        }

        Assert.All(output[room..], b => Assert.Equal(0xA5, b));
        return n < 0 ? throw new InvalidOperationException($"httpasm_zstd_compress answered {n}") : output[..(int)n];
    }

    /// <summary>The inputs the round trips use, by name: empty, one octet, text, a certificate
    /// chain's DER (what RFC 8879 compresses), random octets (raw blocks), zeros (RLE), short
    /// periods (every offset under 16: the overlapping copies), far repeats, 400 KiB mixing
    /// them, and a 4-letter alphabet (FSE-coded tables of few symbols).</summary>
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
            "mixed" => [.. Enumerable.Range(0, 6).SelectMany(i => (byte[])[.. Bytes(20_000), .. new byte[15_000], .. text, .. Bytes(30_000)])],
            "dna" => [.. Enumerable.Range(0, 30_000).Select(i => (byte)"ACGT"[(int)((uint)(i * 2654435761u) >> 30)])],
            _ => throw new ArgumentException(name, nameof(name)),
        };
    }

    /// <summary>The input names.</summary>
    /// <returns>Them.</returns>
    public static TheoryData<string> Inputs() => ["empty", "one", "text", "chain", "random", "zeros", "periods", "far", "mixed", "dna"];

    /// <summary>The zstd settings the decoder meets: levels from -5 to 22, a 1 KiB window (many
    /// blocks, tables and trees repeated, treeless literals), checksums, no content size, a long
    /// window with long-distance matching.</summary>
    /// <returns>(level, windowLog (0: the level's), checksum, content size, long-distance).</returns>
    public static TheoryData<int, int, bool, bool, bool> Settings() => new()
    {
        { -5, 0, false, true, false }, { 1, 0, false, true, false }, { 3, 0, true, true, false }, { 9, 0, false, false, false },
        { 19, 0, true, true, false }, { 22, 0, false, true, false }, { 3, 10, true, true, false }, { 19, 10, false, false, false },
        { 6, 27, false, true, true },
    };

    /// <summary>Every input with every setting decompresses to itself, at exactly its length.</summary>
    /// <param name="level">zstd's level.</param>
    /// <param name="windowLog">Its windowLog (0: the level's).</param>
    /// <param name="checksum">Its content checksum.</param>
    /// <param name="contentSize">Its content size.</param>
    /// <param name="longDistance">Long-distance matching.</param>
    [Theory]
    [MemberData(nameof(Settings))]
    public void DecompressesWhatZstdWrites(int level, int windowLog, bool checksum, bool contentSize, bool longDistance)
    {
        foreach (string name in Inputs())
        {
            byte[] data = Input(name);
            byte[] frame = SystemZstd.Compress(data, level, windowLog, checksum, contentSize, longDistance);
            Assert.Equal(data.Length, Decompress(frame, data.Length, out byte[] output));
            Assert.True(output.AsSpan().SequenceEqual(data), name);
            Assert.Equal(data.Length, Decompress(frame, data.Length + 100, out output));
            Assert.True(output.AsSpan(0, data.Length).SequenceEqual(data), name);
        }
    }

    /// <summary>Frames back to back with skippable frames between and an empty frame: one output;
    /// a skippable frame alone gives nothing; each frame's matches reach only its own output.</summary>
    [Fact]
    public void TakesFramesBackToBack()
    {
        byte[] a = Input("text"), b = Input("chain");
        byte[] skippable = [0x5A, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 9, 9, 9];
        byte[] skippableTop = [0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0];
        byte[] frames = [.. SystemZstd.Compress(a, 3, 0, true, true, false), .. skippable, .. SystemZstd.Compress([], 1, 0, false, true, false),
                         .. skippableTop, .. SystemZstd.Compress(b, 19, 0, false, false, false), .. skippable];
        byte[] expected = [.. a, .. b];
        Assert.Equal(expected.Length, Decompress(frames, expected.Length, out byte[] output));
        Assert.Equal(expected, output);
        Assert.Equal(0, Decompress(skippable, 0, out _));
        Assert.Equal(0, Decompress([.. skippable, .. skippableTop], 10, out _));

        // a second frame whose match reaches into the first one's output: refused (frames are
        // independent), as zstd refuses it
        byte[] first = [.. Header(8), .. Raw("abcdefgh"u8.ToArray())];
        byte[] second = [.. Header(4, 10), .. Compressed([.. RawLiterals("x"u8.ToArray()), .. Sequences([new Sequence(1, 3, 2 + 3)])])];
        Assert.Equal(-1, Decompress([.. first, .. second], 100, out _));
        Assert.Null(SystemZstd.Decompress([.. first, .. second]));
    }

    /// <summary>XXH64 equals the reference algorithm (written here, after Collet's
    /// specification) for every length from 0 to 300 and several larger ones, with two seeds, and
    /// the published value for the empty input (seed 0).</summary>
    [Fact]
    public void HashesAsXxh64()
    {
        Assert.Equal(0xEF46DB3751D8E999UL, Hash([], 0));
        var random = new Random(8878);
        foreach (int n in Enumerable.Range(0, 301).Concat([1000, 4095, 65536, 100_003]))
        {
            byte[] data = new byte[n];
            random.NextBytes(data);
            foreach (ulong seed in new[] { 0UL, 0x9E3779B185EBCA87UL })
            {
                Assert.Equal(Xxh64Reference(data, seed), Hash(data, seed));
            }
        }
    }

    /// <summary>The library's XXH64.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>The hash.</returns>
    private static ulong Hash(byte[] data, ulong seed)
    {
        fixed (byte* p = data)
        {
            return Native.Xxh64(data.Length == 0 ? null : p, (nuint)data.Length, seed);
        }
    }

    /// <summary>XXH64 as Collet's specification defines it (four lanes over 32-octet stripes,
    /// merged, the tail in 8-, 4- and 1-octet steps, the avalanche).</summary>
    /// <param name="data">The octets.</param>
    /// <param name="seed">The seed.</param>
    /// <param name="before">Octets that stand before those, for a content that no array holds: whole stripes, a multiple of 32.</param>
    /// <param name="times">How many times they do.</param>
    /// <returns>The hash.</returns>
    internal static ulong Xxh64Reference(ReadOnlySpan<byte> data, ulong seed, ReadOnlySpan<byte> before = default, long times = 0)
    {
        const ulong P1 = 0x9E3779B185EBCA87, P2 = 0xC2B2AE3D27D4EB4F, P3 = 0x165667B19E3779F9, P4 = 0x85EBCA77C2B2AE63, P5 = 0x27D4EB2F165667C5;
        static ulong Round(ulong acc, ulong lane) => ulong.RotateLeft(acc + lane * P2, 31) * P1;
        static ulong Merge(ulong h, ulong v) => (h ^ Round(0, v)) * P1 + P4;
        int i = 0;
        ulong h;
        if (data.Length >= 32 || times != 0)
        {
            ulong v1 = seed + P1 + P2, v2 = seed + P2, v3 = seed, v4 = seed - P1;
            for (long time = 0; time < times; time++)
            {
                for (int at = 0; at < before.Length; at += 32)
                {
                    v1 = Round(v1, BitConverter.ToUInt64(before[at..]));
                    v2 = Round(v2, BitConverter.ToUInt64(before[(at + 8)..]));
                    v3 = Round(v3, BitConverter.ToUInt64(before[(at + 16)..]));
                    v4 = Round(v4, BitConverter.ToUInt64(before[(at + 24)..]));
                }
            }

            for (; i + 32 <= data.Length; i += 32)
            {
                v1 = Round(v1, BitConverter.ToUInt64(data[i..]));
                v2 = Round(v2, BitConverter.ToUInt64(data[(i + 8)..]));
                v3 = Round(v3, BitConverter.ToUInt64(data[(i + 16)..]));
                v4 = Round(v4, BitConverter.ToUInt64(data[(i + 24)..]));
            }

            h = ulong.RotateLeft(v1, 1) + ulong.RotateLeft(v2, 7) + ulong.RotateLeft(v3, 12) + ulong.RotateLeft(v4, 18);
            h = Merge(Merge(Merge(Merge(h, v1), v2), v3), v4);
        }
        else
        {
            h = seed + P5;
        }

        h += (ulong)((before.Length * times) + data.Length);
        for (; i + 8 <= data.Length; i += 8)
        {
            h = ulong.RotateLeft(h ^ Round(0, BitConverter.ToUInt64(data[i..])), 27) * P1 + P4;
        }

        if (i + 4 <= data.Length)
        {
            h = ulong.RotateLeft(h ^ BitConverter.ToUInt32(data[i..]) * P1, 23) * P2 + P3;
            i += 4;
        }

        for (; i < data.Length; i++)
        {
            h = ulong.RotateLeft(h ^ data[i] * P5, 11) * P1;
        }

        h ^= h >> 33;
        h *= P2;
        h ^= h >> 29;
        h *= P3;
        return h ^ h >> 32;
    }

    /// <summary>Some literals the crafted frames use.</summary>
    private static readonly byte[] Literals = "the quick brown fox jumps over the lazy dog"u8.ToArray();

    /// <summary>A frame of one compressed block over its content, with its content size and a
    /// window of 1 KiB, or the content's size rounded up to a power of two (128 KiB at most): a
    /// single segment's Block_Maximum_Size would be the content, which a crafted block's
    /// descriptions often pass.</summary>
    /// <param name="content">The block's content (both sections).</param>
    /// <param name="size">The frame's content size.</param>
    /// <returns>The frame.</returns>
    private static byte[] OneBlock(byte[] content, int size) =>
        [.. Header((ulong)size, Math.Clamp(32 - System.Numerics.BitOperations.LeadingZeroCount((uint)Math.Max(size - 1, 1)), 10, 17)), .. Compressed(content)];

    /// <summary>A frame header with a window of 2^windowLog and no content size.</summary>
    /// <param name="windowLog">The window's log.</param>
    /// <returns>The header.</returns>
    private static byte[] Windowed(int windowLog) => Header(null, windowLog);

    /// <summary>A Huffman literals section of <see cref="Literals"/> with its description, then
    /// its streams cut or grown by the caller.</summary>
    /// <param name="stream">Changes the one stream (null: as written).</param>
    /// <returns>The section.</returns>
    private static byte[] HuffmanWith(Func<byte[], byte[]> stream)
    {
        HuffmanCode code = Code(Literals);
        byte[] description = DirectDescription(code);
        byte[] s = stream(HuffmanStream(code, Literals));
        return [.. HuffmanHeader(2, 0, Literals.Length, description.Length + s.Length), .. description, .. s];
    }

    /// <summary>A literals section with a direct description of these weights (the last one
    /// implied) and one stream of an octet, for the description's rules.</summary>
    /// <param name="weights">The weights given (symbols 0 up).</param>
    /// <returns>The section and a sequences section of none.</returns>
    private static byte[] Weights(params int[] weights)
    {
        var d = new List<byte> { (byte)(127 + weights.Length) };
        for (int i = 0; i < weights.Length; i += 2)
        {
            d.Add((byte)(weights[i] << 4 | (i + 1 < weights.Length ? weights[i + 1] : 0)));
        }

        return [.. HuffmanHeader(2, 0, 4, d.Count + 1), .. d, 0x01, 0];
    }

    /// <summary>The frames each rule refuses, by name: the frame, and whether the system's zstd
    /// (1.5.5) one-shot ZSTD_decompress refuses it too (false: the RFC, and zstd 1.5.7's
    /// streaming decoder which the differential fuzzer uses, are stricter there - one-shot mode
    /// leaves raw and RLE blocks unbounded; or 1.5.5 is laxer than 1.5.7, noted).</summary>
    /// <returns>The cases.</returns>
    internal static Dictionary<string, (byte[] Frame, bool ZstdRefuses)> Malformed()
    {
        byte[] five = "hello"u8.ToArray();
        byte[] valid = [.. Header(5), .. Raw(five)];
        var cases = new Dictionary<string, (byte[], bool)>
        {
            // frames
            ["no frame"] = ([], false),
            ["the magic alone"] = ([.. BitConverter.GetBytes(Magic)], true),
            ["a wrong magic"] = ([0x27, 0xB5, 0x2F, 0xFD, .. valid[4..]], true),
            ["an octet after the frame"] = ([.. valid, 0], true),
            ["three octets after the frame"] = ([.. valid, 1, 2, 3], true),
            ["four octets after the frame"] = ([.. valid, 1, 2, 3, 4], true),
            ["a skippable frame cut in its size"] = ([.. valid, 0x50, 0x2A, 0x4D, 0x18, 1, 0], true),
            ["a skippable frame cut in its content"] = ([.. valid, 0x50, 0x2A, 0x4D, 0x18, 5, 0, 0, 0, 1, 2], true),
            ["the descriptor's reserved bit"] = ([.. Header(5, reserved: true), .. Raw(five)], true),
            ["the window descriptor missing"] = (Header(null, 10)[..5], true),
            ["a windowLog of 32"] = ([.. Header(null, 32), .. Raw(five)], true),
            ["a windowLog of 41"] = ([.. Header(null, 41, mantissa: 7), .. Raw(five)], true),
            ["a dictionary id of 1 octet"] = ([.. Header(5, dictionaryBytes: 1, dictionaryId: 7), .. Raw(five)], true),
            ["a dictionary id of 2 octets"] = ([.. Header(5, dictionaryBytes: 2, dictionaryId: 0x100), .. Raw(five)], true),
            ["a dictionary id of 4 octets"] = ([.. Header(5, dictionaryBytes: 4, dictionaryId: 0x1000000), .. Raw(five)], true),
            ["a dictionary id cut"] = (Header(5, dictionaryBytes: 4)[..7], true),
            ["a content size cut"] = (Header(70000)[..7], true),
            ["a content size of 1 octet that differs"] = ([.. Header(4), .. Raw(five)], true),
            ["a content size of 2 octets that differs"] = ([.. Header(300), .. Raw(new byte[299])], true),
            ["a content size of 4 octets that differs"] = ([.. Header(5, 10, fcsBytes: 4), .. Raw(new byte[6])], true),
            ["a content size of 8 octets that differs"] = ([.. Header(5, 10, fcsBytes: 8), .. Raw(new byte[4])], true),
            ["a content size of 8 octets all ones"] = ([.. Header(ulong.MaxValue, 10, fcsBytes: 8), .. Raw(five)], false),
            ["a checksum that differs"] = ([.. Header(5, checksum: true), .. Raw(five), 1, 2, 3, 4], true),
            ["a checksum cut"] = ([.. Header(5, checksum: true), .. Raw(five), 1, 2], true),
            // blocks
            ["no block"] = (Header(5), true),
            ["a block header cut"] = ([.. Header(5), 0x29, 0x00], true),
            ["a Reserved block"] = ([.. Header(5), .. Block(3, 5, true, five)], true),
            ["a raw block past the window"] = ([.. Windowed(10), .. Raw(new byte[1025])], false),
            ["an RLE block past the window"] = ([.. Windowed(10), .. Rle(7, 1025)], false),
            ["a raw block past a single segment's content"] = ([.. Header(4), .. Raw(five)], true),
            ["a raw block cut"] = ([.. Header(10), .. Block(0, 10, true, five)], true),
            ["an RLE block's octet missing"] = ([.. Header(10), .. Block(1, 10, true, [])], true),
            ["a block after the last"] = ([.. Header(5), .. Raw(five), .. Raw([])], true),
            ["a frame that never ends its blocks"] = ([.. Header(5), .. Raw(five, last: false)], true),
            ["a compressed block of 0 octets"] = ([.. Header(0, 10), .. Compressed([])], true),
            ["a compressed block of 1 octet"] = ([.. Header(0, 10), .. Compressed([0])], true),
            ["a compressed block past the window"] = ([.. Windowed(10), .. Compressed([.. RawLiterals(new byte[1100]), 0])], false),   // (zstd 1.5.5 measures a block against 128 KiB; 1.5.7 refuses it)
            ["a compressed block's output past the window"] =
                ([.. Windowed(10), .. Compressed([.. RawLiterals("ab"u8.ToArray()), .. Sequences([new Sequence(2, 1500, 1 + 3)])])], false),
            // literals
            ["raw literals' 3-octet header cut"] = ([.. Header(0, 10), .. Compressed([0x0C, 0])], true),
            ["raw literals past the block"] = ([.. Header(10, 10), .. Compressed([.. RawLiterals(new byte[10])[..6], 0])], true),
            ["raw literals past the window"] = ([.. Windowed(10), .. Compressed([.. RawLiterals(new byte[1100], 3)[..3], 0])], true),
            ["RLE literals' octet missing"] = ([.. Header(10, 10), .. Compressed([.. RleLiterals(7, 10, 1)[..2]])], true),
            ["RLE literals' 3-octet header cut"] = ([.. Header(10, 10), .. Compressed([0x0D, 0x00])], true),
            ["RLE literals past the window"] = ([.. Windowed(10), .. Compressed([.. RleLiterals(7, 1100), 0])], false),   // (zstd 1.5.5 measures literals against 128 KiB; 1.5.7 refuses it)
            ["Huffman literals in a block under 5 octets"] = ([.. Header(5, 10), .. Compressed([0x02, 0x01, 0x00, 0x00])], true),
            ["treeless literals with no tree before"] = ([.. Header((ulong)Literals.Length, 10), .. Compressed([.. HuffmanLiterals(Literals, treeless: true), 0])], true),
            ["four streams of 5 literals"] = ([.. Header(5, 10), .. Compressed([.. HuffmanHeader(2, 1, 5, 12), .. new byte[12], 0])], true),
            ["Huffman literals past the block"] = ([.. Header(43, 10), .. Compressed([.. HuffmanHeader(2, 0, 43, 900), .. new byte[20]])], true),
            ["Huffman literals past the window"] = ([.. Windowed(10), .. Compressed([.. HuffmanHeader(2, 3, 2000, 20), .. new byte[20], 0])], true),
            ["a Huffman description that leaves no stream"] =
                ([.. Header(4, 10), .. Compressed([.. HuffmanHeader(2, 0, 4, 2), 0x81, 0x10, 0])], true),
            ["four streams under 10 octets"] = ([.. Header(43, 10), .. Compressed([.. HuffmanFour(s => s[..9]), 0])], true),
            ["four streams' sizes past them"] = ([.. Header(43, 10), .. Compressed([.. HuffmanFour(s => [0xFF, 0x00, .. s[2..]]), 0])], true),
            ["a Huffman stream of no octets"] = ([.. Header(43, 10), .. Compressed([.. HuffmanFour(s => [0, 0, .. s[2..]]), 0])], true),
            ["a Huffman stream ending in zero"] = ([.. Header(43, 10), .. Compressed([.. HuffmanWith(s => [.. s, 0]), 0])], true),
            ["a Huffman stream with an octet left"] = ([.. Header(43, 10), .. Compressed([.. HuffmanWith(s => [0x55, .. s]), 0])], true),
            ["a Huffman stream with bits left"] = ([.. Header(43, 10), .. Compressed([.. HuffmanExtraBit(), 0])], true),
            ["a Huffman stream read past its start"] = ([.. Header(43, 10), .. Compressed([.. HuffmanWith(s => s[1..]), 0])], true),
            ["direct weights cut"] = ([.. Header(4, 10), .. Compressed([.. HuffmanHeader(2, 0, 4, 3), 0x85, 0x11, 0x01, 0])], true),
            ["FSE weights of no octets"] = ([.. Header(4, 10), .. Compressed([.. HuffmanHeader(2, 0, 4, 2), 0x00, 0x01, 0])], true),
            ["FSE weights past the literals"] = ([.. Header(4, 10), .. Compressed([.. HuffmanHeader(2, 0, 4, 3), 0x10, 0x01, 0x01, 0])], true),
            ["FSE weights' accuracy 7"] = ([.. Header(4, 10), .. Compressed([.. HuffmanHeader(2, 0, 4, 4), 0x02, 0x02, 0x00, 0x01, 0])], true),
            ["FSE weights whose two states overrun their stream"] = ([.. Header(4, 10), .. Compressed([.. HuffmanHeader(2, 0, 4, 3 + Description([16, 16], 5).Length),
                (byte)(Description([16, 16], 5).Length + 1), .. Description([16, 16], 5), 0x01, 0x80, 0])], true),     // (the stream: its end mark alone, 2 x 5 bits wanted)
            ["a weight of 13"] = ([.. Header(4, 10), .. Compressed(Weights(13, 1))], true),
            ["weights all 0"] = ([.. Header(4, 10), .. Compressed(Weights(0, 0))], true),
            ["weights whose rest is not a power of two"] = ([.. Header(4, 10), .. Compressed(Weights(3, 1))], true),
            ["weights with no rank 1"] = ([.. Header(4, 10), .. Compressed(Weights(2))], true),
            ["weights past a 12-bit table"] = ([.. Header(4, 10), .. Compressed(Weights(12, 12))], true),
            // sequences
            ["no sequences count"] = ([.. Header(5, 10), .. Compressed(RawLiterals(five))], true),
            ["a 2-octet sequences count cut"] = ([.. Header(5, 10), .. Compressed([.. RawLiterals(five), 0x80])], true),
            ["a 3-octet sequences count cut"] = ([.. Header(5, 10), .. Compressed([.. RawLiterals(five), 0xFF, 0x00])], true),
            ["octets after a count of 0"] = ([.. Header(5, 10), .. Compressed([.. RawLiterals(five), 0, 0])], true),
            ["the modes missing"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1])], true),
            ["the modes' reserved bits"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), .. Mutate(Sequences([new Sequence(5, 3, 1)]), 1, 0x01)])], false),   // (zstd 1.5.5 does not check them; 1.5.7 refuses it)
            ["an RLE literal length code of 36"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x40, 36, 0x01])], true),
            ["an RLE offset code of 32"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x10, 32, 0x01])], true),
            ["an RLE match length code of 53"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x04, 53, 0x01])], true),
            ["an RLE code missing"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x40])], true),
            ["literal lengths' accuracy 10"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x80, 0x05, 0, 0, 0])], true),
            ["offsets' accuracy 9"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x20, 0x04, 0, 0, 0])], true),
            ["match lengths' accuracy 10"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x08, 0x05, 0, 0, 0])], true),
            ["an FSE description past the block"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x80, 0x00])], true),
            ["an FSE description that does not sum"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x80, .. NotSumming()])], true),
            ["an FSE description past symbol 35"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x80, .. PastSymbol(36), 0x01])], true),
            ["Repeat with no table before"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), .. Mutate(Sequences([new Sequence(5, 3, 1)]), 1, 0xFC)])], true),
            ["a bitstream of no octets"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), 1, 0x00])], true),
            ["a bitstream ending in zero"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), .. Sequences([new Sequence(5, 3, 1)]), 0])], true),
            ["a bitstream read past its start"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), .. Sequences([new Sequence(5, 3, 1)])[..^1], 0x01])], true),
            ["a bitstream with an octet left"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), .. Grow(Sequences([new Sequence(5, 3, 1)]))])], false),   // (zstd 1.5.5 reads the last state update into it; 1.5.7 refuses it)
            ["literals past those decoded"] = ([.. Header(9, 10), .. Compressed([.. RawLiterals(five), .. Sequences([new Sequence(6, 3, 1)])])], true),
            ["an offset before the frame"] = ([.. Header(8, 10), .. Compressed([.. RawLiterals(five), .. Sequences([new Sequence(5, 3, 6 + 3)])])], true),
            ["a repeat offset resolving to 0"] =             // (zstd 1.5.5 makes it 1; 1.5.7 refuses it)
                ([.. Header(9, 10), .. Compressed([.. RawLiterals("a"u8.ToArray()), .. Sequences([new Sequence(1, 4, 1 + 3), new Sequence(0, 4, 3)])])], false),
        };
        return cases;

        // a sequences section with one octet changed (the modes at index 1 of a 1-octet count)
        static byte[] Mutate(byte[] section, int at, byte value)
        {
            byte[] o = (byte[])section.Clone();
            o[at] = value;
            return o;
        }

        // the bitstream grown by an octet below its start (left unread)
        static byte[] Grow(byte[] section) => [.. section[..2], 0x55, .. section[2..]];
    }

    /// <summary>Four streams of <see cref="Literals"/> with their jump table and streams changed.</summary>
    /// <param name="change">Changes the jump table and streams (the description stays).</param>
    /// <returns>The section.</returns>
    private static byte[] HuffmanFour(Func<byte[], byte[]> change)
    {
        HuffmanCode code = Code(Literals);
        byte[] section = HuffmanLiterals(Literals, code, fourStreams: true);
        byte[] description = DirectDescription(code);
        byte[] streams = change(section[(3 + description.Length)..]);
        return [.. HuffmanHeader(2, 1, Literals.Length, description.Length + streams.Length), .. description, .. streams];
    }

    /// <summary>An FSE description (accuracy 5) whose counts run past the literal lengths' last
    /// symbol (35) with 32 of its 32 states unspent: symbol 0 a count of 0, 34 more zeros (eleven
    /// repeat flags of 3, then 1), symbol 35 a count of 1.</summary>
    /// <returns>Its octets, then a bitstream octet.</returns>
    private static byte[] NotSumming()
    {
        var w = new BitWriter();
        w.Add(0, 4);                        // accuracy 5: threshold 32, remaining 33, max 30
        w.Add(1, 5);                        // symbol 0: count 0 (1 - 1), below max: 5 bits
        for (int i = 0; i < 11; i++)
        {
            w.Add(3, 2);                    // three more zeros, and another flag
        }

        w.Add(1, 2);                        // one more: symbol 35 next
        w.Add(2, 5);                        // symbol 35: count 1; 32 states left, no symbol left
        return [.. w.Finish(), 0x01];
    }

    /// <summary>A literals section of <see cref="Literals"/> whose one stream holds a bit after its
    /// literals' codes (below the end mark), which no literal reads.</summary>
    /// <returns>The section.</returns>
    private static byte[] HuffmanExtraBit()
    {
        HuffmanCode code = Code(Literals);
        byte[] description = DirectDescription(code);
        var w = new BitWriter();
        w.Add(0, 1);                        // (written first: read last, after every literal)
        for (int i = Literals.Length - 1; i >= 0; i--)
        {
            w.Add((ulong)code.Codes[Literals[i]], code.Log + 1 - code.Weights[Literals[i]]);
        }

        byte[] stream = w.Close();
        return [.. HuffmanHeader(2, 0, Literals.Length, description.Length + stream.Length), .. description, .. stream];
    }

    /// <summary>An FSE description (accuracy 5) counting a symbol past the last one allowed: zero
    /// counts up to it (repeat flags), then the whole 32 on it.</summary>
    /// <param name="symbol">The symbol given the count.</param>
    /// <returns>Its octets.</returns>
    private static byte[] PastSymbol(int symbol)
    {
        short[] counts = new short[symbol + 1];
        counts[0] = 1;
        counts[symbol] = 31;
        return Description(counts, 5);
    }

    /// <summary>The malformed cases' names.</summary>
    /// <returns>Them.</returns>
    public static TheoryData<string> MalformedNames() => [.. Malformed().Keys];

    /// <summary>Each frame that breaks one rule is refused (-1), with every capacity; zstd refuses
    /// it too unless the case says the RFC is stricter there.</summary>
    /// <param name="name">The case.</param>
    [Theory]
    [MemberData(nameof(MalformedNames))]
    public void RefusesWhatTheRulesRefuse(string name)
    {
        (byte[] frame, bool zstdRefuses) = Malformed()[name];
        Assert.Equal(-1, Decompress(frame, 4096, out _));
        if (zstdRefuses)
        {
            Assert.Null(SystemZstd.Decompress(frame));
        }
    }

    /// <summary>RFC 8878 3.1.1.5's execution of sequences, written here apart from the library:
    /// each sequence's literals, then its match (Offset_Value above 3: the offset + 3, pushed
    /// onto the repeat offsets; 1 to 3: a repeat offset, shifted by one with no literals, the
    /// fourth the first less 1; the used one moves to the front), then the literals left.</summary>
    /// <param name="literals">The block's literals.</param>
    /// <param name="sequences">Its sequences.</param>
    /// <param name="before">The frame's output before the block (matches may reach into it).</param>
    /// <param name="repeat">The repeat offsets (1, 4, 8 at a frame's start), updated.</param>
    /// <returns>The frame's output after the block.</returns>
    internal static byte[] Execute(byte[] literals, IReadOnlyList<Sequence> sequences, byte[]? before = null, long[]? repeat = null)
    {
        var o = new List<byte>(before ?? []);
        long[] rep = repeat ?? [1, 4, 8];
        int at = 0;
        foreach (Sequence s in sequences)
        {
            o.AddRange(literals.AsSpan(at, s.LiteralLength).ToArray());
            at += s.LiteralLength;
            long offset;
            if (s.OffsetValue > 3)
            {
                offset = s.OffsetValue - 3;
                (rep[0], rep[1], rep[2]) = (offset, rep[0], rep[1]);
            }
            else
            {
                int index = s.OffsetValue - 1 + (s.LiteralLength == 0 ? 1 : 0);
                offset = index == 0 ? rep[0] : index == 3 ? rep[0] - 1 : rep[index];
                if (index == 1)
                {
                    (rep[0], rep[1]) = (offset, rep[0]);
                }
                else if (index > 1)
                {
                    (rep[0], rep[1], rep[2]) = (offset, rep[0], rep[1]);
                }
            }

            for (int i = 0; i < s.MatchLength; i++)
            {
                o.Add(o[o.Count - (int)offset]);
            }
        }

        o.AddRange(literals[at..]);
        return [.. o];
    }

    /// <summary>A valid frame and what it decompresses to (computed apart from the library).</summary>
    /// <param name="Frame">The frame (or frames).</param>
    /// <param name="Output">Its content.</param>
    internal sealed record Edge(byte[] Frame, byte[] Output);

    /// <summary>The edges the format allows, by name: every header field's forms, every block,
    /// literals and table mode, every repeat offset, the copy paths and the counts' encodings.</summary>
    /// <returns>The cases.</returns>
    internal static Dictionary<string, Edge> Edges()
    {
        byte[] five = "hello"u8.ToArray();
        byte[] ab = "ababab"u8.ToArray();
        Sequence[] twice = [new Sequence(5, 5, 5 + 3)];
        byte[] repeated = Execute(five, twice);
        var cases = new Dictionary<string, Edge>
        {
            ["an empty frame"] = new([.. Header(0), .. Raw([])], []),
            ["a windowLog of 31"] = new([.. Header(null, 31), .. Raw(five)], five),
            ["a window with a mantissa"] = new([.. Header(null, 10, mantissa: 7), .. Raw(new byte[1152])], new byte[1152]),
            ["a dictionary id of 0 in 1 octet"] = new([.. Header(5, dictionaryBytes: 1), .. Raw(five)], five),
            ["a dictionary id of 0 in 2 octets"] = new([.. Header(5, dictionaryBytes: 2), .. Raw(five)], five),
            ["a dictionary id of 0 in 4 octets"] = new([.. Header(5, dictionaryBytes: 4), .. Raw(five)], five),
            ["a content size in 2 octets"] = new([.. Header(300), .. Raw(new byte[300])], new byte[300]),
            ["a content size in 4 octets"] = new([.. Header(5, 10, fcsBytes: 4), .. Raw(five)], five),
            ["a content size in 8 octets"] = new([.. Header(5, 10, fcsBytes: 8), .. Raw(five)], five),
            ["no content size"] = new([.. Windowed(10), .. Raw(five)], five),
            ["a checksum"] = new([.. Header(5, checksum: true), .. Raw(five), .. BitConverter.GetBytes((uint)Xxh64Reference(five, 0))], five),
            ["an RLE block"] = new([.. Header(1000), .. Rle(7, 1000)], [.. Enumerable.Repeat((byte)7, 1000)]),
            ["an RLE block of nothing"] = new([.. Header(5), .. Rle(7, 0, last: false), .. Raw(five)], five),
            ["blocks: raw, RLE, compressed"] = new([.. Header(17), .. Raw(five, last: false), .. Rle(9, 2, last: false),
                .. Compressed([.. RawLiterals(five), .. Sequences(twice)])], [.. five, 9, 9, .. repeated]),
            ["raw literals, 1-octet header"] = new(OneBlock([.. RawLiterals(five, 0), 0], 5), five),
            ["raw literals, 1-octet header (Size_Format 2)"] = new(OneBlock([.. RawLiterals(five, 2), 0], 5), five),
            ["raw literals, 2-octet header"] = new(OneBlock([.. RawLiterals(five, 1), 0], 5), five),
            ["raw literals, 3-octet header"] = new(OneBlock([.. RawLiterals(five, 3), 0], 5), five),
            ["RLE literals, 1-octet header"] = new(OneBlock([.. RleLiterals(4, 20, 0), 0], 20), new byte[20].Select(_ => (byte)4).ToArray()),
            ["RLE literals, 2-octet header"] = new(OneBlock([.. RleLiterals(4, 300, 1), 0], 300), new byte[300].Select(_ => (byte)4).ToArray()),
            ["RLE literals, 3-octet header"] = new(OneBlock([.. RleLiterals(4, 5000, 3), 0], 5000), new byte[5000].Select(_ => (byte)4).ToArray()),
            ["Huffman literals, one stream"] = new(OneBlock([.. HuffmanLiterals(Literals), 0], Literals.Length), Literals),
            ["Huffman literals, four streams (Size_Format 1)"] = new(OneBlock([.. HuffmanLiterals(Literals, fourStreams: true, sizeFormat: 1), 0], Literals.Length), Literals),
            ["Huffman literals, four streams (Size_Format 2)"] = new(OneBlock([.. HuffmanLiterals(Literals, fourStreams: true, sizeFormat: 2), 0], Literals.Length), Literals),
            ["Huffman literals, four streams (Size_Format 3)"] = new(OneBlock([.. HuffmanLiterals(Literals, fourStreams: true, sizeFormat: 3), 0], Literals.Length), Literals),
            ["Huffman literals, four streams, the last empty"] = new(OneBlock([.. HuffmanLiterals("abcabc"u8.ToArray(), fourStreams: true), 0], 6), "abcabc"u8.ToArray()),
            ["treeless literals after a tree"] = new([.. Header((ulong)(2 * Literals.Length), 10), .. Compressed([.. HuffmanLiterals(Literals), 0], last: false),
                .. Compressed([.. HuffmanLiterals(Literals, Code(Literals), treeless: true), 0])], [.. Literals, .. Literals]),
            ["sequences: all predefined"] = new(OneBlock([.. RawLiterals(five), .. Sequences(twice)], 10), repeated),
            ["sequences: all RLE"] = new(OneBlock([.. RawLiterals(five), .. Sequences(twice, TableMode.Rle, TableMode.Rle, TableMode.Rle)], 10), repeated),
            ["sequences: FSE-described"] = new(OneBlock([.. RawLiterals(ab), .. Sequences([new Sequence(2, 4, 2 + 3), new Sequence(2, 3, 1)],
                new TableMode(2, Spread(LiteralLengthCode(2)), 6), new TableMode(2, Spread(0, OffsetCode(5)), 6), new TableMode(2, Spread(1, 0), 6))], 13),
                Execute(ab, [new Sequence(2, 4, 2 + 3), new Sequence(2, 3, 1)])),
            ["sequences: repeated tables"] = new([.. Header(20, 10), .. Compressed([.. RawLiterals(five), .. Sequences(twice)], last: false),
                .. Compressed([.. RawLiterals([]), .. Sequences([new Sequence(0, 10, 5 + 3)], TableMode.Repeat(LiteralLengthDefault, 6),
                    TableMode.Repeat(OffsetDefault, 5), TableMode.Repeat(MatchLengthDefault, 6))])],
                [.. repeated, .. repeated]),
            ["a count in 2 octets"] = new(OneBlock([.. RawLiterals("x"u8.ToArray()),
                .. Sequences([new Sequence(1, 3, 1 + 3), .. Enumerable.Repeat(new Sequence(0, 3, 1 + 3), 199)])], 601),
                [.. Enumerable.Repeat((byte)'x', 601)]),
            ["a count in 3 octets"] = new(OneBlock([.. RawLiterals("y"u8.ToArray()),
                .. Sequences([new Sequence(1, 3, 1 + 3), .. Enumerable.Repeat(new Sequence(0, 3, 1 + 3), 0x7F00)])], 1 + 3 * 0x7F01),
                [.. Enumerable.Repeat((byte)'y', 1 + 3 * 0x7F01)]),
        };

        // every repeat offset, with and without literals before it
        byte[] letters = "abcdefghijklmnop"u8.ToArray();
        foreach ((string name, Sequence[] sequences) in new (string, Sequence[])[]
        {
            ("Repeated_Offset1", [new Sequence(9, 4, 1)]),
            ("Repeated_Offset2", [new Sequence(9, 4, 2)]),
            ("Repeated_Offset3", [new Sequence(9, 4, 3)]),
            ("no literals: Repeated_Offset2", [new Sequence(9, 4, 6 + 3), new Sequence(0, 4, 1)]),
            ("no literals: Repeated_Offset3", [new Sequence(9, 4, 6 + 3), new Sequence(0, 4, 2)]),
            ("no literals: Repeated_Offset1 - 1", [new Sequence(9, 4, 6 + 3), new Sequence(0, 4, 3)]),
            ("a repeat after a repeat", [new Sequence(9, 4, 2), new Sequence(1, 4, 3), new Sequence(1, 4, 2), new Sequence(1, 4, 1)]),
        })
        {
            cases["the repeat offsets: " + name] = new(OneBlock([.. RawLiterals(letters), .. Sequences(sequences)], Execute(letters, sequences).Length),
                Execute(letters, sequences));
        }

        // the copy paths: a run of one octet, offsets of 16 and more, overlapping ones, and a
        // match ending right at the literals not yet read (no slack: the exact copy)
        foreach ((string name, byte[] lits, Sequence[] sequences) in new (string, byte[], Sequence[])[]
        {
            ("a run of one octet", "z"u8.ToArray(), [new Sequence(1, 300, 1 + 3)]),
            ("an offset of 16", letters, [new Sequence(16, 100, 16 + 3)]),
            ("an offset of 7", letters, [new Sequence(16, 100, 7 + 3)]),
            ("a short far copy", letters, [new Sequence(16, 3, 16 + 3), new Sequence(0, 3, 16 + 3)]),
            ("matches up to the literals", "abc"u8.ToArray(), [new Sequence(1, 5, 1 + 3), new Sequence(1, 20, 2 + 3), new Sequence(1, 3, 1 + 3)]),
        })
        {
            byte[] output = Execute(lits, sequences);
            cases["the copies: " + name] = new(OneBlock([.. RawLiterals(lits), .. Sequences(sequences)], output.Length), output);
        }

        return cases;
    }

    /// <summary>A distribution of accuracy 6 that gives these codes the shares: the first all of
    /// 64 but 1 for each of the others; codes not listed get 0.</summary>
    /// <param name="codes">The codes (the first the most likely).</param>
    /// <returns>The normalized counts up to the highest code.</returns>
    private static short[] Spread(params int[] codes)
    {
        short[] counts = new short[codes.Max() + 1];
        counts[codes[0]] = (short)(64 - (codes.Length - 1));
        foreach (int c in codes.Skip(1))
        {
            counts[c] = 1;
        }

        return counts;
    }

    /// <summary>The edges' names.</summary>
    /// <returns>Them.</returns>
    public static TheoryData<string> EdgeNames() => [.. Edges().Keys];

    /// <summary>Each frame the format allows decompresses to what RFC 8878's execution gives,
    /// at exactly its length and with room to spare; zstd agrees; one octet less of room is
    /// -2.</summary>
    /// <param name="name">The case.</param>
    [Theory]
    [MemberData(nameof(EdgeNames))]
    public void TakesWhatTheFormatAllows(string name)
    {
        Edge edge = Edges()[name];
        Assert.Equal(edge.Output.Length, Decompress(edge.Frame, edge.Output.Length, out byte[] output));
        Assert.Equal(edge.Output, output);
        Assert.Equal(edge.Output.Length, Decompress(edge.Frame, edge.Output.Length + 4096, out output));
        Assert.True(output.AsSpan(0, edge.Output.Length).SequenceEqual(edge.Output));
        Assert.Equal(edge.Output, SystemZstd.Decompress(edge.Frame));
        if (edge.Output.Length > 0)
        {
            Assert.Equal(-2, Decompress(edge.Frame, edge.Output.Length - 1, out _));
        }
    }

    /// <summary>Every proper prefix of a frame is refused (-1): no frame ends early, and a cut
    /// never reads as a shorter content.</summary>
    /// <param name="name">The input zstd compresses.</param>
    /// <param name="level">zstd's level.</param>
    [Theory]
    [InlineData("chain", 19)]
    [InlineData("text", 1)]
    [InlineData("dna", 3)]
    public void RefusesEveryTruncation(string name, int level)
    {
        byte[] data = Input(name);
        byte[] frame = SystemZstd.Compress(data, level, 0, true, true, false);
        for (int cut = 0; cut < frame.Length; cut++)
        {
            Assert.Equal(-1, Decompress(frame[..cut], data.Length, out _));
        }
    }

    /// <summary>Every capacity below a frame's content answers -2 and writes nothing past it; the
    /// content's own length and more answer the content.</summary>
    [Fact]
    public void WritesNothingPastCapacity()
    {
        foreach ((byte[] data, byte[] frame) in new[] { Input("chain"), Input("text")[..3000] }
                     .Select(d => (d, SystemZstd.Compress(d, 19, 0, false, true, false))))
        {
            for (int capacity = 0; capacity < data.Length; capacity += capacity < 64 ? 1 : 97)
            {
                Assert.Equal(-2, Decompress(frame, capacity, out _));
            }

            Assert.Equal(data.Length, Decompress(frame, data.Length, out byte[] output));
            Assert.Equal(data, output);
        }
    }

    /// <summary>Frames whose output passes the capacity: is that all that is wrong with them? A window of 1 KiB holds each block to 1,024
    /// octets (RFC 8878 3.1.1.2.4's Block_Maximum_Size).</summary>
    /// <returns>(the case, the frame, the capacity, the answer).</returns>
    public static TheoryData<string, byte[], int, long> RoomCases()
    {
        byte[] five = "abcde"u8.ToArray();
        byte[] Of(int literals, int match) => [.. Windowed(10), .. Compressed([.. RawLiterals(five), .. Sequences([new Sequence(literals, match, 1 + 3)])])];
        return new()
        {
            { "an RLE block, the room alone", [.. Windowed(10), .. Rle(7, 1000)], 999, -2 },
            { "an RLE block, its maximum as well", [.. Windowed(10), .. Rle(7, 5000)], 4096, -1 },
            { "a match, the room alone", Of(5, 1000), 1004, -2 },
            { "a match up to the maximum, the room alone", Of(5, 1019), 1023, -2 },
            { "a match, its maximum as well, by an octet", Of(5, 1020), 1024, -1 },
            { "a match, its maximum as well", Of(5, 5000), 4096, -1 },
            { "a match before literals that are left, the room alone", Of(2, 1000), 1004, -2 },
            { "a match before literals that are left, up to the maximum", Of(2, 1019), 1023, -2 },
            { "a match before literals that are left, which pass the maximum", Of(2, 1020), 1024, -1 },
            { "more literals than there are, and no room", Of(6, 1000), 900, -1 },
            { "a second block, the room alone", [.. Windowed(10), .. Rle(7, 1000, last: false), .. Compressed([.. RawLiterals(five), .. Sequences([new Sequence(5, 500, 1 + 3)])])], 1200, -2 },
        };
    }

    /// <summary>-2 says that more room might help, and nothing else: a block that gives more than any block may is malformed (-1) at every
    /// capacity, and so is one whose sequence takes more literals than there are. Until 2026-12-28 the room was looked at first, and a
    /// caller that came back with more came for nothing.</summary>
    /// <param name="name">The case.</param>
    /// <param name="frame">Its frame.</param>
    /// <param name="capacity">The capacity.</param>
    /// <param name="answer">What the library answers.</param>
    [Theory]
    [MemberData(nameof(RoomCases))]
    public void AsksForRoomOnlyWhereItHelps(string name, byte[] frame, int capacity, long answer)
    {
        Assert.True(answer == Decompress(frame, capacity, out _), name);
        long roomy = Decompress(frame, 1 << 20, out _);
        Assert.True(answer == -2 ? roomy > capacity : roomy == -1, $"{name}: {roomy} with a mebibyte of room");
    }

    /// <summary>The encoder's frame of every input decompresses in zstd and in the library to the
    /// input; compressing again gives the same frame; it fits the documented bound (14 + length +
    /// 3 per 6,144 octets); a certificate chain comes within 3% of zstd -19, zeros take one RLE block,
    /// random octets one raw block per 128 KiB.</summary>
    /// <param name="name">The input.</param>
    [Theory]
    [MemberData(nameof(Inputs))]
    public void CompressesWhatZstdReads(string name)
    {
        byte[] data = Input(name);
        byte[] frame = Compress(data);
        Assert.True(frame.Length <= 14 + data.Length + 3 * Math.Max(1, (data.Length + 6143) / 6144), $"{frame.Length} octets");
        Assert.Equal(frame, Compress(data));
        Assert.Equal(data, SystemZstd.Decompress(frame));
        Assert.Equal(data.Length, Decompress(frame, data.Length, out byte[] output));
        Assert.Equal(data, output);
        switch (name)
        {
            case "chain":
                Assert.True(frame.Length <= SystemZstd.Compress(data, 19, 0, false, true, false).Length * 103 / 100, $"{frame.Length} octets");
                break;
            case "zeros":
                Assert.Equal(4 + 1 + 4 + 4, frame.Length);     // magic, descriptor, content size, one RLE block
                break;
            case "random":
                Assert.Equal(4 + 1 + 4 + 3 + data.Length, frame.Length);
                break;
        }
    }

    /// <summary>
    /// Every capacity below the encoder's frame answers -2 and writes nothing past it; the frame's
    /// own length answers it. Every capacity, one by one, over small inputs of each block form:
    /// the output is checked against its end at each piece the encoder writes (the frame header,
    /// an empty input's block, an RLE block, a literals section raw, RLE or Huffman-coded, the
    /// sequences' count and descriptions, each flush of their bitstream and its closing octets),
    /// and only a capacity that ends inside that piece reaches its check.
    /// </summary>
    [Fact]
    public void CompressesWithinCapacity()
    {
        // (deterministic inputs only: a certificate chain's keys, and "random"'s seed, change from
        // run to run, and with them which piece a given capacity cuts - the coverage gate needs
        // the same pieces cut every run; a raw block's checks do not depend on its octets)
        byte[][] inputs =
        [
            [],                                                                                     // the empty input's one raw block
            [0x42],
            new byte[2000],                                                                         // one RLE block
            [.. Enumerable.Range(0, 100).SelectMany(i => (byte[])[1, 2, 3, 4, 5, 6, 7, 8, (byte)'!'])],    // RLE literals between matches
            Input("text")[..1500],                                                                  // Huffman literals, FSE-described tables
            Input("dna")[..1500],                                                                   // four symbols, many short matches
            [.. Enumerable.Range(0, 1500).Select(i => (byte)(i * i % 200))],                       // FSE-coded weights
            Input("random")[..300],                                                                 // a raw block
        ];
        foreach (byte[] data in inputs)
        {
            byte[] frame = Compress(data);
            for (int capacity = 0; capacity < frame.Length; capacity++)
            {
                Assert.Throws<InvalidOperationException>(() => Compress(data, capacity));
            }

            Assert.Equal(frame, Compress(data, frame.Length));
        }

        // Two raw blocks joined into one (the second block's octets appended to the first's, its
        // Block_Size grown: one header for both), the output short of the second's octets: the
        // capacity that ends right after the first block's 16,384, and one under the whole. 20,000
        // seeded random octets: no compressed form is smaller, so both blocks go raw.
        byte[] noise = new byte[20_000];
        new Random(402).NextBytes(noise);
        byte[] merged = Compress(noise);
        Assert.Equal(4 + 1 + 2 + 3 + noise.Length, merged.Length);     // the frame header, one raw block
        foreach (int capacity in new[] { 4 + 1 + 2 + 3 + 16_384, merged.Length - 1 })
        {
            Assert.Throws<InvalidOperationException>(() => Compress(noise, capacity));
        }
    }

    /// <summary>The encoder's block forms: literals raw (nothing compresses), RLE (one octet
    /// between matches), Huffman in one stream and in four, with direct and FSE-coded weights;
    /// sequences cut at 2,048 a block; an RLE block run on past its 16 KiB until another octet
    /// stops it; a block of 16,384 literals and no match (a de Bruijn sequence: no 3 octets
    /// repeat), whose Huffman section needs the 5-octet header (Size_Format 3: 18-bit sizes,
    /// RFC 8878 3.1.1.3.1.1 - 16,384 does not fit 14 bits); a content past 2^27 octets in a
    /// 16 KiB window (zeros: RLE blocks of 16 KiB). Each frame decompresses in zstd and in the
    /// library.</summary>
    [Fact]
    public void CompressesEveryBlockForm()
    {
        var random = new Random(8879);
        byte[] Bytes(int n)
        {
            byte[] b = new byte[n];
            random.NextBytes(b);
            return b;
        }

        byte[] dense = [.. Enumerable.Range(0, 30_000).SelectMany(i => (byte[])[(byte)(i % 7), (byte)(i % 7), (byte)(i % 7), (byte)(i % 251)])];
        byte[] literalsOnly = DeBruijn(26, 3);
        byte[][] inputs =
        [
            [.. Enumerable.Range(0, 4000).SelectMany(i => (byte[])[1, 2, 3, 4, 5, 6, 7, 8, (byte)'!'])],      // RLE literals between matches
            Encoding.ASCII.GetBytes(string.Concat(Enumerable.Range(0, 2000).Select(i => $"{i * 37 % 1000:000}{(char)('a' + i % 26)}"))), // four streams
            [.. Bytes(600), .. Bytes(600)],                                         // few matches: raw literals or raw blocks
            [.. Enumerable.Range(0, 3000).Select(i => (byte)(i * i % 200))],       // many symbols: FSE weights
            dense,                                                                  // short matches: sequences past 2,048 a block
            [.. Enumerable.Repeat((byte)'a', 20_000), .. "xyz"u8],                  // an RLE block stopped by another octet
            literalsOnly,
        ];
        foreach (byte[] data in inputs)
        {
            byte[] frame = Compress(data);
            Assert.Equal(data, SystemZstd.Decompress(frame));
            Assert.Equal(data.Length, Decompress(frame, data.Length, out byte[] output));
            Assert.Equal(data, output);
        }

        // the run: one RLE block of the 20,000 octets (its Block_Size), then the rest
        byte[] run = Compress([.. Enumerable.Repeat((byte)'a', 20_000), .. "xyz"u8]);
        List<(int Type, int Size, int At)> runBlocks = Blocks(run);
        Assert.Equal((1, 20_000), (runBlocks[0].Type, runBlocks[0].Size));

        // the literals: the first block's 16,384 octets all literals, Huffman-coded (type 2) under
        // Size_Format 3
        byte[] frameOfLiterals = Compress(literalsOnly);
        List<(int Type, int Size, int At)> blocks = Blocks(frameOfLiterals);
        Assert.Equal(2, blocks[0].Type);
        byte section = frameOfLiterals[blocks[0].At];
        Assert.Equal(2 | 3 << 2, section & 0x0F);
        int regenerated = (section >> 4) | frameOfLiterals[blocks[0].At + 1] << 4 | (frameOfLiterals[blocks[0].At + 2] & 0x3F) << 12;
        Assert.Equal(16_384, regenerated);

        // past 2^27: a 16 KiB window and its content size in 4 octets, RLE blocks of 16 KiB
        byte[] large = new byte[(1 << 27) + 5];
        large[^1] = 1;
        byte[] big = Compress(large);
        Assert.Equal(0x80, big[4]);                 // Frame_Content_Size_Flag 2, no single segment
        Assert.Equal((14 - 10) << 3, big[5]);       // Window_Descriptor: 2^14
        Assert.Equal(large.Length, Decompress(big, large.Length, out byte[] back));
        Assert.True(back.AsSpan().SequenceEqual(large));
    }

    /// <summary>
    /// A chain link exactly 65,536 positions back ends the match search (zstd_encode.asm's
    /// <c>and eax, 0xFFFF</c> / <c>jz .find_end</c> in <c>.find_link</c>) instead of standing for
    /// a candidate. The chains keep a position as its low 16 bits + 1 (<c>.insert</c>), so a link
    /// that old reads as offset 0 - the position itself, an offset the format has no value for,
    /// while the position it was written for lies 48 KiB past the encoder's 16 KiB window. The
    /// input puts "abc" at position 0 and again at 65,536 with zeros between: the zeros after the
    /// first block go as one RLE block, whose positions are not linked, and the zeros the first
    /// block does link fall in other buckets ("abc", "bc\0", "c\0\0" and "\0\0\0" hash to 1,008,
    /// 84, 759 and 0: checked first, so a changed hash fails here rather than letting the test
    /// pass with the buckets no longer apart), so at 65,536 the newest link in "abc"'s bucket is
    /// position 0's. The random inputs (<see cref="Input"/>'s "mixed") reach such a link in some
    /// processes only - a bucket no position hits for 49,152 octets, then hit again exactly 65,536
    /// after its last - so without this input the coverage gate sees the edge in some runs and
    /// not in others. The frame decompresses in zstd and in the library to the input, as three
    /// blocks: the first compressed ("abc", a zero, then a match of offset 1 to its end), one RLE
    /// block of the 49,152 zeros up to 65,536, and the 26 octets from 65,536 raw - no match taken
    /// there, as none lies within the window.
    /// </summary>
    [Fact]
    public void EndsTheSearchAtALinkWrappedToOffsetZero()
    {
        byte[] data = new byte[65_536 + 26];
        "abc"u8.CopyTo(data);
        "abcdefghijklmnopqrstuvwxyz"u8.CopyTo(data.AsSpan(65_536));
        Assert.Equal(new[] { 1_008, 84, 759, 0 }, new byte[][] { [(byte)'a', (byte)'b', (byte)'c'], [(byte)'b', (byte)'c', 0], [(byte)'c', 0, 0], [0, 0, 0] }.Select(ChainHash));

        byte[] frame = Compress(data);
        Assert.Equal(data, SystemZstd.Decompress(frame));
        Assert.Equal(data.Length, Decompress(frame, data.Length, out byte[] output));
        Assert.Equal(data, output);
        List<(int Type, int Size, int At)> blocks = Blocks(frame);
        Assert.Equal(3, blocks.Count);
        Assert.Equal(2, blocks[0].Type);
        Assert.Equal((1, 49_152), (blocks[1].Type, blocks[1].Size));
        Assert.Equal((0, 26), (blocks[2].Type, blocks[2].Size));
    }

    /// <summary>The encoder's chain hash (zstd_encode.asm's <c>.hash</c>): the 3 octets at a
    /// position as a little-endian 24-bit value, times 0x9E3779B1 modulo 2^32, its top 12 bits.
    /// Kept in step with the assembly by hand: a test that places its input's trigrams in chosen
    /// buckets asserts them with this first, so a changed hash fails that assertion instead of
    /// quietly moving the input off the path it was built for.</summary>
    /// <param name="three">The 3 octets, in input order.</param>
    /// <returns>Their bucket, 0-4,095.</returns>
    private static int ChainHash(byte[] three) => (int)(((uint)(three[0] | three[1] << 8 | three[2] << 16) * 0x9E3779B1u) >> 20);

    /// <summary>
    /// Literals whose minimum-redundancy code is deeper than the 11 bits RFC 8878 4.2.1 allows
    /// (Max_Number_of_Bits) are coded within them: 14 octet values counted as the Fibonacci
    /// numbers 1, 1, 2, ... 377 (986 literals, a code 13 deep before the limit), each one the
    /// literal of its own sequence (<see cref="FibonacciLiterals"/>). The frame's second block
    /// carries exactly those 986 literals, Huffman-coded in one stream; zstd and the library read
    /// the frame back - a code past 11 bits could not be described at all (a weight is 11 at
    /// most), so the round trip proves the lengths were folded onto the limit and Kraft's sum made
    /// whole again.
    /// </summary>
    [Fact]
    public void LimitsLiteralCodesTo11Bits()
    {
        byte[] data = FibonacciLiterals();
        byte[] frame = Compress(data);
        Assert.Equal(data, SystemZstd.Decompress(frame));
        Assert.Equal(data.Length, Decompress(frame, data.Length, out byte[] output));
        Assert.Equal(data, output);
        List<(int Type, int Size, int At)> blocks = Blocks(frame);
        Assert.Equal(2, blocks[1].Type);
        int header = frame[blocks[1].At] | frame[blocks[1].At + 1] << 8 | frame[blocks[1].At + 2] << 16;
        Assert.Equal(2, header & 3);                // Compressed_Literals_Block
        Assert.Equal(0, (header >> 2) & 3);         // one stream, 10-bit sizes
        Assert.Equal(986, (header >> 4) & 0x3FF);   // the 986 literals, no more, none matched away
    }

    /// <summary>
    /// A content of 2^32 octets or more takes Frame_Content_Size's 8-octet form (RFC 8878
    /// 3.1.1.1.4, Frame_Content_Size_Flag 3): 4 GiB of zeros (the kernel's zero page mapped
    /// read-only, so nothing is allocated) make a windowed frame (2^14) of 262,144 RLE blocks of
    /// 16 KiB, about 1 MiB. Read back field by field, and by zstd itself: its
    /// ZSTD_getFrameContentSize reads 2^32 from the header, and its ZSTD_findFrameCompressedSize
    /// walks every block header to the frame's end - all without decompressing 4 GiB.
    /// </summary>
    [Fact]
    public void CompressesPast4GiB()
    {
        Platform.RequireLinuxX64();
        ulong length = 1ul << 32;                       // (a variable: nuint's conversion is checked at run time)
        // MAP_NORESERVE: no commit charge for 4 GiB; PROT_READ: every page the shared zero page
        nint input = Native.Mmap(0, (nuint)length, Native.ProtRead, Native.MapPrivateAnonymous | Native.MapNoReserve, -1, 0);
        Assert.True(input != -1, $"mmap of 4 GiB failed: errno {Marshal.GetLastPInvokeError()}");
        try
        {
            byte[] frame = new byte[2 << 20];
            long n;
            fixed (byte* o = frame)
            {
                n = Native.ZstdCompress(o, (nuint)frame.Length, (byte*)input, (nuint)length);
            }

            Assert.Equal(14 + (4 << 18), n);            // the header, then 2^18 blocks of 4 octets
            Assert.Equal(0xC0, frame[4]);               // Frame_Content_Size_Flag 3, no single segment
            Assert.Equal((14 - 10) << 3, frame[5]);     // Window_Descriptor: 2^14
            Assert.Equal(length, BitConverter.ToUInt64(frame, 6));
            List<(int Type, int Size, int At)> blocks = Blocks(frame);
            Assert.Equal(1 << 18, blocks.Count);
            Assert.All(blocks, b => Assert.True(b.Type == 1 && b.Size == 16_384 && frame[b.At] == 0, $"{b}"));
            Assert.Equal(length, SystemZstd.FrameContentSize(frame[..(int)n]));
            Assert.Equal((ulong)n, SystemZstd.FrameCompressedSize(frame[..(int)n]));
        }
        finally
        {
            Native.Munmap(input, (nuint)length);
        }
    }

    /// <summary>A frame's blocks, in order: each one's Block_Type, Block_Size and the place its
    /// content starts (RFC 8878 3.1.1.2), the frame header's own length read from its
    /// descriptor first.</summary>
    /// <param name="frame">One frame, starting at its magic number.</param>
    /// <returns>The blocks, the last one (Last_Block) included.</returns>
    private static List<(int Type, int Size, int At)> Blocks(byte[] frame)
    {
        byte descriptor = frame[4];
        int contentSizeFlag = descriptor >> 6;
        bool single = (descriptor & 0x20) != 0;
        int dictionaryFlag = descriptor & 3;
        int at = 5 + (single ? 0 : 1)                                                   // Window_Descriptor
            + (dictionaryFlag == 0 ? 0 : 1 << (dictionaryFlag - 1))                     // Dictionary_ID
            + (contentSizeFlag == 0 ? (single ? 1 : 0) : 1 << contentSizeFlag);         // Frame_Content_Size
        var blocks = new List<(int, int, int)>();
        while (true)
        {
            int header = frame[at] | frame[at + 1] << 8 | frame[at + 2] << 16;
            int type = (header >> 1) & 3;
            int size = header >> 3;
            blocks.Add((type, size, at + 3));
            at += 3 + (type == 1 ? 1 : size);           // an RLE block's content is its one octet
            if ((header & 1) != 0)
            {
                return blocks;
            }
        }
    }

    /// <summary>The de Bruijn sequence B(k, n) over the letters from 'a' (k of them): every
    /// string of n letters once, cyclically - so no n octets repeat in any part of it (the
    /// standard construction from Lyndon words, in lexicographic order).</summary>
    /// <param name="k">The alphabet's size (26 at most).</param>
    /// <param name="n">The strings' length.</param>
    /// <returns>Its k^n octets.</returns>
    private static byte[] DeBruijn(int k, int n)
    {
        int[] a = new int[(k * n) + 1];
        var sequence = new List<byte>();
        void Extend(int t, int p)
        {
            if (t > n)
            {
                if (n % p == 0)
                {
                    for (int j = 1; j <= p; j++)
                    {
                        sequence.Add((byte)('a' + a[j]));
                    }
                }

                return;
            }

            a[t] = a[t - p];
            Extend(t + 1, p);
            for (int j = a[t - p] + 1; j < k; j++)
            {
                a[t] = j;
                Extend(t + 1, t);
            }
        }

        Extend(1, 1);
        return [.. sequence];
    }

    /// <summary>
    /// An input whose second block's literals are exactly 14 octet values counted as the first 14
    /// Fibonacci numbers (986 in all), for <see cref="LimitsLiteralCodesTo11Bits"/>. The first
    /// block is 16 KiB of random octets (a raw block: literals of its own, apart); after it, each
    /// literal of a shuffled order is followed by an 8-octet copy of that random block from a
    /// place chosen so that the encoder's parse can only take the literal as a literal and the
    /// copy as one match of exactly 8: no 3 octets starting at the literal occur anywhere before
    /// it (no match, repeat offset or chain, starts there), the copy's 8 octets followed by the
    /// next literal occur nowhere before (no match runs on into it), and neither do its last 7
    /// followed by the next literal (a match of 8 one octet on, from a closer place, would win
    /// the lazy step and leave the copy's first octet a literal); nor does a copy start 1 to 7
    /// octets into an earlier copy's source (that copy, closer, would offer a match of 7 or
    /// fewer whose cheaper offset wins the gain - the encoder's ratio choice - and leave the
    /// copy's last octets literals). Each copy reaches back
    /// 16,368 octets at most, inside the encoder's 16 KiB window, and its 8 octets gain far more
    /// than the 3-octet matches the encoder also weighs. Deterministic (seeded).
    /// </summary>
    /// <returns>16,384 + 986 x 9 = 25,258 octets.</returns>
    private static byte[] FibonacciLiterals()
    {
        var random = new Random(8878);
        byte[] window = new byte[16_384];
        random.NextBytes(window);
        var literals = new List<byte>();
        int a = 1;
        int b = 1;
        for (int symbol = 0; symbol < 14; symbol++)
        {
            literals.AddRange(Enumerable.Repeat((byte)('A' + symbol), a));
            (a, b) = (b, a + b);
        }

        byte[] order = [.. literals];
        random.Shuffle(order);
        var text = new List<byte>(window);
        var trigrams = new HashSet<int>();
        var eights = new HashSet<ulong>();
        var nines = new HashSet<(ulong, byte)>();
        int trigramsDone = 0;
        int eightsDone = 0;
        int ninesDone = 0;
        ulong Eight(int at)
        {
            ulong v = 0;
            for (int j = 0; j < 8; j++)
            {
                v = v << 8 | text[at + j];
            }

            return v;
        }

        void Index()
        {
            // every 3-, 8- and 9-octet string of the text so far, once each as the text grows
            for (; trigramsDone + 3 <= text.Count; trigramsDone++)
            {
                trigrams.Add(text[trigramsDone] << 16 | text[trigramsDone + 1] << 8 | text[trigramsDone + 2]);
            }

            for (; eightsDone + 8 <= text.Count; eightsDone++)
            {
                eights.Add(Eight(eightsDone));
            }

            for (; ninesDone + 9 <= text.Count; ninesDone++)
            {
                nines.Add((Eight(ninesDone), text[ninesDone + 8]));
            }
        }

        Index();
        bool[] inside = new bool[window.Length];        // a place 1 to 7 octets into an earlier copy's source
        for (int i = 0; i < order.Length; i++)
        {
            int position = text.Count;                  // the literal's place; the copy's is one on
            int low = Math.Max(16, position + 1 - 16_384 + 16);
            while (true)
            {
                int s = random.Next(low, window.Length - 8);
                if (inside[s])
                {
                    continue;                           // that copy, much closer, would offer a shorter
                }                                       // match whose cheaper offset wins on gain

                if (trigrams.Contains(order[i] << 16 | window[s] << 8 | window[s + 1])
                    || window[s] == order[i] || window[s + 1] == order[i])
                {
                    continue;                           // a match could start at the literal (the
                }                                       // last two: from 1 or 2 back, overlapping it)

                ulong head = 0;
                for (int j = 0; j < 8; j++)
                {
                    head = head << 8 | window[s + j];
                }

                if (i + 1 < order.Length && nines.Contains((head, order[i + 1])))
                {
                    continue;                           // the copy's match could run on into the next literal
                }

                if (i + 1 < order.Length && eights.Contains(head << 8 | order[i + 1]))
                {
                    continue;                           // a match of 8 from the copy's second octet on (taking
                }                                       // the next literal) could win the lazy step, closer

                text.Add(order[i]);
                text.AddRange(window.AsSpan(s, 8).ToArray());
                for (int j = 1; j < 8; j++)
                {
                    inside[s + j] = true;
                }

                Index();
                break;
            }
        }

        return [.. text];
    }
}

/// <summary>
/// The system's zstd (libzstd.so.1, 1.5.5 on Ubuntu 24.04) for <see cref="ZstdTests"/>: what it
/// writes at its settings, and whether its one-shot decoder takes a frame.
/// </summary>
internal static unsafe partial class SystemZstd
{
    /// <summary>The library's file name.</summary>
    private const string Library = "libzstd.so.1";

    /// <summary>Compresses with zstd's advanced API.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="level">ZSTD_c_compressionLevel.</param>
    /// <param name="windowLog">ZSTD_c_windowLog (0: the level's).</param>
    /// <param name="checksum">ZSTD_c_checksumFlag.</param>
    /// <param name="contentSize">ZSTD_c_contentSizeFlag.</param>
    /// <param name="longDistance">ZSTD_c_enableLongDistanceMatching.</param>
    /// <returns>The frame.</returns>
    /// <exception cref="InvalidOperationException">zstd failed.</exception>
    internal static byte[] Compress(byte[] data, int level, int windowLog, bool checksum, bool contentSize, bool longDistance)
    {
        nint cctx = CreateCCtx();
        try
        {
            SetParameter(cctx, 100, level);
            if (windowLog != 0)
            {
                SetParameter(cctx, 101, windowLog);
            }

            SetParameter(cctx, 201, checksum ? 1 : 0);
            SetParameter(cctx, 200, contentSize ? 1 : 0);
            SetParameter(cctx, 160, longDistance ? 1 : 0);
            byte[] output = new byte[(int)CompressBound((nuint)data.Length)];
            nuint n;
            fixed (byte* o = output)
            fixed (byte* i = data)
            {
                n = Compress2(cctx, o, (nuint)output.Length, data.Length == 0 ? null : i, (nuint)data.Length);
            }

            return IsError(n) != 0 ? throw new InvalidOperationException("ZSTD_compress2 failed") : output[..(int)n];
        }
        finally
        {
            FreeCCtx(cctx);
        }
    }

    /// <summary>zstd's one-shot decoder (ZSTD_decompress) on frames, with 8 MiB of room.</summary>
    /// <param name="frames">The frames.</param>
    /// <returns>The output, or null when zstd refuses them.</returns>
    internal static byte[]? Decompress(byte[] frames)
    {
        byte[] output = new byte[8 << 20];
        nuint n;
        fixed (byte* o = output)
        fixed (byte* i = frames)
        {
            n = DecompressOneShot(o, (nuint)output.Length, frames.Length == 0 ? null : i, (nuint)frames.Length);
        }

        return IsError(n) != 0 ? null : output[..(int)n];
    }

    /// <summary>ZSTD_createCCtx.</summary>
    /// <returns>A compression context.</returns>
    [LibraryImport(Library, EntryPoint = "ZSTD_createCCtx")]
    private static partial nint CreateCCtx();

    /// <summary>ZSTD_freeCCtx.</summary>
    /// <param name="cctx">The context.</param>
    /// <returns>0.</returns>
    [LibraryImport(Library, EntryPoint = "ZSTD_freeCCtx")]
    private static partial nuint FreeCCtx(nint cctx);

    /// <summary>ZSTD_CCtx_setParameter.</summary>
    /// <param name="cctx">The context.</param>
    /// <param name="parameter">The ZSTD_cParameter.</param>
    /// <param name="value">Its value.</param>
    /// <returns>An error code, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "ZSTD_CCtx_setParameter")]
    private static partial nuint SetParameter(nint cctx, int parameter, int value);

    /// <summary>ZSTD_compress2.</summary>
    /// <param name="cctx">The context.</param>
    /// <param name="output">The frame's room.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="input">The octets.</param>
    /// <param name="length">Their count.</param>
    /// <returns>The frame's octets or an error code.</returns>
    [LibraryImport(Library, EntryPoint = "ZSTD_compress2")]
    private static partial nuint Compress2(nint cctx, byte* output, nuint capacity, byte* input, nuint length);

    /// <summary>ZSTD_decompress.</summary>
    /// <param name="output">The room.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="input">The frames.</param>
    /// <param name="length">Their octets.</param>
    /// <returns>The output's octets or an error code.</returns>
    [LibraryImport(Library, EntryPoint = "ZSTD_decompress")]
    private static partial nuint DecompressOneShot(byte* output, nuint capacity, byte* input, nuint length);

    /// <summary>ZSTD_compressBound.</summary>
    /// <param name="length">An input's octets.</param>
    /// <returns>The most a frame of it takes.</returns>
    [LibraryImport(Library, EntryPoint = "ZSTD_compressBound")]
    private static partial nuint CompressBound(nuint length);

    /// <summary>ZSTD_isError.</summary>
    /// <param name="code">A result.</param>
    /// <returns>1 when it is an error code.</returns>
    [LibraryImport(Library, EntryPoint = "ZSTD_isError")]
    private static partial uint IsError(nuint code);

    /// <summary>The content size a frame's header declares, as zstd reads it (no decompression).</summary>
    /// <param name="frame">The frame (its header at least).</param>
    /// <returns>Frame_Content_Size; ZSTD_CONTENTSIZE_UNKNOWN (2^64 - 1) or _ERROR (2^64 - 2) when
    /// it has none or zstd refuses the header.</returns>
    internal static ulong FrameContentSize(byte[] frame)
    {
        fixed (byte* f = frame)
        {
            return GetFrameContentSize(f, (nuint)frame.Length);
        }
    }

    /// <summary>A frame's octets as zstd finds them: its header read, then every block header
    /// walked to the last block (and the checksum, when the frame has one) - no decompression.</summary>
    /// <param name="frame">The frame.</param>
    /// <returns>Its octets.</returns>
    /// <exception cref="InvalidOperationException">zstd refused the frame's structure (an error
    /// code).</exception>
    internal static ulong FrameCompressedSize(byte[] frame)
    {
        nuint n;
        fixed (byte* f = frame)
        {
            n = FindFrameCompressedSize(f, (nuint)frame.Length);
        }

        return IsError(n) != 0 ? throw new InvalidOperationException("ZSTD_findFrameCompressedSize refused the frame") : n;
    }

    /// <summary>ZSTD_getFrameContentSize.</summary>
    /// <param name="source">The frame.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The declared content size, or ZSTD_CONTENTSIZE_UNKNOWN / _ERROR.</returns>
    [LibraryImport(Library, EntryPoint = "ZSTD_getFrameContentSize")]
    private static partial ulong GetFrameContentSize(byte* source, nuint length);

    /// <summary>ZSTD_findFrameCompressedSize.</summary>
    /// <param name="source">The frame.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The frame's octets, or an error code.</returns>
    [LibraryImport(Library, EntryPoint = "ZSTD_findFrameCompressedSize")]
    private static partial nuint FindFrameCompressedSize(byte* source, nuint length);
}
