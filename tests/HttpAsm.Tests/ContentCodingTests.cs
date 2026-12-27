using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.CompilerServices;
using System.Text;
using static HttpAsm.Tests.ZstdCraft;

namespace HttpAsm.Tests;

/// <summary>
/// The content codings gzip, deflate, br and zstd undone piece by piece (M5's client, C5: compress/coding.asm,
/// coding_deflate.asm, coding_brotli.asm, coding_zstd.asm), through <see cref="CodingDecoder"/>, which ends every piece of
/// input, every room and every block of memory at an inaccessible page. What they are held to: the content itself, as it was
/// before .NET's encoders (zlib-ng and Google's Brotli), the system's zlib 1.3, gzip and libzstd compressed it; streams
/// written by hand, bit for bit, for what no encoder writes; and the decoder itself, which has to give the same octets and the
/// same end however a body and the room for it are cut. The differential fuzzers (tests/fuzz/coding_*.c) hold it to the
/// reference decoders besides. The CPU tiers run this class each (tests/run-linux.sh: v1, v2, v3).
/// </summary>
public sealed unsafe class ContentCodingTests
{
    /// <summary>The octets a decoder of each coding begins with, as httpasm.h gives them.</summary>
    private static readonly Dictionary<uint, long> Rooms = new()
    {
        [Coding.Gzip] = 78_912, [Coding.Deflate] = 78_912, [Coding.Br] = 119_616, [Coding.Zstd] = 129_536,
    };

    /// <summary>What httpasm_coding makes of a name, which ends at an inaccessible page.</summary>
    /// <param name="name">The name.</param>
    /// <returns>Its id, or 0.</returns>
    private static uint Id(string name)
    {
        byte[] octets = Encoding.Latin1.GetBytes(name);
        using var buffer = new GuardedBuffer();
        return Native.CodingId(octets.Length == 0 ? null : buffer.AtPageEnd(octets), (nuint)octets.Length);
    }

    /// <summary>
    /// The codings' names are read in letters of either case, "x-gzip" as "gzip", and nothing else is one: not "identity",
    /// not "compress" or "x-compress" (which are treated alike: not undone), no name that only begins or ends as one, and
    /// none with an octet of 0 where a shorter name ends.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-8.4.1.1-1", "RFC9110-8.4.1.3-1")]
    public void KnowsTheCodingsNames()
    {
        Platform.RequireLinuxX64();
        foreach ((string name, uint id) in new[] { ("gzip", Coding.Gzip), ("x-gzip", Coding.Gzip), ("deflate", Coding.Deflate), ("br", Coding.Br), ("zstd", Coding.Zstd) })
        {
            Assert.Equal(id, Id(name));
            Assert.Equal(id, Id(name.ToUpperInvariant()));
            Assert.Equal(id, Id(char.ToUpperInvariant(name[0]) + name[1..]));
            for (int i = 0; i < name.Length; i++)
            {
                Assert.Equal(0u, Id(name[..i]));                            // (its beginnings)
                Assert.Equal(0u, Id(name[..i] + (char)(name[i] ^ 0x10) + name[(i + 1)..]));
                Assert.Equal(0u, Id(name[..i] + (char)(name[i] | 0x80) + name[(i + 1)..]));
            }

            foreach (string other in new[] { name + " ", " " + name, name + "\0", name + "\0\0\0", name + name, name + "x" })
            {
                Assert.Equal(0u, Id(other));
            }
        }

        foreach (string name in new[] { "", "identity", "compress", "x-compress", "x-deflate", "brotli", "zst", "*", "gzip,br", "\0", "@@@@", "GZIP;q=1", new string('g', 4000) })
        {
            Assert.Equal(0u, Id(name));
        }

        Assert.Equal((uint)Unsafe.SizeOf<DecoderIo>(), Native.StructSize(Coding.IoStruct));
        Assert.Equal(32u, Native.StructSize(Coding.IoStruct));
    }

    /// <summary>Compresses with .NET's GZipStream, or with the system's gzip.</summary>
    /// <param name="data">The content.</param>
    /// <param name="how">"net:" and a CompressionLevel's name, or "gzip" and its options.</param>
    /// <returns>The body.</returns>
    /// <exception cref="InvalidOperationException">gzip did not run, or failed.</exception>
    private static byte[] Gzip(byte[] data, string how)
    {
        using var body = new MemoryStream();
        if (how.StartsWith("net:", StringComparison.Ordinal))
        {
            using (var z = new GZipStream(body, Enum.Parse<CompressionLevel>(how[4..]), leaveOpen: true))
            {
                z.Write(data);
            }

            // (.NET writes nothing at all for an empty content)
            return body.Length == 0 ? Gzip(data, "gzip -6") : body.ToArray();
        }

        string file = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(file, data);
            var start = new System.Diagnostics.ProcessStartInfo("gzip", how[5..] + " -c " + file) { RedirectStandardOutput = true, UseShellExecute = false };
            using System.Diagnostics.Process gzip = System.Diagnostics.Process.Start(start) ?? throw new InvalidOperationException("gzip did not start");
            gzip.StandardOutput.BaseStream.CopyTo(body);
            gzip.WaitForExit();
            return gzip.ExitCode == 0 ? body.ToArray() : throw new InvalidOperationException($"gzip ended with {gzip.ExitCode}");
        }
        finally
        {
            File.Delete(file);
        }
    }

    /// <summary>Raw DEFLATE as .NET's DeflateStream writes it.</summary>
    /// <param name="data">The content.</param>
    /// <param name="level">The level.</param>
    /// <returns>The body: for an empty content one empty block, where .NET writes nothing.</returns>
    private static byte[] Raw(byte[] data, CompressionLevel level)
    {
        using var body = new MemoryStream();
        using (var z = new DeflateStream(body, level, leaveOpen: true))
        {
            z.Write(data);
        }

        return body.Length == 0 ? new DeflateCraft().Stored([], true).ToArray() : body.ToArray();
    }

    /// <summary>The ways of compressing that the round trips use, by name.</summary>
    /// <returns>Each: the coding, and what makes a body of a content.</returns>
    private static Dictionary<string, (uint Coding, Func<byte[], byte[]> Encode)> Encoders()
    {
        var all = new Dictionary<string, (uint, Func<byte[], byte[]>)>();
        foreach (string how in new[] { "net:Optimal", "net:Fastest", "net:NoCompression", "net:SmallestSize", "gzip -1", "gzip -6", "gzip -9", "gzip -9 -n" })
        {
            all["gzip, " + how] = (Coding.Gzip, d => Gzip(d, how));
        }

        foreach (string how in new[] { "net:Optimal", "net:SmallestSize", "zlib:0", "zlib:1", "zlib:6", "zlib:9" })
        {
            all["deflate, " + how] = (Coding.Deflate, d => ZlibTests.Compress(d, d.Length == 0 ? "zlib:6" : how));     // (.NET writes nothing for nothing)
        }

        foreach (CompressionLevel level in Enum.GetValues<CompressionLevel>())
        {
            all[$"deflate, raw, {level}"] = (Coding.Deflate, d => Raw(d, level));
        }

        foreach ((int quality, int window) in new[] { (0, 16), (1, 22), (4, 10), (5, 16), (5, 22), (9, 24), (10, 18), (11, 10), (11, 17), (11, 22) })
        {
            all[$"br, quality {quality}, window {window}"] = (Coding.Br, d => BrotliTests.Encode(d, quality, window));
        }

        foreach ((int level, int window, bool checksum, bool size) in new[] { (-5, 0, false, true), (1, 0, true, true), (3, 0, false, true), (3, 0, true, false), (3, 10, true, true),
                                                                            (6, 17, false, false), (9, 0, true, false), (19, 0, false, true), (19, 10, false, false), (22, 23, true, false) })
        {
            all[$"zstd, level {level}, window {window}{(checksum ? ", checksum" : "")}{(size ? ", size" : "")}"] =
                (Coding.Zstd, d => SystemZstd.Compress(d, level, window, checksum, size, longDistance: false));
        }

        return all;
    }

    /// <summary>The encoders' names.</summary>
    /// <returns>Them.</returns>
    public static TheoryData<string> EncoderNames() => [.. Encoders().Keys];

    /// <summary>
    /// What an encoder made of a content becomes that content again: of every kind of content the one-shot decoders' tests know
    /// (<see cref="ZstdTests.Input"/>: text, certificates, noise, zeros, short periods, far repeats, 400 KiB of all that), with
    /// the body whole and the room larger than it, in the pieces a network and a caller of 16 KiB make, and in odd ones. Of
    /// the body nothing is left, and an octet behind it is not taken.
    /// </summary>
    /// <param name="encoder">The encoder.</param>
    [Theory]
    [MemberData(nameof(EncoderNames))]
    public void GivesBackWhatWasCompressed(string encoder)
    {
        Platform.RequireLinuxX64();
        (uint coding, Func<byte[], byte[]> encode) = Encoders()[encoder];
        foreach (string name in ZstdTests.Inputs())
        {
            byte[] content = ZstdTests.Input(name);
            if (content.Length > 200_000 && coding == Coding.Br && encoder.Contains("quality 1", StringComparison.Ordinal))
            {
                content = content[..60_000];                                // (the highest qualities are slow)
            }

            byte[] body = encode(content);
            foreach ((int piece, int room) in new[] { (int.MaxValue, 1 << 20), (int.MaxValue, 40_000), (16_384, 16_384), (1_400, 65_536), (5_000, 777), (333, 100_000) })
            {
                CodingEnd end = CodingDecoder.Decode(coding, body, _ => piece, room);
                Assert.True(end.Answer == Coding.Done && end.Used == body.Length && content.AsSpan().SequenceEqual(end.Content),
                    $"{name} in pieces of {piece} into {room}: {end.Answer}, {end.Content.Length} of {content.Length} octets, {end.Used} of {body.Length} used");
            }

            CodingEnd more = CodingDecoder.Decode(coding, [.. body, 0xFF, 0xFF]);
            Assert.True(more.Answer == Coding.Done && more.Used == body.Length && more.Content.Length == content.Length, $"{name}, two octets behind it: {more.Answer}, {more.Used} used");
        }
    }

    /// <summary>A content of so many octets that has something of everything: words, single letters, runs, numbers.</summary>
    /// <param name="length">Its octets.</param>
    /// <returns>Them.</returns>
    private static byte[] Sample(int length)
    {
        var text = new StringBuilder();
        var random = new Random(length);
        while (text.Length < length)
        {
            text.Append(random.Next(6) switch
            {
                0 => "the quick brown fox ",
                1 => $"<a href=\"/{random.Next(1000)}\">",
                2 => new string((char)('a' + random.Next(26)), random.Next(1, 90)),
                3 => $"{random.Next():x} ",
                4 => "\u00e9\u4e2d ",
                _ => ((char)random.Next(33, 127)).ToString(),
            });
        }

        return Encoding.UTF8.GetBytes(text.ToString())[..length];
    }

    /// <summary>One body for each coding (and format of "deflate") of a content.</summary>
    /// <param name="content">The content.</param>
    /// <returns>Each: the coding, the body, its name.</returns>
    private static (uint Coding, byte[] Body, string Name)[] Bodies(byte[] content) =>
    [
        (Coding.Gzip, Gzip(content, "net:Optimal"), "gzip"),
        (Coding.Deflate, ZlibTests.Compress(content, "zlib:9"), "deflate"),
        (Coding.Deflate, Raw(content, CompressionLevel.Optimal), "raw deflate"),
        (Coding.Br, BrotliTests.Encode(content, 11, 22), "br"),
        (Coding.Br, BrotliTests.Encode(content, 5, 10), "br, quality 5"),
        (Coding.Zstd, SystemZstd.Compress(content, 19, 0, checksum: true, contentSize: true, longDistance: false), "zstd"),
        (Coding.Zstd, SystemZstd.Compress(content, 3, 10, checksum: true, contentSize: false, longDistance: false), "zstd, a window of 1 KiB"),
    ];

    /// <summary>Every content of 0 to 300 octets, so of every length around the widths the copies and the checksums go by, comes
    /// back, whole and octet by octet.</summary>
    [Fact]
    public void GivesBackEveryLength()
    {
        Platform.RequireLinuxX64();
        byte[] all = Sample(300);
        for (int length = 0; length <= all.Length; length++)
        {
            byte[] content = all[..length];
            foreach ((uint coding, byte[] body, string name) in length % 25 < 3 || length > 256 ? Bodies(content) : Bodies(content)[..2])
            {
                foreach ((int piece, int room) in new[] { (int.MaxValue, 1000), (1, 1), (13, 7) })
                {
                    CodingEnd end = CodingDecoder.Decode(coding, body, _ => piece, room);
                    Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"{name}, {length} octets, by {piece} into {room}");
                }
            }
        }
    }

    /// <summary>
    /// However a body and the room for it are cut, the content is the same: pieces of 1 to 40 octets into rooms of 1 to 5,000, and
    /// the body in two pieces at each of its octets; with the decoder carried to another block before every call, too.
    /// </summary>
    [Fact]
    public void GivesTheSameHoweverItIsCut()
    {
        Platform.RequireLinuxX64();
        byte[] content = Sample(6_000);
        foreach ((uint coding, byte[] body, string name) in Bodies(content))
        {
            for (int piece = 1; piece <= 40; piece++)
            {
                foreach (int room in new[] { 1, 2, 7, 16, 33, 64, 300, 5_000 })
                {
                    if (piece * room < 7 && piece + room > 3)
                    {
                        continue;                                           // (the slowest: a few of them do)
                    }

                    CodingEnd end = CodingDecoder.Decode(coding, body, _ => piece, room);
                    Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"{name} by {piece} into {room}: {end.Answer}");
                }
            }

            for (int cut = 0; cut <= body.Length; cut++)
            {
                CodingEnd end = CodingDecoder.Decode(coding, body, at => at < cut ? cut - at : int.MaxValue, 9_000, moving: cut % 8 == 0);
                Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"{name} cut at {cut}: {end.Answer}");
            }
        }
    }

    /// <summary>
    /// Every copy comes from as far back as its format reaches, DEFLATE's 32,768 octets and br's window less 16, all through a content of
    /// 300,000 octets that no encoder would write so: wherever a window goes on at its start, slides or gives way to the caller's room, the
    /// farthest octet has to be there still. (zstd's reach is <see cref="SupportsAWindowOf8MiB"/>'s.) .NET's decoders give the same.
    /// </summary>
    [Fact]
    public void ReachesAsFarBackAsAFormatDoes()
    {
        Platform.RequireLinuxX64();
        const int Length = 300_000;
        var random = new Random(1951);
        byte[] first = new byte[32_768];
        random.NextBytes(first);
        var bodies = new List<(uint Coding, byte[] Body, string Name, byte[] Content)>();

        (uint, int)[] literals = DeflateCraft.Canonical(DeflateCraft.FixedLiterals);
        (uint, int)[] distances = DeflateCraft.Canonical(DeflateCraft.FixedDistances);
        DeflateCraft deflate = new DeflateCraft().Stored(first, final: false).Bits(3, 3);         // (BFINAL, a block with the fixed codes)
        var content = new List<byte>(first);
        while (content.Count < Length)
        {
            int length = random.Next(3, 259);
            deflate.Match(literals, distances, length, 32_768);
            content.AddRange(Enumerable.Range(content.Count - 32_768, length).Select(i => content[i]).ToArray());
        }

        byte[] raw = deflate.Code(literals[256]).ToArray();
        byte[] all = [.. content];
        Assert.Equal(all, Inflated(raw));
        bodies.Add((Coding.Deflate, raw, "deflate", all));
        bodies.Add((Coding.Gzip, Wrapped(raw, all), "gzip", all));

        // the distances' code has one symbol, whose extra bits make it 1,008 and 65,520; after the first command the last distance is meant
        foreach ((int window, int symbol, int extra, int extraBits) in new[] { (10, 31, 243, 8), (16, 43, 16_371, 14) })
        {
            int reach = (1 << window) - 16;
            byte[] start = new byte[reach];
            random.NextBytes(start);
            content = [.. start];
            const int Far = 128 + 7;                                        // no literals, a copy of 9 octets, a distance of its own;
            const int Near = 1;                                             //  a copy of 3
            const int Long = 64 + 7;                                        //  and one of 54 to 69 octets, both from the last distance
            var copies = new List<int> { 9 };
            while (reach + copies.Sum() < Length)
            {
                copies.Add(random.Next(4) == 0 ? 3 : random.Next(54, 70));
            }

            BrotliCraft craft = new BrotliCraft(window).Stored(start).Meta(copies.Sum(), last: true).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(1).Number(1);
            craft.Simple(256, 0);
            (int, int)[] codes = craft.Simple(704, Long, Near, Far);
            craft.Simple(64, symbol);
            craft.Symbol(codes[Far]).Add(extra, extraBits);
            foreach (int copy in copies.Skip(1))
            {
                _ = copy == 3 ? craft.Symbol(codes[Near]) : craft.Symbol(codes[Long]).Add(copy - 54, 4);
            }

            foreach (int copy in copies)
            {
                content.AddRange(Enumerable.Range(content.Count - reach, copy).Select(i => content[i]).ToArray());
            }

            all = [.. content];
            byte[] body = craft.ToArray();
            Assert.Equal(all, BrotliTests.Reference(body));
            bodies.Add((Coding.Br, body, $"br, a window of 2^{window}", all));
        }

        foreach ((uint coding, byte[] body, string name, byte[] expected) in bodies)
        {
            foreach ((int piece, int room, bool moving) in new[] { (int.MaxValue, 1 << 20, false), (int.MaxValue, 40_000, false), (3_000, 16_384, false), (1_000, 777, true), (50, 100_000, true) })
            {
                CodingEnd end = CodingDecoder.Decode(coding, body, _ => piece, room, moving: moving);
                int same = expected.AsSpan().CommonPrefixLength(end.Content);
                Assert.True(end.Answer == Coding.Done && same == expected.Length && end.Content.Length == same, $"{name} by {piece} into {room}: {end.Answer}, {same} of {end.Content.Length} octets right");
                Assert.True(end.Wanted <= Rooms[coding], $"{name}: {end.Wanted} octets of memory wanted, for a window of 64 KiB at the most");
            }
        }
    }

    /// <summary>
    /// zstd's checksum goes over a content block by block, in stripes of 32 octets, and what fills none waits for the next block: here blocks of
    /// 0 to 70 octets in 300 frames, whose contents so end at each place in a stripe, and begin and end just at one's end too. libzstd takes the
    /// checksum; with another one the body is broken at its very end.
    /// </summary>
    [Fact]
    public void ChecksWhatComesInSmallBlocks()
    {
        Platform.RequireLinuxX64();
        var random = new Random(64);
        for (int i = 0; i < 300; i++)
        {
            var content = new List<byte>();
            var frame = new List<byte>(Header(null, 10, checksum: true));
            int blocks = i < 40 ? 1 : random.Next(1, 20);
            for (int k = 0; k < blocks; k++)
            {
                byte[] block = new byte[i < 40 ? 25 + i : random.Next(4) == 0 ? 32 - (content.Count % 32) : random.Next(71)];
                random.NextBytes(block);
                content.AddRange(block);
                frame.AddRange(ZstdCraft.Raw(block, last: k == blocks - 1));
            }

            byte[] expected = [.. content];
            frame.AddRange(BitConverter.GetBytes((uint)ZstdTests.Xxh64Reference(expected, 0)));
            byte[] body = [.. frame];
            Assert.Equal(expected, SystemZstd.Decompress(body));
            foreach (int piece in new[] { int.MaxValue, 1, 40 })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Zstd, body, _ => piece, 100);
                Assert.True(end.Answer == Coding.Done && expected.AsSpan().SequenceEqual(end.Content), $"frame {i} of {expected.Length} octets by {piece}: {end.Answer}");
            }

            body[^1] ^= 0x10;
            CodingEnd broken = CodingDecoder.Decode(Coding.Zstd, body);
            Assert.True(broken.Answer == Coding.BadCheck && expected.AsSpan().SequenceEqual(broken.Content), $"frame {i} with another checksum: {broken.Answer}");
        }
    }

    /// <summary>
    /// A decoder can be carried to another block before any call, also when its window has gone round: with it go the octets of the
    /// lap before that a copy may still reach, and all of the lap that stands, though either may end far behind the other. Where
    /// zstd's laps end depends on the sizes of the blocks, so these are drawn: raw ones, repeated octets, and copies from as far
    /// back as a window of 1 KiB reaches. The other bodies are long enough for every window of 64 KiB to go round, too.
    /// </summary>
    [Fact]
    public void CarriesAWindowThatWentRound()
    {
        Platform.RequireLinuxX64();
        var random = new Random(8878);
        var frame = new List<byte>(Header(null, 10));
        var drawn = new List<byte>();
        for (int i = 0; i < 400; i++)
        {
            int size = random.Next(1, 1025);
            switch (drawn.Count < 1024 ? 0 : random.Next(4))
            {
                case 0 or 1:
                    byte[] octets = new byte[size];
                    random.NextBytes(octets);
                    frame.AddRange(ZstdCraft.Raw(octets, last: false));
                    drawn.AddRange(octets);
                    break;
                case 2:
                    frame.AddRange(Rle((byte)i, size, last: false));
                    drawn.AddRange(Enumerable.Repeat((byte)i, size));
                    break;
                default:
                    int offset = random.Next(1, 1025);
                    size = Math.Max(size, 3);
                    frame.AddRange(Compressed([.. RawLiterals([]), .. Sequences([new Sequence(0, size, offset + 3)])], last: false));
                    for (int k = 0; k < size; k++)
                    {
                        drawn.Add(drawn[^offset]);
                    }

                    break;
            }
        }

        frame.AddRange(ZstdCraft.Raw([]));
        Assert.Equal(drawn, SystemZstd.Decompress([.. frame]));
        byte[] sample = Sample(300_000);
        foreach ((uint coding, byte[] body, string name, byte[] content) in Bodies(sample).Select(one => (one.Coding, one.Body, one.Name, sample)).Prepend((Coding.Zstd, [.. frame], "zstd of drawn blocks", [.. drawn])))
        {
            for (int i = 0; i < 4; i++)
            {
                CodingEnd end = CodingDecoder.Decode(coding, body, _ => random.Next(1, 3_000), random.Next(100, 5_000), moving: true);
                int same = content.AsSpan().CommonPrefixLength(end.Content);
                Assert.True(end.Answer == Coding.Done && same == content.Length && same == end.Content.Length, $"{name}: {end.Answer} after {end.Content.Length} of {content.Length} octets, the first {same} right");
            }
        }
    }

    /// <summary>
    /// A body cut short gives the content it has and wants more, whatever octet it ends at: never an error, and never a whole
    /// body.
    /// </summary>
    [Fact]
    public void WantsMoreOfABodyCutShort()
    {
        Platform.RequireLinuxX64();
        byte[] content = Sample(3_000);
        foreach ((uint coding, byte[] body, string name) in Bodies(content))
        {
            int before = 0;
            for (int length = 0; length < body.Length; length++)
            {
                CodingEnd end = CodingDecoder.Decode(coding, body[..length]);
                Assert.True(end.Answer == Coding.Input && end.Used == length, $"{name} cut short at {length} of {body.Length}: {end.Answer}");
                Assert.True(end.Content.Length >= before && content.AsSpan().StartsWith(end.Content), $"{name} cut short at {length}: other octets");
                before = end.Content.Length;
            }
        }
    }

    /// <summary>
    /// A broken body ends in the same way however it is cut: 400 bodies of each coding with one bit changed anywhere give the
    /// same octets and the same answer whole, in pieces, and with the decoder moved. Where a checksum covers the content
    /// (gzip, zlib, zstd), no changed content passes for whole.
    /// </summary>
    [Fact]
    public void EndsABrokenBodyTheSameHoweverItIsCut()
    {
        Platform.RequireLinuxX64();
        byte[] content = Sample(5_000);
        var random = new Random(9659);
        foreach ((uint coding, byte[] body, string name) in Bodies(content))
        {
            int refused = 0;
            for (int i = 0; i < 400; i++)
            {
                byte[] broken = [.. body];
                int at = random.Next(body.Length);
                broken[at] ^= (byte)(1 << random.Next(8));
                CodingEnd whole = CodingDecoder.Decode(coding, broken);
                CodingEnd pieces = CodingDecoder.Decode(coding, broken, _ => random.Next(0, 60), random.Next(1, 700), moving: i % 4 == 0);
                Assert.True(whole.Answer == pieces.Answer && whole.Content.AsSpan().SequenceEqual(pieces.Content),
                    $"{name}, octet {at} changed: {whole.Answer} after {whole.Content.Length} octets, in pieces {pieces.Answer} after {pieces.Content.Length}");
                refused += whole.Answer < 0 ? 1 : 0;
                if (coding != Coding.Br && !name.StartsWith("raw", StringComparison.Ordinal) && whole.Answer == Coding.Done)
                {
                    Assert.True(content.AsSpan().SequenceEqual(whole.Content), $"{name}, octet {at} changed, passed for whole");
                }
            }

            Assert.True(refused > 100, $"{name}: only {refused} of 400 refused");
        }
    }

    /// <summary>A gzip member written by hand (RFC 1952 2.3).</summary>
    /// <param name="content">Its content, in one stored block (65,535 octets at the most).</param>
    /// <param name="flags">FLG: the fields it says are written, FHCRC right.</param>
    /// <returns>The member.</returns>
    private static byte[] Member(byte[] content, byte flags = 0)
    {
        var member = new List<byte> { 0x1F, 0x8B, 8, flags, 1, 2, 3, 4, 2, 3 };
        if ((flags & 4) != 0)
        {
            member.AddRange([5, 0, (byte)'A', (byte)'p', 1, 0, 0]);         // XLEN and one subfield, with zeros in it
        }

        if ((flags & 8) != 0)
        {
            member.AddRange("a name.txt\0"u8);
        }

        if ((flags & 16) != 0)
        {
            member.AddRange("a comment\n\0"u8);
        }

        if ((flags & 2) != 0)
        {
            member.AddRange(BitConverter.GetBytes((ushort)Crc32Tests.Reference(0, member.ToArray())));
        }

        member.AddRange(new DeflateCraft().Stored(content, true).ToArray());
        member.AddRange(BitConverter.GetBytes(Crc32Tests.Reference(0, content)));
        member.AddRange(BitConverter.GetBytes(content.Length));
        return [.. member];
    }

    /// <summary>
    /// A member's optional fields (RFC 1952 2.3.1) - the extra field, the name, the comment, the header's CRC-16, and FTEXT, which
    /// has none -, all 32 ways of having them, are passed over, cut at any octet; a CRC-16 that is wrong is refused.
    /// </summary>
    [Fact]
    public void PassesOverAMembersFields()
    {
        Platform.RequireLinuxX64();
        byte[] content = "hello"u8.ToArray();
        for (byte flags = 0; flags < 32; flags++)
        {
            byte[] member = Member(content, flags);
            for (int cut = 0; cut <= member.Length; cut++)
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Gzip, member, at => at < cut ? cut - at : int.MaxValue);
                Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content) && end.Used == member.Length, $"FLG {flags}, cut at {cut}: {end.Answer}");
            }

            Assert.Equal(Coding.Done, CodingDecoder.Decode(Coding.Gzip, member, _ => 1).Answer);
            if ((flags & 2) != 0)
            {
                int crc = member.Length - 8 - 5 - content.Length - 2;       // (before the stored block)
                foreach (int octet in new[] { 3, 4, 9, crc - 1, crc, crc + 1 })
                {
                    byte[] broken = [.. member];
                    broken[octet] ^= octet == 3 ? (byte)1 : (byte)0x40;
                    Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, broken).Answer);
                    Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, broken, _ => 1).Answer);
                }
            }
        }

        // an extra field and a name far longer than a piece
        byte[] far = [.. Member([])[..10], 0xFF, 0xFF, .. new byte[0xFFFF], .. Enumerable.Repeat((byte)'n', 20_000), 0, .. Member(content)[10..]];
        far[3] = 4 | 8;
        Assert.Equal(content, CodingDecoder.Decode(Coding.Gzip, far, _ => 4_000).Content);
    }

    /// <summary>
    /// What a member's header and trailer have to say (RFC 1952 2.3.1): the two magic octets, method 8, no reserved flag, the
    /// content's CRC-32 and its length; each changed is refused, and said as what it is.
    /// </summary>
    [Fact]
    public void RefusesAMemberThatIsNone()
    {
        Platform.RequireLinuxX64();
        byte[] member = Member("hello"u8.ToArray());
        foreach (int at in new[] { 0, 1, 2 })
        {
            for (int bit = 0; bit < 8; bit++)
            {
                byte[] broken = [.. member];
                broken[at] ^= (byte)(1 << bit);
                Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, broken).Answer);
                Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, broken, _ => 1).Answer);
            }
        }

        foreach (byte reserved in new byte[] { 0x20, 0x40, 0x80, 0xE0 })
        {
            byte[] broken = [.. member];
            broken[3] = reserved;
            Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, broken).Answer);
        }

        for (int at = member.Length - 8; at < member.Length; at++)
        {
            byte[] broken = [.. member];
            broken[at] ^= 0x10;
            CodingEnd end = CodingDecoder.Decode(Coding.Gzip, broken);
            Assert.Equal(Coding.BadCheck, end.Answer);
            Assert.Equal("hello"u8.ToArray(), end.Content);                 // (all of it was given out by then)
        }
    }

    /// <summary>
    /// Members back to back are one content (RFC 1952 2.2), empty ones among them, cut at any octet. Behind a member octets that
    /// begin no other end the body and are left, as .NET's stream leaves them: a block of zeros, as tapes pad, anything but 0x1F, or a 0x1F that no
    /// 0x8B follows, which alone is used. With those two another member begins, and has to be one.
    /// </summary>
    [Fact]
    public void JoinsMembers()
    {
        Platform.RequireLinuxX64();
        byte[] first = Sample(40_000);
        byte[] second = Sample(300);
        byte[] body = [.. Gzip(first, "net:Optimal"), .. Member([]), .. Member(second, 31), .. Gzip(first, "net:NoCompression")];
        byte[] content = [.. first, .. second, .. first];
        foreach ((int piece, int room) in new[] { (int.MaxValue, 200_000), (int.MaxValue, 35_000), (1, 50_000), (100, 10), (7_000, 40_000) })
        {
            CodingEnd end = CodingDecoder.Decode(Coding.Gzip, body, _ => piece, room);
            Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"by {piece} into {room}: {end.Answer}");
        }

        byte[] small = [.. Member("ab"u8.ToArray()), .. Member([]), .. Member("cd"u8.ToArray())];
        for (int cut = 0; cut <= small.Length; cut++)
        {
            Assert.Equal("abcd"u8.ToArray(), CodingDecoder.Decode(Coding.Gzip, small, at => at < cut ? cut - at : int.MaxValue).Content);
        }

        foreach (byte[] behind in new byte[][] { new byte[512], [0], "garbage"u8.ToArray(), [0x8B, 0x1F] })
        {
            CodingEnd end = CodingDecoder.Decode(Coding.Gzip, [.. small, .. behind]);
            Assert.True(end.Answer == Coding.Done && end.Used == small.Length && end.Content.Length == 4);
            end = CodingDecoder.Decode(Coding.Gzip, [.. small, .. behind], _ => 3);
            Assert.True(end.Answer == Coding.Done && end.Used == small.Length && end.Content.Length == 4);
        }

        byte* block = stackalloc byte[78_912];
        byte* room8 = stackalloc byte[8];
        foreach (byte[] behind in new byte[][] { [0x1F, 0x8C], [0x1F, 0, 1, 2], [0x1F, .. small] })
        {
            byte[] padded = [.. small, .. behind];
            using var z = new GZipStream(new MemoryStream(padded), CompressionMode.Decompress);
            using var theirs = new MemoryStream();
            z.CopyTo(theirs);
            Assert.Equal("abcd"u8.ToArray(), theirs.ToArray());
            for (int piece = 1; piece <= padded.Length; piece++)
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Gzip, padded, _ => piece);
                Assert.True(end.Answer == Coding.Done && end.Used == small.Length + 1 && end.Content.Length == 4, $"by {piece}: {end.Answer}, {end.Used} used");
            }

            // and it has ended for good: with nothing more, or with a member that comes too late
            fixed (byte* body1 = padded, late = small)
            {
                Assert.Equal(0, Native.DecoderInit(block, 78_912, Coding.Gzip));
                foreach ((nint from, int length, int left) in new[] { ((nint)body1, padded.Length, behind.Length - 1), ((nint)late, 0, 0), ((nint)late, small.Length, small.Length) })
                {
                    var io = new DecoderIo { In = (byte*)from, InLeft = (nuint)length, Out = room8, OutLeft = 8 };
                    Assert.Equal(Coding.Done, Native.DecoderDecode(block, &io));
                    Assert.Equal((nuint)left, io.InLeft);
                }
            }
        }

        Assert.Equal(Coding.Input, CodingDecoder.Decode(Coding.Gzip, [.. small, 0x1F]).Answer);
        Assert.Equal(Coding.Input, CodingDecoder.Decode(Coding.Gzip, [.. small, 0x1F, 0x8B]).Answer);
        Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, [.. small, 0x1F, 0x8B, 7]).Answer);
        Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, [0, .. small]).Answer);        // (no member at all)
        Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, [0x1F, 0x8C, .. small]).Answer);
    }

    /// <summary>
    /// Members, frames, blocks and meta-blocks by the hundred thousand, every one of them empty: a content without an octet, and one eight times as long takes about eight times as long. (aiohttp: CVE-2026-128131, whose client went over
    /// what lay behind each of them once more, for seconds.)
    /// </summary>
    /// <param name="name">What there are so many of.</param>
    /// <param name="coding">The coding.</param>
    /// <param name="unit">One of them, its octets in hexadecimal digits.</param>
    /// <param name="before">What stands before them.</param>
    /// <param name="behind">What stands behind them.</param>
    [Theory]
    [InlineData("gzip's members", Coding.Gzip, "1F8B08000000000000030300 0000000000000000")]
    [InlineData("gzip's stored blocks", Coding.Gzip, "000000FFFF", "1F8B0800000000000003", "0300 0000000000000000")]
    [InlineData("zstd's frames", Coding.Zstd, "28B52FFD 20 00 010000")]
    [InlineData("zstd's frames that are passed over", Coding.Zstd, "502A4D18 00000000")]
    [InlineData("zstd's blocks", Coding.Zstd, "000000", "28B52FFD 00 50", "010000")]
    [InlineData("br's meta-blocks", Coding.Br, "06", "6300", "03")]
    public void TakesEmptyStreamsInItsStride(string name, uint coding, string unit, string before = "", string behind = "")
    {
        Platform.RequireLinuxX64();
        (double few, double many) = (Least(16_384), Least(8 * 16_384));
        Assert.True(many < 32 * few, $"{name}: {few:F3} ms, and {many:F3} ms for eight times as many");

        double Least(int units)
        {
            byte[] body = [.. Octets(before), .. Enumerable.Repeat(Octets(unit), units).SelectMany(octets => octets), .. Octets(behind)];
            double least = double.MaxValue;
            for (int i = 0; i < 5; i++)
            {
                double from = Mine();
                CodingEnd end = CodingDecoder.Decode(coding, body);
                least = Math.Min(least, Mine() - from);
                Assert.True(end is { Answer: Coding.Done, Content.Length: 0 } && end.Used == body.Length, $"{name}: {end.Answer} after {end.Used} of {body.Length}");
            }

            return least;
        }

        // Milliseconds of a processor that this thread has had. By the clock on the wall the longer run alone, several of the scheduler's turns long, took four times as long where three others stood in line with it.
        static double Mine()
        {
            long* time = stackalloc long[2];
            Assert.Equal(0, Native.ClockTime(3, time));                     // CLOCK_THREAD_CPUTIME_ID
            return (time[0] * 1e3) + (time[1] / 1e6);
        }

        static byte[] Octets(string digits) => Convert.FromHexString(digits.Replace(" ", "", StringComparison.Ordinal));
    }

    /// <summary>
    /// "deflate" is the ZLIB format (RFC 9110 8.4.1.2) with every window it can name and the check of its header, its method and
    /// its Adler-32; a preset dictionary is refused as one. A body that does not begin as one is raw DEFLATE.
    /// </summary>
    [Fact]
    public void TellsZlibFromRawDeflate()
    {
        Platform.RequireLinuxX64();
        byte[] content = Sample(2_000);
        byte[] raw = Raw(content, CompressionLevel.Optimal);
        Assert.NotEqual(8, raw[0] & 15);
        Assert.Equal(content, CodingDecoder.Decode(Coding.Deflate, raw).Content);
        for (int window = 0; window < 16; window++)
        {
            byte cmf = (byte)(window << 4 | 8);
            byte[] zlib = DeflateCraft.Zlib(raw, content, cmf);
            CodingEnd end = CodingDecoder.Decode(Coding.Deflate, zlib);
            Assert.Equal(window <= 7 ? Coding.Done : Coding.BadHeader, end.Answer);     // (a window of 32 KiB at the most)
            Assert.Equal(window <= 7 ? content : [], end.Content);
            zlib[1] ^= 1;
            Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Deflate, zlib).Answer);
        }

        // FDICT, with a right FCHECK
        byte[] dictionary = [0x78, (byte)(0x20 + ((31 - (((0x78 << 8) + 0x20) % 31)) % 31)), 1, 2, 3, 4, .. raw];
        Assert.Equal(Coding.BadDictionary, CodingDecoder.Decode(Coding.Deflate, dictionary).Answer);
        byte[] whole = DeflateCraft.Zlib(raw, content);
        for (int at = whole.Length - 4; at < whole.Length; at++)
        {
            byte[] broken = [.. whole];
            broken[at] ^= 0x80;
            CodingEnd end = CodingDecoder.Decode(Coding.Deflate, broken, _ => 100);
            Assert.Equal(Coding.BadCheck, end.Answer);
            Assert.Equal(content, end.Content);
        }
    }

    /// <summary>The streams that break one rule each, of the one-shot decoders' tests, by coding and name.</summary>
    /// <returns>Them.</returns>
    private static IEnumerable<(uint Coding, string Name, byte[] Body)> Broken() =>
    [
        .. ZlibTests.Malformed().Select(c => (Coding.Deflate, c.Key, c.Value)),
        .. BrotliTests.Malformed().Select(c => (Coding.Br, c.Key, c.Value)),
        .. ZstdTests.Malformed().Select(c => (Coding.Zstd, c.Key, c.Value.Frame)),
    ];

    /// <summary>
    /// Every stream of the one-shot decoders' tests that breaks one rule of its format is no whole body here either: refused, or,
    /// where only its end is missing, wanted more of, or whole up to octets that are not part of it; and the same octet by octet.
    /// Only the first octet of a ZLIB stream may make it raw DEFLATE, which is refused then for what it is.
    /// </summary>
    [Fact]
    public void RefusesWhatBreaksARule()
    {
        Platform.RequireLinuxX64();
        int count = 0;
        foreach ((uint coding, string name, byte[] body) in Broken())
        {
            CodingEnd end = CodingDecoder.Decode(coding, body);
            Assert.True(end.Answer is < 0 or Coding.Input || (end.Answer == Coding.Done && end.Used < body.Length), $"{coding}, {name}: {end.Answer}, {end.Used} of {body.Length} used");
            CodingEnd octets = CodingDecoder.Decode(coding, body, _ => 1, 1);
            Assert.True(end.Answer == octets.Answer && end.Content.AsSpan().SequenceEqual(octets.Content), $"{coding}, {name}: {end.Answer}, octet by octet {octets.Answer}");
            count++;
        }

        Assert.True(count > 120, $"{count} streams");
        Assert.Equal(Coding.BadWindow, CodingDecoder.Decode(Coding.Br, BrotliTests.Malformed()["the large-window header"]).Answer);
        Assert.Equal(Coding.BadDictionary, CodingDecoder.Decode(Coding.Zstd, ZstdTests.Malformed()["a dictionary id of 4 octets"].Frame).Answer);
        Assert.Equal(Coding.BadCheck, CodingDecoder.Decode(Coding.Zstd, ZstdTests.Malformed()["a checksum that differs"].Frame).Answer);
        Assert.Equal(Coding.BadCheck, CodingDecoder.Decode(Coding.Zstd, ZstdTests.Malformed()["a content size of 4 octets that differs"].Frame).Answer);
        Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Zstd, ZstdTests.Malformed()["a wrong magic"].Frame).Answer);
    }

    /// <summary>
    /// What the formats allow and no encoder in the tests writes: the crafted streams of the one-shot decoders' tests - Brotli's
    /// window sizes, metadata, block switches and transformed words, zstd's header forms, literals, tables, repeat offsets -
    /// become their content, whole, octet by octet, and into rooms of one octet.
    /// </summary>
    [Fact]
    public void TakesWhatTheFormatsAllow()
    {
        Platform.RequireLinuxX64();
        foreach ((string name, (byte[] stream, byte[] output)) in BrotliTests.Edges())
        {
            foreach ((int piece, int room) in new[] { (int.MaxValue, 100_000), (1, 5_000), (3, 97) })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Br, stream, _ => piece, room);
                Assert.True(end.Answer == Coding.Done && output.AsSpan().SequenceEqual(end.Content), $"br, {name}, by {piece}: {end.Answer}");
            }
        }

        foreach ((string name, ZstdTests.Edge edge) in ZstdTests.Edges())
        {
            foreach ((int piece, int room) in new[] { (int.MaxValue, 100_000), (1, 5_000), (3, 97) })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Zstd, edge.Frame, _ => piece, room);
                if (name == "a windowLog of 31")
                {
                    Assert.Equal(Coding.BadWindow, end.Answer);             // (RFC 9659's limit, which certificates do not have)
                    continue;
                }

                Assert.True(end.Answer == Coding.Done && edge.Output.AsSpan().SequenceEqual(end.Content), $"zstd, {name}, by {piece}: {end.Answer}");
            }
        }
    }

    /// <summary>
    /// Frames back to back are one content (RFC 8878 3), skippable ones passed over, whose size is up to 2^32 - 1; an octet that
    /// begins no frame ends the body before it. Without any other a skippable frame is a body of nothing.
    /// </summary>
    [Fact]
    public void JoinsFrames()
    {
        Platform.RequireLinuxX64();
        byte[] first = Sample(150_000);
        byte[] skip = [0x5A, 0x2A, 0x4D, 0x18, 5, 0, 0, 0, 0x28, 0xB5, 0x2F, 0xFD, 0];
        byte[] body = [.. skip, .. SystemZstd.Compress(first, 3, 0, true, false, false), .. skip, .. skip, .. SystemZstd.Compress([], 1, 0, false, true, false),
                       .. SystemZstd.Compress(Sample(100), 19, 0, true, true, false)];
        byte[] content = [.. first, .. Sample(100)];
        foreach ((int piece, int room) in new[] { (int.MaxValue, 200_000), (1_000, 1_000), (77, 5_000) })
        {
            CodingEnd end = CodingDecoder.Decode(Coding.Zstd, body, _ => piece, room);
            Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"by {piece} into {room}: {end.Answer}");
        }

        CodingEnd nothing = CodingDecoder.Decode(Coding.Zstd, skip, _ => 1);
        Assert.True(nothing.Answer == Coding.Done && nothing.Content.Length == 0);
        Assert.Equal(Coding.Input, CodingDecoder.Decode(Coding.Zstd, [0x50, 0x2A, 0x4D, 0x18, 0xFF, 0xFF, 0xFF, 0xFF, .. new byte[5_000]], _ => 999).Answer);
        foreach (byte behind in new byte[] { 0, 0x27, 0x29, 0x4F, 0x60, 0xFF })
        {
            CodingEnd end = CodingDecoder.Decode(Coding.Zstd, [.. body, behind, 0xB5, 0x2F, 0xFD]);
            Assert.True(end.Answer == Coding.Done && end.Used == body.Length, $"0x{behind:x2} behind it: {end.Answer}");
        }

        Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Zstd, [.. body, 0x28, 0xB5, 0x2F, 0xFE]).Answer);
        Assert.Equal(Coding.Input, CodingDecoder.Decode(Coding.Zstd, [.. body, 0x5F]).Answer);
    }

    /// <summary>
    /// Compressed blocks that break one rule and have no other fault, so that a decoder without the rule would take them, or look where nothing is:
    /// each is refused, by libzstd too, and gives nothing; beside each stands its twin that keeps the rule. The Huffman weights (RFC 8878 4.2.1), the
    /// mark that ends a bitstream (4.1.2), a table of one symbol (3.1.1.3.2.1) and the sizes of literals (3.1.1.3.1).
    /// </summary>
    [Fact]
    public void RefusesZstandardsFaultsByEachRuleAlone()
    {
        Platform.RequireLinuxX64();
        var random = new Random(3_1_1);
        var blocks = new List<(string Name, byte[] Good, byte[] Bad)>();

        // weights that an FSE table codes, in two states that take turns, the last ones first
        static byte[] Coded(short[] counts, int[] weights)
        {
            var table = new FseTable(counts, 5);
            uint[] states = new uint[2];
            (states[(weights.Length - 1) & 1], states[weights.Length & 1]) = (table.Init(weights[^1]), table.Init(weights[^2]));
            var bits = new BitWriter();
            for (int i = weights.Length - 3; i >= 0; i--)
            {
                table.Encode(bits, ref states[i & 1], weights[i]);
            }

            bits.Add(states[1], 5);
            bits.Add(states[0], 5);
            byte[] coded = [.. Description(counts, 5), .. bits.Close()];
            return [(byte)coded.Length, .. coded];
        }

        // 2, 1, 1, and 17 where 1 is meant, which has the same low four bits
        byte[] Weights(int odd)
        {
            short[] counts = new short[Math.Max(odd, 2) + 1];
            counts[1] = (short)(odd == 1 ? 21 : 11);
            counts[2] = 11;
            counts[odd] = (short)(odd == 1 ? 21 : 10);
            return Coded(counts, [2, 1, odd]);
        }

        static HuffmanCode Tree(params int[] weights) => FromWeights([.. weights, .. new int[256 - weights.Length]]);
        static byte[] Literals(byte[] description, HuffmanCode code, byte[] literals)
        {
            byte[] stream = HuffmanStream(code, literals);
            return [.. HuffmanHeader(2, 0, literals.Length, description.Length + stream.Length), .. description, .. stream];
        }

        HuffmanCode four = Tree(2, 1, 1, 3);
        byte[] drawn = [.. Enumerable.Range(0, 50).Select(_ => (byte)random.Next(4))];
        blocks.Add(("a weight of 17", [.. Literals(Weights(1), four, drawn), .. Sequences([])], [.. Literals(Weights(17), four, drawn), .. Sequences([])]));

        // the weights of all 256 literals but the last one, whose own is what is missing, and 145 more: of literals that there are not
        int[] all = [.. Enumerable.Repeat(1, 126), .. Enumerable.Repeat(2, 129)];
        random.Shuffle(all);
        byte[] some = new byte[60];
        random.NextBytes(some);
        blocks.Add(("400 weights", [.. Literals(Coded([0, 16, 16], all), Tree([.. all, 8]), some), .. Sequences([])],
                    [.. Literals(Coded([0, 16, 16], [.. all, .. all[..145]]), Tree([.. all, 8]), some), .. Sequences([])]));

        // as they are, an odd number of them, with codes of 12 bits, which the reference takes, and of 13
        HuffmanCode Long(int most) => Tree([.. Enumerable.Range(0, most).Select(i => most - i), 1]);
        byte[] Rare(int most) => [.. Enumerable.Range(0, 100).Select(_ => (byte)random.Next(most + 1))];
        blocks.Add(("codes of 13 bits", [.. HuffmanLiterals(Rare(12), Long(12)), .. Sequences([])], [.. HuffmanLiterals(Rare(13), Long(13)), .. Sequences([])]));

        // the same three codes with every weight one more, so that none is of the least: no encoder's tree is so, and zstd refuses it
        byte[] threes = [.. Enumerable.Range(0, 60).Select(_ => (byte)random.Next(3))];
        blocks.Add(("no literal of the least weight", [.. HuffmanLiterals(threes, Tree(1, 1, 2)), .. Sequences([])], [.. HuffmanLiterals(threes, Tree(2, 2, 3)), .. Sequences([])]));

        // literals that the sequences take one more of than there are: the only sequence, and the 70th of 100, which a loop reads
        Sequence[] Taking(int count, int literals) => [.. Enumerable.Range(0, count).Select(i => new Sequence(i == count * 7 / 10 ? literals : 1, 3 + (i % 5), 50 + (i % 40)))];
        byte[] taken = threes[..32];
        blocks.Add(("a literal more than there are", [.. RawLiterals(taken[..5]), .. Sequences(Taking(1, 5))], [.. RawLiterals(taken[..5]), .. Sequences(Taking(1, 6))]));
        byte[] hundred = [.. threes, .. threes];
        blocks.Add(("a literal more than there are, by a loop", [.. RawLiterals(hundred), .. Sequences(Taking(100, 21))], [.. RawLiterals(hundred[..90]), .. Sequences(Taking(100, 21))]));

        // a stream of 16 bits, whose mark is all there is in the last octet, and the same without it: literals, and a sequence's offset
        byte[] marked = [.. HuffmanLiterals([0, 1, 1, 0, 1, 0, 0, 1, 1, 1, 0, 1, 0, 0, 0, 1], Tree(1, 1)), .. Sequences([])];
        Assert.Equal(1, marked[^2]);
        blocks.Add(("a stream of literals without its mark", marked, [.. marked[..^2], 0, 0]));
        byte[] offset = [.. RawLiterals([]), .. Sequences([new Sequence(0, 3, 256 + 77)], TableMode.Rle, TableMode.Rle, TableMode.Rle)];
        Assert.Equal(1, offset[^1]);
        blocks.Add(("a sequences' bitstream without its mark", offset, [.. offset[..^1], 0]));

        // a table of one symbol that its alphabet does not have, with literals and bits enough for whatever it may be taken for
        byte[] many = new byte[300];
        random.NextBytes(many);
        foreach ((int place, int last, string name) in new[] { (0, 35, "literal length"), (1, 31, "offset"), (2, 52, "match length") })
        {
            byte[] tables = [0, 8, 0];                                      // (no literals, an offset of 256 + 8 bits, 3 octets)
            byte[] With(int symbol, params byte[] extra)
            {
                byte[] three = [.. tables];
                three[place] = (byte)symbol;
                return [.. RawLiterals(many), 1, 1 << 6 | 1 << 4 | 1 << 2, .. three, .. extra, 1];
            }

            foreach (int past in new[] { last + 1, last + 2, 255 })
            {
                blocks.Add(($"a {name} code of {past}", With(tables[place], 77), With(past, 77)));
                blocks.Add(($"a {name} code of {past}, more bits", With(tables[place], 77), With(past, 0, 77)));
                blocks.Add(($"a {name} code of {past}, fewer bits", With(tables[place], 77), With(past)));
            }
        }

        // more literals than a block may make: as one octet repeated they take four; and streams that go on past the block, to where nothing is
        blocks.Add(("1,048,575 literals", [.. RleLiterals(7, 1_024, 3), .. Sequences([])], [.. RleLiterals(7, 1_048_575, 3), .. Sequences([])]));
        byte[] four4 = [.. HuffmanLiterals(drawn, four, fourStreams: true), .. Sequences([])];
        int jump = 3 + DirectDescription(four).Length;
        for (int stream = 0; stream < 3; stream++)
        {
            byte[] past = [.. four4];
            past[jump + (2 * stream) + 1] = 8;                              // (2,048 octets more)
            blocks.Add(($"stream {stream + 1} past the block", four4, past));
        }

        byte[] before = new byte[1_000];                                    // (something for the offsets to reach)
        random.NextBytes(before);
        foreach ((string name, byte[] good, byte[] bad) in blocks)
        {
            byte[] start = [.. Header(null, 10), .. ZstdCraft.Raw(before, last: false)];
            byte[] whole = [.. start, .. Compressed(good)];
            byte[]? content = SystemZstd.Decompress(whole);
            Assert.True(content != null, $"libzstd refuses the twin of {name}");
            byte[] broken = [.. start, .. Compressed(bad)];
            Assert.True(SystemZstd.Decompress(broken) == null, $"libzstd takes {name}");
            byte[] behind = new byte[40];                                   // (with so many octets behind it a block is read where it lies)
            foreach (int piece in new[] { int.MaxValue, 900, 1 })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Zstd, whole, _ => piece);
                Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"not {name}, by {piece}: {end.Answer}");
                foreach (byte[] body in new byte[][] { broken, [.. broken, .. behind] })
                {
                    end = CodingDecoder.Decode(Coding.Zstd, body, _ => piece);
                    Assert.True(end.Answer == Coding.BadData && before.AsSpan().SequenceEqual(end.Content), $"{name}, by {piece}: {end.Answer} after {end.Content.Length}");
                }
            }
        }
    }

    /// <summary>
    /// Nothing of a frame goes into the next one (RFC 8878 3.1.1.3.2.1, 3.1.1.5, 4.2.1): a block that repeats a table of the sequences or takes the
    /// Huffman table of the one before, which is right behind another block of its frame, is refused where it is the first of its own, though
    /// a frame before it had such tables; and the three last offsets are 1, 4 and 8 again.
    /// </summary>
    [Fact]
    public void BeginsEachFrameAnew()
    {
        Platform.RequireLinuxX64();
        byte[] some = Sample(300);
        byte[] letters = [.. some.Select(octet => (byte)('a' + (octet % 7)))];
        HuffmanCode code = ZstdCraft.Code(letters);
        var again = new TableMode(3);
        var one = new Sequence(0, 5, 9 + 3);
        byte[] start = [.. Header(null, 10), .. ZstdCraft.Raw(some, last: false)];
        byte[] tables = Compressed([.. HuffmanLiterals(letters, code), .. Sequences([one, one])], last: false);
        (string Name, byte[] Block)[] later =
        [
            ("the literal lengths' table", Compressed([.. RawLiterals([]), .. Sequences([one, one], literalLengths: again)])),
            ("the offsets' table", Compressed([.. RawLiterals([]), .. Sequences([one, one], offsets: again)])),
            ("the match lengths' table", Compressed([.. RawLiterals([]), .. Sequences([one, one], matchLengths: again)])),
            ("the literals' table", Compressed([.. HuffmanLiterals(letters, code, treeless: true), .. Sequences([])])),
        ];
        foreach ((string name, byte[] block) in later)
        {
            byte[] good = [.. start, .. tables, .. block];
            byte[]? content = SystemZstd.Decompress(good);
            Assert.True(content != null, $"libzstd refuses {name} again");
            CodingEnd end = CodingDecoder.Decode(Coding.Zstd, good);
            Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"{name} again: {end.Answer}");
            byte[] bad = [.. start, .. block];
            Assert.True(SystemZstd.Decompress(bad) == null, $"libzstd takes {name} without one before");
            foreach (int piece in new[] { int.MaxValue, 100 })
            {
                end = CodingDecoder.Decode(Coding.Zstd, [.. good, .. bad], _ => piece);
                Assert.True(end.Answer == Coding.BadData && end.Content.AsSpan().SequenceEqual((byte[])[.. content, .. some]), $"{name} of the frame before, by {piece}: {end.Answer} after {end.Content.Length}");
            }
        }

        // a first sequence with literals before it that names the last offset: 1; the second: 4; the third: 8 (3.1.1.5)
        for (int offset = 1; offset <= 3; offset++)
        {
            byte[] frame = [.. start, .. Compressed([.. RawLiterals([1, 2, 3]), .. Sequences([new Sequence(3, 5, offset), new Sequence(0, 7, 200 + 3)])])];
            byte[]? content = SystemZstd.Decompress(frame);
            Assert.NotNull(content);
            CodingEnd end = CodingDecoder.Decode(Coding.Zstd, [.. frame, .. frame, .. frame]);
            Assert.True(end.Answer == Coding.Done && end.Content.AsSpan().SequenceEqual((byte[])[.. content, .. content, .. content]), $"offset {offset}: {end.Answer}");
        }
    }

    /// <summary>
    /// A decoder that a frame's window went round in is parted anew for the next frame, whose blocks are larger and whose window is smaller for
    /// it, and is carried to another block all through it: no more goes along than there is.
    /// </summary>
    [Fact]
    public void CarriesAFrameBehindOneThatWentRound()
    {
        Platform.RequireLinuxX64();
        var random = new Random(8_879);
        var body = new List<byte>();
        var content = new List<byte>();
        foreach ((int log, int blocks, int size) in new[] { (16, 10, 65_536), (17, 5, 1_000), (10, 9, 1_000), (17, 3, 1_000), (16, 9, 60_000), (18, 2, 131_072) })
        {
            body.AddRange(Header(null, log));
            for (int i = 0; i < blocks; i++)
            {
                byte[] block = new byte[size];
                random.NextBytes(block);
                body.AddRange(ZstdCraft.Raw(block, last: i == blocks - 1));
                content.AddRange(block);
            }
        }

        byte[] expected = [.. content];
        foreach ((int piece, int room) in new[] { (20_000, 30_000), (333, 100_000), (100_000, 1_000) })
        {
            CodingEnd end = CodingDecoder.Decode(Coding.Zstd, [.. body], _ => piece, room, moving: true);
            Assert.True(end.Answer == Coding.Done && expected.AsSpan().SequenceEqual(end.Content), $"by {piece} into {room}: {end.Answer}, {end.Content.Length} of {expected.Length}");
        }
    }

    /// <summary>
    /// A frame of smaller blocks than the one before has less of the memory to gather them in, and more window. A decoder that is carried
    /// elsewhere late in such a frame, into no more than it says it needs, takes this frame's parts along: with as much to gather in as the
    /// frame before had asked for, the window would end before what it holds does. So it is whether the caller gave what was asked for, or
    /// called again as it was, with all of the block by then, which does without.
    /// </summary>
    [Fact]
    public void CarriesAFrameThatGathersLessThanTheOneBefore()
    {
        Platform.RequireLinuxX64();
        const int Asked = 350_912;                                          // the least window, and what gathers a block of 128 KiB
        const int Last = 2_000;                                             // the last block's octets, which come after the move
        var random = new Random(8_880);
        byte[] Some(int length)
        {
            byte[] octets = new byte[length];
            random.NextBytes(octets);
            return octets;
        }

        static byte[] Blocks(byte[] content, int size) => [.. content.Chunk(size).SelectMany((block, i) => ZstdCraft.Raw(block, last: (i + 1) * size >= content.Length))];

        // begun in so many octets: what stands before, a frame whose one block comes in two pieces and is asked for, and the frame behind it
        void Late(long size, bool given, byte[] before, byte[] asking, byte[] behind, byte[] expected)
        {
            byte[] body = [.. before, .. asking, .. behind];
            byte[] content = new byte[expected.Length];
            using var begun = new CodingRoom(size);
            using var larger = new CodingRoom(Asked);
            using var other = new CodingRoom(Asked);
            fixed (byte* octets = body, output = content)
            {
                byte* d = begun.End - size;
                Assert.Equal(0, Native.DecoderInit(d, (nuint)size, Coding.Zstd));
                var io = new DecoderIo { In = octets, InLeft = (nuint)(before.Length + 1_000), Out = output, OutLeft = (nuint)content.Length };
                Assert.Equal(Coding.Room, Native.DecoderDecode(d, &io));
                Assert.Equal((nuint)Asked, Native.DecoderWanted(d));
                if (given)
                {
                    size = Asked;
                    Assert.Equal(0, Native.DecoderMove(larger.End - size, (nuint)size, d));
                    d = larger.End - size;
                }

                io.InLeft = (nuint)(octets + body.Length - io.In) - Last;
                Assert.Equal(Coding.Input, Native.DecoderDecode(d, &io));
                Assert.Equal((nuint)size, Native.DecoderWanted(d));
                byte* moved = other.End - size;
                Assert.Equal(0, Native.DecoderMove(moved, (nuint)size, d));
                io.InLeft = Last;
                Assert.Equal(Coding.Done, Native.DecoderDecode(moved, &io));
            }

            Assert.Equal(expected, content);
        }

        // blocks of 64 KiB, three of which fill the window they get
        byte[] first = Some(49_990);
        byte[] second = Some((3 * 65_536) + Last);
        Late(129_536, given: true, [], [.. Header(49_990, 17), .. Compressed([.. RawLiterals(first), 0])], [.. Header(null, 16), .. Blocks(second, 65_536)], [.. first, .. second]);

        // a frame of 32 KiB blocks parts the memory first, and leaves the next one the least window there is; the last one's blocks, of 28 KiB at the
        // most, leave it 74,240 octets
        byte[] little = Some(10);
        byte[] large = Some(65_900);
        byte[] behind = Some((3 * 24_000) + Last);
        Late(154_304, given: false, [.. Header(null, 15), .. ZstdCraft.Raw(little)], [.. Header(65_900, 17), .. Compressed([.. RawLiterals(large), 0])],
             [.. Header(null, 14, mantissa: 6), .. Blocks(behind, 24_000)], [.. little, .. large, .. behind]);
    }

    /// <summary>
    /// A small block that may make more than the window has free is tried all the same, and done again from its beginning once there is more
    /// memory. It has to begin with the last offsets that it began with at first (3.1.1.5), wherever it turned out not to fit: in a match,
    /// or in the literals behind its last sequence, when it has had offsets of its own. With those, the offsets that it repeats would copy
    /// other octets, and only a checksum would tell.
    /// </summary>
    [Fact]
    public void DoesABlockAgainWithTheOffsetsItBeganWith()
    {
        Platform.RequireLinuxX64();
        byte[] start = new byte[1_000];
        new Random(3_1_1_5).NextBytes(start);
        // three offsets; then blocks of a few octets that go back to each of them before they have two of their own, and make more than 66,000 octets, where
        // the window that a decoder begins with has 65,033 free. (The frame has no content size, so nothing says that they do)
        byte[] before = [.. Header(null, 17), .. ZstdCraft.Raw(start, last: false),
                         .. Compressed([.. RawLiterals([]), .. Sequences([new Sequence(0, 5, 100 + 3), new Sequence(0, 5, 200 + 3), new Sequence(0, 5, 300 + 3)])], last: false)];
        Sequence[] back = [new Sequence(1, 9, 3), new Sequence(1, 9, 3), new Sequence(1, 9, 3), new Sequence(1, 9, 400 + 3), new Sequence(1, 9, 500 + 3)];
        foreach ((string where, byte[] block) in new[]
                 {
                     ("the last literals", Compressed([.. RleLiterals(7, 66_000), .. Sequences(back)])),
                     ("a match", Compressed([.. RleLiterals(7, 10), .. Sequences([.. back, new Sequence(1, 66_000, 1)])])),
                     ("a match's literals", Compressed([.. RleLiterals(7, 66_000), .. Sequences([.. back, new Sequence(65_990, 9, 1)])])),
                 })
        {
            byte[] body = [.. before, .. block];
            byte[]? content = SystemZstd.Decompress(body);
            Assert.NotNull(content);
            foreach (int piece in new[] { int.MaxValue, 700, 1 })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Zstd, body, _ => piece, 5_000);
                Assert.True(end.Answer == Coding.Done && end.Wanted > Rooms[Coding.Zstd], $"{where}, by {piece}: {end.Answer}, {end.Wanted} wanted");
                Assert.True(content.AsSpan().SequenceEqual(end.Content), $"{where} did not fit, by {piece}: the first {content.AsSpan().CommonPrefixLength(end.Content)} of {content.Length} octets right");
            }
        }
    }

    /// <summary>
    /// A window has eighths (3.1.1.1.2: Window_Size is the power of two and Mantissa eighths of it more): for each of the eight a copy from as far
    /// back as that is taken, and one from an octet farther refused, which libzstd takes as long as its buffer happens to reach so far.
    /// </summary>
    [Fact]
    public void ReachesTheEighthsOfAWindow()
    {
        Platform.RequireLinuxX64();
        byte[] start = new byte[2_000];
        new Random(1_1_1_2).NextBytes(start);
        for (int eighths = 0; eighths < 8; eighths++)
        {
            int window = 1_024 + (128 * eighths);
            byte[] Frame(int offset) => [.. Header(null, 10, mantissa: eighths), .. ZstdCraft.Raw(start[..1_000], last: false), .. ZstdCraft.Raw(start[1_000..], last: false),
                                         .. Compressed([.. RawLiterals([]), .. Sequences([new Sequence(0, 9, offset + 3)])])];
            byte[]? content = SystemZstd.Decompress(Frame(window));
            Assert.NotNull(content);
            Assert.Equal(start.AsSpan(2_000 - window, 9), content.AsSpan(2_000));
            CodingEnd end = CodingDecoder.Decode(Coding.Zstd, Frame(window));
            Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"{eighths} eighths: {end.Answer}");
            end = CodingDecoder.Decode(Coding.Zstd, Frame(window + 1));
            Assert.True(end.Answer == Coding.BadData && start.AsSpan().SequenceEqual(end.Content), $"{eighths} eighths and an octet: {end.Answer}");
        }
    }

    /// <summary>
    /// A window of 8 MiB is taken, and what lies 8 MiB back is reached (RFC 9659 3): a frame of 8 MiB of raw blocks behind which a
    /// match copies the frame's first octets, before and after the decoder's window goes round. A frame that names a larger
    /// window, by an eighth or as a single segment of one octet more, is refused as such, and so is an offset past the window it
    /// names. The memory that takes is httpasm.h's figure.
    /// </summary>
    [Fact]
    [Requirement("RFC9659-3-1#1")]
    public void SupportsAWindowOf8MiB()
    {
        Platform.RequireLinuxX64();
        const int Window = 8 << 20;
        const int BlockSize = 128 << 10;
        var random = new Random(8878);
        byte[] piece = new byte[BlockSize];
        var frame = new MemoryStream();
        var content = new MemoryStream();
        frame.Write(Header(null, 23));
        void AddRaw()
        {
            random.NextBytes(piece);
            frame.Write(ZstdCraft.Raw(piece, last: false));
            content.Write(piece);
        }

        // a match of 1,000 octets from exactly the window's reach: its Offset_Value is the offset and 3
        void AddMatch(int offset, bool last)
        {
            byte[] block = [.. RawLiterals([]), .. Sequences([new Sequence(0, 1_000, offset + 3)], offsets: TableMode.Rle)];
            frame.Write(Compressed(block, last));
            content.Write(content.ToArray().AsSpan((int)content.Length - offset, 1_000));
        }

        for (int i = 0; i < Window / BlockSize; i++)
        {
            AddRaw();
        }

        AddMatch(Window, last: false);
        for (int i = 0; i < 90; i++)                                        // (past the window's end, and round it)
        {
            AddRaw();
            AddMatch(Window, last: i == 89);
        }

        byte[] body = frame.ToArray();
        CodingEnd end = CodingDecoder.Decode(Coding.Zstd, body, _ => 100_000, 60_000);
        Assert.Equal(Coding.Done, end.Answer);
        Assert.True(content.ToArray().AsSpan().SequenceEqual(end.Content));
        Assert.Equal(9_067_200, end.Wanted);

        // 8 MiB as a single segment, and an octet more
        byte[] zeros = [.. Enumerable.Range(0, Window / BlockSize).SelectMany(i => Rle(0, BlockSize, last: i == Window / BlockSize - 1))];
        Assert.Equal(Window, CodingDecoder.Decode(Coding.Zstd, [.. Header(Window), .. zeros]).Content.Length);
        Assert.Equal(Coding.BadWindow, CodingDecoder.Decode(Coding.Zstd, [.. Header(Window + 1), .. zeros]).Answer);
        Assert.Equal(Coding.BadWindow, CodingDecoder.Decode(Coding.Zstd, [.. Header(null, 23, mantissa: 1), .. zeros]).Answer);
        Assert.Equal(Coding.BadWindow, CodingDecoder.Decode(Coding.Zstd, [.. Header(null, 41, mantissa: 7), .. zeros]).Answer);

        // an offset past a window of 1 KiB, though there is as much content
        byte[] beyond(int offset) => [.. Header(null, 10), .. ZstdCraft.Raw(new byte[1_024], last: false), .. ZstdCraft.Raw(new byte[1_024], last: false),
                                      .. Compressed([.. RawLiterals([]), .. Sequences([new Sequence(0, 3, offset + 3)])])];
        Assert.Equal(Coding.Done, CodingDecoder.Decode(Coding.Zstd, beyond(1_024)).Answer);
        Assert.Equal(Coding.BadData, CodingDecoder.Decode(Coding.Zstd, beyond(1_025)).Answer);
    }

    /// <summary>
    /// What a decoder holds is what httpasm.h says: gzip and deflate what they begin with; br and zstd begin with little and ask for more
    /// only when the body needs it, never for more than its header names and the format allows. A caller that will not give it stops there, with
    /// every octet before that point; and a block kept from a large body serves the next one without any asking.
    /// </summary>
    [Fact]
    public void AsksForNoMoreMemoryThanItSays()
    {
        Platform.RequireLinuxX64();
        foreach ((uint coding, long room) in Rooms)
        {
            Assert.Equal((nuint)room, Native.DecoderRoom(coding));
        }

        foreach (uint coding in new uint[] { 0, 5, 256, uint.MaxValue })
        {
            Assert.Equal((nuint)0, Native.DecoderRoom(coding));
        }

        byte[] noise = new byte[100_000];
        new Random(400).NextBytes(noise);
        byte[] large = [.. Sample(400_000), .. noise, .. Sample(900_000)];
        foreach ((uint coding, byte[] body, string name) in Bodies(large).Append((Coding.Br, BrotliTests.Encode(large, 5, 17), "br, a window of 128 KiB")))
        {
            CodingEnd end = CodingDecoder.Decode(coding, body, _ => 16_384, 16_384);
            Assert.True(end.Answer == Coding.Done && large.AsSpan().SequenceEqual(end.Content), name);
            Assert.True(coding is Coding.Br or Coding.Zstd || end.Wanted == Rooms[coding], $"{name} wanted {end.Wanted}");
            CodingEnd refused = CodingDecoder.Decode(coding, body, _ => 16_384, 16_384, most: Rooms[coding]);
            if (end.Wanted > Rooms[coding])
            {
                Assert.Equal(Coding.Room, refused.Answer);
                Assert.True(large.AsSpan().StartsWith(refused.Content), $"{name}, no more memory: other octets");
                CodingEnd kept = CodingDecoder.Decode(coding, body, _ => 16_384, 16_384, most: end.Wanted, first: end.Wanted);
                Assert.True(kept.Answer == Coding.Done && large.AsSpan().SequenceEqual(kept.Content), $"{name} in a block that was kept: {kept.Answer}, {kept.Wanted} wanted, there were {end.Wanted}");
                foreach (long first in new[] { end.Wanted, 3_000_016 })
                {
                    // (carried into the least it says, over and over, it may have to ask again for what it gave up)
                    CodingEnd moved = CodingDecoder.Decode(coding, body, _ => 9_999, 16_384, moving: true, first: first);
                    Assert.True(moved.Answer == Coding.Done && large.AsSpan().SequenceEqual(moved.Content), $"{name} from {first} octets on: {moved.Answer}");
                }
            }
            else
            {
                Assert.True(refused.Answer == Coding.Done, $"{name}: {refused.Answer} without more memory than {Rooms[coding]}, {end.Wanted} wanted in the end");
            }
        }

        // blocks of zstd that are as large as they get, compressed and not: literals of 64 values, codes of 6 bits, no matches
        byte[] dense = new byte[400_000];
        var random = new Random(64);
        for (int i = 0; i < dense.Length; i++)
        {
            dense[i] = (byte)random.Next(64);
        }

        byte[] thick = SystemZstd.Compress(dense, 3, 0, checksum: false, contentSize: false, longDistance: false);
        Assert.InRange(thick.Length, 295_000, 310_000);
        CodingEnd filled = CodingDecoder.Decode(Coding.Zstd, thick, _ => 16_384, 16_384);
        Assert.True(filled.Answer == Coding.Done && dense.AsSpan().SequenceEqual(filled.Content), $"dense: {filled.Answer}");
        filled = CodingDecoder.Decode(Coding.Zstd, thick, _ => 16_384, 16_384, most: filled.Wanted, first: filled.Wanted);
        Assert.True(filled.Answer == Coding.Done && dense.AsSpan().SequenceEqual(filled.Content), $"dense, in a block that was kept: {filled.Answer}, {filled.Wanted} wanted");

        // a page of 60 KiB needs nothing more, but where the header names a content larger than the first window
        byte[] page = Sample(60_000);
        foreach ((uint coding, byte[] body, string name) in Bodies(page))
        {
            Assert.True(CodingDecoder.Decode(coding, body, _ => 16_384, 16_384, most: Rooms[coding]).Answer == Coding.Done, name);
        }

        // a header of a few octets asks for the largest window br has, with nothing behind it
        CodingEnd claim = CodingDecoder.Decode(Coding.Br, new BrotliCraft(24).Meta(1 << 24).ToArray());
        Assert.Equal((Coding.Input, 17_051_968L), (claim.Answer, claim.Wanted));

        byte* nothing = stackalloc byte[16];
        using var little = new CodingRoom(200_000);
        foreach ((uint coding, long room) in Rooms)
        {
            Assert.Equal(-22, Native.DecoderInit(little.End - (room - 1), (nuint)(room - 1), coding));
        }

        Assert.Equal(-22, Native.DecoderInit(nothing, 1 << 30, 0));
        Assert.Equal(-22, Native.DecoderInit(nothing, 1 << 30, 5));
    }

    /// <summary>
    /// The most that br ever asks for is what httpasm.h says: a window of 16 MiB and 768 prefix codes, 256 of each kind, whose
    /// tables are nearly as large as such tables can be. The stream is whole - a stored meta-block, then 16 MiB of one octet, which
    /// one command copies -, and the reference takes it as well. Nor does it ask for more behind another 22 MiB, in a block that had
    /// the most from the beginning, or was given it at the first asking: the window never has what those tables may want.
    /// </summary>
    [Fact]
    public void HoldsAsMuchAsAStreamCanMakeIt()
    {
        Platform.RequireLinuxX64();
        const int Length = 1 << 24;
        byte[] before = Sample(1_000);
        // each code has one symbol, or two, of a few bits, and all others longer than what a first table is read by, in what
        // the few leave: so many of them of one length, and the rest of the next one, that they fill it
        static int[] Lengths(int alphabet, params (int Symbol, int Length)[] few)
        {
            int[] lengths = new int[alphabet];
            int space = 1 << 15;
            foreach ((int symbol, int length) in few)
            {
                lengths[symbol] = length;
                space -= 1 << (15 - length);
            }

            int others = alphabet - few.Length;
            int longest = Enumerable.Range(1, 15).First(l => space >> (15 - l) >= others);
            int shorter = (space >> (15 - longest)) - others;
            for (int symbol = 0; symbol < alphabet; symbol++)
            {
                if (lengths[symbol] == 0)
                {
                    lengths[symbol] = shorter-- > 0 ? longest - 1 : longest;
                }
            }

            return lengths;
        }

        const int Command = 384 + (1 << 3) + 7;                             // an insert of 1, a copy with 24 extra bits
        const int DistanceOne = 16;                                         // (the first of the direct distances)
        BrotliCraft craft = new BrotliCraft(24).Stored(before);
        craft.Meta(Length).Number(1).Number(256);
        craft.Simple(258, 1);                                               // the commands' block types and counts: never used
        craft.Simple(26, 25);
        craft.Add(0, 24).Number(1);
        craft.Add(3, 2).Add(15, 4).Add(0, 2);                               // NPOSTFIX 3, NDIRECT 120, a context mode
        craft.Number(256).Add(0, 1).Simple(256, 0);                         // the literals' context map: all zeros
        craft.Add(0, 1).Number(256).Add(0, 1).Simple(256, 0);               // the distances'
        craft.Add(0, 1);
        var literals = new (int, int)[256][];
        var commands = new (int, int)[256][];
        var distances = new (int, int)[256][];
        for (int i = 0; i < 256; i++)
        {
            literals[i] = craft.Complex(Lengths(256, ('a', 1), ('b', 2)));
        }

        for (int i = 0; i < 256; i++)
        {
            commands[i] = craft.Complex(Lengths(704, (Command, 1)));
        }

        for (int i = 0; i < 256; i++)
        {
            distances[i] = craft.Complex(Lengths(520, (DistanceOne, 1)));
        }

        craft.Symbol(commands[0][Command]).Add(Length - 1 - 2118, 24).Symbol(literals[0]['a']).Symbol(distances[0][DistanceOne]);
        byte[] body = craft.ToArray();
        byte[]? reference = BrotliTests.Reference(body, before.Length + Length);
        Assert.NotNull(reference);
        Assert.True(reference.AsSpan().StartsWith(before) && reference.Length == before.Length + Length && !reference.AsSpan(before.Length).ContainsAnyExcept((byte)'a'));
        CodingEnd end = CodingDecoder.Decode(Coding.Br, body, _ => 100_000, 1 << 20);
        Assert.Equal((Coding.Done, 23_081_792L), (end.Answer, end.Wanted));
        Assert.True(reference.AsSpan().SequenceEqual(end.Content));
        // what it asked for on the way, of a caller that has no more
        Assert.Equal((Coding.Room, 23_081_792L), Refused(23_081_791));
        Assert.Equal((Coding.Room, 17_052_480L), Refused(17_052_479));

        // the same behind 22 MiB of one octet, which two more commands copy. (A stored meta-block ends with an octet, so what comes behind it is
        // the same octets in both streams)
        static BrotliCraft Repeated(BrotliCraft craft, int length)
        {
            craft.Meta(length, last: false).Number(1).Number(1).Number(1).Add(0, 2 + 4 + 2).Number(1).Number(1);
            craft.Simple(256, 'a');
            craft.Simple(704, Command);
            craft.Simple(64, 16);                                           // (one octet back, with an extra bit of 0)
            return craft.Add(length - 1 - 2118, 24).Add(0, 1);
        }

        const int Most = 23_081_792;
        byte[] late = [.. Repeated(Repeated(new BrotliCraft(24), 1 << 24), 6 << 20).Stored(before).ToArray(), .. body.AsSpan(new BrotliCraft(24).Stored(before).ToArray().Length)];
        reference = BrotliTests.Reference(late, (22 << 20) + before.Length + Length);
        Assert.NotNull(reference);
        Assert.Equal((22 << 20) + before.Length + Length, reference.Length);
        CodingEnd kept = CodingDecoder.Decode(Coding.Br, late, _ => 100_000, 1 << 20, most: Most, first: Most);
        Assert.Equal((Coding.Done, (long)Most), (kept.Answer, kept.Wanted));
        Assert.True(reference.AsSpan().SequenceEqual(kept.Content));
        byte[] content = new byte[reference.Length];
        using var begun = new CodingRoom(119_616);
        using var given = new CodingRoom(Most);
        fixed (byte* octets = late, output = content)
        {
            byte* d = begun.End - 119_616;
            Assert.Equal(0, Native.DecoderInit(d, 119_616, Coding.Br));
            var io = new DecoderIo { In = octets, InLeft = (nuint)late.Length, Out = output, OutLeft = (nuint)content.Length };
            Assert.Equal(Coding.Room, Native.DecoderDecode(d, &io));
            byte* moved = given.End - Most;
            Assert.Equal(0, Native.DecoderMove(moved, Most, d));
            Assert.Equal(Coding.Done, Native.DecoderDecode(moved, &io));
        }

        Assert.True(reference.AsSpan().SequenceEqual(content));

        (int, long) Refused(long most)
        {
            CodingEnd refused = CodingDecoder.Decode(Coding.Br, body, _ => 100_000, 1 << 20, most);
            return (refused.Answer, refused.Wanted);
        }
    }

    /// <summary>
    /// A call without input or without room is a question that has a true answer: with neither it uses nothing and says what it waits
    /// for; and one octet of room at a time gets all of a content out that the decoder holds, without any more input.
    /// </summary>
    [Fact]
    public void AnswersWithNothingToReadOrWrite()
    {
        Platform.RequireLinuxX64();
        byte[] content = Sample(3_000);
        foreach ((uint coding, byte[] body, string name) in Bodies(content))
        {
            nuint room = Native.DecoderRoom(coding);
            using var block = new CodingRoom((long)room);
            byte* d = block.End - room;
            Assert.Equal(0, Native.DecoderInit(d, room, coding));
            var io = default(DecoderIo);
            Assert.Equal(Coding.Input, Native.DecoderDecode(d, &io));
            fixed (byte* b = body)
            {
                io = new DecoderIo { In = b, InLeft = (nuint)body.Length };
                int answer = Native.DecoderDecode(d, &io);
                Assert.True(answer == Coding.Output && io.OutLeft == 0, $"{name}: {answer}");
                byte[] got = new byte[content.Length + 10];
                fixed (byte* g = got)
                {
                    int n = 0;
                    while (true)
                    {
                        io.Out = g + n;
                        io.OutLeft = 1;
                        answer = Native.DecoderDecode(d, &io);
                        n += 1 - (int)io.OutLeft;
                        if (answer != Coding.Output)
                        {
                            break;
                        }

                        Assert.True(n <= content.Length, name);
                    }

                    Assert.True(answer == Coding.Done && n == content.Length && content.AsSpan().SequenceEqual(got.AsSpan(0, n)), $"{name}: {answer} after {n}");
                }
            }
        }
    }

    /// <summary>
    /// A call that ends for want of room gives back the octets it did not need, and the next one may come without any: what was given back is
    /// then not there, whatever the decoder had seen of it. Every other call here has all the input there is, and those between have none,
    /// beginning with either. Among the bodies are br streams whose last two bits, which end them, lie at each place in an octet: where the
    /// second is in an octet that was given back, a decoder that read it all the same would end the stream before its end.
    /// </summary>
    [Fact]
    public void ForgetsWhatItGaveBack()
    {
        Platform.RequireLinuxX64();
        byte[] sample = Sample(20_000);
        var bodies = Bodies(sample).Select(one => (one.Coding, one.Body, one.Name, Content: sample)).ToList();
        int[] inserts = [.. Enumerable.Range(16, 8).Concat(Enumerable.Range(32, 8)).Select(i => i << 3)];      // each insert length code to 15, with a copy of 2
        for (int length = 1; length <= 40; length++)
        {
            int symbol = inserts.Last(one => BrotliCraft.Command(one).Insert <= length);
            (int insert, int insertBits, _, _) = BrotliCraft.Command(symbol);
            BrotliCraft craft = new BrotliCraft(16).Meta(length, last: false).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(1).Number(1);
            craft.Simple(256, 'a', 'b');
            craft.Simple(704, symbol);                                      // (one command, whose copy never comes: the literals are all)
            craft.Simple(64, 0);
            craft.Add(length - insert, insertBits);
            byte[] content = [.. Enumerable.Range(0, length).Select(i => (byte)('a' + (i % 2)))];
            foreach (byte octet in content)
            {
                craft.Add(octet - 'a', 1);
            }

            byte[] body = craft.Empty().ToArray();
            Assert.Equal(content, BrotliTests.Reference(body));
            bodies.Add((Coding.Br, body, $"br of {length} literals", content));
        }

        foreach ((uint coding, byte[] body, string name, byte[] content) in bodies)
        {
            foreach (int room in new[] { 7, 1_000 })
            {
                for (int first = 0; first < 2; first++)
                {
                    int calls = first;
                    CodingEnd end = CodingDecoder.Decode(coding, body, _ => (calls++ & 1) == 0 ? int.MaxValue : 0, room);
                    Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"{name} into {room}, {(first == 0 ? "with" : "without")} input first: {end.Answer} after {end.Content.Length} of {content.Length}");
                }
            }
        }
    }

    /// <summary>A code whose lengths go up by one from symbol to symbol, the last two alike: up to 15 bits with 16 symbols, so that it
    /// needs second tables, and symbols that stand together in one of a first table's.</summary>
    /// <param name="alphabet">The alphabet's size.</param>
    /// <param name="symbols">2 to 16 symbols, the one of 1 bit first.</param>
    /// <returns>Each symbol's length.</returns>
    private static int[] Comb(int alphabet, params int[] symbols)
    {
        int[] lengths = new int[alphabet];
        for (int i = 0; i < symbols.Length; i++)
        {
            lengths[symbols[i]] = Math.Min(i + 1, symbols.Length - 1);
        }

        return lengths;
    }

    /// <summary>A gzip body of raw DEFLATE, with the checks its content has.</summary>
    /// <param name="deflate">The compressed data.</param>
    /// <param name="content">The content.</param>
    /// <returns>The member.</returns>
    private static byte[] Wrapped(byte[] deflate, byte[] content) =>
        [0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255, .. deflate, .. BitConverter.GetBytes(Crc32Tests.Reference(0, content)), .. BitConverter.GetBytes(content.Length)];

    /// <summary>
    /// Contents of more than 4 GiB, out of bodies of 70 kilobytes to 31 megabytes. How far back a copy may reach, which distances mean a word of br's
    /// dictionary, what a length and a checksum say of the whole: all of it hangs on how much content there was, and a count that began anew at
    /// 2^32 would take a good body for a broken one, or give other octets. Behind that place each body has what would show it.
    /// </summary>
    /// <remarks>
    /// Each content repeats one drawn period by copies from as far back as its format reaches, so what a decoder gives can be compared as it comes; the
    /// references take the bodies' twins, which are the same but for the number of copies.
    /// </remarks>
    [Fact]
    public void CountsPastFourGibibytes()
    {
        Platform.RequireLinuxX64();
        const long Place = 1L << 32;
        const int Room = 1 << 20;
        var random = new Random(4_294);
        byte[] Drawn(int count)
        {
            byte[] octets = new byte[count];
            random.NextBytes(octets);
            return octets;
        }

        // decodes a body by 8 KiB, one piece of which ends at the cut, and holds its content to one that begins with so many octets of a period again and again, and ends with the rest
        static void Check(string name, uint coding, byte[] body, byte[] period, long plain, byte[] rest, int cut = 0)
        {
            byte[] expected = new byte[Room + period.Length];
            for (int i = 0; i < expected.Length; i++)
            {
                expected[i] = period[i % period.Length];
            }

            long at = 0;
            var behind = new List<byte>();
            CodingEnd end = CodingDecoder.Decode(coding, body, from => from < cut - 8_192 ? Math.Min(cut - 8_192 - from, 8_192) : from < cut ? cut - from : 8_192, Room, taken: given =>
            {
                int same = (int)Math.Clamp(plain - at, 0, given.Length);
                Assert.True(given[..same].SequenceEqual(expected.AsSpan((int)(at % period.Length), same)), $"{name}, cut at {cut}: other octets, at {at} or up to {same} behind it");
                behind.AddRange(given[same..]);
                at += given.Length;
            });
            Assert.True(end.Answer == Coding.Done && end.Used == body.Length, $"{name}, cut at {cut}: {end.Answer} after {at} octets, {end.Used} of {body.Length} used");
            Assert.Equal(rest, behind.ToArray());
        }

        // gzip: 32 KiB as they are, then copies of 258 octets from 32 KiB back, eight of which take 15 octets of the body: so it is made longer by those 15 again and
        // again. Its trailer has the length modulo 2^32
        byte[] period = Drawn(1 << 15);
        int[] lengths = new int[286], distances = new int[30];
        (lengths[285], lengths['z'], lengths[256], distances[29]) = (1, 2, 2, 1);
        (uint, int)[] literals = DeflateCraft.Canonical(lengths), backwards = DeflateCraft.Canonical(distances);
        byte[] Copies(int count)
        {
            DeflateCraft craft = new DeflateCraft().Stored(period, false).Dynamic(true, lengths, distances);
            for (int i = 0; i < count; i++)
            {
                craft.Match(literals, backwards, 258, 1 << 15);
            }

            return craft.Code(literals['z']).Code(literals[256]).ToArray();
        }

        int header = Copies(0).Length;                                      // (behind which the copies have begun, whatever bit they begin at)
        byte[] few = Copies(32);
        foreach (int cycles in new[] { 0, (int)((Place + 100_000) / (8 * 258)) })
        {
            using var body = new MemoryStream();
            body.Write([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255]);
            body.Write(few, 0, header);
            for (int i = 0; i < cycles; i++)
            {
                body.Write(few, header, 15);
            }

            body.Write(few, header, few.Length - header);
            long plain = period.Length + (258L * (32 + (8L * cycles)));
            byte[] rest = [.. period[..(int)(plain % period.Length)], (byte)'z'];
            body.Write(BitConverter.GetBytes(Crc32Tests.Joined(Crc32Tests.Repeated(period, plain / period.Length), Crc32Tests.Reference(0, rest), rest.Length)));
            body.Write(BitConverter.GetBytes((uint)(plain + 1)));
            Assert.Equal(cycles != 0, plain > Place);
            if (cycles == 0)
            {
                using var z = new GZipStream(new MemoryStream(body.ToArray()), CompressionMode.Decompress);
                using var content = new MemoryStream();
                z.CopyTo(content);
                Assert.Equal(plain + 1, content.Length);
            }

            // one call ends 2,900 to 5,300 octets behind 2^32, in the caller's room: were the count to begin anew there, no more than those would be kept for the next one's copies.
            // And one begins 15,700 to 18,100 octets before it, so that 2^32 falls among that call's first 32 KiB, which come through the window
            foreach (long place in new[] { Place + 5_000, Place - 16_000 })
            {
                int cut = 10 + header + (15 * (int)Math.Min((place - period.Length) / (8 * 258), cycles + 3));     // (the twin has four times eight copies)
                Check("gzip", Coding.Gzip, body.ToArray(), period, plain, [(byte)'z'], cut);
            }
        }

        // br, a window of 64 KiB: as much as a distance reaches, 65,520 octets, as they are, then a copy from there in each meta-block, 16 MiB at the most. Behind 1,000 octets
        // more than 2^32 a word of the dictionary, which is one octet farther back than anything there is, and a copy from the farthest place there is
        period = Drawn((1 << 16) - 16);
        const int Farthest = 16_371;                                        // (distances of code 43 begin at 49,149)
        BrotliCraft Block(BrotliCraft craft, int length, bool last, int command)
        {
            craft.Meta(length, last).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(1).Number(1);
            craft.Simple(256, 'x');
            craft.Simple(704, command);
            craft.Simple(64, 43);
            return craft;
        }

        byte[] Brotli(long copies)
        {
            BrotliCraft craft = new BrotliCraft(16).Stored(period);
            for (; copies != 0; copies -= Math.Min(copies, 1 << 24))
            {
                int length = (int)Math.Min(copies, 1 << 24);
                Block(craft, length, false, 391).Add(length - 2_118, 24).Add(Farthest, 14);     // (391: no literals, a copy of 2,118 octets and 24 bits more)
            }

            return Block(craft, 22, true, 158).Add(Farthest + 1, 14).Add(Farthest, 14).ToArray();   // (158: 3 literals and a copy of 8 octets)
        }

        long many = Place + 1_000 - period.Length;
        int least = (int)(many % period.Length) + period.Length;            // (so that the farthest place has the same octets)
        byte[] reference = BrotliTests.Reference(Brotli(least), period.Length + least + 22) ?? [];
        Assert.Equal(period.Length + least + 22, reference.Length);
        Assert.All(reference[^19..^11], octet => Assert.InRange(octet, (byte)'A', (byte)'z'));
        Check("br", Coding.Br, Brotli(least), period, period.Length + least, reference[^22..]);
        Check("br", Coding.Br, Brotli(many), period, Place + 1_000, reference[^22..]);

        // zstd, a window of 128 KiB: a block of so many octets as they are, then blocks of one copy each from as far back as the window reaches. The decoder's own window holds three such blocks and little
        // more; a block of half as many in each of its first two laps leaves half a block's place there, so that it goes round where the content passes 2^32: there a copy from the lap before
        // is judged by how much content there was. The frame says how long its content is, in eight octets, and has its checksum
        period = Drawn(1 << 17);
        byte[] thousand = Drawn(1_000), five = Drawn(5);
        byte[] Copy(int length) => Compressed([.. RawLiterals([]), .. Sequences([new Sequence(0, length, period.Length + 3)])], last: false);
        byte[] copy = Copy(period.Length), half = Copy(period.Length / 2);
        byte[] behindIt = [.. thousand, .. five, .. period[1_005..1_105]];
        foreach (int copies in new[] { 1, (int)(Place / period.Length) - 4 })                   // (the first block, two halves and two whole ones make four periods)
        {
            long plain = (copies + 4L) * period.Length;
            using var frame = new MemoryStream();
            frame.Write(Header((ulong)(plain + behindIt.Length), 17, checksum: true));
            frame.Write([.. ZstdCraft.Raw(period, last: false), .. half, .. copy, .. copy, .. half]);
            for (int i = 0; i < copies; i++)
            {
                frame.Write(copy);
            }

            frame.Write(ZstdCraft.Raw(thousand, last: false));
            frame.Write(Compressed([.. RawLiterals(five), .. Sequences([new Sequence(5, 100, period.Length + 3)])]));
            frame.Write(BitConverter.GetBytes((uint)ZstdTests.Xxh64Reference(behindIt, 0, period, copies + 4)));
            if (copies == 1)
            {
                Assert.Equal([.. period, .. period, .. period, .. period, .. period, .. behindIt], SystemZstd.Decompress(frame.ToArray()) ?? []);
            }

            Check("zstd", Coding.Zstd, frame.ToArray(), period, plain, behindIt);
        }

        // and one that says 2^32 octets more than it has
        CodingEnd less = CodingDecoder.Decode(Coding.Zstd, [.. Header((ulong)(Place + five.Length), 17), .. ZstdCraft.Raw(five)]);
        Assert.Equal((Coding.BadCheck, five.Length), (less.Answer, less.Content.Length));
    }

    /// <summary>
    /// A member begins with nothing before it (RFC 1951 2: a distance may not go past the beginning of the output stream), though the content of
    /// the one before lies in the same window or room: a first copy, or one from an octet too far, is refused, after what came before it.
    /// </summary>
    [Fact]
    public void RefusesADistanceIntoTheMemberBefore()
    {
        Platform.RequireLinuxX64();
        (uint, int)[] literals = DeflateCraft.Canonical(DeflateCraft.FixedLiterals);
        (uint, int)[] distances = DeflateCraft.Canonical(DeflateCraft.FixedDistances);
        foreach (int before in new[] { 1, 1_000, 40_000, 100_000 })
        {
            byte[] content = Sample(before);
            byte[] earlier = Wrapped(Raw(content, CompressionLevel.Optimal), content);
            for (int own = 0; own < 4; own++)
            {
                byte[] some = "abc"u8[..own].ToArray();
                byte[] Second(int distance)
                {
                    DeflateCraft craft = new DeflateCraft().Bits(3, 3);
                    foreach (byte octet in some)
                    {
                        craft.Code(literals[octet]);
                    }

                    return craft.Match(literals, distances, 5, distance).Code(literals[256]).ToArray();
                }

                byte[] body = [.. earlier, .. Wrapped(Second(own + 1), some)];
                Assert.Throws<InvalidDataException>(() => Inflated(Second(own + 1)));
                foreach ((int piece, int room) in new[] { (int.MaxValue, 1 << 20), (int.MaxValue, 1_000), (700, 40_000), (1, 100) })
                {
                    CodingEnd end = CodingDecoder.Decode(Coding.Gzip, body, _ => piece, room);
                    Assert.True(end.Answer == Coding.BadData && end.Content.AsSpan().SequenceEqual((byte[])[.. content, .. some]), $"{own + 1} back after {own} octets, {before} before them, by {piece} into {room}: {end.Answer} after {end.Content.Length}");
                }

                if (own > 0)
                {
                    byte[] whole = [.. some, .. Enumerable.Range(0, 5).Select(i => some[i % own])];
                    CodingEnd good = CodingDecoder.Decode(Coding.Gzip, [.. earlier, .. Wrapped(Second(own), whole)]);
                    Assert.True(good.Answer == Coding.Done && good.Content.AsSpan().SequenceEqual((byte[])[.. content, .. whole]), $"{own} back: {good.Answer}");
                }
            }
        }
    }

    /// <summary>What .NET's DeflateStream (zlib-ng) makes of raw DEFLATE.</summary>
    /// <param name="deflate">The data.</param>
    /// <returns>The content.</returns>
    private static byte[] Inflated(byte[] deflate)
    {
        using var z = new DeflateStream(new MemoryStream(deflate), CompressionMode.Decompress);
        using var content = new MemoryStream();
        z.CopyTo(content);
        return content.ToArray();
    }

    /// <summary>The literals and lengths of <see cref="Symbols"/>' blocks, the shortest code first; 256 ends a block with 15 bits.</summary>
    private static readonly int[] CombLiterals = ['e', 257, ' ', 't', 265, 'a', 'o', 284, 'n', 285, 'i', 's', 'h', 'r', 'd', 256];

    /// <summary>And their distances: 1 to 32,768.</summary>
    private static readonly int[] CombDistances = [16, 4, 0, 9, 1, 20, 2, 12, 3, 24, 5, 27, 7, 28, 29, 26];

    /// <summary>A dynamic block of drawn symbols of those two codes: every length of code comes about as often as any other.</summary>
    /// <param name="craft">The stream.</param>
    /// <param name="random">The draw.</param>
    /// <param name="content">The content so far; the block's is added.</param>
    /// <param name="symbols">How many symbols it has.</param>
    /// <param name="matches">Whether there are matches among them.</param>
    /// <param name="final">BFINAL; the block then ends, else the caller goes on in it.</param>
    /// <returns>The block's codes, to go on with.</returns>
    private static ((uint, int)[] Literals, (uint, int)[] Distances) Symbols(DeflateCraft craft, Random random, List<byte> content, int symbols, bool matches, bool final)
    {
        int[] literalLengths = Comb(286, CombLiterals);
        int[] distanceLengths = Comb(30, CombDistances);
        craft.Dynamic(final, literalLengths, distanceLengths);
        (uint, int)[] literals = DeflateCraft.Canonical(literalLengths);
        (uint, int)[] distances = DeflateCraft.Canonical(distanceLengths);
        for (int i = 0; i < symbols; i++)
        {
            int symbol = CombLiterals[random.Next(15)];
            if (symbol < 256)
            {
                craft.Code(literals[symbol]);
                content.Add((byte)symbol);
            }
            else if (matches)
            {
                int length = symbol switch { 257 => 3, 265 => random.Next(11, 13), 284 => random.Next(227, 258), _ => 258 };
                int code = CombDistances[random.Next(16)];
                int extra = code < 4 ? 0 : (code / 2) - 1;
                int distance = (code < 4 ? code : (2 + (code & 1)) << extra) + 1 + random.Next(1 << extra);
                if (distance <= content.Count)
                {
                    craft.Match(literals, distances, length, distance);
                    for (int n = 0; n < length; n++)
                    {
                        content.Add(content[^distance]);
                    }
                }
            }
        }

        if (final)
        {
            craft.Code(literals[256]);
        }

        return (literals, distances);
    }

    /// <summary>
    /// DEFLATE's codes of up to 15 bits, which encoders seldom write, are read right wherever one comes: by both tables, joined and not
    /// (a block's literals are joined once it has given 6,144 octets), and where the input ends inside one, at each of its octets.
    /// </summary>
    [Fact]
    public void ReadsDeflatesLongestCodes()
    {
        Platform.RequireLinuxX64();
        foreach (int symbols in new[] { 40, 300, 9_000, 30_000 })
        {
            var random = new Random(symbols);
            var craft = new DeflateCraft();
            var list = new List<byte>();
            ((uint, int)[] literals, _) = Symbols(craft, random, list, symbols, matches: true, final: false);
            craft.Code(literals[256]);
            craft.Stored("stored"u8, final: false);
            list.AddRange("stored"u8);
            Symbols(craft, random, list, 30, matches: true, final: true);
            byte[] deflate = craft.ToArray();
            byte[] content = [.. list];
            Assert.Equal(content, Inflated(deflate));
            byte[] body = Wrapped(deflate, content);
            foreach ((int piece, int room) in new[] { (int.MaxValue, 1 << 20), (int.MaxValue, 5_000), (7_777, 40_000), (1, 70_000), (100, 1) })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Gzip, body, _ => piece, room);
                Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"{symbols} symbols by {piece} into {room}: {end.Answer}, {end.Content.Length} of {content.Length}");
            }

            for (int cut = 0; cut < body.Length; cut += symbols > 300 ? 97 : 1)
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Gzip, body, at => at < cut ? cut - at : int.MaxValue);
                Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"{symbols} symbols cut at {cut}: {end.Answer}");
            }

            // cut short, a body gives every symbol that is whole, as zlib does: of two that were read together the first, where the second is cut
            for (int cut = 1; cut < deflate.Length; cut += symbols > 300 && cut < deflate.Length - 400 ? 41 : 1)
            {
                byte[] there = Inflated(deflate[..cut]);
                CodingEnd end = CodingDecoder.Decode(Coding.Gzip, body[..(10 + cut)], _ => 5_000);
                Assert.True(end.Answer == Coding.Input && there.AsSpan().SequenceEqual(end.Content), $"{symbols} symbols, {cut} octets of them: {end.Answer}, {end.Content.Length} octets of {there.Length}");
            }
        }
    }

    /// <summary>
    /// Distances whose codes have ten bits, the first seven of them the same: where the input ends behind those, the bit that is missing reads as 0
    /// and leads to a second table all the same, and the decoder has to see that not all of the code is there. Cut at each of its octets, a block
    /// of such matches waits there, gives what came before, as zlib does, and goes on.
    /// </summary>
    [Fact]
    public void WaitsForAWholeDistance()
    {
        Platform.RequireLinuxX64();
        var random = new Random(10);
        int[] lengths = new int[258];
        (lengths['a'], lengths['b'], lengths[256], lengths[257]) = (2, 2, 2, 2);
        int[] distanceLengths = [1, 2, 3, 4, 5, 6, 7, .. Enumerable.Repeat(10, 8)];
        var craft = new DeflateCraft();
        craft.Dynamic(true, lengths, distanceLengths);
        (uint, int)[] literals = DeflateCraft.Canonical(lengths);
        (uint, int)[] distances = DeflateCraft.Canonical(distanceLengths);
        var list = new List<byte>();
        for (int i = 0; i < 1_000; i++)
        {
            if (i < 200 || random.Next(4) == 0)
            {
                byte letter = (byte)random.Next('a', 'c');
                craft.Code(literals[letter]);
                list.Add(letter);
                continue;
            }

            int distance = random.Next(13, 193);                            // (the symbols 7 to 14)
            craft.Match(literals, distances, 3, distance);
            for (int k = 0; k < 3; k++)
            {
                list.Add(list[^distance]);
            }
        }

        byte[] deflate = craft.Code(literals[256]).ToArray();
        byte[] content = [.. list];
        Assert.Equal(content, Inflated(deflate));
        byte[] body = Wrapped(deflate, content);
        for (int cut = 1; cut < deflate.Length; cut++)
        {
            byte[] there = Inflated(deflate[..cut]);
            CodingEnd end = CodingDecoder.Decode(Coding.Gzip, body[..(10 + cut)]);
            Assert.True(end.Answer == Coding.Input && there.AsSpan().SequenceEqual(end.Content), $"{cut} octets: {end.Answer}, {end.Content.Length} octets of {there.Length}");
            end = CodingDecoder.Decode(Coding.Gzip, body, at => at < 10 + cut ? 10 + cut - at : int.MaxValue);
            Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"cut at {cut}: {end.Answer}");
        }
    }

    /// <summary>
    /// A dynamic block's header that breaks one rule and has no other fault, so that a decoder without the rule would take the block whole: each is
    /// refused at once, before anything of the block is given out, as zlib refuses it (RFC 1951 3.2.3, 3.2.7: the reserved type of a block, a
    /// block that could not end, and codes that are not whole or too many - also where nothing of the block uses them).
    /// </summary>
    [Fact]
    public void RefusesDeflatesHeadersByEachRuleAlone()
    {
        Platform.RequireLinuxX64();
        byte[] content = "abba"u8.ToArray();
        byte[] Block(int[] literals, int[] distances, Func<DeflateCraft, DeflateCraft>? header = null, bool ends = true)
        {
            (uint, int)[] codes = DeflateCraft.Canonical(literals);
            DeflateCraft craft = header?.Invoke(new DeflateCraft()) ?? new DeflateCraft().Dynamic(true, literals, distances);
            foreach (byte octet in content)
            {
                craft.Code(codes[octet]);
            }

            return (ends ? craft.Code(codes[256]) : craft).ToArray();
        }

        static int[] Lengths(int size, params (int Symbol, int Length)[] codes)
        {
            int[] lengths = new int[size];
            foreach ((int symbol, int length) in codes)
            {
                lengths[symbol] = length;
            }

            return lengths;
        }

        int[] good = Lengths(257, ('a', 1), ('b', 2), (256, 2));
        // the same header by hand: 97 zeros, 1, 2, 157 zeros, 2, and a distance code of one bit; the length code's own lengths come in
        IEnumerable<(int, uint, int)> symbols = [(18, 97 - 11, 7), (1, 0, 0), (2, 0, 0), (18, 138 - 11, 7), (18, 19 - 11, 7), (2, 0, 0), (1, 0, 0)];
        DeflateCraft By(DeflateCraft craft, params (int Symbol, int Length)[] clen) => craft.DynamicHeader(true, 257, 1, Lengths(19, clen), 19, symbols);
        byte[] reserved = Block(good, [1]);
        reserved[0] |= 2;                                                   // (BTYPE 2, a dynamic block, becomes 3)
        var bodies = new List<(string Name, byte[] Data, bool Good)>
        {
            ("nothing wrong", Block(good, [1]), true),
            ("nothing wrong, by hand", Block(good, [1], c => By(c, (18, 1), (1, 2), (2, 2))), true),
            ("nothing wrong, and no distance code", Block(good, [0]), true),
            ("the reserved type", reserved, false),
            ("no code for the end", Block(Lengths(257, ('a', 1), ('b', 1)), [1], ends: false), false),
            ("a code length code that is not whole", Block(good, [1], c => By(c, (18, 2), (1, 2), (2, 2))), false),
            ("a code length code with too many codes", Block(good, [1], c => By(c, (18, 1), (1, 1), (2, 1))), false),
            ("a literal code that is not whole", Block(Lengths(257, ('a', 2), ('b', 2), (256, 2)), [1]), false),
            ("a literal code with too many codes", Block(Lengths(257, ('a', 1), ('b', 1), (256, 1)), [1]), false),
            ("a distance code that is not whole", Block(good, [2]), false),
            ("two distance codes that are not whole", Block(good, [2, 2]), false),
            ("a distance code with too many codes", Block(good, [1, 1, 1]), false),
        };
        foreach ((string name, byte[] data, bool right) in bodies)
        {
            if (right)
            {
                Assert.Equal(content, Inflated(data));
            }
            else
            {
                Assert.Throws<InvalidDataException>(() => Inflated(data));
            }

            byte[] body = Wrapped(data, content);
            foreach (int piece in new[] { int.MaxValue, 1, 5 })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Gzip, body, _ => piece);
                Assert.True(right ? end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content) : end.Answer == Coding.BadData && end.Content.Length == 0, $"{name} by {piece}: {end.Answer} after {end.Content.Length} octets");
            }
        }

        // a code length code of one symbol can make no whole code of 257 lengths and more: refused as soon as it is read, with nothing behind it
        byte[] one = By(new DeflateCraft(), (18, 1)).ToArray();
        Assert.Throws<InvalidDataException>(() => Inflated(one[..11]));
        Assert.Equal(Coding.BadData, CodingDecoder.Decode(Coding.Gzip, Wrapped(one[..11], [])[..^8]).Answer);
    }

    /// <summary>
    /// The caller's room serves for a window as soon as it holds the last 32,768 octets, all that a distance may reach, and not one octet
    /// before: the calls are cut here so that it holds 32,767 of them, 32,768 and 32,769 when the choice is made, and then every copy comes from
    /// 32,768 octets back.
    /// </summary>
    [Fact]
    public void TakesARoomForAWindowOnceItHoldsOne()
    {
        Platform.RequireLinuxX64();
        var random = new Random(32_768);
        byte[] stored = new byte[65_536];
        random.NextBytes(stored);
        (uint, int)[] literals = DeflateCraft.Canonical(DeflateCraft.FixedLiterals);
        (uint, int)[] distances = DeflateCraft.Canonical(DeflateCraft.FixedDistances);
        DeflateCraft craft = new DeflateCraft().Stored(stored.AsSpan(0, 40_000), final: false).Stored(stored.AsSpan(40_000), final: false).Bits(3, 3);
        var list = new List<byte>(stored);
        for (int i = 0; i < 600; i++)
        {
            craft.Match(literals, distances, 200, 32_768);
            list.AddRange(list.GetRange(list.Count - 32_768, 200));
        }

        byte[] content = [.. list];
        byte[] body = Wrapped(craft.Code(literals[256]).ToArray(), content);
        nuint size = Native.DecoderRoom(Coding.Gzip);
        using var block = new CodingRoom((long)size);
        byte* d = block.End - size;
        byte[] got = new byte[content.Length + 1];
        fixed (byte* b = body)
        fixed (byte* g = got)
        {
            foreach (int second in new[] { 16_383, 16_384, 16_385, 16_386 })
            {
                Array.Clear(got);
                Assert.Equal(0, Native.DecoderInit(d, size, Coding.Gzip));
                var io = new DecoderIo { In = b, InLeft = (nuint)body.Length, Out = g, OutLeft = 16_384 };
                Assert.Equal(Coding.Output, Native.DecoderDecode(d, &io));
                io.OutLeft = (nuint)second;                                 // (what is left of the window's 64 KiB then is what the third call begins with)
                Assert.Equal(Coding.Output, Native.DecoderDecode(d, &io));
                io.OutLeft = (nuint)(got.Length - 16_384 - second);
                int answer = Native.DecoderDecode(d, &io);
                Assert.True(answer == Coding.Done && io.OutLeft == 1 && content.AsSpan().SequenceEqual(got.AsSpan(0, content.Length)), $"after {16_384 + second} octets: {answer}, {io.OutLeft} octets of room left");
            }
        }
    }

    /// <summary>
    /// A block's end is read on its own, though its code be shorter than most literals' and these joined to what follows them: three blocks of
    /// 20,000 symbols, the end's code of 4 bits, the 13 letters' of 2 to 11 (the longer ones leave room in the first table for joining).
    /// </summary>
    [Fact]
    public void EndsABlockWhereAShortCodeSaysSo()
    {
        Platform.RequireLinuxX64();
        var random = new Random(256);
        int[] lengths = new int[257];
        int[] letters = [2, 2, 3, 3, 3, 5, 6, 7, 8, 9, 10, 11, 11];
        letters.CopyTo(lengths, 'a');
        lengths[256] = 4;
        (uint, int)[] codes = DeflateCraft.Canonical(lengths);
        var craft = new DeflateCraft();
        var content = new List<byte>();
        for (int block = 0; block < 3; block++)
        {
            craft.Dynamic(block == 2, lengths, [1]);
            for (int i = 0; i < 20_000; i++)
            {
                byte letter = (byte)random.Next('a', 'a' + letters.Length);
                craft.Code(codes[letter]);
                content.Add(letter);
            }

            craft.Code(codes[256]);
        }

        byte[] deflate = craft.ToArray();
        byte[] expected = [.. content];
        Assert.Equal(expected, Inflated(deflate));
        foreach ((int piece, int room) in new[] { (int.MaxValue, 1 << 20), (1_000, 5_000), (1, 40_000) })
        {
            CodingEnd end = CodingDecoder.Decode(Coding.Gzip, Wrapped(deflate, expected), _ => piece, room);
            Assert.True(end.Answer == Coding.Done && expected.AsSpan().SequenceEqual(end.Content), $"by {piece} into {room}: {end.Answer}, {end.Content.Length} of {expected.Length}");
        }
    }

    /// <summary>
    /// What DEFLATE data may not have - a distance to before the content, a distance or a length without a meaning, a code that no
    /// symbol has - is refused where it stands, in every loop that can meet it: in a block's first symbols and behind 13,000
    /// others (joined literals), with more input behind it and at the input's end. All before it is given out, the literal
    /// that was read together with a faulty match among it.
    /// </summary>
    [Fact]
    public void RefusesDeflatesFaultsInEveryLoop()
    {
        Platform.RequireLinuxX64();
        var bodies = new List<(string Name, DeflateCraft Data, List<byte> Content)>();
        foreach (int before in new[] { 5, 13_000 })
        {
            void Add(string name, Action<DeflateCraft, (uint, int)[], (uint, int)[]> fault)
            {
                var craft = new DeflateCraft();
                var content = new List<byte>();
                ((uint, int)[] literals, (uint, int)[] distances) = Symbols(craft, new Random(before), content, before, matches: false, final: false);
                craft.Code(literals['e']);
                content.Add((byte)'e');
                fault(craft, literals, distances);
                bodies.Add(($"{name} behind {before} symbols", craft, content));
            }

            Add("a distance too far", (c, l, d) => c.Match(l, d, 3, 32_768));
            Add("a distance just too far", (c, l, d) => c.Match(l, d, 258, before < 100 ? 7 : 24_577));
        }

        // the fixed codes: symbols that have a code and no meaning (3.2.6)
        (uint, int)[] fixedLiterals = DeflateCraft.Canonical(DeflateCraft.FixedLiterals);
        (uint, int)[] fixedDistances = DeflateCraft.Canonical(DeflateCraft.FixedDistances);
        foreach ((int literal, int distance) in new[] { (286, -1), (287, -1), (257, 30), (257, 31), (285, 29) })
        {
            DeflateCraft craft = new DeflateCraft().Bits(1, 1).Bits(1, 2).Code(fixedLiterals['x']).Code(fixedLiterals[literal]);
            craft = distance < 0 ? craft : craft.Code(fixedDistances[distance]).Bits(0, distance == 29 ? 13 : 0);
            bodies.Add(($"fixed codes {literal} and {distance}", craft, new List<byte> { (byte)'x' }));
        }

        // one distance code of one bit, whose other bit is no code, and none at all: zlib takes both, and refuses their use
        foreach (int[] distances in new int[][] { [1], [0] })
        {
            int[] lengths = Comb(258, 'a', 257, 256);
            (uint, int)[] literals = DeflateCraft.Canonical(lengths);
            DeflateCraft craft = new DeflateCraft().Dynamic(true, lengths, distances).Code(literals['a']);
            byte[] whole = new DeflateCraft().Dynamic(true, lengths, distances).Code(literals['a']).Code(literals[256]).ToArray();
            Assert.Equal("a"u8.ToArray(), Inflated(whole));
            Assert.Equal("a"u8.ToArray(), CodingDecoder.Decode(Coding.Gzip, Wrapped(whole, "a"u8.ToArray())).Content);
            bodies.Add(($"no such distance code, of {distances[0]}", craft.Code(literals[257]).Bits(1, 1), new List<byte> { (byte)'a' }));
        }

        // the same behind 13,000 literals, which are joined to what follows them by then: the last one, read with the length of the match, is given out
        int[] combed = Comb(286, CombLiterals);
        (uint, int)[] joined = DeflateCraft.Canonical(combed);
        DeflateCraft late = new DeflateCraft().Dynamic(true, combed, [1]);
        var ahead = new List<byte>();
        var draw = new Random(13_000);
        while (ahead.Count < 13_000)
        {
            int symbol = CombLiterals[draw.Next(15)];
            if (symbol < 256)
            {
                late.Code(joined[symbol]);
                ahead.Add((byte)symbol);
            }
        }

        ahead.Add((byte)' ');
        bodies.Add(("no such distance code behind a joined literal", late.Code(joined[' ']).Code(joined[257]).Bits(1, 1), ahead));

        // a block whose only code is the one of its end
        int[] ends = new int[257];
        ends[256] = 1;
        bodies.Add(("no such literal", new DeflateCraft().Dynamic(true, ends, [1]).Bits(1, 1), new List<byte>()));
        foreach ((string name, DeflateCraft craft, List<byte> list) in bodies)
        {
            byte[] content = [.. list];
            byte[] data = craft.ToArray();
            foreach (int behind in new[] { 0, 1, 7, 40 })
            {
                byte[] body = [.. Wrapped(data, [])[..^8], .. Enumerable.Repeat((byte)0x55, behind)];
                foreach ((int piece, int room) in new[] { (int.MaxValue, 100_000), (int.MaxValue, 20_000), (1, 50_000), (1_000, 77) })
                {
                    CodingEnd end = CodingDecoder.Decode(Coding.Gzip, body, _ => piece, room);
                    Assert.True(end.Answer == Coding.BadData || (behind == 0 && end.Answer == Coding.Input), $"{name}, {behind} octets behind, by {piece}: {end.Answer}");
                    Assert.True(end.Answer == Coding.Input ? content.AsSpan().StartsWith(end.Content) : content.AsSpan().SequenceEqual(end.Content), $"{name}, {behind} octets behind, by {piece}: other octets");
                }
            }
        }

        // codes of lengths and of literals without any symbol, and more distance or length codes than there are
        foreach (DeflateCraft none in new[]
                 {
                     new DeflateCraft().DynamicHeader(true, 257, 1, new int[19], 19, []),
                     new DeflateCraft().Dynamic(true, new int[257], [1]),
                     new DeflateCraft().Dynamic(true, Comb(287, 'a', 256), [1]),
                     new DeflateCraft().Dynamic(true, Comb(257, 'a', 256), Comb(31, 0, 1)),
                 })
        {
            Assert.Equal(Coding.BadData, CodingDecoder.Decode(Coding.Gzip, [.. Wrapped(none.ToArray(), [])[..^8], .. new byte[300]]).Answer);
        }
    }

    /// <summary>
    /// Brotli meta-blocks with everything drawn that the format leaves open (<see cref="BrotliCraft.Drawn"/>) - block switches in all
    /// categories, context modes that differ between the types of a stream, maps, codes to 15 bits, commands with 24 extra bits, every
    /// kind of distance -, stored ones and metadata between them, in windows of 1 KiB to 16 MiB. The reference takes each stream and
    /// gives the octets it was drawn for; so does this decoder, however it is cut, and at each octet of the short ones.
    /// </summary>
    [Fact]
    public void TakesWhateverBrotliAllows()
    {
        Platform.RequireLinuxX64();
        for (int seed = 0; seed < 160; seed++)
        {
            var random = new Random(seed);
            var craft = new BrotliCraft(new[] { 10, 11, 16, 17, 18, 22, 24 }[seed % 7]);
            var list = new List<byte>();
            bool open = seed % 2 == 0;                                      // whether an empty meta-block ends it
            int blocks = seed % 20 == 0 ? 5 : random.Next(1, 4);
            for (int i = 0; i < blocks; i++)
            {
                switch (random.Next(8))
                {
                    case 0:
                        byte[] stored = new byte[random.Next(1, 3_000)];
                        random.NextBytes(stored);
                        craft.Stored(stored);
                        list.AddRange(stored);
                        break;
                    case 1:
                        craft.Metadata(new byte[random.Next(3) switch { 0 => 0, 1 => random.Next(1, 257), _ => random.Next(257, 70_000) }]);
                        break;
                }

                craft.Drawn(random, list, seed % 20 == 0 ? 40_000 : random.Next(1, 1_500), last: !open && i == blocks - 1);
            }

            byte[] body = (open ? craft.Empty() : craft).ToArray();
            byte[] content = [.. list];
            byte[]? reference = BrotliTests.Reference(body, content.Length + 1);
            Assert.True(reference != null && content.AsSpan().SequenceEqual(reference), $"seed {seed}: the reference refuses it, or gives other octets");
            foreach ((int piece, int room) in new[] { (int.MaxValue, 1 << 20), (4_000, 30_000), (1, 100_000), (random.Next(2, 100), random.Next(1, 3_000)) })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Br, body, _ => piece, room, moving: seed % 5 == 0 && piece > 1);
                Assert.True(end.Answer == Coding.Done && end.Used == body.Length && content.AsSpan().SequenceEqual(end.Content), $"seed {seed} by {piece} into {room}: {end.Answer}, {end.Content.Length} of {content.Length}");
            }

            if (body.Length < 2_500)
            {
                for (int cut = 0; cut < body.Length; cut++)
                {
                    CodingEnd end = CodingDecoder.Decode(Coding.Br, body[..cut]);
                    Assert.True(end.Answer == Coding.Input && content.AsSpan().StartsWith(end.Content), $"seed {seed}, only {cut} octets: {end.Answer}");
                    end = CodingDecoder.Decode(Coding.Br, body, at => at < cut ? cut - at : int.MaxValue);
                    Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"seed {seed} cut at {cut}: {end.Answer}");
                }
            }
        }
    }

    /// <summary>
    /// A context map of 16,384 values, each of them a place in a list of all octets that it changes for those after it (7.3, IMTF),
    /// drawn from all 256 places: one wrong move, and the map is wrong from there on. The literals give the map away, for the code
    /// of each tree has one symbol, the tree's number; and every literal is in another block, of the next of 256 types. In each of
    /// the four context modes, and in all of them mixed, .NET's decoder says what comes out, and nothing depends on how it is cut.
    /// </summary>
    [Fact]
    public void UndoesAMapsMovesFromEveryPlace()
    {
        Platform.RequireLinuxX64();
        const int Length = 24_000;
        for (int mode = 0; mode < 5; mode++)
        {
            var random = new Random(mode);
            BrotliCraft craft = new BrotliCraft(16).Meta(Length).Number(256);
            craft.Simple(258, 1);                                           // every block has the next type,
            craft.Simple(26, 0);                                            //  and one literal
            craft.Add(0, 2).Number(1).Number(1).Add(0, 6);
            for (int i = 0; i < 256; i++)
            {
                craft.Add(mode < 4 ? mode : random.Next(4), 2);
            }

            craft.Number(256).Add(0, 1);                                    // (no runs of zeros)
            (int, int)[] places = craft.Complex([.. Enumerable.Repeat(8, 256)]);
            for (int i = 0; i < 256 * 64; i++)
            {
                craft.Symbol(places[random.Next(256)]);
            }

            craft.Add(1, 1).Number(1);
            for (int i = 0; i < 256; i++)
            {
                craft.Simple(256, i);
            }

            // an insert of 22594 and 24 extra bits of literals, and a copy that never comes
            const int Command = 448 + (7 << 3);
            craft.Simple(704, Command);
            craft.Simple(64, 0);
            craft.Add(Length - 22_594, 24);
            for (int i = 1; i < Length; i++)
            {
                craft.Add(0, 2);                                            // (the next block's count: 1; all else takes no bits)
            }

            byte[] body = craft.ToArray();
            byte[]? content = BrotliTests.Reference(body, Length + 1);
            Assert.True(content is { Length: Length }, $"mode {mode}: the reference gives {content?.Length} octets");
            foreach ((int piece, int room, bool moving) in new[] { (int.MaxValue, 1 << 20, false), (1, 1 << 16, false), (700, 900, true) })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Br, body, _ => piece, room, moving: moving);
                int same = content.AsSpan().CommonPrefixLength(end.Content);
                Assert.True(end.Answer == Coding.Done && same == Length && end.Content.Length == Length, $"mode {mode} by {piece} into {room}: {end.Answer}, {same} of {end.Content.Length} octets right");
            }
        }
    }

    /// <summary>
    /// Brotli's longest commands: 33, 38 and 48 extra bits for their two lengths (5), more than the loops read at once, by codes of 11 and
    /// 12 bits, which only a second table tells. Between them are short ones, so that a loop meets them; the literals have one code,
    /// or one for each context; the commands come in one block, or in blocks of 49 to 64 whose two types have other codes, so that one command
    /// too many or too few in a block shows; and .NET's decoder says what comes out.
    /// </summary>
    [Fact]
    public void TakesBrotlisLongestCommands()
    {
        Platform.RequireLinuxX64();
        int[] few = [8, 136, 32, 9, 16, 137, 144, 24, 40, 17];              // 1 to 5 literals and a copy of 2 or 3 octets
        int[] many = [640 + (3 << 3) + 7, 640 + (6 << 3) + 7, 703];         // 578, 6,210 and 22,594 literals, and copies of 2,118: at the least
        int[][] lengths = [new int[704], new int[704]];
        for (int i = 0; i < few.Length; i++)
        {
            (lengths[0][few[i]], lengths[1][few[i]]) = (1 + i, few.Length - i);
        }

        for (int type = 0; type < 2; type++)
        {
            (lengths[type][many[0]], lengths[type][many[1]], lengths[type][many[2]]) = (11, 12, 12);
        }

        foreach ((int trees, int types) in new[] { (1, 1), (2, 1), (1, 2), (2, 2) })
        {
            var random = new Random(trees + (2 * types));
            var commands = new List<(int Symbol, int Insert, int Copy)> { (32, 0, 0) };     // (4 literals first: the last distance is 4)
            for (int i = 0; i < 400; i++)
            {
                bool large = i % 40 == 20;
                int symbol = large ? many[i / 40 % 3] : few[random.Next(few.Length)];
                (_, int insertBits, _, int copyBits) = BrotliCraft.Command(symbol);
                commands.Add((symbol, random.Next(1 << Math.Min(insertBits, 9)), random.Next(1 << Math.Min(copyBits, 11))));
            }

            int length = commands.Sum(one => BrotliCraft.Command(one.Symbol).Insert + one.Insert + BrotliCraft.Command(one.Symbol).Copy + one.Copy);
            BrotliCraft craft = new BrotliCraft(16).Meta(length).Number(1).Number(types);
            int left = int.MaxValue;
            void Count()
            {
                int extra = random.Next(16);
                craft.Add(extra, 4);
                left = 49 + extra;
            }

            if (types == 2)
            {
                craft.Simple(4, 1);                                         // (always the other type; and the count's code 8, with 4 extra bits)
                craft.Simple(26, 8);
                Count();
            }

            craft.Number(1).Add(0, 6).Add(0, 2).Number(trees);
            if (trees == 2)
            {
                craft.Add(0, 1);                                            // (no runs of zeros)
                (int, int)[] either = craft.Simple(2, 0, 1);
                for (int i = 0; i < 64; i++)
                {
                    craft.Symbol(either[random.Next(2)]);
                }

                craft.Add(0, 1);
            }

            craft.Number(1);
            for (int i = 0; i < trees; i++)
            {
                craft.Simple(256, 'a' + (2 * i), 'b' + (2 * i));
            }

            (int, int)[][] codes = [.. lengths[..types].Select(craft.Complex)];
            craft.Simple(64, 0);                                            // (every distance is the last one)
            int now = 0;
            foreach ((int symbol, int insertExtra, int copyExtra) in commands)
            {
                if (left-- == 0)
                {
                    Count();
                    left--;
                    now ^= 1;
                }

                (int insert, int insertBits, _, int copyBits) = BrotliCraft.Command(symbol);
                craft.Symbol(codes[now][symbol]).Add(insertExtra, insertBits).Add(copyExtra, copyBits);
                for (int i = 0; i < insert + insertExtra; i++)
                {
                    craft.Add(random.Next(2), 1);
                }
            }

            byte[] body = craft.ToArray();
            byte[]? content = BrotliTests.Reference(body, length + 1);
            Assert.True(content?.Length == length, $"{trees} codes, {types} types: the reference gives {content?.Length} of {length} octets");
            foreach ((int piece, int room, bool moving) in new[] { (int.MaxValue, 1 << 20, false), (1, 1 << 16, false), (3_000, 5_000, true) })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Br, body, _ => piece, room, moving: moving);
                int same = content.AsSpan().CommonPrefixLength(end.Content);
                Assert.True(end.Answer == Coding.Done && same == length && end.Content.Length == length, $"{trees} codes, {types} types by {piece} into {room}: {end.Answer}, {same} of {end.Content.Length} octets right");
            }
        }
    }

    /// <summary>
    /// Brotli streams that break one rule and have no other fault, so that a decoder without the rule would take them whole: each is refused before
    /// anything is given out, by .NET's decoder too, and beside each stands its twin that keeps the rule (RFC 7932 9.2: no more nibbles
    /// than a length needs; 7.3: a run of zeros that ends with its map; 3.4: a simple code's symbols, of the alphabet and each once; 3.5: a repeat that
    /// ends with the alphabet).
    /// </summary>
    [Fact]
    public void RefusesBrotlisFaultsByEachRuleAlone()
    {
        Platform.RequireLinuxX64();
        var streams = new List<(string Name, byte[] Good, byte[] Bad)>();

        // a stored meta-block of 13 octets whose length has 4 nibbles, 5 or 6
        byte[] octets = "thirteen_long"u8.ToArray();
        byte[] Stored(int nibbles)
        {
            BrotliCraft craft = new BrotliCraft(16).Add(0, 1).Add(nibbles - 4, 2).Add(octets.Length - 1, 4 * nibbles).Add(1, 1).Add(0, -(1 + 1 + 2 + (4 * nibbles) + 1) & 7);
            foreach (byte octet in octets)
            {
                craft.Add(octet, 8);
            }

            return craft.Empty().ToArray();
        }

        streams.Add(("a length of 5 nibbles", Stored(4), Stored(5)));
        streams.Add(("a length of 6 nibbles", Stored(4), Stored(6)));

        // "baaa" by two literal codes of one symbol each, which a map of 64 contexts chooses: 1 for the first context (or two), then 63 zeros
        byte[] Mapped(int ones)
        {
            BrotliCraft craft = new BrotliCraft(16).Meta(4).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(2).Add(1, 1).Add(5 - 1, 4);
            (int, int)[] codes = craft.Simple(7, 5, 6);                     // (RLEMAX 5: symbol 5 is 32 to 63 zeros, and 6 the value 1)
            for (int i = 0; i < ones; i++)
            {
                craft.Symbol(codes[6]);
            }

            craft.Symbol(codes[5]).Add(31, 5).Add(0, 1).Number(1);
            craft.Simple(256, 'a');
            craft.Simple(256, 'b');
            craft.Simple(704, 4 << 3);
            craft.Simple(64, 0);
            return craft.ToArray();
        }

        streams.Add(("a run of zeros past the map's end", Mapped(1), Mapped(2)));

        // ten literals of a code that is given bit by bit, and a command code of two symbols, the second of which nobody uses
        byte[] Coded(Action<BrotliCraft> literals, int bits, int other = 703)
        {
            BrotliCraft craft = new BrotliCraft(16).Meta(10).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(1).Number(1);
            literals(craft);
            craft.Add(1, 2).Add(1, 2).Add(256, 10).Add(other, 10);          // (256: an insert of 10 and two extra bits, a copy that never comes)
            craft.Simple(64, 0);
            craft.Add(0, 1).Add(0, 2);
            for (int i = 0; i < 10; i++)
            {
                craft.Add(i % 3 == 0 ? 0 : (1 << bits) - 1, bits);
            }

            return craft.ToArray();
        }

        static Action<BrotliCraft> Named(params int[] symbols) => craft =>
        {
            craft.Add(1, 2).Add(symbols.Length - 1, 2);
            foreach (int symbol in symbols)
            {
                craft.Add(symbol, 8);
            }

            craft.Add(0, symbols.Length == 4 ? 1 : 0);
        };
        streams.Add(("a symbol past the alphabet", Coded(Named('a', 'b'), 1), Coded(Named('a', 'b'), 1, 704)));
        streams.Add(("the last of ten bits, past the alphabet", Coded(Named('a', 'b'), 1), Coded(Named('a', 'b'), 1, 1_023)));
        streams.Add(("a symbol named twice, of two", Coded(Named('a', 'b'), 1), Coded(Named('b', 'b'), 1)));
        streams.Add(("a symbol named twice, of four", Coded(Named('a', 'b', 'c', 'd'), 2), Coded(Named('a', 'b', 'c', 'a'), 2)));

        // four literals of two bits at the alphabet's end: zeros (17, three times: 252 of them or 253), a length of 2, and that three times more (16)
        static Action<BrotliCraft> Repeated(int zeros) => craft =>
        {
            craft.Add(0, 2).Add(0, 2).Add(3, 3).Add(0, 2).Add(0, 2).Add(0, 2).Add(0, 2).Add(7, 4).Add(0, 2).Add(3, 3);      // 2 and 16 with two bits, 17 with one
            craft.Symbol((0, 1)).Add(2, 3).Symbol((0, 1)).Add(6, 3).Symbol((0, 1)).Add(zeros - 251, 3).Symbol((2, 2)).Symbol((3, 2)).Add(0, 2);
        };
        streams.Add(("a repeat past the alphabet", Coded(Repeated(252), 2), Coded(Repeated(253), 2)));

        // the same with a length of 3 in the place of 2: a repeat that ends with the alphabet, and a code that is not whole there
        static void Short(BrotliCraft craft)
        {
            craft.Add(0, 2).Add(0, 2).Add(0, 2).Add(3, 3).Add(0, 2).Add(0, 2).Add(0, 2).Add(7, 4).Add(0, 2).Add(3, 3);      // 3 and 16 with two bits, 17 with one
            craft.Symbol((0, 1)).Add(2, 3).Symbol((0, 1)).Add(6, 3).Symbol((0, 1)).Add(1, 3).Symbol((2, 2)).Symbol((3, 2)).Add(0, 2);
        }

        streams.Add(("a code that a repeat leaves short", Coded(Repeated(252), 2), Coded(Short, 2)));
        foreach ((string name, byte[] good, byte[] bad) in streams)
        {
            byte[]? content = BrotliTests.Reference(good);
            Assert.True(content is { Length: > 0 }, $"the reference refuses the twin of {name}");
            Assert.True(BrotliTests.Reference(bad) == null, $"the reference takes {name}");
            foreach (int piece in new[] { int.MaxValue, 1, 7 })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Br, good, _ => piece);
                Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"not {name}, by {piece}: {end.Answer}");
                end = CodingDecoder.Decode(Coding.Br, bad, _ => piece);
                Assert.True(end.Answer == Coding.BadData && end.Content.Length == 0, $"{name}, by {piece}: {end.Answer} after {end.Content.Length}");
            }
        }
    }

    /// <summary>
    /// A simple code's symbols come in any order (RFC 7932 3.4), and those whose codes have one length are sorted: every order of two, three and four
    /// symbols, in both shapes that four can have, gives the literals that .NET's decoder reads.
    /// </summary>
    [Fact]
    public void SortsASimpleCodesSymbols()
    {
        Platform.RequireLinuxX64();
        const int Length = 190;
        var random = new Random(3_4);
        int[] four = ['q', 'a', 'z', 'c'];
        for (int order = 0; order < 4 * 4 * 4 * 4; order++)
        {
            int[] places = [order & 3, (order >> 2) & 3, (order >> 4) & 3, order >> 6];
            for (int count = 2; count <= 4; count++)
            {
                if (places[..count].Distinct().Count() < count || (count < 4 && places[count..].Any(place => place != 0)))
                {
                    continue;                                               // (no order, or one that is there already)
                }

                for (int shape = 0; shape < (count == 4 ? 2 : 1); shape++)
                {
                    BrotliCraft craft = new BrotliCraft(16).Meta(Length).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(1).Number(1).Add(1, 2).Add(count - 1, 2);
                    foreach (int place in places[..count])
                    {
                        craft.Add(four[place], 8);
                    }

                    craft.Add(shape, count == 4 ? 1 : 0);
                    const int Command = 448;                                // (an insert of 130 to 193: 6 extra bits)
                    craft.Simple(704, Command);
                    craft.Simple(64, 0);
                    (int insert, int insertBits, _, _) = BrotliCraft.Command(Command);
                    int[] lengths = count == 2 ? [1, 1] : count == 3 ? [1, 2, 2] : shape == 0 ? [2, 2, 2, 2] : [1, 2, 3, 3];
                    craft.Add(Length - insert, insertBits);
                    for (int i = 0; i < Length; i++)
                    {
                        // a code's bits, whatever symbol has it: as many ones as go before the last bit of a longer one, or two drawn bits
                        int one = random.Next(count);
                        _ = lengths[0] == 2 ? craft.Add(one, 2) : craft.Add((1 << one) - 1, lengths[one]);
                    }

                    byte[] body = craft.ToArray();
                    byte[]? content = BrotliTests.Reference(body);
                    Assert.True(content?.Length == Length, $"order {order} of {count}, shape {shape}: the reference gives {content?.Length}");
                    CodingEnd end = CodingDecoder.Decode(Coding.Br, body);
                    Assert.True(end.Answer == Coding.Done && content.AsSpan().SequenceEqual(end.Content), $"order {order} of {count}, shape {shape}: {end.Answer}");
                }
            }
        }
    }

    /// <summary>
    /// A word of br's dictionary is the only thing that may go past the end of the window, and what of it does has to come along: when the window goes
    /// on at its start, and when the decoder is carried to another block. So here is a stream of 160,000 commands, half of them words and half
    /// copies of the last four octets, which goes round the window some twenty times, in rooms that let a call end at any of its places.
    /// </summary>
    [Fact]
    public void TakesWordsAcrossTheWindowsEnd()
    {
        Platform.RequireLinuxX64();
        const int Commands = 160_000;
        var random = new Random(7_932);
        byte[] start = Sample(2_000);
        const int Word = 128 + 5;                                           // a word of 7 octets, by a distance of 2,045 to 3,068: past the window's 1,008;
        const int Behind = 128 + (1 << 3) + 5;                              //  the same behind a literal;
        const int Copy = 7;                                                 //  9 octets from the last distance, which stays 4
        int[] drawn = [.. Enumerable.Range(0, Commands).Select(_ => random.Next(8) switch { < 4 => Copy, 4 => Behind, _ => Word })];
        int length = drawn.Sum(one => one switch { Copy => 9, Behind => 8, _ => 7 });
        BrotliCraft craft = new BrotliCraft(10).Stored(start).Meta(length).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(1).Number(1);
        (int, int)[] literals = craft.Simple(256, 'x', 'y');
        (int, int)[] codes = craft.Simple(704, Word, Copy, Behind);
        craft.Simple(64, 34);                                               // (ten extra bits, which name the word)
        foreach (int one in drawn)
        {
            craft.Symbol(codes[one]);
            _ = one == Behind ? craft.Symbol(literals[random.Next(2) == 0 ? 'x' : 'y']) : craft;
            _ = one == Copy ? craft : craft.Add(random.Next(1_000), 10);
        }

        byte[] body = craft.ToArray();
        byte[]? content = BrotliTests.Reference(body);
        Assert.NotNull(content);
        Assert.Equal(start.Length + length, content.Length);
        for (int i = 0; i < 8; i++)
        {
            CodingEnd end = CodingDecoder.Decode(Coding.Br, body, _ => random.Next(1, 20_000), random.Next(500, 9_000), moving: i % 2 == 0);
            int same = content.AsSpan().CommonPrefixLength(end.Content);
            Assert.True(end.Answer == Coding.Done && same == content.Length && same == end.Content.Length, $"run {i}: {end.Answer}, {same} of {end.Content.Length} octets right");
        }
    }

    /// <summary>
    /// All 121 ways to change a word of the dictionary (RFC 7932 8), on words of 4 to 9 octets, and the numbers behind them, which mean nothing: a word and a
    /// literal in a meta-block of every length that they could have, and with those numbers of every length to 400, in case something is made of them. Where .NET's decoder takes it, this one gives the same; also where a change
    /// takes more octets off a word than it has, so that nothing is left of it.
    /// </summary>
    [Fact]
    public void ChangesWordsAsTheReferenceDoes()
    {
        Platform.RequireLinuxX64();
        int[] indexBits = [10, 10, 11, 11, 10, 10];
        int taken = 0;
        for (int word = 4; word <= 9; word++)
        {
            for (int change = 0; change < 124; change++)
            {
                long distance = ((long)change << indexBits[word - 4]) | (uint)(17 * change % 1_000);
                int code = 0;
                while (distance >= ((2L + ((code + 1) & 1)) << (1 + ((code + 1) >> 1))) - 4)
                {
                    code++;
                }

                int bits = 1 + (code >> 1);
                int found = 0;
                for (int length = 1; length <= (change < 121 ? word + 26 : 400); length++)
                {
                    BrotliCraft craft = new BrotliCraft(16).Meta(length).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(1).Number(1);
                    craft.Simple(256, '!');
                    (int, int)[] commands = craft.Simple(704, 128 + word - 2, 128 + (1 << 3));
                    craft.Simple(64, 16 + code);
                    craft.Symbol(commands[128 + word - 2]).Add((int)(distance - (((2L + (code & 1)) << bits) - 4)), bits).Symbol(commands[128 + (1 << 3)]);
                    byte[] body = craft.ToArray();
                    byte[]? content = BrotliTests.Reference(body, 500);
                    CodingEnd end = CodingDecoder.Decode(Coding.Br, body, room: 500);
                    bool whole = end.Answer == Coding.Done && end.Used == body.Length;
                    Assert.True(content == null ? !whole : whole && content.AsSpan().SequenceEqual(end.Content), $"change {change} of a word of {word} in {length} octets: {end.Answer}, the reference gives {content?.Length}");
                    found += content == null ? 0 : 1;
                }

                Assert.True(change < 121 || found == 0, $"change {change} of a word of {word}: taken, and there is no such one");
                taken += Math.Min(found, 1);
            }
        }

        Assert.Equal(6 * 121, taken);
    }

    /// <summary>What a Brotli stream may not have and the one-shot decoder's tests do not try: a simple code that names a symbol twice;
    /// a complex one that is not whole when its alphabet ends, in a run of zeros; and a word of the dictionary, as it is, that goes
    /// past its meta-block's end.</summary>
    [Fact]
    public void RefusesMoreOfBrotlisFaults()
    {
        Platform.RequireLinuxX64();
        var twice = new BrotliCraft(16);
        twice.Meta(10).Number(2).Simple(4, 2, 2);
        // the lengths' code has the symbols 1 and 17 (a run of zeros), a bit each: a length of 1, and three zeros
        BrotliCraft zeros = new BrotliCraft(16).Meta(10).Number(2).Add(0, 2);
        zeros.Add(7, 4).Add(0, 2 * 5).Add(7, 4).Add(0, 1).Add(1, 1).Add(0, 3);
        byte[] word = BrotliTests.DictionaryReference(4, 10, 0, 0, 3);      // ("time", for a meta-block of 3 octets)
        foreach (byte[] body in new[] { twice.ToArray(), zeros.ToArray(), word })
        {
            byte[] longer = [.. body, .. new byte[40]];
            Assert.Null(BrotliTests.Reference(longer));
            Assert.Equal(Coding.BadData, CodingDecoder.Decode(Coding.Br, longer).Answer);
            Assert.Equal(Coding.BadData, CodingDecoder.Decode(Coding.Br, longer, _ => 1).Answer);
        }

        Assert.Equal("time"u8.ToArray(), CodingDecoder.Decode(Coding.Br, BrotliTests.DictionaryReference(4, 10, 0, 0, 4)).Content);
    }

    /// <summary>
    /// A category with one type has one block, of 16,777,216 symbols (RFC 7932 10), and no code that names another. A meta-block has no more literals than that. But it may have commands without an end, each with a distance: one that copies a word of
    /// four letters by the change that leaves four out gives nothing. So many are taken and the next is refused, be it the commands or the distances alone that run out, whole and in pieces with the decoder carried from block to block; also behind a
    /// meta-block with two types of both, whose codes lay where this one's lie. .NET's decoder confirms the streams that are taken; the others are not given to it.
    /// </summary>
    [Fact]
    public void CountsTheBlockOfALoneType()
    {
        Platform.RequireLinuxX64();
        const int Block = 1 << 24;
        foreach ((int types, bool before, bool pieces) in new[] { (1, false, true), (2, false, false), (1, true, false) })
        {
            int most = types == 1 ? Block - 1 : Block;                      // (the command that ends the meta-block is one more, and has no distance)
            string expected = before ? "bbbbbaaaaa" : "aaaaa";
            byte[] good = Silent(most, types, before);
            byte[] bad = Silent(most + 1, types, before);
            Assert.Equal(expected, Encoding.ASCII.GetString(BrotliTests.Reference(good) ?? []));
            foreach (int piece in pieces ? new[] { int.MaxValue, 1_000_003 } : [int.MaxValue])
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Br, good, _ => piece, 100, moving: pieces);
                Assert.Equal((Coding.Done, expected), (end.Answer, Encoding.ASCII.GetString(end.Content)));
                end = CodingDecoder.Decode(Coding.Br, bad, _ => piece, 100, moving: pieces);
                Assert.Equal((Coding.BadData, expected[..^5]), (end.Answer, Encoding.ASCII.GetString(end.Content)));
            }
        }

        // as many literals as a meta-block can have, in the one block of their one type
        BrotliCraft craft = new BrotliCraft(16).Meta(Block).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(1).Number(1);
        const int Command = 448 + (7 << 3);                                 // (literals alone, 22,594 at the least)
        craft.Simple(256, 'a', 'b');
        craft.Simple(704, Command);
        craft.Simple(64, 0);
        craft.Add(Block - 22_594, 24);
        byte[] literals = [.. craft.ToArray(), .. new byte[Block / 8]];      // (an "a" is a bit, 0)
        byte[] content = new byte[Block];
        content.AsSpan().Fill((byte)'a');
        byte[]? reference = BrotliTests.Reference(literals, Block);
        Assert.True(content.AsSpan().SequenceEqual(reference), $"the reference gives {reference?.Length} octets");
        CodingEnd whole = CodingDecoder.Decode(Coding.Br, literals, room: 1 << 20);
        Assert.Equal((Coding.Done, literals.Length), (whole.Answer, whole.Used));
        Assert.True(content.AsSpan().SequenceEqual(whole.Content));
    }

    /// <summary>
    /// "aaaaa" as Brotli, behind commands that give nothing. Each is a bit for itself and eleven for a distance that leads past the stream's beginning, to the dictionary: 34 times 1,024 words of four letters and a few more, which names one of the first
    /// words and the change that leaves out four letters.
    /// </summary>
    /// <param name="commands">How many of them, 18 at the least.</param>
    /// <param name="types">The types of commands: 1, or 2, the first block of which goes on for more than any of these.</param>
    /// <param name="before">Whether a meta-block "bbbbb" comes first, with two types of commands and of distances.</param>
    /// <returns>The stream.</returns>
    /// <remarks>Two such commands are three octets, so the stream repeats three octets of itself some millions of times; nothing is kept for each command.</remarks>
    private static byte[] Silent(int commands, int types, bool before)
    {
        const int Five = 5 << 3;                                            // the command: five literals, and a copy of two octets that never comes
        const int Word = 128 + 2;                                           // no literal, and a copy of four octets
        const int Far = 176;                                                // the distance: 32,737 and eight times its eleven extra bits
        var craft = new BrotliCraft(24);
        if (before)
        {
            craft.Meta(5, last: false).Number(1);
            for (int category = 0; category < 2; category++)
            {
                craft.Number(2);
                craft.Simple(4, 0, 1);
                craft.Simple(26, 0);
                craft.Add(3, 2);                                            // (a first block of four)
            }

            craft.Add(0, 6).Add(0, 2).Number(1).Number(1);
            craft.Simple(256, 'b');
            craft.Simple(704, Five);
            craft.Simple(704, Five);
            craft.Simple(64, 0);
        }

        craft.Meta(5).Number(1).Number(types);
        if (types == 2)
        {
            craft.Simple(4, 0, 1);
            craft.Simple(26, 25);
            craft.Add((1 << 24) - 1, 24);                                   // (16,793,840 commands)
        }

        craft.Number(1).Add(3, 2).Add(0, 4).Add(0, 2).Number(1).Number(1);
        craft.Simple(256, 'a');
        (int Code, int Length)[] codes = craft.Simple(704, Five, Word);
        if (types == 2)
        {
            craft.Simple(704, Five, Word);
        }

        craft.Simple(16 + (48 << 3), Far);
        int header = craft.ToArray().Length;
        int written = 16 + (commands & 1);
        for (int i = 0; i < written; i++)
        {
            craft.Symbol(codes[Word]).Add(before ? 261 : 260, 11);          // (five octets more there are to reach back to, behind "bbbbb")
        }

        byte[] once = craft.Symbol(codes[Five]).ToArray();
        byte[] stream = new byte[once.Length + ((commands - written) / 2 * 3)];
        once.AsSpan(0, header).CopyTo(stream);
        int rest = once.Length - header;
        for (int at = header; at < stream.Length - rest; at += 3)
        {
            once.AsSpan(header, 3).CopyTo(stream.AsSpan(at));
        }

        once.AsSpan(header).CopyTo(stream.AsSpan(stream.Length - rest));
        return stream;
    }

    /// <summary>
    /// In a block that a body grew, a body like it asks for nothing, whatever it grew for. Here br's codes take 400 KiB, more than the
    /// tables' part of such a block has at first: the window gives them what it has too much, at the stream's beginning, and in a
    /// later meta-block with content to keep; and where there is not enough, the decoder asks.
    /// </summary>
    [Fact]
    public void GivesTheTablesWhatTheWindowHasTooMuch()
    {
        Platform.RequireLinuxX64();
        static BrotliCraft Codes(BrotliCraft craft, int trees, int length, bool last = true)
        {
            // so many literal codes of 256 octets with lengths of 2, 9 and 10 bits; one command, all literals, and one distance
            craft.Meta(length, last).Number(1).Number(1).Number(1).Add(0, 2).Add(0, 4).Add(0, 2);
            craft.Number(trees).Add(0, 1).Simple(256, 0);
            craft.Add(0, 1).Number(1);
            int[] lengths = [.. Enumerable.Range(0, 256).Select(i => i switch { 0 => 1, 1 => 2, < 4 => 9, _ => 10 })];
            (int, int)[] codes = [];
            for (int i = 0; i < trees; i++)
            {
                codes = craft.Complex(lengths);
            }

            // an insert of 2114 and 12 extra bits of literals, and a copy that never comes, with 5 of its own
            const int Command = 640 + (5 << 3);
            craft.Simple(704, Command);
            craft.Simple(64, 0);
            craft.Add(length - 2114, 12).Add(0, 5);
            for (int i = 0; i < length; i++)
            {
                craft.Symbol(codes[i % 2]);
            }

            return craft;
        }

        byte[] first = Codes(new BrotliCraft(16), 200, 3_000).ToArray();
        byte[] content = [.. Enumerable.Range(0, 3_000).Select(i => (byte)(i % 2))];
        Assert.Equal(content, BrotliTests.Reference(first));
        byte[] early = Sample(60_000);
        byte[] later = Codes(new BrotliCraft(16).Stored(early), 200, 3_000).ToArray();
        byte[] both = [.. early, .. content];
        Assert.Equal(both, BrotliTests.Reference(later));
        foreach ((byte[] body, byte[] expected) in new[] { (first, content), (later, both) })
        {
            CodingEnd grown = CodingDecoder.Decode(Coding.Br, body, _ => 1_000, 5_000);
            Assert.True(grown.Answer == Coding.Done && grown.Wanted > 400_000 && expected.AsSpan().SequenceEqual(grown.Content), $"{grown.Answer}, {grown.Wanted} wanted");
            foreach (long more in new long[] { 0, 16, 100_000, 5_000_000 })
            {
                CodingEnd kept = CodingDecoder.Decode(Coding.Br, body, _ => 1_000, 5_000, most: grown.Wanted + more, first: grown.Wanted + more);
                Assert.True(kept.Answer == Coding.Done && expected.AsSpan().SequenceEqual(kept.Content), $"{more} octets more: {kept.Answer}");
            }

            const long Little = 400_000;                                    // (not enough for the tables and the least window)
            CodingEnd less = CodingDecoder.Decode(Coding.Br, body, _ => 1_000, 5_000, most: Little, first: Little);
            Assert.True(less.Answer == Coding.Room && less.Wanted > Little, $"{less.Answer}, {less.Wanted} wanted");
            less = CodingDecoder.Decode(Coding.Br, body, _ => 1_000, 5_000, first: Little);
            Assert.True(less.Answer == Coding.Done && expected.AsSpan().SequenceEqual(less.Content));
        }

        // a window that has gone round has nothing to give: all of it may still be reached, as a copy from 65,520 octets back shows. (After 800,000
        // octets a ring of 66,048 and one of 131,552, which this window has where there is room, both stand a little behind their start.)
        byte[] noise = new byte[800_000];
        new Random(6).NextBytes(noise);
        var far = new BrotliCraft(16);
        for (int at = 0; at < noise.Length; at += 50_000)
        {
            far.Stored(noise.AsSpan(at, 50_000));
        }

        Codes(far, 200, 3_000, last: false).Meta(9).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(1).Number(1);
        far.Simple(256, 0);
        far.Simple(704, 128 + 7);
        far.Simple(64, 43);
        byte[] round = far.Add(16_371, 14).ToArray();
        byte[] all = [.. noise, .. content, .. noise.AsSpan(noise.Length + 3_000 - 65_520, 9)];
        Assert.Equal(all, BrotliTests.Reference(round));
        foreach (long begun in new[] { 0, 600_000, 700_000, 800_000, 1_100_000 })
        {
            CodingEnd end = CodingDecoder.Decode(Coding.Br, round, _ => 10_000, 50_000, first: begun);
            Assert.True(end.Answer == Coding.Done && all.AsSpan().SequenceEqual(end.Content), $"round a window in a block of {begun}: {end.Answer}, the first {all.AsSpan().CommonPrefixLength(end.Content)} of {all.Length} octets right");
        }
    }

    /// <summary>
    /// Zstandard's rarer turns: a literals section larger than the scratch memory a decoder begins with, in a block that is read where
    /// the caller has it; Huffman codes of 12 bits, one more than RFC 8878 4.2.1 has, which the reference takes; and blocks that make more than
    /// their frame's content size.
    /// </summary>
    [Fact]
    public void TakesZstandardsRarerTurns()
    {
        Platform.RequireLinuxX64();
        // (not one that repeats itself: the literals come from a generator, 16 values)
        var random = new Random(8878);
        byte[] digits = [.. Enumerable.Range(0, 45_000).Select(_ => (byte)random.Next('A', 'Q'))];
        byte[] behind = Sample(5_000);
        foreach ((byte[] section, byte[] literals) in new[] { (RleLiterals(7, 45_000), [.. Enumerable.Repeat((byte)7, 45_000)]), (HuffmanLiterals(digits, fourStreams: true), digits) })
        {
            byte[] frame = [.. Header(50_000), .. Compressed([.. section, 0], last: false), .. ZstdCraft.Raw(behind)];
            byte[] content = [.. literals, .. behind];
            Assert.Equal(content, SystemZstd.Decompress(frame));
            foreach ((int piece, int room) in new[] { (int.MaxValue, 100_000), (1_000, 10_000) })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Zstd, frame, _ => piece, room);
                Assert.True(end.Answer == Coding.Done && end.Wanted > Rooms[Coding.Zstd] && content.AsSpan().SequenceEqual(end.Content), $"{end.Answer}, {end.Wanted}");
            }
        }

        // weights 12, 11, ... 1, 1: codes of 1 to 12 bits
        int[] weights = new int[256];
        for (int i = 0; i < 13; i++)
        {
            weights['a' + i] = Math.Max(12 - i, 1);
        }

        byte[] letters = [.. Enumerable.Range(0, 900).Select(_ => (byte)random.Next('a', 'a' + 13))];
        foreach (bool four in new[] { false, true })
        {
            byte[] frame = [.. Header(900, 10), .. Compressed([.. HuffmanLiterals(letters, FromWeights(weights), four), 0])];
            Assert.Equal(letters, SystemZstd.Decompress(frame));
            Assert.Equal(letters, CodingDecoder.Decode(Coding.Zstd, frame).Content);
            Assert.Equal(letters, CodingDecoder.Decode(Coding.Zstd, frame, _ => 3).Content);
        }

        foreach (byte[] block in new[] { ZstdCraft.Raw(new byte[11]), Rle(7, 11), Compressed([.. RawLiterals(new byte[11]), 0]) })
        {
            CodingEnd end = CodingDecoder.Decode(Coding.Zstd, [.. Header(10, 10), .. block]);
            Assert.True(end.Answer == Coding.BadCheck && end.Content.Length == 0, $"{end.Answer} after {end.Content.Length}");
        }

        // an empty block that ends the frame, behind as many octets as the header says, one less and one more. (The reference, streaming, looks at the
        // size only behind a last block that has octets, and takes the second)
        foreach ((int octets, int answer, int given) in new[] { (10, Coding.Done, 10), (9, Coding.BadCheck, 9), (11, Coding.BadCheck, 0) })
        {
            byte[] frame = [.. Header(10, 10), .. ZstdCraft.Raw(new byte[octets], last: false), .. ZstdCraft.Raw([])];
            foreach (int piece in new[] { int.MaxValue, 1 })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Zstd, frame, _ => piece);
                Assert.True(end.Answer == answer && end.Content.Length == given, $"{octets} octets for 10, pieces of {piece}: {end.Answer} after {end.Content.Length}");
            }
        }
    }

    /// <summary>
    /// Faults in the parts of a compressed block that the one-shot decoder's tests do not try: each of four literal streams without an end
    /// mark or empty, the first states of the sequences' and of the weights' bitstreams cut short, a tree description of nothing, weights
    /// of 16; and a table's description that goes on past its block, whatever stands there.
    /// </summary>
    [Fact]
    public void RefusesMoreOfZstandardsFaults()
    {
        Platform.RequireLinuxX64();
        // (so few literals that each stream has fewer than 8 octets: for longer ones the reference has loops that do not look for a mark)
        byte[] text = [.. Enumerable.Range(0, 40).Select(i => (byte)('a' + (i * i % 23)))];
        HuffmanCode code = Code(text);
        byte[] section = HuffmanLiterals(text, code, fourStreams: true);
        byte[] description = DirectDescription(code);
        byte[] streams = section[(3 + description.Length)..];
        byte[] Four(byte[] changed) => Compressed([.. HuffmanHeader(2, 1, text.Length, description.Length + changed.Length), .. description, .. changed, 0]);
        Assert.Equal(text, CodingDecoder.Decode(Coding.Zstd, [.. Header((ulong)text.Length, 10), .. Four(streams)]).Content);
        byte[] weights = Description([.. new short[1], 16, .. new short[14], 16], 5);           // weights of 1 and of 16
        byte[] few = Description([0, 16, 16], 5);
        byte[] Weighed(params byte[] octets) => Compressed([.. HuffmanHeader(2, 0, 20, 1 + octets.Length + 4), (byte)octets.Length, .. octets, 1, 1, 1, 1, 0]);
        var broken = new Dictionary<string, byte[]>
        {
            ["the second stream empty"] = Four([.. streams[..2], 0, 0, .. streams[4..]]),
            ["the third stream empty"] = Four([.. streams[..4], 0, 0, .. streams[6..]]),
            ["the fourth stream without a mark"] = Four([.. streams, 0]),
            ["a literal lengths' state cut"] = Compressed([.. RawLiterals("hello"u8.ToArray()), 1, 0, 0x01]),
            ["an offsets' state cut"] = Compressed([.. RawLiterals("hello"u8.ToArray()), 1, 0, 0x80]),
            ["a match lengths' state cut"] = Compressed([.. RawLiterals("hello"u8.ToArray()), 1, 0, 0xFF, 0x20]),
            ["a tree of nothing"] = Compressed([.. HuffmanHeader(2, 0, 20, 0), 0, 0, 0, 0]),
            ["weights without a stream"] = Weighed(few),
            ["weights' stream without a mark"] = Weighed([.. few, 0]),
            ["weights' first state cut"] = Weighed([.. few, 0x08]),
            ["weights' second state cut"] = Weighed([.. few, 0x80]),
            ["weights of 16"] = Weighed([.. weights, 0x5A, 0xA5, 0x5A, 0xA5, 0x01]),
        };
        foreach ((string name, byte[] block) in broken)
        {
            byte[] frame = [.. Header(null, 10), .. block];
            Assert.True(SystemZstd.Decompress(frame) == null, $"{name}: the reference takes it");
            foreach (int piece in new[] { int.MaxValue, 1 })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Zstd, [.. frame, .. new byte[50]], _ => piece);
                Assert.True(end.Answer == Coding.BadData && end.Content.Length == 0, $"{name}: {end.Answer}");
            }
        }

        // the block ends inside the description, whose other octets follow behind the block
        foreach (short[] counts in new short[][] { [16, 16], [.. new short[30], 16, .. new short[4], 16], [.. Enumerable.Repeat((short)1, 32)], [31, .. new short[34], 1] })
        {
            byte[] table = Description(counts, 5);
            for (int there = 0; there < table.Length; there++)
            {
                byte[] frame = [.. Header(null, 10), .. Compressed([.. RawLiterals("hello"u8.ToArray()), 1, 0x80, .. table[..there]], last: false), .. table[there..], .. new byte[60]];
                CodingEnd end = CodingDecoder.Decode(Coding.Zstd, frame);
                Assert.True(end.Answer == Coding.BadData, $"{there} of {table.Length} octets of a description: {end.Answer}");
            }
        }
    }
}
