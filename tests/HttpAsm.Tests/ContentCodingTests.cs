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
    /// Members back to back are one content (RFC 1952 2.2), empty ones among them, cut at any octet. Behind a member an octet that
    /// begins no other ends the body and is left: a block of zeros, as tapes pad, or anything but 0x1F. With 0x1F another
    /// member begins, and has to be one.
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

        Assert.Equal(Coding.Input, CodingDecoder.Decode(Coding.Gzip, [.. small, 0x1F]).Answer);
        Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, [.. small, 0x1F, 0x8C]).Answer);
        Assert.Equal(Coding.BadHeader, CodingDecoder.Decode(Coding.Gzip, [0, .. small]).Answer);        // (no member at all)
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
        foreach ((uint coding, byte[] body, string name) in Bodies(large))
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
    /// one command copies -, and the reference takes it as well.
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
    /// or one for each context; and .NET's decoder says what comes out.
    /// </summary>
    [Fact]
    public void TakesBrotlisLongestCommands()
    {
        Platform.RequireLinuxX64();
        int[] few = [8, 136, 32, 9, 16, 137, 144, 24, 40, 17];              // 1 to 5 literals and a copy of 2 or 3 octets
        int[] many = [640 + (3 << 3) + 7, 640 + (6 << 3) + 7, 703];         // 578, 6,210 and 22,594 literals, and copies of 2,118: at the least
        int[] lengths = new int[704];
        for (int i = 0; i < few.Length; i++)
        {
            lengths[few[i]] = 1 + i;
        }

        (lengths[many[0]], lengths[many[1]], lengths[many[2]]) = (11, 12, 12);
        for (int trees = 1; trees <= 2; trees++)
        {
            var random = new Random(trees);
            var commands = new List<(int Symbol, int Insert, int Copy)> { (32, 0, 0) };     // (4 literals first: the last distance is 4)
            for (int i = 0; i < 400; i++)
            {
                bool large = i % 40 == 20;
                int symbol = large ? many[i / 40 % 3] : few[random.Next(few.Length)];
                (_, int insertBits, _, int copyBits) = BrotliCraft.Command(symbol);
                commands.Add((symbol, random.Next(1 << Math.Min(insertBits, 9)), random.Next(1 << Math.Min(copyBits, 11))));
            }

            int length = commands.Sum(one => BrotliCraft.Command(one.Symbol).Insert + one.Insert + BrotliCraft.Command(one.Symbol).Copy + one.Copy);
            BrotliCraft craft = new BrotliCraft(16).Meta(length).Number(1).Number(1).Number(1).Add(0, 6).Add(0, 2).Number(trees);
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

            (int, int)[] codes = craft.Complex(lengths);
            craft.Simple(64, 0);                                            // (every distance is the last one)
            foreach ((int symbol, int insertExtra, int copyExtra) in commands)
            {
                (int insert, int insertBits, _, int copyBits) = BrotliCraft.Command(symbol);
                craft.Symbol(codes[symbol]).Add(insertExtra, insertBits).Add(copyExtra, copyBits);
                for (int i = 0; i < insert + insertExtra; i++)
                {
                    craft.Add(random.Next(2), 1);
                }
            }

            byte[] body = craft.ToArray();
            byte[]? content = BrotliTests.Reference(body, length + 1);
            Assert.True(content?.Length == length, $"{trees} codes: the reference gives {content?.Length} of {length} octets");
            foreach ((int piece, int room, bool moving) in new[] { (int.MaxValue, 1 << 20, false), (1, 1 << 16, false), (3_000, 5_000, true) })
            {
                CodingEnd end = CodingDecoder.Decode(Coding.Br, body, _ => piece, room, moving: moving);
                int same = content.AsSpan().CommonPrefixLength(end.Content);
                Assert.True(end.Answer == Coding.Done && same == length && end.Content.Length == length, $"{trees} codes by {piece} into {room}: {end.Answer}, {same} of {end.Content.Length} octets right");
            }
        }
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
    /// In a block that a body grew, a body like it asks for nothing, whatever it grew for. Here br's codes take 400 KiB, more than the
    /// tables' part of such a block has at first: the window gives them what it has too much, at the stream's beginning, and in a
    /// later meta-block with content to keep; and where there is not enough, the decoder asks.
    /// </summary>
    [Fact]
    public void GivesTheTablesWhatTheWindowHasTooMuch()
    {
        Platform.RequireLinuxX64();
        static BrotliCraft Codes(BrotliCraft craft, int trees, int length)
        {
            // so many literal codes of 256 octets with lengths of 2, 9 and 10 bits; one command, all literals, and one distance
            craft.Meta(length).Number(1).Number(1).Number(1).Add(0, 2).Add(0, 4).Add(0, 2);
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
