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

        byte[] large = [.. Sample(400_000), .. ZstdTests.Input("random"), .. Sample(900_000)];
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
                foreach (bool moving in new[] { false, true })
                {
                    CodingEnd kept = CodingDecoder.Decode(coding, body, _ => 16_384, 16_384, most: end.Wanted, moving: moving, first: end.Wanted);
                    Assert.True(kept.Answer == Coding.Done && large.AsSpan().SequenceEqual(kept.Content), $"{name} in a block that was kept: {kept.Answer}, {kept.Wanted} wanted, there were {end.Wanted}");
                }

                CodingEnd ample = CodingDecoder.Decode(coding, body, _ => 9_999, 16_384, moving: true, first: 3_000_016);
                Assert.True(ample.Answer == Coding.Done && large.AsSpan().SequenceEqual(ample.Content), $"{name} in 3 MB: {ample.Answer}");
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
        using var little = new GuardedRoom(200_000);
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
        Assert.Equal((Coding.Done, 25_178_944L), (end.Answer, end.Wanted));
        Assert.True(reference.AsSpan().SequenceEqual(end.Content));
        // what it asked for on the way, of a caller that has no more
        Assert.Equal((Coding.Room, 25_178_944L), Refused(25_178_943));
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
            using var block = new GuardedRoom((long)room);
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
}
