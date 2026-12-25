using System.Buffers;
using System.Globalization;
using System.IO.Compression;
using System.Text;
using static HttpAsm.Tests.ZstdCraft;

namespace HttpAsm.Tests;

/// <summary>
/// Brotli (RFC 7932) decompression and compression (M2 step 4g: TLS certificate compression's
/// "brotli", RFC 8879 - Chrome's; compress/brotli_decode.asm, brotli_encode.asm), against
/// .NET's Brotli (the reference library's decoder and encoder): every stream it writes, at
/// every quality and window, decompresses octet for octet; streams built by hand at the bit
/// level take every window header and the meta-block forms (empty, metadata, uncompressed) and
/// break one rule each, refused (-1) where the reference refuses them; every truncation is
/// refused; the capacity holds (-2 only where the output runs out before any fault, nothing
/// written past it); the encoder's streams decompress in .NET and in the library, are
/// deterministic and fit their bound. The differential fuzzer (tests/fuzz/brotli.c) holds the
/// decoder to the reference's verdicts on every other input, and its corpus reaches the rules
/// these cases do not name.
/// </summary>
public sealed unsafe class BrotliTests
{
    /// <summary>Decompresses with the library.</summary>
    /// <param name="stream">The stream.</param>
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
            answer = Native.BrotliDecompress(capacity == 0 ? null : o, (nuint)capacity, stream.Length == 0 ? null : i, (nuint)stream.Length);
        }

        Assert.All(buffer[capacity..], b => Assert.Equal(0xA5, b));
        output = buffer[..capacity];
        return answer;
    }

    /// <summary>Compresses with the library.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="capacity">The output's capacity (null: the documented bound).</param>
    /// <returns>The stream.</returns>
    /// <exception cref="InvalidOperationException">The library answered -2.</exception>
    private static byte[] Compress(byte[] data, int? capacity = null)
    {
        int room = capacity ?? data.Length + 5 + 4 * (data.Length / (1 << 24) + 1);
        byte[] output = new byte[room + 64];
        Array.Fill(output, (byte)0xA5);
        long n;
        fixed (byte* o = output)
        fixed (byte* i = data)
        {
            n = Native.BrotliCompress(o, (nuint)room, data.Length == 0 ? null : i, (nuint)data.Length);
        }

        Assert.All(output[room..], b => Assert.Equal(0xA5, b));
        return n < 0 ? throw new InvalidOperationException($"httpasm_brotli_compress answered {n}") : output[..(int)n];
    }

    /// <summary>What .NET's Brotli decoder makes of a stream whole: its output, or null when it
    /// refuses it, needs more of it, or leaves octets after it unread (RFC 8879's message is the
    /// stream whole).</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="capacity">The output's room.</param>
    /// <returns>The output, or null.</returns>
    internal static byte[]? Reference(byte[] stream, int capacity = 1 << 22)
    {
        using var decoder = new BrotliDecoder();
        byte[] output = new byte[capacity];
        OperationStatus status = decoder.Decompress(stream, output, out int consumed, out int written);
        return status == OperationStatus.Done && consumed == stream.Length ? output[..written] : null;
    }

    /// <summary>.NET's Brotli encoder.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="quality">0 to 11.</param>
    /// <param name="window">WBITS, 10 to 24.</param>
    /// <returns>The stream.</returns>
    internal static byte[] Encode(byte[] data, int quality, int window)
    {
        byte[] output = new byte[BrotliEncoder.GetMaxCompressedLength(data.Length)];
        Assert.True(BrotliEncoder.TryCompress(data, output, out int n, quality, window));
        return output[..n];
    }

    /// <summary>The settings the decoder meets: qualities 0, 1, 5, 9 and 11 (the last with
    /// context modelling, block splits and many codes) and windows 10, 16, 22, 24.</summary>
    /// <returns>(quality, window).</returns>
    public static TheoryData<int, int> Settings()
    {
        var data = new TheoryData<int, int>();
        foreach (int quality in new[] { 0, 1, 5, 9, 11 })
        {
            foreach (int window in new[] { 10, 16, 22, 24 })
            {
                data.Add(quality, window);
            }
        }

        return data;
    }

    /// <summary>Every input with every setting decompresses to itself, at exactly its length
    /// and with room to spare.</summary>
    /// <param name="quality">The encoder's quality.</param>
    /// <param name="window">Its window.</param>
    [Theory]
    [MemberData(nameof(Settings))]
    public void DecompressesWhatBrotliWrites(int quality, int window)
    {
        foreach (string name in ZstdTests.Inputs())
        {
            byte[] data = ZstdTests.Input(name);
            if (quality > 9 && data.Length > 200_000)
            {
                continue;                   // (the highest qualities are slow on the largest)
            }

            byte[] stream = Encode(data, quality, window);
            Assert.Equal(data.Length, Decompress(stream, data.Length, out byte[] output));
            Assert.True(output.AsSpan().SequenceEqual(data), name);
            Assert.Equal(data.Length, Decompress(stream, data.Length + 100, out output));
            Assert.True(output.AsSpan(0, data.Length).SequenceEqual(data), name);
        }
    }

    /// <summary>A stream's bits, LSB first (RFC 7932 2).</summary>
    /// <param name="fields">(value, bit count) pairs, in order.</param>
    /// <returns>The octets (the last padded with zeros).</returns>
    private static byte[] Bits(params (ulong Value, int Count)[] fields)
    {
        var w = new BitWriter();
        foreach ((ulong value, int count) in fields)
        {
            w.Add(value, count);
        }

        return w.Finish();
    }

    /// <summary>An uncompressed meta-block's header (not last: no ISLASTEMPTY): ISLAST 0, MNIBBLES
    /// 4, MLEN - 1 in 16 bits, ISUNCOMPRESSED 1 (9.2).</summary>
    /// <param name="length">MLEN.</param>
    /// <returns>The header's fields.</returns>
    private static (ulong, int)[] Uncompressed(int length) => [(0, 1), (0, 2), ((ulong)(length - 1), 16), (1, 1)];

    /// <summary>The streams built by hand that the library and the reference both take, by
    /// name, with their output: every WBITS form, metadata skipped, uncompressed meta-blocks.</summary>
    /// <returns>The cases.</returns>
    internal static Dictionary<string, (byte[] Stream, byte[] Output)> Edges()
    {
        byte[] five = "hello"u8.ToArray();
        var cases = new Dictionary<string, (byte[], byte[])>
        {
            ["WBITS 16, empty"] = (Bits((0, 1), (1, 1), (1, 1)), []),
            ["WBITS 17, empty"] = (Bits((1, 1), (0, 3), (0, 3), (1, 1), (1, 1)), []),
            ["WBITS 18, empty"] = (Bits((1, 1), (1, 3), (1, 1), (1, 1)), []),
            ["WBITS 24, empty"] = (Bits((1, 1), (7, 3), (1, 1), (1, 1)), []),
            ["WBITS 10, empty"] = (Bits((1, 1), (0, 3), (2, 3), (1, 1), (1, 1)), []),
            ["WBITS 15, empty"] = (Bits((1, 1), (0, 3), (7, 3), (1, 1), (1, 1)), []),
            ["an uncompressed meta-block"] = ([.. Bits([(0, 1), .. Uncompressed(5)]), .. five, .. Bits((1, 1), (1, 1))], five),
            ["metadata skipped"] = ([.. Bits((0, 1), (0, 1), (3, 2), (0, 1), (1, 2), (2, 8)), 9, 9, 9, .. Bits((1, 1), (1, 1))], []),
            ["metadata of nothing"] = ([.. Bits((0, 1), (0, 1), (3, 2), (0, 1), (0, 2)), .. Bits((1, 1), (1, 1))], []),
            ["metadata, then an uncompressed meta-block"] =
                ([.. Bits((0, 1), (0, 1), (3, 2), (0, 1), (1, 2), (0, 8)), 7, .. Bits(Uncompressed(5)), .. five, .. Bits((1, 1), (1, 1))], five),
            // a last meta-block may be metadata (ISLAST, ISLASTEMPTY 0, MNIBBLES 0): the stream
            // ends after its octets
            ["a last meta-block of metadata"] = ([.. Bits((0, 1), (1, 1), (0, 1), (3, 2), (0, 1), (1, 2), (2, 8)), 9, 9, 9], []),
            // header fields that begin on an octet's first bit, so a stream cut there ends right
            // before them (RefusesEveryTruncationOfTheEdges): MNIBBLES after a 7-bit WBITS and
            // ISLAST; ISUNCOMPRESSED after WBITS 16's one bit, ISLAST, MNIBBLES and a 20-bit
            // MLEN - 1; MSKIPBYTES after a 4-bit WBITS, ISLAST, MNIBBLES and the reserved bit
            ["WBITS 10, an uncompressed meta-block"] = ([.. Bits([(1, 1), (0, 3), (2, 3), .. Uncompressed(5)]), .. five, .. Bits((1, 1), (1, 1))], five),
            ["WBITS 16, an uncompressed meta-block of 65,537 octets"] =
                ([.. Bits((0, 1), (0, 1), (1, 2), (65_536, 20), (1, 1)), .. Pattern(65_537), .. Bits((1, 1), (1, 1))], Pattern(65_537)),
            ["WBITS 18, metadata skipped"] = ([.. Bits((1, 1), (1, 3), (0, 1), (3, 2), (0, 1), (1, 2), (0, 8)), 7, .. Bits((1, 1), (1, 1))], []),
            ["literal block switches: the next type, wrapping, and a type by number"] = (LiteralSwitches(), "xxxx"u8.ToArray()),
        };
        return cases;
    }

    /// <summary>
    /// Every proper prefix of a meta-block that switches block types everywhere is refused, by
    /// the library and the reference, and the whole of it reads the same in both (<see
    /// cref="Switching"/>). Its twelve forms move its fields' bits: three WBITS forms and one
    /// with a metadata meta-block first (the compressed one then starts on an octet's edge),
    /// times three literal block type codes of different lengths - so every field (each block
    /// switch's type and count, the header's first counts and context modes, the context maps'
    /// IMTF bits, a simple code's tree-select bit) begins on an octet's edge in one of them, and
    /// a cut there ends the stream just before it.
    /// </summary>
    /// <param name="wbits">16, 18 or 10 (1, 4 or 7 bits), or 0: WBITS 16 and a metadata
    /// meta-block before the compressed one.</param>
    /// <param name="literalTypeSymbols">The literal block type code's symbols: 2, 3 or 4 of them.</param>
    [Theory]
    [InlineData(16, 2)]
    [InlineData(16, 3)]
    [InlineData(16, 4)]
    [InlineData(18, 2)]
    [InlineData(18, 3)]
    [InlineData(18, 4)]
    [InlineData(10, 2)]
    [InlineData(10, 3)]
    [InlineData(10, 4)]
    [InlineData(0, 2)]
    [InlineData(0, 3)]
    [InlineData(0, 4)]
    public void RefusesEveryTruncationOfSwitchingBlocks(int wbits, int literalTypeSymbols)
    {
        (byte[] stream, int length) = Switching(wbits, literalTypeSymbols);
        byte[]? expected = Reference(stream, length + 16);
        Assert.NotNull(expected);
        Assert.Equal(length, expected.Length);
        Assert.Equal(length, Decompress(stream, length, out byte[] output));
        Assert.Equal(expected, output);
        for (int cut = 0; cut < stream.Length; cut++)
        {
            Assert.Null(Reference(stream[..cut], length + 16));
            Assert.Equal(-1, Decompress(stream[..cut], length + 16, out _));
        }
    }

    /// <summary>
    /// A stream of one compressed meta-block (then the last, empty one) built field by field
    /// whose three block categories each have two block types, every block one symbol long
    /// (every block count 1), so every literal, command and distance after a category's first
    /// reads a block switch (RFC 7932 6): its type code - simple codes whose symbols mean the
    /// next type (1), type 0 (2) and type 1 (3), the next type chosen by a seeded draw - and its
    /// count code (two symbols, one bit: count 1 or 5's base, two extra bits). Two literal trees
    /// and two distance trees, chosen per block type through context maps that map every context
    /// of type t to tree t (RLEMAX 0, one bit a value, IMTF 0); the literal trees simple codes of
    /// four symbols (tree-select 0: 2 bits each; tree-select 1: 1, 2, 3 and 3 bits); two
    /// insert-and-copy trees (commands 136: one literal, copy 2; 145: two literals, copy 3 - the
    /// distance explicit); distance codes 16 and 17 (distances 1-2 and 3-4, never past the
    /// output so far). 48 commands. The reference reads it; the caller compares.
    /// </summary>
    /// <param name="wbits">16, 18 or 10, or 0 for WBITS 16 after which a metadata meta-block
    /// (1 octet of it) puts the compressed meta-block on an octet's edge.</param>
    /// <param name="literalTypeSymbols">2, 3 or 4 symbols in the literal block type code (its
    /// description 8, 10 or 13 bits: what moves the fields after it).</param>
    /// <returns>The stream and its output's length.</returns>
    private static (byte[] Stream, int Length) Switching(int wbits, int literalTypeSymbols)
    {
        var random = new Random((wbits * 7) + literalTypeSymbols);
        var body = new List<(ulong, int)>();
        // a prefix code's codeword, its first bit the code's most significant (RFC 7932 3.1)
        void Code(int code, int length)
        {
            for (int i = length - 1; i >= 0; i--)
            {
                body.Add(((ulong)((code >> i) & 1), 1));
            }
        }

        // the type codes: symbols 1 (the next type), 2 (type 0), 3 (type 1); with two symbols
        // only 1 and 2. Their codes (simple: in order of value, lengths by NSYM's rule)
        (int Code, int Length)[] TypeCodes(int nsym) => nsym switch
        {
            2 => [default, (0, 1), (1, 1), default],
            3 => [default, (0, 1), (2, 2), (3, 2)],
            _ => [(0, 2), (1, 2), (2, 2), (3, 2)],          // four: tree-select 0, symbols 0-3
        };
        int[] nsyms = [literalTypeSymbols, 3, 3];           // L, I, D
        int[] types = [0, 0, 0];
        int output = 0;
        void Switch(int category)
        {
            // a block switch (every count is 1): a type code, then count symbol 0 and its 2 extra bits
            (int Code, int Length)[] codes = TypeCodes(nsyms[category]);
            int symbol;
            do
            {
                symbol = random.Next(nsyms[category] == 4 ? 0 : 1, nsyms[category] == 2 ? 3 : 4);
            }
            while (symbol == 0);                            // (symbol 0, the previous type: not drawn)
            Code(codes[symbol].Code, codes[symbol].Length);
            types[category] = symbol == 1 ? 1 - types[category] : symbol - 2;
            Code(0, 1);                                     // count symbol 0
            body.Add((0, 2));                               // its extra bits: count 1
        }

        bool[] first = [true, true, true];
        void Tick(int category)
        {
            if (first[category])
            {
                first[category] = false;                    // the header's first count (1) covers it
                return;
            }

            Switch(category);
        }

        (int Code, int Length)[] literal0 = [(0, 2), (1, 2), (2, 2), (3, 2)];             // a b c d
        (int Code, int Length)[] literal1 = [(0, 1), (2, 2), (6, 3), (7, 3)];             // w x y z
        for (int command = 0; command < 48; command++)
        {
            Tick(1);
            int inserts = types[1] == 0 && random.Next(2) == 1 ? 2 : 1;                   // tree 0: 136 or 145; tree 1: 136
            if (types[1] == 0)
            {
                Code(inserts == 2 ? 1 : 0, 1);
            }

            for (int i = 0; i < inserts; i++)
            {
                Tick(0);
                int which = random.Next(4);
                (int c, int l) = types[0] == 0 ? literal0[which] : literal1[which];
                Code(c, l);
                output++;
            }

            Tick(2);
            int copy = inserts == 2 ? 3 : 2;
            int distance = random.Next(1, Math.Min(output, types[2] == 0 ? 4 : 2) + 1);     // tree 1: code 16 only
            if (types[2] == 0)
            {
                Code(distance <= 2 ? 0 : 1, 1);             // code 16 or 17
            }

            body.Add(((ulong)((distance - 1) & 1), 1));     // the extra bit
            output += copy;
        }

        // WBITS (or WBITS 16 and a metadata meta-block of one octet: its octets start on an octet's
        // edge, and so does the meta-block after them)
        byte[] prefix = wbits == 0 ? [.. Bits((0, 1), (0, 1), (3, 2), (0, 1), (1, 2), (0, 8)), 7] : [];
        var stream = new List<(ulong, int)>();
        if (wbits != 0)
        {
            stream.AddRange(wbits switch { 16 => [(0, 1)], 18 => [(1, 1), (1, 3)], _ => [(1, 1), (0, 3), ((ulong)(wbits - 8), 3)] });
        }

        // the meta-block's header (not last: ISUNCOMPRESSED 0 after MLEN)
        var header = new List<(ulong, int)> { (0, 1), (0, 2), ((ulong)(output - 1), 16), (0, 1) };
        void Simple(int alphabetBits, params int[] symbols)
        {
            header.Add((1, 2));
            header.Add(((ulong)(symbols.Length - 1), 2));
            foreach (int s in symbols)
            {
                header.Add(((ulong)s, alphabetBits));
            }
        }

        for (int category = 0; category < 3; category++)
        {
            header.AddRange([(1, 1), (0, 3)]);              // NBLTYPES 2
            int n = nsyms[category];
            if (n == 4)
            {
                Simple(2, 0, 1, 2, 3);
                header.Add((0, 1));                         // tree-select 0: 2, 2, 2, 2
            }
            else
            {
                Simple(2, n == 2 ? [1, 2] : [1, 2, 3]);
            }

            Simple(5, 0, 1);                                // the count code: symbols 0 and 1
            header.AddRange([(0, 1), (0, 2)]);              // the first count: symbol 0, extra 0 (1)
        }

        header.AddRange([(0, 2), (0, 4), (0, 2), (2, 2)]);  // NPOSTFIX, NDIRECT; context modes LSB6, UTF8
        foreach (int size in new[] { 64, 4 })
        {
            // NTREESL / NTREESD 2, the context map: RLEMAX 0, a simple code of 0 and 1, type 0's
            // contexts tree 0, type 1's tree 1, IMTF 0
            header.AddRange([(1, 1), (0, 3), (0, 1)]);
            Simple(1, 0, 1);
            for (int i = 0; i < 2 * size; i++)
            {
                header.Add((i < size ? 0UL : 1UL, 1));
            }

            header.Add((0, 1));
        }

        Simple(8, 'a', 'b', 'c', 'd');
        header.Add((0, 1));                                 // tree-select 0
        Simple(8, 'w', 'x', 'y', 'z');
        header.Add((1, 1));                                 // tree-select 1: 1, 2, 3, 3
        Simple(10, 136, 145);                               // insert-and-copy tree 0
        Simple(10, 136);                                    // tree 1
        Simple(6, 16, 17);                                  // distance tree 0
        Simple(6, 16);                                      // tree 1
        stream.AddRange(header);
        stream.AddRange(body);
        stream.AddRange([(1, 1), (1, 1)]);                  // the last meta-block, empty: right after
        return ([.. prefix, .. Bits([.. stream])], output); // (a compressed one ends on any bit)
    }

    /// <summary>Octets of a short period (i mod 251), the content of the long crafted
    /// meta-blocks.</summary>
    /// <param name="n">How many.</param>
    /// <returns>Them.</returns>
    private static byte[] Pattern(int n) => [.. Enumerable.Range(0, n).Select(i => (byte)(i % 251))];

    /// <summary>
    /// A compressed meta-block of four literals under two literal block types, each block one
    /// literal long, so every literal after the first reads a block switch (RFC 7932 6): its type
    /// code - 1 (the type after the current one, modulo NBLTYPESL) twice, the second from the
    /// last type wrapping to type 0, then 2 (the type numbered 2 - 2 = 0) - and a block count of
    /// 1 (count symbol 0 and its two extra bits 0). Every code is simple (3.4): the block type
    /// code's two symbols, 1 and 2, one bit each; the count code's one symbol (no bits); one
    /// literal 'x'; one insert-and-copy command, 32 (insert code 4: four literals; copy code 0;
    /// the implicit distance - none read, since the meta-block's four octets end with the
    /// literals); one distance code. Output: "xxxx". The reference's encoder never sends a
    /// type code that wraps (it names the type instead), which is why this is built by hand.
    /// </summary>
    /// <returns>The stream.</returns>
    private static byte[] LiteralSwitches() => Bits(
        (0, 1),                                     // WBITS 16
        (1, 1), (0, 1), (0, 2), (3, 16),            // ISLAST, ISLASTEMPTY 0, MNIBBLES 4, MLEN - 1 = 3
        (1, 1), (0, 3),                             // NBLTYPESL 2
        (1, 2), (1, 2), (1, 2), (2, 2),             //  its type code: simple, NSYM 2, symbols 1 and 2
        (1, 2), (0, 2), (0, 5),                     //  its count code: simple, NSYM 1, symbol 0
        (0, 2),                                     //  the first count: symbol 0's extra bits (1)
        (0, 1), (0, 1),                             // NBLTYPESI 1, NBLTYPESD 1
        (0, 2), (0, 4),                             // NPOSTFIX 0, NDIRECT 0
        (0, 2), (0, 2),                             // the two literal types' context modes
        (0, 1), (0, 1),                             // NTREESL 1, NTREESD 1
        (1, 2), (0, 2), ('x', 8),                   // the literal code: 'x'
        (1, 2), (0, 2), (32, 10),                   // the insert-and-copy code: 32
        (1, 2), (0, 2), (0, 6),                     // the distance code: 0
        (0, 1), (0, 2),                             // literal 2: type code 1 (type 1), count 1
        (0, 1), (0, 2),                             // literal 3: type code 1 (type 2: wraps to 0), count 1
        (1, 1), (0, 2));                            // literal 4: type code 2 (type 0), count 1

    /// <summary>
    /// A meta-block that is one static dictionary reference (RFC 7932 8): one command, insert 0
    /// and copy <paramref name="length"/> with an explicit distance past the maximum (nothing
    /// output yet: any distance is one), the word <paramref name="index"/> of that length under
    /// transform <paramref name="transform"/> (word_id = transform &lt;&lt; NDBITS + index,
    /// distance = word_id + 1). Every code is simple and of one symbol (no bits): the literal 0,
    /// the command 128 + the copy code (insert code 0, copy lengths 2 to 9 with no extra bits,
    /// the distance read), the distance code that holds the distance - 16 + hcode, with
    /// NPOSTFIX and NDIRECT 0 (4: ndistbits = 1 + hcode / 2, offset = ((2 + hcode mod 2) &lt;&lt;
    /// ndistbits) - 4) - and its extra bits.
    /// </summary>
    /// <param name="length">The word's length (4 to 9).</param>
    /// <param name="ndbits">NDBITS of that length (10 for 4).</param>
    /// <param name="index">The word's index among that length's.</param>
    /// <param name="transform">The transform's ID (0 to 120).</param>
    /// <param name="output">The octets the transform makes (MLEN).</param>
    /// <returns>The stream.</returns>
    internal static byte[] DictionaryReference(int length, int ndbits, int index, int transform, int output)
    {
        long distance = ((long)transform << ndbits | (uint)index) + 1;
        int hcode = 0;
        int ndistbits;
        long offset;
        while (true)
        {
            ndistbits = 1 + (hcode >> 1);
            offset = ((2L + (hcode & 1)) << ndistbits) - 4;
            if (distance - 1 >= offset && distance - 1 < offset + (1L << ndistbits))
            {
                break;
            }

            hcode++;
        }

        return Bits(
            (0, 1),                                 // WBITS 16
            (1, 1), (0, 1), (0, 2), ((ulong)(output - 1), 16),
            (0, 1), (0, 1), (0, 1),                 // NBLTYPESL, I, D: 1
            (0, 2), (0, 4),                         // NPOSTFIX 0, NDIRECT 0
            (0, 2),                                 // the context mode
            (0, 1), (0, 1),                         // NTREESL 1, NTREESD 1
            (1, 2), (0, 2), (0, 8),                 // the literal code: 0
            (1, 2), (0, 2), ((ulong)(128 + length - 2), 10),
            (1, 2), (0, 2), ((ulong)(16 + hcode), 6),
            ((ulong)(distance - 1 - offset), ndistbits));
    }

    /// <summary>The edges' names.</summary>
    /// <returns>Them.</returns>
    public static TheoryData<string> EdgeNames() => [.. Edges().Keys];

    /// <summary>Each stream the format allows decompresses to its output, as the reference's
    /// does.</summary>
    /// <param name="name">The case.</param>
    [Theory]
    [MemberData(nameof(EdgeNames))]
    public void TakesWhatTheFormatAllows(string name)
    {
        (byte[] stream, byte[] expected) = Edges()[name];
        Assert.Equal(expected, Reference(stream));
        Assert.Equal(expected.Length, Decompress(stream, expected.Length, out byte[] output));
        Assert.Equal(expected, output);
    }

    /// <summary>The streams each rule refuses, by name (the reference refuses each too).</summary>
    /// <returns>The cases.</returns>
    internal static Dictionary<string, byte[]> Malformed()
    {
        byte[] five = "hello"u8.ToArray();
        byte[] valid = Encode("hello hello hello"u8.ToArray(), 5, 16);
        return new Dictionary<string, byte[]>
        {
            ["no stream"] = [],
            ["the large-window header"] = Bits((1, 1), (0, 3), (1, 3), (1, 1), (1, 1)),
            ["a header alone"] = Bits((1, 1), (3, 3)),
            ["an octet after the stream"] = [.. valid, 0],
            ["the last empty meta-block's fill bits"] = Bits((0, 1), (1, 1), (1, 1), (1, 5)),
            ["metadata's reserved bit"] = [.. Bits((0, 1), (0, 1), (3, 2), (1, 1), (0, 2)), .. Bits((1, 1), (1, 1))],
            ["metadata's length with a zero top octet"] = [.. Bits((0, 1), (0, 1), (3, 2), (0, 1), (2, 2), (5, 16)), 1, 2, 3, 4, 5, 6, .. Bits((1, 1), (1, 1))],
            ["metadata cut"] = Bits((0, 1), (0, 1), (3, 2), (0, 1), (1, 2), (9, 8)),
            ["metadata's fill bits"] = [.. Bits((0, 1), (0, 1), (3, 2), (0, 1), (1, 2), (0, 8), (1, 1)), 7, .. Bits((1, 1), (1, 1))],
            ["MLEN of 5 nibbles with a zero top one"] = Bits((0, 1), (0, 1), (1, 2), (5, 20), (1, 1)),
            ["an uncompressed meta-block's fill bits"] = [.. Bits([(0, 1), .. Uncompressed(5), (1, 1)]), .. five, .. Bits((1, 1), (1, 1))],
            ["an uncompressed meta-block cut"] = [.. Bits([(0, 1), .. Uncompressed(10)]), .. five],
            ["an uncompressed meta-block cut and past the room"] = [.. Bits([(0, 1), .. Uncompressed(60000)]), .. five],
            ["a meta-block past the room with a fault in its codes"] = Convert.FromBase64String("mUz1/DdWAAA="),
        };
    }

    /// <summary>The malformed cases' names.</summary>
    /// <returns>Them.</returns>
    public static TheoryData<string> MalformedNames() => [.. Malformed().Keys];

    /// <summary>Each stream that breaks one rule is refused (-1) with 4 KiB of room - even when it
    /// announces more than that, since the fault comes before the room runs out - and the
    /// reference refuses it.</summary>
    /// <param name="name">The case.</param>
    [Theory]
    [MemberData(nameof(MalformedNames))]
    public void RefusesWhatTheReferenceRefuses(string name)
    {
        byte[] stream = Malformed()[name];
        Assert.Equal(-1, Decompress(stream, 4096, out _));
        Assert.Null(Reference(stream));
    }

    /// <summary>
    /// A meta-block whose prefix codes would pass the decoder's 56 KiB of working memory: one
    /// literal block type, NTREESL = 100 (100 literal trees of 676 octets each, 67,600 in all),
    /// its context map a one-symbol code (64 zeros, no inverse move-to-front), one distance tree.
    /// Everything up to the codes reads; the trees' room is checked before the first is read.
    /// Built field by field (RFC 7932 9.1, 9.2, 7.3): WBITS 16, ISLAST, ISLASTEMPTY 0, MNIBBLES 4,
    /// MLEN 1, NBLTYPESL/I/D 1, NPOSTFIX 0, NDIRECT 0, context mode 0, NTREESL as VarLenUInt8
    /// (1, n = 6, extra 35: 1 + 64 + 35 = 100), RLEMAX 0, a simple code (HSKIP 1) of one 7-bit
    /// symbol 0, IMTF 0, NTREESD 1.
    /// </summary>
    /// <returns>The stream.</returns>
    internal static byte[] ArenaBuster() => Bits(
        (0, 1),                                     // WBITS 16
        (1, 1), (0, 1), (0, 2), (0, 16),            // ISLAST, ISLASTEMPTY 0, MNIBBLES 4, MLEN - 1 = 0
        (0, 1), (0, 1), (0, 1),                     // NBLTYPESL, NBLTYPESI, NBLTYPESD: 1 each
        (0, 2), (0, 4),                             // NPOSTFIX 0, NDIRECT 0
        (0, 2),                                     // the literal block type's context mode
        (1, 1), (6, 3), (35, 6),                    // NTREESL 100
        (0, 1),                                     // RLEMAX 0
        (1, 2), (0, 2), (0, 7),                     // a simple code: HSKIP 1, NSYM 1, symbol 0
        (0, 1),                                     // IMTF 0
        (0, 1),                                     // NTREESD 1
        (0, 64));                                   // (the rest of the stream's room: zeros)

    /// <summary>A meta-block whose codes would pass the decoder's working memory is refused with
    /// -3 (RFC 8879 5's bounded memory), not read; the reference, with all the memory it wants,
    /// reads past that point (and then finds the stream short of its trees: refused).</summary>
    [Fact]
    public void RefusesCodesPastItsWorkingMemory()
    {
        Assert.Equal(-3, Decompress(ArenaBuster(), 16, out _));
        Assert.Null(Reference(ArenaBuster()));
    }

    /// <summary>An uncompressed meta-block past the room, whole: -2 (its octets are there; only the
    /// room is short), and the reference with room enough takes it.</summary>
    [Fact]
    public void AnswersMinusTwoWhenOnlyTheRoomIsShort()
    {
        byte[] content = new byte[100];
        byte[] stream = [.. Bits([(0, 1), .. Uncompressed(100)]), .. content, .. Bits((1, 1), (1, 1))];
        Assert.Equal(-2, Decompress(stream, 50, out _));
        Assert.Equal(100, Decompress(stream, 100, out _));
        Assert.Equal(content, Reference(stream));
    }

    /// <summary>Every proper prefix of a stream is refused (-1): a certificate chain at qualities 1
    /// and 11, and a 12 KiB mix of text, digits, hex, random and repeated runs (<see
    /// cref="Blocks"/>) at qualities 10 and 11 with windows 10 and 16 - the highest qualities
    /// split it into blocks of several types in every category, with context maps, so a cut
    /// falls inside block switches, block counts, context maps and prefix code descriptions
    /// wherever they meet an octet's edge.</summary>
    /// <param name="input">"chain" or "blocks".</param>
    /// <param name="quality">The encoder's quality.</param>
    /// <param name="window">Its window (WBITS).</param>
    [Theory]
    [InlineData("chain", 1, 22)]
    [InlineData("chain", 11, 22)]
    [InlineData("blocks", 10, 10)]
    [InlineData("blocks", 11, 16)]
    public void RefusesEveryTruncation(string input, int quality, int window)
    {
        byte[] data = input == "chain" ? ZstdTests.Input("chain") : Blocks();
        byte[] stream = Encode(data, quality, window);
        Assert.Equal(data.Length, Decompress(stream, data.Length, out _));
        for (int cut = 0; cut < stream.Length; cut++)
        {
            Assert.Equal(-1, Decompress(stream[..cut], data.Length, out _));
        }
    }

    /// <summary>Every proper prefix of each stream built by hand (<see cref="Edges"/>, which place
    /// header fields at octet edges for this) is refused, by the library and by the reference.</summary>
    /// <param name="name">The case.</param>
    [Theory]
    [MemberData(nameof(EdgeNames))]
    public void RefusesEveryTruncationOfTheEdges(string name)
    {
        (byte[] stream, byte[] expected) = Edges()[name];
        for (int cut = 0; cut < stream.Length; cut += cut < 64 || stream.Length - cut < 64 ? 1 : 997)
        {
            Assert.Null(Reference(stream[..cut], expected.Length + 16));
            Assert.Equal(-1, Decompress(stream[..cut], expected.Length + 16, out _));
        }
    }

    /// <summary>12 KiB whose statistics change every few hundred octets - English text, digits,
    /// hex, random octets, a repeated run, a short period - for a reference encoder at quality 10
    /// or 11 to split into blocks of several literal, command and distance types.</summary>
    /// <returns>The octets.</returns>
    private static byte[] Blocks()
    {
        var random = new Random(7932);
        var data = new List<byte>();
        for (int round = 0; data.Count < 12_288; round++)
        {
            switch (round % 6)
            {
                case 0:
                    data.AddRange(Encoding.ASCII.GetBytes($"the quick brown fox {round} jumps over the lazy dog, again and again; "));
                    break;
                case 1:
                    data.AddRange(Encoding.ASCII.GetBytes(string.Concat(Enumerable.Range(0, 40).Select(i => (i * round * 7919 % 10).ToString(CultureInfo.InvariantCulture)))));
                    break;
                case 2:
                    data.AddRange(Encoding.ASCII.GetBytes(Convert.ToHexString(BitConverter.GetBytes(random.NextInt64()))));
                    break;
                case 3:
                    byte[] noise = new byte[48];
                    random.NextBytes(noise);
                    data.AddRange(noise);
                    break;
                case 4:
                    data.AddRange(Enumerable.Repeat((byte)('A' + round % 26), 30 + round % 17));
                    break;
                default:
                    data.AddRange(Enumerable.Range(0, 64).Select(i => (byte)(i % (3 + round % 5) * 31)));
                    break;
            }
        }

        return [.. data];
    }

    /// <summary>
    /// Static dictionary words under the uppercase transforms (RFC 7932 8's ToUpperCase, applied
    /// per UTF-8 sequence): the first 4-octet word that begins with a 3-octet sequence (lead
    /// 0xE0 or more) under UppercaseFirst (ID 9: its third octet xor 5), and the first whose
    /// UppercaseAll walk (ID 44) meets a 3-octet lead within its last two octets (the
    /// sequence cut by the word's end: the lead's step takes what is left). The words are
    /// read back through the reference with the identity transform first, and each transformed
    /// output is the word changed exactly so, in the reference and in the library.
    /// specs/brotli.cs proves the other edge never occurs: no word's UppercaseAll walk meets a
    /// 2-octet lead (0xC0-0xDF) at its last octet.
    /// </summary>
    [Fact]
    public void TakesUppercasedDictionaryWords()
    {
        // (index, transform, the 3-octet step's case): words 527 and 436 of length 4, the first
        // of each case in the dictionary (a scratch search over it)
        foreach ((int index, int transform, bool cutByTheEnd) in new[] { (527, 9, false), (436, 44, true) })
        {
            byte[] word = Reference(DictionaryReference(4, 10, index, 0, 4))!;
            Assert.Equal(4, word.Length);
            byte[] expected = (byte[])word.Clone();
            bool met = false;                           // a 3-octet step met, of the case wanted
            for (int p = 0; p < 4;)
            {
                // RFC 7932's ToUpperCase: 1, 2 or 3 octets a step, by the lead octet
                int step = expected[p] < 0xC0 ? 1 : expected[p] < 0xE0 ? 2 : 3;
                if (step == 1 && expected[p] is >= (byte)'a' and <= (byte)'z')
                {
                    expected[p] ^= 32;
                }
                else if (step == 2 && p + 1 < 4)
                {
                    expected[p + 1] ^= 32;
                }
                else if (step == 3)
                {
                    met |= (p + 2 >= 4) == cutByTheEnd;
                    if (p + 2 < 4)
                    {
                        expected[p + 2] ^= 5;
                    }
                }

                p += step;
                if (transform == 9)
                {
                    break;                              // UppercaseFirst: the first step only
                }
            }

            Assert.True(met, $"word {index}: {Convert.ToHexString(word)}");
            byte[] stream = DictionaryReference(4, 10, index, transform, 4);
            Assert.Equal(expected, Reference(stream));
            Assert.Equal(4, Decompress(stream, 4, out byte[] output));
            Assert.Equal(expected, output);
        }
    }

    /// <summary>Every capacity below a stream's content answers -2 and writes nothing past it.</summary>
    [Fact]
    public void WritesNothingPastCapacity()
    {
        byte[] data = ZstdTests.Input("chain");
        foreach (int quality in new[] { 0, 5, 11 })
        {
            byte[] stream = Encode(data, quality, 22);
            for (int capacity = 0; capacity < data.Length; capacity += capacity < 64 ? 1 : 89)
            {
                Assert.Equal(-2, Decompress(stream, capacity, out _));
            }

            Assert.Equal(data.Length, Decompress(stream, data.Length, out byte[] output));
            Assert.Equal(data, output);
        }
    }

    /// <summary>The encoder's stream of every input decompresses in .NET and in the library to
    /// the input; compressing again gives the same stream; it fits the documented bound (length +
    /// 5 + 4 per 2^24 octets); a certificate chain comes within 8% of .NET's quality 11.</summary>
    /// <param name="name">The input.</param>
    [Theory]
    [MemberData(nameof(ZstdTests.Inputs), MemberType = typeof(ZstdTests))]
    public void CompressesWhatBrotliReads(string name)
    {
        byte[] data = ZstdTests.Input(name);
        byte[] stream = Compress(data);
        Assert.True(stream.Length <= data.Length + 5 + 4 * (data.Length / (1 << 24) + 1), $"{stream.Length} octets");
        Assert.Equal(stream, Compress(data));
        Assert.Equal(data, Reference(stream));
        Assert.Equal(data.Length, Decompress(stream, data.Length, out byte[] output));
        Assert.Equal(data, output);
        if (name == "chain")
        {
            Assert.True(stream.Length <= Encode(data, 11, 22).Length * 108 / 100, $"{stream.Length} octets");
        }
    }

    /// <summary>Every capacity below the encoder's stream answers -2 and writes nothing past it.
    /// Every capacity, one by one, over small inputs of each form (the empty stream, one
    /// meta-block of simple and complex codes, uncompressed meta-blocks): the encoder writes
    /// whole 32-bit words as its bits fill them, and the last octets at the end, so only a
    /// capacity that ends inside the word a field completes reaches that field's check - which
    /// is why two inputs are chosen by their streams' layout (a scratch parser of the encoder's
    /// prefix codes found them): 380 octets of the text, whose distance code is complex with its
    /// HSKIP at bits 254-255 (the end of a word), and 100 octets of letters and runs whose
    /// insert-and-copy code is simple with four symbols, its tree-select bit at bit 159.</summary>
    [Fact]
    public void CompressesWithinCapacity()
    {
        byte[][] inputs =
        [
            // (deterministic inputs only, as ZstdTests.CompressesWithinCapacity explains)
            .. new[] { "empty", "one", "periods", "text", "dna", "random" }.Select(name =>
            {
                byte[] whole = ZstdTests.Input(name);
                return whole[..Math.Min(whole.Length, name == "random" ? 300 : 1500)];
            }),
            ZstdTests.Input("text")[..380],
            [.. Enumerable.Range(0, 100).Select(i => (byte)(i / 24 % 2 == 0 ? 'a' + (int)(((uint)i * 2246822519u) >> 7) % 26 : 'x'))],
        ];
        foreach (byte[] data in inputs)
        {
            byte[] stream = Compress(data);
            for (int capacity = 0; capacity < stream.Length; capacity++)
            {
                Assert.Throws<InvalidOperationException>(() => Compress(data, capacity));
            }

            Assert.Equal(stream, Compress(data, stream.Length));
        }
    }

    /// <summary>
    /// Past 2^24 - 16 octets the window is the largest, WBITS 24 (RFC 7932 9.1: the smallest
    /// window that holds the input), and past 2^24 octets - more than one meta-block's MLEN holds
    /// - the encoder sends the input as uncompressed meta-blocks: 2^24 + 1 octets make one of
    /// 2^24 (MNIBBLES 6) and one of 1, then the last empty one. The stream is the input and 13
    /// octets, and reads back in .NET and in the library.
    /// </summary>
    [Fact]
    public void CompressesPast16MiB()
    {
        byte[] data = Pattern((1 << 24) + 1);
        byte[] stream = Compress(data);
        // 4 octets (WBITS 24's 4 bits, ISLAST, MNIBBLES, MLEN - 1's 24, ISUNCOMPRESSED), the 2^24
        // octets; 3 (1 + 2 + 16 + 1 bits and the fill bits), the last octet; 1 (ISLAST, ISLASTEMPTY)
        Assert.Equal(data.Length + 8, stream.Length);
        Assert.Equal(0x0F, stream[0] & 0x1F);               // WBITS 24 (1, then 7 in three bits), ISLAST 0
        Assert.Equal(data, Reference(stream, data.Length));
        Assert.Equal(data.Length, Decompress(stream, data.Length, out byte[] output));
        Assert.True(output.AsSpan().SequenceEqual(data));
    }

    /// <summary>
    /// A meta-block header that fills the encoder's first 32-bit word, short of room for it: past
    /// 2^20 octets MLEN takes six nibbles, so 1 MiB + 1 random octets (WBITS 21: four bits) put
    /// 4 + 1 + 1 + 2 + 24 = 32 bits before the compressed meta-block's codes - and, compressed
    /// form refused for want of room, the uncompressed one's 4 + 1 + 2 + 24 + 1. With a capacity
    /// under 4 both are refused (-2), nothing written past it; with room, the input (random:
    /// stored as it is) reads back.
    /// </summary>
    [Fact]
    public void CompressesMetaBlockHeadersPast32Bits()
    {
        byte[] data = new byte[(1 << 20) + 1];
        new Random(24).NextBytes(data);
        for (int capacity = 0; capacity < 4; capacity++)
        {
            Assert.Throws<InvalidOperationException>(() => Compress(data, capacity));
        }

        byte[] stream = Compress(data);
        Assert.Equal(data, Reference(stream, data.Length));
        Assert.Equal(data.Length, Decompress(stream, data.Length, out byte[] output));
        Assert.Equal(data, output);
    }

    /// <summary>
    /// The encoder's chains keep a position as its low 16 bits plus 1: three octets met again
    /// exactly 65,536 octets later, with nothing between that hashes alike, find their own
    /// earlier place at a distance of 0 modulo 2^16 - read as the chain's end, not as a match
    /// 65,536 back (past its 8 KiB window). "abc", 65,533 zeros, then "abcxyz": .NET and the
    /// library read the stream back.
    /// </summary>
    [Fact]
    public void ReadsALinkOf65536BackAsTheChainsEnd()
    {
        byte[] data = [.. "abc"u8, .. new byte[65_533], .. "abcxyz"u8];
        byte[] stream = Compress(data);
        Assert.Equal(data, Reference(stream, data.Length));
        Assert.Equal(data.Length, Decompress(stream, data.Length, out byte[] output));
        Assert.Equal(data, output);
    }
}
