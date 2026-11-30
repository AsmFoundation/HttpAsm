namespace HttpAsm.Tests;

/// <summary>
/// DEFLATE (RFC 1951) and ZLIB (RFC 1950) written apart from the library, octet by octet, for the
/// tests of M2 step 4g: a bit writer that sends values least significant bit first and Huffman
/// codes most significant bit first (3.1.1), canonical codes from lengths (3.2.2), the fixed
/// codes (3.2.6), a dynamic block's header from code lengths given whole (3.2.7: HLIT, HDIST,
/// HCLEN, the code length code's lengths in their order, then the lengths as code-length symbols
/// with their extra bits), and the ZLIB frame (2.2: CMF, FLG with FCHECK, the Adler-32 written
/// by <see cref="Adler32"/>). Nothing here checks what it writes: a test crafts streams that
/// break each rule on purpose, and the reference decoder (.NET's ZLibStream) says whether zlib
/// takes them.
/// </summary>
internal sealed class DeflateCraft
{
    /// <summary>The octets written so far.</summary>
    private readonly List<byte> octets = [];

    /// <summary>The bits not yet whole octets (the first sent in bit 0).</summary>
    private ulong pending;

    /// <summary>How many of <see cref="pending"/>'s bits are pending.</summary>
    private int count;

    /// <summary>The order the code length code's lengths are sent in (3.2.7).</summary>
    internal static readonly int[] ClenOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    /// <summary>Sends a value's low bits, least significant first (3.1.1's data elements).</summary>
    /// <param name="value">The value.</param>
    /// <param name="bits">How many of its bits (0 to 32).</param>
    /// <returns>This writer.</returns>
    public DeflateCraft Bits(uint value, int bits)
    {
        pending |= (ulong)(value & (uint)((1UL << bits) - 1)) << count;
        count += bits;
        while (count >= 8)
        {
            octets.Add((byte)pending);
            pending >>= 8;
            count -= 8;
        }

        return this;
    }

    /// <summary>Sends a Huffman code, its most significant bit first (3.1.1).</summary>
    /// <param name="code">The code.</param>
    /// <param name="length">Its length in bits.</param>
    /// <returns>This writer.</returns>
    public DeflateCraft Code((uint Code, int Length) code)
    {
        uint reversed = 0;
        for (int i = 0; i < code.Length; i++)
        {
            reversed |= ((code.Code >> i) & 1) << (code.Length - 1 - i);
        }

        return Bits(reversed, code.Length);
    }

    /// <summary>Pads to an octet boundary with zero bits (a stored block's LEN starts at one).</summary>
    /// <returns>This writer.</returns>
    public DeflateCraft Align() => count == 0 ? this : Bits(0, 8 - count);

    /// <summary>Appends whole octets (an octet boundary first: see <see cref="Align"/>).</summary>
    /// <param name="data">The octets.</param>
    /// <returns>This writer.</returns>
    /// <exception cref="InvalidOperationException">Bits are pending.</exception>
    public DeflateCraft Octets(ReadOnlySpan<byte> data)
    {
        if (count != 0)
        {
            throw new InvalidOperationException("not at an octet boundary");
        }

        octets.AddRange(data.ToArray());
        return this;
    }

    /// <summary>The stream: the octets, the last partial one padded with zero bits.</summary>
    /// <returns>The octets.</returns>
    public byte[] ToArray() => count == 0 ? [.. octets] : [.. octets, (byte)pending];

    /// <summary>A stored block whole (3.2.4): its header, the boundary, LEN, NLEN (or the NLEN
    /// given), the octets.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="final">BFINAL.</param>
    /// <param name="nlen">NLEN as sent (null: LEN's complement).</param>
    /// <returns>This writer.</returns>
    public DeflateCraft Stored(ReadOnlySpan<byte> data, bool final, ushort? nlen = null)
    {
        Bits(final ? 1u : 0u, 1).Bits(0, 2).Align();
        ushort len = (ushort)data.Length;
        ushort complement = nlen ?? (ushort)~len;
        return Octets([(byte)len, (byte)(len >> 8), (byte)complement, (byte)(complement >> 8)]).Octets(data);
    }

    /// <summary>The canonical codes of code lengths (3.2.2): codes of each length counted up
    /// after the shorter lengths' codes, doubled; 0 lengths get no code.</summary>
    /// <param name="lengths">Each symbol's length (0: none).</param>
    /// <returns>Each symbol's code and length.</returns>
    public static (uint Code, int Length)[] Canonical(IReadOnlyList<int> lengths)
    {
        int max = lengths.Count == 0 ? 0 : lengths.Max();
        int[] counts = new int[max + 2];
        foreach (int l in lengths)
        {
            if (l > 0)
            {
                counts[l]++;
            }
        }

        uint[] next = new uint[max + 2];
        uint code = 0;
        for (int bits = 1; bits <= max; bits++)
        {
            code = (code + (uint)counts[bits - 1]) << 1;
            next[bits] = code;
        }

        var codes = new (uint, int)[lengths.Count];
        for (int s = 0; s < lengths.Count; s++)
        {
            if (lengths[s] > 0)
            {
                codes[s] = (next[lengths[s]]++, lengths[s]);
            }
        }

        return codes;
    }

    /// <summary>The fixed literal/length code's lengths (3.2.6): 288 symbols.</summary>
    public static int[] FixedLiterals { get; } =
        [.. Enumerable.Repeat(8, 144), .. Enumerable.Repeat(9, 112), .. Enumerable.Repeat(7, 24), .. Enumerable.Repeat(8, 8)];

    /// <summary>The fixed distance code's lengths (3.2.6): 32 symbols of 5 bits (30 and 31 never
    /// valid in data).</summary>
    public static int[] FixedDistances { get; } = [.. Enumerable.Repeat(5, 32)];

    /// <summary>A complete code over the symbols present, of the least depth that holds them: the
    /// codes as even as a binary tree allows (2^k leaves at depth k, some split one deeper).</summary>
    /// <param name="alphabet">The alphabet's size.</param>
    /// <param name="present">The symbols to give codes (two at least for a complete code; one
    /// gets a code of one bit, the incomplete code zlib takes).</param>
    /// <returns>Each symbol's length (0: absent).</returns>
    public static int[] EvenLengths(int alphabet, IReadOnlyList<int> present)
    {
        int[] lengths = new int[alphabet];
        int n = present.Count;
        if (n == 1)
        {
            lengths[present[0]] = 1;
            return lengths;
        }

        // depth d with 2^(d-1) < n <= 2^d: (2^d - n) leaves at d - 1, the rest at d
        int d = 0;
        while ((1 << d) < n)
        {
            d++;
        }

        int shallow = (1 << d) - n;
        for (int i = 0; i < n; i++)
        {
            lengths[present[i]] = i < shallow ? d - 1 : d;
        }

        return lengths;
    }

    /// <summary>
    /// A dynamic block's header (3.2.7) from its parts as given: BFINAL, BTYPE 2, HLIT - 257, HDIST
    /// - 1, HCLEN - 4, the code length code's lengths (3 bits each, in <see cref="ClenOrder"/>'s
    /// order, HCLEN of them), then the code-length symbols with their extra bits, each sent with
    /// the code length code's code.
    /// </summary>
    /// <param name="final">BFINAL.</param>
    /// <param name="hlit">HLIT (257 to 288 as sent).</param>
    /// <param name="hdist">HDIST (1 to 32 as sent).</param>
    /// <param name="clen">The code length code's 19 lengths (by symbol).</param>
    /// <param name="hclen">How many of them to send (4 to 19).</param>
    /// <param name="symbols">The code-length symbols: (symbol 0-18, extra value, extra bits).</param>
    /// <returns>This writer.</returns>
    public DeflateCraft DynamicHeader(bool final, int hlit, int hdist, int[] clen, int hclen, IEnumerable<(int Symbol, uint Extra, int Bits)> symbols)
    {
        Bits(final ? 1u : 0u, 1).Bits(2, 2).Bits((uint)(hlit - 257), 5).Bits((uint)(hdist - 1), 5).Bits((uint)(hclen - 4), 4);
        for (int i = 0; i < hclen; i++)
        {
            Bits((uint)clen[ClenOrder[i]], 3);
        }

        (uint, int)[] codes = Canonical(clen);
        foreach ((int symbol, uint extra, int bits) in symbols)
        {
            Code(codes[symbol]).Bits(extra, bits);
        }

        return this;
    }

    /// <summary>The code length code every <see cref="Dynamic"/> uses: symbols 0-15 of 5 bits, 16
    /// and 17 of 3, 18 of 2 - complete (16/32 + 2/8 + 1/4), each length and repeat sendable.</summary>
    public static int[] PlainClen { get; } = [5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 3, 3, 2];

    /// <summary>
    /// A dynamic block's header from whole code lengths (3.2.7), each length sent as its own
    /// symbol (no repeats) with <see cref="PlainClen"/>, all 19 of its lengths sent.
    /// </summary>
    /// <param name="final">BFINAL.</param>
    /// <param name="literals">The literal/length code's lengths (257 to 286 of them).</param>
    /// <param name="distances">The distance code's lengths (1 to 30 of them).</param>
    /// <returns>This writer.</returns>
    public DeflateCraft Dynamic(bool final, int[] literals, int[] distances) =>
        DynamicHeader(final, literals.Length, distances.Length, PlainClen, 19, [.. literals.Concat(distances).Select(l => (l, 0u, 0))]);

    /// <summary>A length's symbol and extra bits (3.2.5).</summary>
    /// <param name="length">The match length (3 to 258).</param>
    /// <returns>(symbol 257-285, extra value, extra bits).</returns>
    /// <exception cref="ArgumentOutOfRangeException">A length under 3.</exception>
    public static (int Symbol, uint Extra, int Bits) Length(int length)
    {
        int[] bases = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
        int[] extra = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
        for (int i = bases.Length - 1; i >= 0; i--)
        {
            if (length >= bases[i])
            {
                return (257 + i, (uint)(length - bases[i]), extra[i]);
            }
        }

        throw new ArgumentOutOfRangeException(nameof(length));
    }

    /// <summary>A distance's symbol and extra bits (3.2.5).</summary>
    /// <param name="distance">The distance (1 to 32,768).</param>
    /// <returns>(symbol 0-29, extra value, extra bits).</returns>
    /// <exception cref="ArgumentOutOfRangeException">A distance under 1.</exception>
    public static (int Symbol, uint Extra, int Bits) Distance(int distance)
    {
        int[] bases = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
        for (int i = bases.Length - 1; i >= 0; i--)
        {
            if (distance >= bases[i])
            {
                return (i, (uint)(distance - bases[i]), i < 4 ? 0 : (i / 2) - 1);
            }
        }

        throw new ArgumentOutOfRangeException(nameof(distance));
    }

    /// <summary>Sends a match with the codes given (the symbols' codes and extra bits).</summary>
    /// <param name="literals">The literal/length codes.</param>
    /// <param name="distances">The distance codes.</param>
    /// <param name="length">The length.</param>
    /// <param name="distance">The distance.</param>
    /// <returns>This writer.</returns>
    public DeflateCraft Match((uint, int)[] literals, (uint, int)[] distances, int length, int distance)
    {
        (int ls, uint le, int lb) = Length(length);
        (int ds, uint de, int db) = Distance(distance);
        return Code(literals[ls]).Bits(le, lb).Code(distances[ds]).Bits(de, db);
    }

    /// <summary>A ZLIB stream (RFC 1950 2.2) around raw DEFLATE data: CMF 0x78 (method 8, a 32 KiB
    /// window), FLG with FCHECK, the data, then the Adler-32 of what it decompresses to,
    /// big-endian.</summary>
    /// <param name="deflate">The DEFLATE data.</param>
    /// <param name="output">What it decompresses to.</param>
    /// <param name="cmf">CMF as sent.</param>
    /// <param name="flevel">FLG's FLEVEL and FDICT bits (bits 5-7) as sent; FCHECK made right.</param>
    /// <returns>The stream.</returns>
    public static byte[] Zlib(byte[] deflate, ReadOnlySpan<byte> output, byte cmf = 0x78, byte flevel = 0x80)
    {
        int flg = flevel & 0xE0;
        flg += 31 - (((cmf << 8) | flg) % 31);
        if (flg - (flevel & 0xE0) == 31)
        {
            flg -= 31;
        }

        uint adler = Adler32(1, output);
        return [cmf, (byte)flg, .. deflate, (byte)(adler >> 24), (byte)(adler >> 16), (byte)(adler >> 8), (byte)adler];
    }

    /// <summary>Adler-32 (RFC 1950 8.2), plainly: a and b summed octet by octet, each modulo
    /// 65,521.</summary>
    /// <param name="adler">The checksum so far (1 for a new one).</param>
    /// <param name="data">The octets.</param>
    /// <returns>The checksum after them.</returns>
    public static uint Adler32(uint adler, ReadOnlySpan<byte> data)
    {
        ulong a = adler & 0xFFFF;
        ulong b = adler >> 16;
        foreach (byte octet in data)
        {
            a = (a + octet) % 65521;
            b = (b + a) % 65521;
        }

        return (uint)((b << 16) | a);
    }
}
