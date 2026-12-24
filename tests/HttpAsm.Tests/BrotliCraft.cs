namespace HttpAsm.Tests;

/// <summary>
/// Brotli streams (RFC 7932) written by hand, field by field, for what no encoder writes: any prefix code, any number of block
/// types and trees, any distance. The caller keeps to the order the format has its fields in (9.1 to 9.3); nothing here
/// checks it, so a stream is worth what a reference decoder makes of it (<see cref="BrotliTests.Reference"/>).
/// </summary>
internal sealed class BrotliCraft
{
    /// <summary>The order the lengths of the code length code are written in (3.5).</summary>
    private static readonly int[] LengthOrder = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    /// <summary>How a length of the code length code, 0 to 5, is written (3.5): its bits, the first in the lowest, and their
    /// count.</summary>
    private static readonly (int Value, int Count)[] LengthCodes = [(0, 2), (7, 4), (3, 3), (2, 2), (1, 2), (15, 4)];

    /// <summary>The stream so far.</summary>
    private readonly ZstdCraft.BitWriter bits = new();

    /// <summary>Its bits.</summary>
    private int length;

    /// <summary>Begins a stream.</summary>
    /// <param name="windowBits">WBITS: 16, 18 to 24 (9.1).</param>
    /// <exception cref="ArgumentOutOfRangeException">Another one, which has a longer form.</exception>
    internal BrotliCraft(int windowBits)
    {
        if (windowBits == 16)
        {
            Add(0, 1);
            return;
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(windowBits, 18);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(windowBits, 24);
        Add(((windowBits - 17) << 1) | 1, 4);
    }

    /// <summary>Adds bits as they are.</summary>
    /// <param name="value">The value.</param>
    /// <param name="count">Its bits, the lowest first.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Add(int value, int count)
    {
        bits.Add((ulong)value, count);
        length += count;
        return this;
    }

    /// <summary>A stored meta-block (9.2: ISUNCOMPRESSED), which is not the last.</summary>
    /// <param name="content">Its octets, 1 to 65,536.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Stored(ReadOnlySpan<byte> content)
    {
        Add(0, 3).Add(content.Length - 1, 16).Add(1, 1).Add(0, -length & 7);
        foreach (byte octet in content)
        {
            Add(octet, 8);
        }

        return this;
    }

    /// <summary>A meta-block's beginning (9.2): ISLAST, ISLASTEMPTY 0 where it is the last, MNIBBLES, MLEN, and ISUNCOMPRESSED 0
    /// where it is not.</summary>
    /// <param name="content">MLEN, 1 to 2^24.</param>
    /// <param name="last">ISLAST.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Meta(int content, bool last = true)
    {
        int nibbles = content - 1 < 1 << 16 ? 4 : content - 1 < 1 << 20 ? 5 : 6;
        Add(last ? 1 : 0, last ? 2 : 1).Add(nibbles - 4, 2).Add(content - 1, nibbles * 4);
        return last ? this : Add(0, 1);
    }

    /// <summary>A number of block types or of trees, 1 to 256 (9.2: the code of NBLTYPES and NTREES).</summary>
    /// <param name="number">It.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Number(int number)
    {
        if (number == 1)
        {
            return Add(0, 1);
        }

        int extra = int.Log2(number - 1);
        return Add(1, 1).Add(extra, 3).Add(number - 1 - (1 << extra), extra);
    }

    /// <summary>A simple prefix code (3.4).</summary>
    /// <param name="alphabet">The alphabet's size, which says how many bits a symbol is written in.</param>
    /// <param name="symbols">One to three symbols, in rising order; the first of three has a code of one bit.</param>
    /// <returns>Their codes, by symbol, to write them with (<see cref="Symbol"/>).</returns>
    internal (int Code, int Length)[] Simple(int alphabet, params int[] symbols)
    {
        Add(1, 2).Add(symbols.Length - 1, 2);
        foreach (int symbol in symbols)
        {
            Add(symbol, int.Log2(alphabet - 1) + 1);
        }

        int[] lengths = new int[alphabet];
        for (int i = 0; i < symbols.Length; i++)
        {
            lengths[symbols[i]] = symbols.Length switch { 1 => 0, 2 => 1, _ => i == 0 ? 1 : 2 };
        }

        return Canonical(lengths);
    }

    /// <summary>A complex prefix code (3.5), its lengths written one by one, without the codes that repeat one.</summary>
    /// <param name="lengths">Each symbol's length, 0 to 15, which have to make a whole code.</param>
    /// <returns>The codes, by symbol, to write them with (<see cref="Symbol"/>).</returns>
    internal (int Code, int Length)[] Complex(int[] lengths)
    {
        int end = Array.FindLastIndex(lengths, l => l != 0) + 1;            // (the lengths stop where they make a whole code)
        int[] used = [.. lengths[..end].Distinct().Order()];
        int[] codeLengths = new int[18];
        int most = used.Length == 1 ? 1 : int.Log2(used.Length - 1) + 1;
        for (int i = 0; i < used.Length; i++)
        {
            codeLengths[used[i]] = i < (1 << most) - used.Length && used.Length > 1 ? most - 1 : most;
        }

        Add(0, 2);                                                          // HSKIP 0
        int space = 32;
        foreach (int symbol in LengthOrder)
        {
            if (space == 0)
            {
                break;
            }

            (int value, int count) = LengthCodes[codeLengths[symbol]];
            Add(value, count);
            space -= codeLengths[symbol] == 0 ? 0 : 32 >> codeLengths[symbol];
        }

        (int Code, int Length)[] codes = Canonical(codeLengths);
        foreach (int length in lengths[..end])
        {
            if (used.Length > 1)
            {
                Symbol(codes[length]);                                      // (a lone one takes no bits)
            }
        }

        return Canonical(lengths);
    }

    /// <summary>The codes that a prefix code's lengths stand for (3.2): shorter ones first, those of a length by symbol.</summary>
    /// <param name="lengths">The lengths.</param>
    /// <returns>Each symbol's code, its first bit the highest, and its length.</returns>
    private static (int Code, int Length)[] Canonical(int[] lengths)
    {
        var codes = new (int, int)[lengths.Length];
        int code = 0;
        for (int length = 1; length <= 15; length++)
        {
            code <<= 1;
            for (int symbol = 0; symbol < lengths.Length; symbol++)
            {
                if (lengths[symbol] == length)
                {
                    codes[symbol] = (code++, length);
                }
            }
        }

        return codes;
    }

    /// <summary>A symbol by its code.</summary>
    /// <param name="code">The code, its first bit the highest, and its length.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Symbol((int Code, int Length) code)
    {
        for (int i = code.Length - 1; i >= 0; i--)
        {
            Add((code.Code >> i) & 1, 1);
        }

        return this;
    }

    /// <summary>The stream, its last octet filled with zeros.</summary>
    /// <returns>Its octets.</returns>
    internal byte[] ToArray() => bits.Finish();
}
