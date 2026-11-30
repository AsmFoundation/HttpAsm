namespace HttpAsm.Tests;

/// <summary>
/// Zstandard frames built by hand (RFC 8878), apart from the library, for the decoder's tests
/// (<see cref="ZstdTests"/>): frame headers with every field's forms, raw, RLE and compressed
/// blocks, literals sections (raw, RLE, Huffman-coded in one stream or four, treeless) and
/// sequences sections (predefined, RLE and FSE-described tables, the bitstream written as the
/// reference encoder writes it: states set by the last sequence, sequences from the last to the
/// first, states flushed ML, OF, LL, then the end mark). Each part is plain octets, so a test
/// can break exactly one rule by building the rest right.
/// </summary>
internal static class ZstdCraft
{
    /// <summary>A Zstandard frame's magic number, little-endian.</summary>
    internal const uint Magic = 0xFD2FB528;

    /// <summary>The literal length codes' baselines (3.1.1.3.2.1.1).</summary>
    private static readonly int[] LiteralLengthBase =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];

    /// <summary>The literal length codes' extra bits.</summary>
    private static readonly int[] LiteralLengthBits =
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    /// <summary>The match length codes' baselines.</summary>
    private static readonly int[] MatchLengthBase =
        [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
         35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539];

    /// <summary>The match length codes' extra bits.</summary>
    private static readonly int[] MatchLengthBits =
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
         1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

    /// <summary>The predefined literal length distribution (accuracy 6).</summary>
    internal static readonly short[] LiteralLengthDefault =
        [4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1];

    /// <summary>The predefined match length distribution (accuracy 6).</summary>
    internal static readonly short[] MatchLengthDefault =
        [1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
         1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1];

    /// <summary>The predefined offset distribution (accuracy 5).</summary>
    internal static readonly short[] OffsetDefault =
        [1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1];

    /// <summary>A frame header (3.1.1.1).</summary>
    /// <param name="contentSize">Frame_Content_Size, or null for none (then a window descriptor
    /// is needed: <paramref name="windowLog"/> not 0).</param>
    /// <param name="windowLog">10 to 41: a Window_Descriptor (Exponent windowLog - 10); 0: a single
    /// segment (the content size is the window).</param>
    /// <param name="mantissa">The Window_Descriptor's Mantissa (0 to 7).</param>
    /// <param name="fcsBytes">Frame_Content_Size's octets: -1 the fewest the value needs; 1, 2, 4
    /// or 8 to force one (1 needs a single segment; 2 holds 256 to 65,791).</param>
    /// <param name="checksum">Content_Checksum_Flag.</param>
    /// <param name="dictionaryBytes">Dictionary_ID's octets: 0, 1, 2 or 4.</param>
    /// <param name="dictionaryId">Its value.</param>
    /// <param name="reserved">Sets the descriptor's reserved bit (3).</param>
    /// <returns>The magic and the header.</returns>
    /// <exception cref="ArgumentException">A combination the format cannot write.</exception>
    internal static byte[] Header(ulong? contentSize, int windowLog = 0, int mantissa = 0, int fcsBytes = -1, bool checksum = false,
                                  int dictionaryBytes = 0, uint dictionaryId = 0, bool reserved = false)
    {
        bool single = windowLog == 0;
        if (single && contentSize is null)
        {
            throw new ArgumentException("a single segment needs a content size", nameof(contentSize));
        }

        int fcs = contentSize is null ? 0 : fcsBytes > 0 ? fcsBytes
            : contentSize < 256 && single ? 1 : contentSize <= 65791 && contentSize >= 256 ? 2 : contentSize <= uint.MaxValue ? 4 : 8;
        int flag = fcs switch { 0 or 1 => 0, 2 => 1, 4 => 2, 8 => 3, _ => throw new ArgumentException("1, 2, 4 or 8", nameof(fcsBytes)) };
        if (fcs == 1 && !single)
        {
            throw new ArgumentException("one octet needs a single segment", nameof(fcsBytes));
        }

        int dictionaryFlag = dictionaryBytes switch { 0 => 0, 1 => 1, 2 => 2, 4 => 3, _ => throw new ArgumentException("0, 1, 2 or 4", nameof(dictionaryBytes)) };
        var o = new List<byte>(BitConverter.GetBytes(Magic))
        {
            (byte)(flag << 6 | (single ? 0x20 : 0) | (reserved ? 0x08 : 0) | (checksum ? 0x04 : 0) | dictionaryFlag),
        };
        if (!single)
        {
            o.Add((byte)((windowLog - 10) << 3 | mantissa));
        }

        for (int i = 0; i < dictionaryBytes; i++)
        {
            o.Add((byte)(dictionaryId >> 8 * i));
        }

        ulong value = contentSize ?? 0;
        if (fcs == 2)
        {
            value -= 256;
        }

        for (int i = 0; i < fcs; i++)
        {
            o.Add((byte)(value >> 8 * i));
        }

        return [.. o];
    }

    /// <summary>A block (3.1.1.2): its header, then its content.</summary>
    /// <param name="type">Block_Type: 0 raw, 1 RLE, 2 compressed, 3 Reserved.</param>
    /// <param name="size">Block_Size (for RLE: the repeat count).</param>
    /// <param name="last">Last_Block.</param>
    /// <param name="content">Block_Content.</param>
    /// <returns>The block's octets.</returns>
    internal static byte[] Block(int type, int size, bool last, byte[] content)
    {
        int header = size << 3 | type << 1 | (last ? 1 : 0);
        return [(byte)header, (byte)(header >> 8), (byte)(header >> 16), .. content];
    }

    /// <summary>A raw block of these octets.</summary>
    /// <param name="content">The octets.</param>
    /// <param name="last">Last_Block.</param>
    /// <returns>The block.</returns>
    internal static byte[] Raw(byte[] content, bool last = true) => Block(0, content.Length, last, content);

    /// <summary>An RLE block: one octet, count times.</summary>
    /// <param name="value">The octet.</param>
    /// <param name="count">Its repeats.</param>
    /// <param name="last">Last_Block.</param>
    /// <returns>The block.</returns>
    internal static byte[] Rle(byte value, int count, bool last = true) => Block(1, count, last, [value]);

    /// <summary>A compressed block of a literals section and a sequences section.</summary>
    /// <param name="content">Both sections, in order.</param>
    /// <param name="last">Last_Block.</param>
    /// <returns>The block.</returns>
    internal static byte[] Compressed(byte[] content, bool last = true) => Block(2, content.Length, last, content);

    /// <summary>A raw or RLE literals section's header (3.1.1.3.1.1).</summary>
    /// <param name="type">0 raw, 1 RLE.</param>
    /// <param name="size">Regenerated_Size.</param>
    /// <param name="sizeFormat">-1 the fewest octets; 0 (or 2) one octet, 1 two, 3 three.</param>
    /// <returns>The header.</returns>
    private static byte[] PlainHeader(int type, int size, int sizeFormat)
    {
        if (sizeFormat < 0)
        {
            sizeFormat = size < 32 ? 0 : size < 4096 ? 1 : 3;
        }

        return sizeFormat switch
        {
            0 or 2 => [(byte)(type | sizeFormat << 2 | size << 3)],
            1 => [(byte)(type | 1 << 2 | size << 4), (byte)(size >> 4)],
            _ => [(byte)(type | 3 << 2 | size << 4), (byte)(size >> 4), (byte)(size >> 12)],
        };
    }

    /// <summary>A raw literals section.</summary>
    /// <param name="literals">The literals.</param>
    /// <param name="sizeFormat">-1 the fewest header octets, else the Size_Format.</param>
    /// <returns>The section.</returns>
    internal static byte[] RawLiterals(byte[] literals, int sizeFormat = -1) => [.. PlainHeader(0, literals.Length, sizeFormat), .. literals];

    /// <summary>An RLE literals section: one octet, count times.</summary>
    /// <param name="value">The octet.</param>
    /// <param name="count">Regenerated_Size.</param>
    /// <param name="sizeFormat">-1 the fewest header octets, else the Size_Format.</param>
    /// <returns>The section.</returns>
    internal static byte[] RleLiterals(byte value, int count, int sizeFormat = -1) => [.. PlainHeader(1, count, sizeFormat), value];

    /// <summary>A compressed (or treeless) literals section's header.</summary>
    /// <param name="type">2 compressed, 3 treeless.</param>
    /// <param name="sizeFormat">0 one stream (3 octets), 1 four (3 octets), 2 four (4), 3 four (5).</param>
    /// <param name="regenerated">Regenerated_Size.</param>
    /// <param name="compressed">Compressed_Size (the description and the streams).</param>
    /// <returns>The header.</returns>
    internal static byte[] HuffmanHeader(int type, int sizeFormat, int regenerated, int compressed)
    {
        int bits = sizeFormat < 2 ? 10 : sizeFormat == 2 ? 14 : 18;
        ulong v = (uint)type | (uint)sizeFormat << 2 | (ulong)(uint)regenerated << 4 | (ulong)(uint)compressed << 4 + bits;
        int octets = sizeFormat < 2 ? 3 : sizeFormat + 2;
        return [.. Enumerable.Range(0, octets).Select(i => (byte)(v >> 8 * i))];
    }

    /// <summary>A Huffman code for literals: each symbol's weight (4.2.1; 0 unused), the code's
    /// longest length (the table's log), and the canonical codes the decoder's table gives.</summary>
    /// <param name="Weights">256 weights.</param>
    /// <param name="Log">The table's log.</param>
    /// <param name="Codes">Each symbol's code (its length is Log + 1 - its weight).</param>
    internal sealed record HuffmanCode(int[] Weights, int Log, int[] Codes);

    /// <summary>A complete Huffman code for the literals' symbols (two at least): lengths by
    /// Huffman's algorithm (ties by symbol), then weights and the canonical codes (ranks from
    /// weight 1 up take consecutive table ranges, symbols in order within a rank).</summary>
    /// <param name="literals">The literals.</param>
    /// <returns>The code.</returns>
    /// <exception cref="ArgumentException">Fewer than two symbols, or a code past 11 bits.</exception>
    internal static HuffmanCode Code(byte[] literals)
    {
        long[] counts = new long[256];
        foreach (byte b in literals)
        {
            counts[b]++;
        }

        var nodes = new List<(long Count, List<int> Symbols)>();
        for (int s = 0; s < 256; s++)
        {
            if (counts[s] > 0)
            {
                nodes.Add((counts[s], [s]));
            }
        }

        if (nodes.Count < 2)
        {
            throw new ArgumentException("two symbols at least", nameof(literals));
        }

        int[] lengths = new int[256];
        while (nodes.Count > 1)
        {
            nodes.Sort((a, b) => a.Count != b.Count ? a.Count.CompareTo(b.Count) : a.Symbols[0].CompareTo(b.Symbols[0]));
            var a = nodes[0];
            var b = nodes[1];
            nodes.RemoveRange(0, 2);
            foreach (int s in a.Symbols.Concat(b.Symbols))
            {
                lengths[s]++;
            }

            nodes.Add((a.Count + b.Count, [.. a.Symbols, .. b.Symbols]));
        }

        int log = lengths.Max();
        if (log > 11)
        {
            throw new ArgumentException("a code past 11 bits", nameof(literals));
        }

        return FromWeights([.. lengths.Select(l => l == 0 ? 0 : log + 1 - l)]);
    }

    /// <summary>The code given by weights (complete: their 2^(w-1) sum to a power of two).</summary>
    /// <param name="weights">256 weights.</param>
    /// <returns>The code: the log and each symbol's canonical code.</returns>
    internal static HuffmanCode FromWeights(int[] weights)
    {
        long total = weights.Where(w => w > 0).Sum(w => 1L << w - 1);
        int log = 63 - System.Numerics.BitOperations.LeadingZeroCount((ulong)total);
        int[] start = new int[16];
        int next = 0;
        for (int w = 1; w <= log; w++)
        {
            start[w] = next;
            next += weights.Count(x => x == w) << w - 1;
        }

        int[] codes = new int[256];
        for (int s = 0; s < 256; s++)
        {
            int w = weights[s];
            if (w > 0)
            {
                codes[s] = start[w] >> w - 1;
                start[w] += 1 << w - 1;
            }
        }

        return new HuffmanCode(weights, log, codes);
    }

    /// <summary>A Huffman tree description with the weights direct (4.2.1.1: a header octet of
    /// 127 + the count, 4 bits each, the first in the high nibble), every symbol below the last
    /// one used (whose weight is implied).</summary>
    /// <param name="code">The code.</param>
    /// <returns>The description.</returns>
    internal static byte[] DirectDescription(HuffmanCode code)
    {
        int last = Array.FindLastIndex(code.Weights, w => w > 0);
        var o = new List<byte> { (byte)(127 + last) };
        for (int i = 0; i < last; i += 2)
        {
            o.Add((byte)(code.Weights[i] << 4 | (i + 1 < last ? code.Weights[i + 1] : 0)));
        }

        return [.. o];
    }

    /// <summary>One Huffman stream of literals (the last literal written first, the end mark last:
    /// the decoder, reading from the end, meets the first literal first).</summary>
    /// <param name="code">The code.</param>
    /// <param name="literals">The literals.</param>
    /// <returns>The stream.</returns>
    internal static byte[] HuffmanStream(HuffmanCode code, ReadOnlySpan<byte> literals)
    {
        var w = new BitWriter();
        for (int i = literals.Length - 1; i >= 0; i--)
        {
            int s = literals[i];
            w.Add((ulong)code.Codes[s], code.Log + 1 - code.Weights[s]);
        }

        return w.Close();
    }

    /// <summary>A compressed literals section: the header, the description (unless treeless),
    /// and one stream or four (after a jump table of the first three's sizes; each stream (n + 3)
    /// / 4 literals, the last the rest).</summary>
    /// <param name="literals">The literals.</param>
    /// <param name="code">The code (null: <see cref="Code"/> of the literals).</param>
    /// <param name="fourStreams">Four streams instead of one.</param>
    /// <param name="treeless">Treeless (type 3): no description, the frame's last tree.</param>
    /// <param name="sizeFormat">-1: 0 for one stream, the fewest octets for four.</param>
    /// <returns>The section.</returns>
    internal static byte[] HuffmanLiterals(byte[] literals, HuffmanCode? code = null, bool fourStreams = false, bool treeless = false,
                                           int sizeFormat = -1)
    {
        code ??= Code(literals);
        byte[] description = treeless ? [] : DirectDescription(code);
        byte[] streams;
        if (fourStreams)
        {
            int share = (literals.Length + 3) / 4;
            byte[][] s = [.. Enumerable.Range(0, 4).Select(k => HuffmanStream(code, literals.AsSpan(k * share, k < 3 ? share : literals.Length - 3 * share)))];
            streams = [(byte)s[0].Length, (byte)(s[0].Length >> 8), (byte)s[1].Length, (byte)(s[1].Length >> 8),
                       (byte)s[2].Length, (byte)(s[2].Length >> 8), .. s[0], .. s[1], .. s[2], .. s[3]];
        }
        else
        {
            streams = HuffmanStream(code, literals);
        }

        int compressed = description.Length + streams.Length;
        if (sizeFormat < 0)
        {
            sizeFormat = !fourStreams ? 0 : literals.Length < 1024 && compressed < 1024 ? 1 : literals.Length < 16384 && compressed < 16384 ? 2 : 3;
        }

        return [.. HuffmanHeader(treeless ? 3 : 2, sizeFormat, literals.Length, compressed), .. description, .. streams];
    }

    /// <summary>A sequence: its literal length, match length and Offset_Value (1 to 3 the repeat
    /// offsets, else the offset + 3).</summary>
    /// <param name="LiteralLength">The literals before the match.</param>
    /// <param name="MatchLength">The match's octets (3 at least).</param>
    /// <param name="OffsetValue">Offset_Value.</param>
    internal sealed record Sequence(int LiteralLength, int MatchLength, int OffsetValue);

    /// <summary>A literal length's code.</summary>
    /// <param name="value">The length.</param>
    /// <returns>The code.</returns>
    internal static int LiteralLengthCode(int value) => Array.FindLastIndex(LiteralLengthBase, b => b <= value);

    /// <summary>A match length's code.</summary>
    /// <param name="value">The length (3 at least).</param>
    /// <returns>The code.</returns>
    internal static int MatchLengthCode(int value) => Array.FindLastIndex(MatchLengthBase, b => b <= value);

    /// <summary>An Offset_Value's code: its highest set bit.</summary>
    /// <param name="value">Offset_Value (1 or more).</param>
    /// <returns>The code.</returns>
    internal static int OffsetCode(int value) => 31 - System.Numerics.BitOperations.LeadingZeroCount((uint)value);

    /// <summary>An FSE table for encoding (the reference's FSE_buildCTable): the symbols spread as
    /// the decoder spreads them, the states in symbol order, each symbol's transform.</summary>
    internal sealed class FseTable
    {
        /// <summary>Builds the table of a distribution.</summary>
        /// <param name="normalized">The counts (-1: "less than 1"), summing to 2^log.</param>
        /// <param name="log">The accuracy log.</param>
        internal FseTable(short[] normalized, int log)
        {
            Log = log;
            int size = 1 << log;
            int high = size - 1;
            int[] cumulative = new int[normalized.Length + 1];
            byte[] spread = new byte[size];
            for (int s = 0; s < normalized.Length; s++)
            {
                if (normalized[s] == -1)
                {
                    cumulative[s + 1] = cumulative[s] + 1;
                    spread[high--] = (byte)s;
                }
                else
                {
                    cumulative[s + 1] = cumulative[s] + normalized[s];
                }
            }

            int step = (size >> 1) + (size >> 3) + 3;
            int position = 0;
            for (int s = 0; s < normalized.Length; s++)
            {
                for (int i = 0; i < normalized[s]; i++)
                {
                    spread[position] = (byte)s;
                    do
                    {
                        position = (position + step) & (size - 1);
                    }
                    while (position > high);
                }
            }

            States = new ushort[size];
            int[] next = (int[])cumulative.Clone();
            for (int u = 0; u < size; u++)
            {
                States[next[spread[u]]++] = (ushort)(size + u);
            }

            DeltaFindState = new int[normalized.Length];
            DeltaNbBits = new uint[normalized.Length];
            int total = 0;
            for (int s = 0; s < normalized.Length; s++)
            {
                int n = normalized[s];
                if (n == 0)
                {
                    DeltaNbBits[s] = (uint)(((log + 1) << 16) - size);
                }
                else if (n == 1 || n == -1)
                {
                    DeltaNbBits[s] = (uint)((log << 16) - size);
                    DeltaFindState[s] = total - 1;
                    total++;
                }
                else
                {
                    int maxBitsOut = log - (31 - System.Numerics.BitOperations.LeadingZeroCount((uint)(n - 1)));
                    DeltaNbBits[s] = (uint)((maxBitsOut << 16) - (n << maxBitsOut));
                    DeltaFindState[s] = total - n;
                    total += n;
                }
            }
        }

        /// <summary>The accuracy log.</summary>
        internal int Log { get; }

        /// <summary>The states (size + cell), in symbol order.</summary>
        internal ushort[] States { get; }

        /// <summary>Each symbol's deltaFindState.</summary>
        internal int[] DeltaFindState { get; }

        /// <summary>Each symbol's deltaNbBits.</summary>
        internal uint[] DeltaNbBits { get; }

        /// <summary>The state the symbol's smallest value leads to (FSE_initCState2: coding it costs
        /// nothing).</summary>
        /// <param name="symbol">The symbol.</param>
        /// <returns>The state.</returns>
        internal uint Init(int symbol)
        {
            uint nbBitsOut = (DeltaNbBits[symbol] + (1u << 15)) >> 16;
            uint value = (nbBitsOut << 16) - DeltaNbBits[symbol];
            return States[(int)(value >> (int)nbBitsOut) + DeltaFindState[symbol]];
        }

        /// <summary>Codes a symbol from a state (FSE_encodeSymbol): the state's low bits written.</summary>
        /// <param name="writer">The bitstream.</param>
        /// <param name="state">The state, updated.</param>
        /// <param name="symbol">The symbol.</param>
        internal void Encode(BitWriter writer, ref uint state, int symbol)
        {
            int nbBitsOut = (int)((state + DeltaNbBits[symbol]) >> 16);
            writer.Add(state, nbBitsOut);
            state = States[(int)(state >> nbBitsOut) + DeltaFindState[symbol]];
        }
    }

    /// <summary>A table mode for <see cref="Sequences"/>: predefined, RLE (the one code), or an FSE
    /// description of a distribution.</summary>
    /// <param name="Mode">0 predefined, 1 RLE, 2 FSE-described, 3 Repeat.</param>
    /// <param name="Distribution">For FSE: the normalized counts.</param>
    /// <param name="Log">For FSE: the accuracy log.</param>
    internal sealed record TableMode(int Mode, short[]? Distribution = null, int Log = 0)
    {
        /// <summary>The predefined distribution.</summary>
        internal static readonly TableMode Predefined = new(0);

        /// <summary>RLE: every sequence's code the same.</summary>
        internal static readonly TableMode Rle = new(1);

        /// <summary>Repeat the previous block's table (its distribution given for encoding).</summary>
        /// <param name="distribution">The distribution the previous block used.</param>
        /// <param name="log">Its accuracy log.</param>
        /// <returns>The mode.</returns>
        internal static TableMode Repeat(short[] distribution, int log) => new(3, distribution, log);
    }

    /// <summary>An FSE table description (4.1.1: the reference's FSE_writeNCount): the log less 5
    /// in 4 bits, then each count + 1 in nbBits bits (one fewer below max = 2 threshold - 1 -
    /// remaining; at threshold or above, offset by max), zero runs after a zero as 2-bit flags.</summary>
    /// <param name="normalized">The counts, up to the last symbol counted.</param>
    /// <param name="log">The accuracy log.</param>
    /// <returns>The description.</returns>
    internal static byte[] Description(short[] normalized, int log)
    {
        var w = new BitWriter();
        w.Add((ulong)(log - 5), 4);
        int threshold = 1 << log, remaining = threshold + 1, nbBits = log + 1, symbol = 0;
        bool previousZero = false;
        while (symbol < normalized.Length && remaining > 1)
        {
            if (previousZero)
            {
                int start = symbol;
                while (normalized[symbol] == 0)
                {
                    symbol++;
                }

                while (symbol >= start + 3)
                {
                    start += 3;
                    w.Add(3, 2);
                }

                w.Add((ulong)(symbol - start), 2);
            }

            int count = normalized[symbol++];
            int max = 2 * threshold - 1 - remaining;
            remaining -= Math.Abs(count);
            count++;
            if (count >= threshold)
            {
                count += max;
            }

            w.Add((ulong)count, count < max ? nbBits - 1 : nbBits);
            previousZero = count == 1;
            while (remaining < threshold)
            {
                nbBits--;
                threshold >>= 1;
            }
        }

        return w.Finish();
    }

    /// <summary>A sequences section (3.1.1.3.2): Number_of_Sequences, the modes, the three tables'
    /// descriptions (literal lengths, offsets, match lengths) and the bitstream, written as the
    /// reference writes it.</summary>
    /// <param name="sequences">The sequences (none: the count 0 alone).</param>
    /// <param name="literalLengths">The literal lengths' table (default predefined).</param>
    /// <param name="offsets">The offsets' table.</param>
    /// <param name="matchLengths">The match lengths' table.</param>
    /// <returns>The section.</returns>
    internal static byte[] Sequences(IReadOnlyList<Sequence> sequences, TableMode? literalLengths = null, TableMode? offsets = null,
                                     TableMode? matchLengths = null)
    {
        int n = sequences.Count;
        var o = new List<byte>();
        if (n < 128)
        {
            o.Add((byte)n);
        }
        else if (n < 0x7F00)
        {
            o.Add((byte)((n >> 8) + 128));
            o.Add((byte)n);
        }
        else
        {
            o.Add(255);
            o.Add((byte)(n - 0x7F00));
            o.Add((byte)((n - 0x7F00) >> 8));
        }

        if (n == 0)
        {
            return [.. o];
        }

        literalLengths ??= TableMode.Predefined;
        offsets ??= TableMode.Predefined;
        matchLengths ??= TableMode.Predefined;
        int[] ll = [.. sequences.Select(s => LiteralLengthCode(s.LiteralLength))];
        int[] of = [.. sequences.Select(s => OffsetCode(s.OffsetValue))];
        int[] ml = [.. sequences.Select(s => MatchLengthCode(s.MatchLength))];
        o.Add((byte)(literalLengths.Mode << 6 | offsets.Mode << 4 | matchLengths.Mode << 2));
        FseTable Table(TableMode mode, int[] codes, short[] predefined, int predefinedLog)
        {
            switch (mode.Mode)
            {
                case 0:
                    return new FseTable(predefined, predefinedLog);
                case 1:
                    o.Add((byte)codes[0]);
                    return new FseTable([.. Enumerable.Range(0, codes[0] + 1).Select(s => (short)(s == codes[0] ? 1 : 0))], 0);
                case 2:
                    o.AddRange(Description(mode.Distribution!, mode.Log));
                    return new FseTable(mode.Distribution!, mode.Log);
                default:
                    return mode.Distribution is null ? new FseTable(predefined, predefinedLog) : new FseTable(mode.Distribution, mode.Log);
            }
        }

        FseTable llTable = Table(literalLengths, ll, LiteralLengthDefault, 6);
        FseTable ofTable = Table(offsets, of, OffsetDefault, 5);
        FseTable mlTable = Table(matchLengths, ml, MatchLengthDefault, 6);
        var w = new BitWriter();
        void Extras(int i)
        {
            Sequence s = sequences[i];
            w.Add((ulong)(s.LiteralLength - LiteralLengthBase[ll[i]]), LiteralLengthBits[ll[i]]);
            w.Add((ulong)(s.MatchLength - MatchLengthBase[ml[i]]), MatchLengthBits[ml[i]]);
            w.Add((ulong)(s.OffsetValue - (1 << of[i])), of[i]);
        }

        uint mlState = mlTable.Init(ml[n - 1]), ofState = ofTable.Init(of[n - 1]), llState = llTable.Init(ll[n - 1]);
        Extras(n - 1);
        for (int i = n - 2; i >= 0; i--)
        {
            ofTable.Encode(w, ref ofState, of[i]);
            mlTable.Encode(w, ref mlState, ml[i]);
            llTable.Encode(w, ref llState, ll[i]);
            Extras(i);
        }

        w.Add(mlState, mlTable.Log);
        w.Add(ofState, ofTable.Log);
        w.Add(llState, llTable.Log);
        o.AddRange(w.Close());
        return [.. o];
    }

    /// <summary>A forward bit writer (the reference's BIT_CStream): bits added above those before,
    /// octets little-endian.</summary>
    internal sealed class BitWriter
    {
        private readonly List<byte> octets = [];
        private ulong container;
        private int count;

        /// <summary>Adds the low n bits of value.</summary>
        /// <param name="value">The bits.</param>
        /// <param name="n">Their count (0 to 32).</param>
        internal void Add(ulong value, int n)
        {
            container |= (value & ((1UL << n) - 1)) << count;
            count += n;
            while (count >= 8)
            {
                octets.Add((byte)container);
                container >>= 8;
                count -= 8;
            }
        }

        /// <summary>The bits so far, the last octet padded with zeros (an FSE description's end).</summary>
        /// <returns>The octets.</returns>
        internal byte[] Finish()
        {
            if (count > 0)
            {
                octets.Add((byte)container);
            }

            return [.. octets];
        }

        /// <summary>The end mark (a 1 bit) added, then the octets (a backward bitstream's end).</summary>
        /// <returns>The octets.</returns>
        internal byte[] Close()
        {
            Add(1, 1);
            return Finish();
        }
    }
}
