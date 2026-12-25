using System.Text;
using static HttpAsm.Tests.ZstdCraft;

namespace HttpAsm.Tests;

/// <summary>A body in a content coding, drawn, with the content that has to come out of it.</summary>
/// <param name="Coding"><see cref="HttpAsm.Tests.Coding"/>'s id.</param>
/// <param name="Octets">The body.</param>
/// <param name="Content">Its content.</param>
/// <param name="What">What it is made of, for a failure's message.</param>
internal sealed record DrawnBody(uint Coding, byte[] Octets, byte[] Content, string What);

/// <summary>
/// Bodies of the content codings with everything drawn that the formats leave open: sizes, windows, blocks of every kind, codes and tables of any shape, copies from as far back as there is anything. They are what no encoder writes and any server
/// may send, and long enough for a decoder's window to go round and its memory to grow. <see cref="ContentCodingDrawnTests"/> drives the decoders with them, and says what they once found.
/// </summary>
/// <remarks>What is drawn depends on the draw alone, and in the order in which it is drawn here: another order makes other bodies of the same seeds, and the ones that once found something are gone.</remarks>
internal static class DrawnBodies
{
    /// <summary>zstd: one to five frames, with skippable ones between (RFC 8878).</summary>
    /// <param name="random">The draw.</param>
    /// <param name="large">Whether windows may have 8 MiB and contents 1.5 million octets; without it 512 KiB and 400,000.</param>
    /// <returns>The body.</returns>
    internal static DrawnBody Frames(Random random, bool large)
    {
        var body = new List<byte>();
        var all = new List<byte>();
        var what = new StringBuilder();
        int frames = random.Next(1, 6);
        for (int f = 0; f < frames; f++)
        {
            if (random.Next(8) == 0)
            {
                byte[] skipped = new byte[random.Next(3) == 0 ? 0 : random.Next(3_000)];
                random.NextBytes(skipped);
                body.AddRange(BitConverter.GetBytes(0x184D2A50u + (uint)random.Next(16)));
                body.AddRange(BitConverter.GetBytes(skipped.Length));
                body.AddRange(skipped);
                what.Append("skipped ");
                continue;
            }

            int log = random.Next(10) switch { < 4 => random.Next(10, 14), < 8 => random.Next(14, 18), _ => large ? random.Next(17, 24) : random.Next(17, 20) };
            int mantissa = log == 23 ? 0 : random.Next(8);
            long window = (1L << log) + (mantissa * (1L << (log - 3)));
            int most = (int)Math.Min(window, 128 << 10);
            bool known = random.Next(3) == 0;
            bool single = known && random.Next(2) == 0;
            int target = random.Next(6) switch { 0 => random.Next(0, 300), 1 or 2 => random.Next(0, 20_000), 3 => random.Next(0, 200_000), _ => random.Next(0, large ? 1_500_000 : 400_000) };
            if (single)
            {
                window = target;
                most = Math.Min(target, 128 << 10);
            }

            bool check = random.Next(3) == 0;
            var content = new List<byte>();
            byte[] blocks = Blocks(random, content, target, window, most, single);
            byte[] octets = [.. content];
            body.AddRange(Header(known ? (ulong)octets.Length : null, single ? 0 : log, single ? 0 : mantissa, checksum: check));
            body.AddRange(blocks);
            if (check)
            {
                body.AddRange(BitConverter.GetBytes((uint)ZstdTests.Xxh64Reference(octets, 0)));
            }

            all.AddRange(octets);
            what.Append($"{(single ? "single" : $"2^{log}+{mantissa}/8")}{(known ? "=" : ":")}{octets.Length} ");
        }

        return new DrawnBody(Coding.Zstd, [.. body], [.. all], what.ToString());
    }

    /// <summary>A zstd frame's blocks, up to the last: raw, repeated and compressed ones of any size that the frame allows.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="content">Gets the frame's content.</param>
    /// <param name="target">How many octets it is to have; it ends with fewer after 60 blocks, but for a single segment, which says how many.</param>
    /// <param name="window">Window_Size.</param>
    /// <param name="most">Block_Maximum_Size.</param>
    /// <param name="single">Whether the frame is a single segment.</param>
    /// <returns>The blocks.</returns>
    private static byte[] Blocks(Random random, List<byte> content, int target, long window, int most, bool single)
    {
        var blocks = new List<byte>();
        int[] offsets = [1, 4, 8];                                      // (3.1.1.5: what a frame's last offsets are at first)
        HuffmanCode? tree = null;
        TableMode?[] tables = [null, null, null];
        int count = 0;
        while (true)
        {
            int left = target - content.Count;
            bool last = left == 0 || count >= 60;
            if (last && single && left > 0)
            {
                last = left <= most;
            }

            int size = last && single ? left : left == 0 ? 0 : Math.Min(Math.Min(left, most), random.Next(5) switch { 0 => random.Next(0, 40), 1 => random.Next(0, 2_000), 2 => most, 3 => Math.Max(0, most - random.Next(100)), _ => random.Next(0, most + 1) });
            count++;
            int kind = random.Next(8);
            if (kind == 0 || (kind == 1 && size > 20_000))
            {
                byte value = (byte)random.Next(256);
                blocks.AddRange(Rle(value, size, last));
                content.AddRange(Enumerable.Repeat(value, size));
            }
            else if (kind < 3 || size < 8)
            {
                byte[] raw = new byte[size];
                random.NextBytes(raw);
                blocks.AddRange(Raw(raw, last));
                content.AddRange(raw);
            }
            else
            {
                int start = content.Count;
                int[] saved = [.. offsets];
                byte[]? block = Sections(random, content, size, window, offsets, ref tree, tables);
                if (block is null || block.Length > most || block.Length < 2)
                {
                    // (it does not fit: the same content as it is; and what the block would have left for the next one was never sent)
                    saved.CopyTo(offsets, 0);
                    blocks.AddRange(Raw([.. content.Skip(start)], last));
                    tree = null;
                    tables.AsSpan().Clear();
                }
                else
                {
                    blocks.AddRange(Compressed(block, last));
                }
            }

            if (last)
            {
                return [.. blocks];
            }
        }
    }

    /// <summary>A compressed block's two sections (3.1.1.3): its sequences, its literals and the tables of both drawn.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="content">The frame's content so far; the block's is added.</param>
    /// <param name="size">The most octets it makes.</param>
    /// <param name="window">Window_Size.</param>
    /// <param name="offsets">The last three offsets, moved on.</param>
    /// <param name="tree">The frame's last Huffman tree.</param>
    /// <param name="tables">The frame's last tables: of the literal lengths, the offsets, the match lengths.</param>
    /// <returns>The sections; null where <see cref="ZstdCraft"/> has no form for them.</returns>
    private static byte[]? Sections(Random random, List<byte> content, int size, long window, int[] offsets, ref HuffmanCode? tree, TableMode?[] tables)
    {
        int start = content.Count;
        var sequences = new List<Sequence>();
        var literals = new List<byte>();
        int letters = random.Next(4) switch { 0 => 1, 1 => 2, 2 => 20, _ => 120 };
        byte Letter() => (byte)(letters < 30 ? 'a' + random.Next(letters) : random.Next(letters));
        void Literal()
        {
            byte octet = Letter();
            literals.Add(octet);
            content.Add(octet);
        }

        int wanted = random.Next(5) switch { 0 => 0, 1 => 1, 2 => random.Next(2, 10), 3 => random.Next(10, 120), _ => random.Next(120, 900) };
        for (int i = 0; i < wanted; i++)
        {
            int room = size - (content.Count - start);
            int before = random.Next(6) switch { 0 or 1 or 2 => 0, 3 or 4 => random.Next(1, 20), _ => random.Next(1, 600) };
            if (content.Count == 0 && before == 0)
            {
                before = 1;                                             // (a match needs something behind it)
            }

            if (room < before + 3)
            {
                break;
            }

            int length = Math.Min(room - before, random.Next(8) switch { < 4 => random.Next(3, 20), 4 or 5 => random.Next(3, 300), 6 => random.Next(3, 5_000), _ => random.Next(3, 70_000) });
            for (int k = 0; k < before; k++)
            {
                Literal();
            }

            (int value, int offset) = Offset(random, offsets, before, Math.Min(window, content.Count));
            sequences.Add(new Sequence(before, length, value));
            int from = content.Count - offset;
            for (int k = 0; k < length; k++)
            {
                content.Add(content[from + k]);
            }
        }

        // The literals behind the last match.
        int rest = size - (content.Count - start);
        rest = random.Next(3) == 0 ? 0 : Math.Min(rest, random.Next(4) == 0 ? rest : random.Next(400));
        for (int k = 0; k < rest; k++)
        {
            Literal();
        }

        byte[] section = Literals(random, [.. literals], ref tree);
        if (sequences.Count == 0)
        {
            return [.. section, .. Sequences([])];
        }

        TableMode lengths = Table(random, tables, 0, [.. sequences.Select(s => LiteralLengthCode(s.LiteralLength))], 35, 9, 35);
        TableMode far = Table(random, tables, 1, [.. sequences.Select(s => OffsetCode(s.OffsetValue))], 23, 8, 28);
        TableMode copies = Table(random, tables, 2, [.. sequences.Select(s => MatchLengthCode(s.MatchLength))], 52, 9, 52);
        return [.. section, .. Sequences(sequences, lengths, far, copies)];
    }

    /// <summary>A sequence's offset (3.1.1.3.2.1.1): one of the last three again, by its number, or one of its own.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="last">The last three, moved on.</param>
    /// <param name="before">The sequence's literal length: with none the numbers mean others.</param>
    /// <param name="reach">How far back there is anything.</param>
    /// <returns>Offset_Value, and the offset.</returns>
    private static (int Value, int Offset) Offset(Random random, int[] last, int before, long reach)
    {
        int again = random.Next(1, 4);
        int named = before > 0 ? last[again - 1] : again < 3 ? last[again] : last[0] - 1;
        if (random.Next(3) == 0 && named > 0 && named <= reach)
        {
            int place = before > 0 ? again - 1 : again;
            if (place == 1)
            {
                (last[0], last[1]) = (last[1], last[0]);
            }
            else if (place >= 2)
            {
                (last[2], last[1], last[0]) = (last[1], last[0], named);
            }

            return (again, named);
        }

        int offset = random.Next(6) switch { 0 => (int)reach, 1 => (int)Math.Max(1, reach - random.Next(70)), 2 => (int)Math.Min(reach, random.Next(1, 20)), 3 => (int)Math.Min(reach, random.Next(1, 100)), _ => (int)random.NextInt64(1, reach + 1) };
        (last[2], last[1], last[0]) = (last[1], last[0], offset);
        return (offset + 3, offset);
    }

    /// <summary>A literals section (3.1.1.3.1) of any kind that can say these: raw, one octet repeated, Huffman-coded in one stream or four, or by the last block's tree.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="octets">The literals.</param>
    /// <param name="tree">The frame's last tree; this section's, where it has one.</param>
    /// <returns>The section.</returns>
    private static byte[] Literals(Random random, byte[] octets, ref HuffmanCode? tree)
    {
        int distinct = octets.Distinct().Count();
        if (distinct == 1 && random.Next(2) == 0)
        {
            return RleLiterals(octets[0], octets.Length);
        }

        if (distinct <= 1 || random.Next(4) == 0)
        {
            return RawLiterals(octets);
        }

        HuffmanCode? kept = tree;
        bool treeless = kept is not null && random.Next(2) == 0 && octets.All(o => kept.Weights[o] > 0);
        try
        {
            HuffmanCode code = treeless ? kept! : Code(octets);
            bool four = octets.Length >= 6 && (octets.Length >= 1_000 || random.Next(2) == 0);
            byte[] section = HuffmanLiterals(octets, code, four, treeless);
            tree = code;
            return section;
        }
        catch (ArgumentException)
        {
            return RawLiterals(octets);                                 // (more literals than a Huffman section has room to say)
        }
    }

    /// <summary>One of a block's three tables (3.1.1.3.2.1): the last block's again, one code for all, the predefined one or one of its own.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="tables">The frame's last tables, this one put in its place.</param>
    /// <param name="which">Its place: 0 literal lengths, 1 offsets, 2 match lengths.</param>
    /// <param name="codes">The codes that the block's sequences use.</param>
    /// <param name="last">The largest code that a table of its own may have.</param>
    /// <param name="accuracy">The largest accuracy there.</param>
    /// <param name="predefined">The largest code that the predefined one has.</param>
    /// <returns>The table's mode.</returns>
    private static TableMode Table(Random random, TableMode?[] tables, int which, int[] codes, int last, int accuracy, int predefined)
    {
        bool same = codes.Distinct().Count() == 1;
        if (tables[which] is { } old && random.Next(3) == 0 && codes.All(c => c < old.Distribution!.Length && old.Distribution[c] != 0))
        {
            return new TableMode(3, old.Distribution, old.Log);
        }

        if (same && random.Next(2) == 0)
        {
            short[] one = new short[codes[0] + 1];
            one[codes[0]] = 1;
            tables[which] = new TableMode(3, one, 0);
            return TableMode.Rle;
        }

        if (random.Next(2) == 0 && codes.Max() <= predefined)
        {
            (short[] counts, int log) = which switch { 0 => (LiteralLengthDefault, 6), 1 => (OffsetDefault, 5), _ => (MatchLengthDefault, 6) };
            tables[which] = new TableMode(3, counts, log);
            return TableMode.Predefined;
        }

        TableMode made = Described(random, codes, last, accuracy);
        tables[which] = made;
        return made;
    }

    /// <summary>A distribution (4.1.1) in which each of some codes has a place, a few others too, and some of them less than one.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="codes">The codes that are used.</param>
    /// <param name="last">The largest code there may be.</param>
    /// <param name="most">The largest accuracy.</param>
    /// <returns>The table's mode, which describes it.</returns>
    private static TableMode Described(Random random, int[] codes, int last, int most)
    {
        var set = new SortedSet<int>(codes);
        for (int i = random.Next(4); i > 0; i--)
        {
            set.Add(random.Next(last + 1));
        }

        int least = 5;
        while (1 << least < set.Count)
        {
            least++;
        }

        int log = random.Next(least, most + 1);
        short[] counts = new short[set.Max + 1];
        int[] symbols = [.. set];
        foreach (int symbol in symbols)
        {
            counts[symbol] = (short)(symbols.Length > 1 && random.Next(4) == 0 ? -1 : 1);
        }

        counts[symbols[random.Next(symbols.Length)]] = 1;               // (somebody has to take what is left)
        int left = (1 << log) - symbols.Length;
        while (left > 0)
        {
            int symbol = symbols[random.Next(symbols.Length)];
            if (counts[symbol] < 0)
            {
                continue;
            }

            int more = random.Next(3) == 0 ? left : random.Next(1, left + 1);
            counts[symbol] += (short)more;
            left -= more;
        }

        return new TableMode(2, counts, log);
    }

    /// <summary>br (RFC 7932): stored, drawn and copied meta-blocks, metadata, empty ones, and some whose prefix codes fill a decoder's memory for tables.</summary>
    /// <param name="random">The draw.</param>
    /// <returns>The body.</returns>
    internal static DrawnBody Streams(Random random)
    {
        int window = random.Next(5) switch { 0 => 10, 1 or 2 => random.Next(10, 17), 3 => 16, _ => random.Next(17, 25) };
        int reach = (1 << window) - 16;
        var craft = new BrotliCraft(window);
        var output = new List<byte>();
        var what = new StringBuilder($"2^{window}: ");
        int metas = random.Next(1, 12);
        int large = random.Next(4) == 0 ? 600_000 : 90_000;
        for (int m = 0; m < metas; m++)
        {
            switch (random.Next(10))
            {
                case 0 or 1:
                    byte[] stored = new byte[random.Next(3) == 0 ? random.Next(1, 100) : random.Next(1, 65_536)];
                    random.NextBytes(stored);
                    craft.Stored(stored);
                    output.AddRange(stored);
                    what.Append($"stored {stored.Length}, ");
                    break;
                case 2:
                    byte[] skipped = new byte[random.Next(0, 3_000)];
                    random.NextBytes(skipped);
                    craft.Metadata(skipped);
                    what.Append($"metadata {skipped.Length}, ");
                    break;
                case 3 or 4 or 5:
                    int length = random.Next(2_119, large);
                    int farthest = Math.Min(reach, output.Count + 1);
                    int distance = random.Next(4) switch { 0 => 1, 1 => farthest, 2 => Math.Max(1, farthest - random.Next(600)), _ => random.Next(1, farthest + 1) };
                    craft.Copied(output, (byte)random.Next(256), length, distance);
                    what.Append($"copy {length} from {distance}, ");
                    break;
                case 6:
                    int codes = random.Next(2, 257);
                    craft.Crowded(random, output, codes);
                    what.Append($"{codes} codes, ");
                    break;
                default:
                    int before = output.Count;
                    craft.Drawn(random, output, random.Next(3) == 0 ? random.Next(0, 20_000) : random.Next(0, 800), last: false);
                    what.Append($"drawn {output.Count - before}, ");
                    break;
            }
        }

        if (random.Next(2) == 0)
        {
            craft.Empty();
        }
        else
        {
            craft.Drawn(random, output, random.Next(0, 3_000), last: true);
        }

        return new DrawnBody(Coding.Br, craft.ToArray(), [.. output], what.ToString());
    }

    /// <summary>gzip (RFC 1952), one to four members with fields of every kind; one time in three deflate, in the ZLIB format or raw.</summary>
    /// <param name="random">The draw.</param>
    /// <returns>The body.</returns>
    internal static DrawnBody Members(Random random)
    {
        bool gzip = random.Next(3) != 0;
        var what = new StringBuilder(gzip ? "gzip: " : "deflate: ");
        int large = random.Next(4) switch { 0 => 100, 1 => 30_000, 2 => 90_000, _ => 300_000 };
        if (!gzip)
        {
            (byte[] raw, byte[] content) = Deflated(random, large, what);
            // (a raw stream whose first octet looks like a ZLIB header's is taken for one: nobody writes it so)
            return random.Next(3) == 0 && (raw[0] & 15) != 8 ? new DrawnBody(Coding.Deflate, raw, content, what.Append("raw").ToString())
                                                             : new DrawnBody(Coding.Deflate, DeflateCraft.Zlib(raw, content), content, what.ToString());
        }

        var body = new List<byte>();
        var all = new List<byte>();
        for (int members = random.Next(1, 5); members > 0; members--)
        {
            int flags = random.Next(3) == 0 ? random.Next(32) : 0;
            var header = new List<byte> { 0x1F, 0x8B, 8, (byte)flags, 1, 2, 3, 4, 0, 255 };
            if ((flags & 4) != 0)
            {
                byte[] extra = new byte[random.Next(3) == 0 ? random.Next(65_536) : random.Next(20)];
                random.NextBytes(extra);
                header.AddRange([(byte)extra.Length, (byte)(extra.Length >> 8), .. extra]);
            }

            for (int field = 8; field <= 16; field <<= 1)               // FNAME, FCOMMENT
            {
                if ((flags & field) != 0)
                {
                    header.AddRange(Enumerable.Range(0, random.Next(200)).Select(_ => (byte)random.Next(1, 256)));
                    header.Add(0);
                }
            }

            if ((flags & 2) != 0)
            {
                uint crc = Crc32Tests.Reference(0, [.. header]);
                header.AddRange([(byte)crc, (byte)(crc >> 8)]);
            }

            what.Append($"member {flags}: ");
            (byte[] raw, byte[] content) = Deflated(random, large, what);
            body.AddRange([.. header, .. raw, .. BitConverter.GetBytes(Crc32Tests.Reference(0, content)), .. BitConverter.GetBytes((uint)content.Length)]);
            all.AddRange(content);
        }

        return new DrawnBody(Coding.Gzip, [.. body], [.. all], what.ToString());
    }

    /// <summary>One raw DEFLATE stream (RFC 1951), block by block: stored, with the fixed codes and with drawn ones; copies from as far back as 32 KiB.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="large">Its content's octets, about.</param>
    /// <param name="what">What it is made of, added to.</param>
    /// <returns>The stream and its content.</returns>
    private static (byte[] Stream, byte[] Content) Deflated(Random random, int large, StringBuilder what)
    {
        var craft = new DeflateCraft();
        var output = new List<byte>();
        bool last;
        do
        {
            last = output.Count >= large || random.Next(12) == 0;
            int before = output.Count;
            if (random.Next(5) == 0)
            {
                byte[] stored = new byte[random.Next(4) switch { 0 => 0, 1 => random.Next(300), 2 => 65_535, _ => random.Next(65_536) }];
                random.NextBytes(stored);
                craft.Stored(stored, last);
                output.AddRange(stored);
                what.Append($"stored {stored.Length}, ");
                continue;
            }

            bool plain = random.Next(3) == 0;
            int letters = random.Next(4) switch { 0 => 1, 1 => 3, 2 => 40, _ => 256 };
            int[] literalLengths = DeflateCraft.FixedLiterals;
            int[] distanceLengths = DeflateCraft.FixedDistances;
            if (!plain)
            {
                literalLengths = Lengths(random, 286, [.. Enumerable.Range(0, letters).Concat(Enumerable.Range(256, 30))]);
                distanceLengths = Lengths(random, 30, [.. Enumerable.Range(0, 30)]);
            }

            (uint, int)[] literals = DeflateCraft.Canonical(literalLengths);
            (uint, int)[] distances = DeflateCraft.Canonical(distanceLengths);
            _ = plain ? craft.Bits(last ? 1u : 0u, 1).Bits(1, 2) : craft.Dynamic(last, literalLengths, distanceLengths);
            int symbols = random.Next(3) switch { 0 => random.Next(4), 1 => random.Next(200), _ => random.Next(4_000) };
            int copies = random.Next(4);                                // (how often a copy comes: never, to mostly)
            for (int i = 0; i < symbols; i++)
            {
                if (output.Count == 0 || random.Next(4) >= copies)
                {
                    byte octet = (byte)random.Next(letters);
                    craft.Code(literals[octet]);
                    output.Add(octet);
                    continue;
                }

                int length = random.Next(4) switch { 0 => 258, 1 => random.Next(3, 259), _ => random.Next(3, 20) };
                int farthest = Math.Min(32_768, output.Count);
                int distance = random.Next(6) switch { 0 => 1, 1 => farthest, 2 => Math.Max(1, farthest - random.Next(300)), 3 => random.Next(1, Math.Min(farthest, 70) + 1), _ => random.Next(1, farthest + 1) };
                craft.Match(literals, distances, length, distance);
                for (int k = 0; k < length; k++)
                {
                    output.Add(output[^distance]);
                }
            }

            craft.Code(literals[256]);
            what.Append($"{(plain ? "fixed" : "drawn")} {output.Count - before}, ");
        }
        while (!last);
        return (craft.ToArray(), [.. output]);
    }

    /// <summary>The lengths of a whole code over some symbols, 15 at the most: a tree split again and again, evenly, at its deepest leaf, or anywhere.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="alphabet">The alphabet's size.</param>
    /// <param name="present">The symbols that have a code, two at the least.</param>
    /// <returns>Each symbol's length.</returns>
    private static int[] Lengths(Random random, int alphabet, int[] present)
    {
        var depths = new List<int> { 0 };
        int deep = random.Next(4);
        while (depths.Count < present.Length)
        {
            int leaf = random.Next(4) < deep ? depths.IndexOf(depths.Where(d => d < 15).Max()) : random.Next(depths.Count);
            if (depths[leaf] == 15)
            {
                leaf = depths.IndexOf(depths.Min());
            }

            depths[leaf]++;
            depths.Add(depths[leaf]);
        }

        int[] shuffled = [.. depths.OrderBy(_ => random.Next())];
        int[] lengths = new int[alphabet];
        for (int i = 0; i < present.Length; i++)
        {
            lengths[present[i]] = shuffled[i];
        }

        return lengths;
    }
}
