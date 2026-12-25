namespace HttpAsm.Tests;

/// <summary>
/// Brotli streams (RFC 7932) written by hand, field by field, for what no encoder writes: any prefix code, any number of block
/// types and trees, any distance; and whole meta-blocks drawn at random over all of that (<see cref="Drawn"/>). The caller
/// keeps to the order the format has its fields in (9.1 to 9.3); nothing here checks it, so a stream is worth what a
/// reference decoder makes of it (<see cref="BrotliTests.Reference"/>).
/// </summary>
internal sealed class BrotliCraft
{
    /// <summary>The order the lengths of the code length code are written in (3.5).</summary>
    private static readonly int[] LengthOrder = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    /// <summary>How a length of the code length code, 0 to 5, is written (3.5): its bits, the first in the lowest, and their
    /// count.</summary>
    private static readonly (int Value, int Count)[] LengthCodes = [(0, 2), (7, 4), (3, 3), (2, 2), (1, 2), (15, 4)];

    /// <summary>The extra bits of the insert length codes (5).</summary>
    private static readonly int[] InsertBits = [0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24];

    /// <summary>The extra bits of the copy length codes (5).</summary>
    private static readonly int[] CopyBits = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24];

    /// <summary>The extra bits of the block count codes (6).</summary>
    private static readonly int[] CountBits = [2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 7, 8, 9, 10, 11, 12, 13, 24];

    /// <summary>The first insert and copy length codes of each 64 command symbols (5's table).</summary>
    private static readonly (int Insert, int Copy)[] Cells = [(0, 0), (0, 8), (0, 0), (0, 8), (8, 0), (8, 8), (0, 16), (16, 0), (8, 16), (16, 8), (16, 16)];

    /// <summary>The stream so far: values, the lowest bit first, and how many bits each has.</summary>
    private readonly List<(int Value, int Count)> fields = [];

    /// <summary>Its bits.</summary>
    private int length;

    /// <summary>The farthest a distance reaches back (9.1), for <see cref="Drawn"/>.</summary>
    private readonly int reach;

    /// <summary>The last four distances, the last one first (4), for <see cref="Drawn"/>.</summary>
    private readonly List<int> distances = [4, 11, 15, 16];

    /// <summary>Begins a piece of a stream that <see cref="Append"/> will add to one.</summary>
    private BrotliCraft()
    {
    }

    /// <summary>Begins a stream.</summary>
    /// <param name="windowBits">WBITS: 10 to 24 (9.1).</param>
    /// <exception cref="ArgumentOutOfRangeException">Another one, which the format has no form for.</exception>
    internal BrotliCraft(int windowBits)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(windowBits, 10);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(windowBits, 24);
        reach = (1 << windowBits) - 16;
        _ = windowBits switch
        {
            16 => Add(0, 1),
            17 => Add(1, 7),
            > 17 => Add(((windowBits - 17) << 1) | 1, 4),
            _ => Add(((windowBits - 8) << 4) | 1, 7),
        };
    }

    /// <summary>Adds bits as they are.</summary>
    /// <param name="value">The value.</param>
    /// <param name="count">Its bits, the lowest first.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Add(int value, int count)
    {
        fields.Add((value, count));
        length += count;
        return this;
    }

    /// <summary>Adds all of another piece.</summary>
    /// <param name="piece">It.</param>
    private void Append(BrotliCraft piece)
    {
        fields.AddRange(piece.fields);
        length += piece.length;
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

    /// <summary>A meta-block of metadata (9.2: MNIBBLES 0), which is passed over; not the last.</summary>
    /// <param name="content">Its octets, 0 to 2^24.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Metadata(ReadOnlySpan<byte> content)
    {
        int octets = content.Length == 0 ? 0 : content.Length <= 1 << 8 ? 1 : content.Length <= 1 << 16 ? 2 : 3;
        Add(0, 1).Add(3, 2).Add(0, 1).Add(octets, 2).Add(content.Length - 1, octets * 8).Add(0, -length & 7);
        foreach (byte octet in content)
        {
            Add(octet, 8);
        }

        return this;
    }

    /// <summary>The last meta-block where it is empty (9.2: ISLASTEMPTY).</summary>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Empty() => Add(3, 2);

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

    /// <summary>A meta-block of one command (5), which is not the last: an octet, and a copy of all the others from so far back.</summary>
    /// <param name="output">The stream's octets so far; the meta-block's are added.</param>
    /// <param name="value">The octet.</param>
    /// <param name="content">The meta-block's octets, 2,119 to 2^24.</param>
    /// <param name="distance">How far back the copy reaches: 1, the new octet, to as far as the window and all that came before it allow. Footgun: nobody checks it.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Copied(List<byte> output, byte value, int content, int distance)
    {
        const int Command = 384 + (1 << 3) + 7;                             // (an insert of 1, a copy of 2,118 and what 24 extra bits say)
        Meta(content, last: false).Number(1).Number(1).Number(1).Add(0, 2 + 4 + 2).Number(1).Number(1);
        Simple(256, value);
        Simple(704, Command);
        int bits = int.Log2(distance + 3) - 1;                              // (4, with neither postfix bits nor direct distances)
        Simple(64, 16 + (2 * (bits - 1)) + (((distance + 3) >> bits) & 1));
        Add(content - 1 - 2118, 24).Add((distance + 3) & ((1 << bits) - 1), bits);
        output.Add(value);
        for (int i = 1; i < content; i++)
        {
            output.Add(output[^distance]);
        }

        distances.Insert(0, distance);                                      // (what a drawn meta-block behind it may name)
        distances.RemoveAt(4);
        return this;
    }

    /// <summary>A meta-block of literals alone, which is not the last, whose header has so many literal codes, each ten bits deep, that their tables fill a decoder's memory for those. (The first writes them all.)</summary>
    /// <param name="random">The draw.</param>
    /// <param name="output">The stream's octets so far; the meta-block's, 2,114 to 6,209, are added.</param>
    /// <param name="codes">How many codes, 2 to 256.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Crowded(Random random, List<byte> output, int codes)
    {
        int content = 2_114 + random.Next(4_096);
        Meta(content, last: false).Number(1).Number(1).Number(1).Add(0, 2).Add(0, 4).Add(0, 2);
        Number(codes).Add(0, 1).Simple(codes, 0);                           // (7.3: the context map, all zeros and not one bit)
        Add(0, 1).Number(1);
        int[] lengths = [.. Enumerable.Range(0, 256).Select(i => i switch { 0 => 1, 1 => 2, < 4 => 9, _ => 10 })];
        (int Code, int Length)[] octets = [];
        for (int i = 0; i < codes; i++)
        {
            octets = Complex(lengths);
        }

        Simple(704, 640 + (5 << 3));                                        // (an insert of 2,114 and what 12 extra bits say; the content ends before the copy)
        Simple(64, 0);
        Add(content - 2114, 12).Add(0, 5);
        for (int i = 0; i < content; i++)
        {
            int octet = random.Next(4) switch { < 2 => 0, 2 => 1, _ => random.Next(256) };
            Symbol(octets[octet]);
            output.Add((byte)octet);
        }

        return this;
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
    /// <param name="symbols">One to three symbols, in rising order but for the first of three, whose code has one bit.</param>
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
    internal byte[] ToArray()
    {
        var bits = new ZstdCraft.BitWriter();
        foreach ((int value, int count) in fields)
        {
            bits.Add((ulong)value, count);
        }

        return bits.Finish();
    }

    /// <summary>A prefix code over some symbols of an alphabet, as <see cref="Drawn"/> uses it.</summary>
    /// <param name="Symbols">The symbols that have a code.</param>
    /// <param name="Codes">Every symbol's code.</param>
    private sealed record Tree(int[] Symbols, (int Code, int Length)[] Codes);

    /// <summary>A code over so many symbols of an alphabet, its lengths drawn: from flat to one long branch.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="alphabet">The alphabet's size.</param>
    /// <param name="count">How many symbols have a code, 1 to the alphabet's size.</param>
    /// <param name="always">Symbols that have one in any case.</param>
    /// <returns>The code.</returns>
    private Tree Code(Random random, int alphabet, int count, params int[] always)
    {
        int[] symbols = [.. always, .. Enumerable.Range(0, alphabet).Except(always).OrderBy(_ => random.Next()).Take(Math.Max(0, count - always.Length))];
        Array.Sort(symbols);
        if (symbols.Length <= 2)
        {
            return new Tree(symbols, Simple(alphabet, symbols));
        }

        // a tree with one leaf, a leaf split again and again: any of them, or the deepest there is
        var depths = new List<int> { 0 };
        int deep = random.Next(4);
        while (depths.Count < symbols.Length)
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
        for (int i = 0; i < symbols.Length; i++)
        {
            lengths[symbols[i]] = shuffled[i];
        }

        return new Tree(symbols, Complex(lengths));
    }

    /// <summary>One category's block types (6) while a meta-block is drawn.</summary>
    private sealed class Blocks
    {
        /// <summary>How many types there are.</summary>
        private readonly int types;

        /// <summary>The codes of block types and of block counts; null where there is one type.</summary>
        private readonly Tree? typeCode, countCode;

        /// <summary>The type before the current one.</summary>
        private int before = 1;

        /// <summary>The symbols left in the current block.</summary>
        private int left = int.MaxValue;

        /// <summary>The current block's type.</summary>
        internal int Type { get; private set; }

        /// <summary>How many types there are.</summary>
        internal int Types => types;

        /// <summary>Draws the types and writes them to a meta-block's header: how many, and where there are more than one
        /// the two codes and the first block's count.</summary>
        /// <param name="random">The draw.</param>
        /// <param name="header">The header.</param>
        internal Blocks(Random random, BrotliCraft header)
        {
            types = random.Next(4) switch { 0 => 1, 1 or 2 => random.Next(2, 5), _ => random.Next(2, 70) };
            header.Number(types);
            if (types > 1)
            {
                typeCode = header.Code(random, types + 2, types + 2);
                countCode = header.Code(random, 26, 26);
                Count(random, header);
            }
        }

        /// <summary>Draws a block's count, mostly a small one, and writes it.</summary>
        /// <param name="random">The draw.</param>
        /// <param name="bits">Where it is written.</param>
        private void Count(Random random, BrotliCraft bits)
        {
            int symbol = random.Next(random.Next(3) == 0 ? 26 : 5);
            int extra = random.Next(1 << Math.Min(CountBits[symbol], 14));
            bits.Symbol(countCode!.Codes[symbol]).Add(extra, CountBits[symbol]);
            left = 1 + CountBits[..symbol].Sum(b => 1 << b) + extra;
        }

        /// <summary>One symbol of this category follows: where the block has ended, a block switch comes first.</summary>
        /// <param name="random">The draw.</param>
        /// <param name="body">The meta-block's data.</param>
        internal void Take(Random random, BrotliCraft body)
        {
            if (left == 0)
            {
                int symbol = random.Next(types + 2);
                body.Symbol(typeCode!.Codes[symbol]);
                (before, Type) = (Type, symbol switch { 0 => before, 1 => (Type + 1) % types, _ => symbol - 2 });
                Count(random, body);
            }

            left--;
        }
    }

    /// <summary>A context map (7.3) of drawn values, written with runs of zeros and moved to the front, or not.</summary>
    /// <param name="random">The draw.</param>
    /// <param name="size">How many values it has.</param>
    /// <param name="trees">How many trees it names.</param>
    /// <returns>The values.</returns>
    private int[] Map(Random random, int size, out int trees)
    {
        trees = random.Next(4) switch { 0 => 1, 1 or 2 => random.Next(2, Math.Min(size, 6) + 1), _ => random.Next(2, Math.Min(size, 256) + 1) };
        Number(trees);
        int[] map = new int[size];
        if (trees == 1)
        {
            return map;
        }

        int named = trees;
        for (int i = 0; i < size; i++)
        {
            map[i] = i > 0 && random.Next(3) != 0 ? map[i - 1] : random.Next(named);
        }

        int runs = random.Next(17);                                         // RLEMAX
        _ = runs == 0 ? Add(0, 1) : Add(1, 1).Add(runs - 1, 4);
        Tree code = Code(random, trees + runs, trees + runs);
        bool front = random.Next(2) == 0;
        var list = Enumerable.Range(0, 256).ToList();
        int[] values = [.. map.Select(value =>
        {
            int place = list.IndexOf(value);
            list.RemoveAt(place);
            list.Insert(0, value);
            return front ? place : value;
        })];
        for (int i = 0; i < size; i++)
        {
            if (values[i] != 0)
            {
                Symbol(code.Codes[values[i] + runs]);
                continue;
            }

            int zeros = 1;
            while (i + zeros < size && values[i + zeros] == 0)
            {
                zeros++;
            }

            int bits = Math.Min(runs, int.Log2(zeros));                     // a run of 2^bits and more; symbol 0 is one zero
            int run = bits == 0 ? 1 : Math.Min(zeros, (2 << bits) - 1);
            Symbol(code.Codes[bits]).Add(run - (1 << bits), bits);
            i += run - 1;
        }

        Add(front ? 1 : 0, 1);
        return map;
    }

    /// <summary>A command (5) by its symbol: its lengths' least values and extra bits.</summary>
    /// <param name="symbol">The symbol, 0 to 703.</param>
    /// <returns>The least insert length, its extra bits, the least copy length, its extra bits.</returns>
    internal static (int Insert, int InsertBits, int Copy, int CopyBits) Command(int symbol)
    {
        int insert = Cells[symbol >> 6].Insert + ((symbol >> 3) & 7);
        int copy = Cells[symbol >> 6].Copy + (symbol & 7);
        return (InsertBits[..insert].Sum(b => 1 << b), InsertBits[insert], 2 + CopyBits[..copy].Sum(b => 1 << b), CopyBits[copy]);
    }

    /// <summary>
    /// A compressed meta-block with everything drawn that the format leaves open: block types and their switches in all
    /// categories, context modes (all but UTF8, whose tables this writer has not) that may differ from type to type, context
    /// maps, prefix codes of any shape, commands, distances of every kind that stay within what there is. (No words of the
    /// dictionary.) Its last command has a copy or ends with its literals.
    /// </summary>
    /// <param name="random">The draw.</param>
    /// <param name="output">The stream's octets so far; the meta-block's are added.</param>
    /// <param name="least">How many octets it has at the least.</param>
    /// <param name="last">ISLAST.</param>
    /// <returns>This, to go on.</returns>
    internal BrotliCraft Drawn(Random random, List<byte> output, int least, bool last)
    {
        var header = new BrotliCraft();
        var body = new BrotliCraft();
        var literals = new Blocks(random, header);
        var commands = new Blocks(random, header);
        var far = new Blocks(random, header);
        int postfix = random.Next(4);
        int direct = random.Next(16) << postfix;
        header.Add(postfix, 2).Add(direct >> postfix, 4);
        int[] choice = [0, 1, 3];
        bool mixed = random.Next(2) == 0;
        int[] modes = new int[literals.Types];
        for (int i = 0; i < modes.Length; i++)
        {
            modes[i] = i > 0 && !mixed ? modes[0] : choice[random.Next(3)];
            header.Add(modes[i], 2);
        }

        int[] literalMap = header.Map(random, 64 * literals.Types, out int literalTrees);
        int[] distanceMap = header.Map(random, 4 * far.Types, out int distanceTrees);
        Tree[] literalCodes = [.. Enumerable.Range(0, literalTrees).Select(_ => header.Code(random, 256, random.Next(3) == 0 ? 256 : random.Next(1, 40)))];
        // (an insert of 1 with a copy of 2 and the last distance, and with a distance of its own: some command always fits)
        Tree[] commandCodes = [.. Enumerable.Range(0, commands.Types).Select(_ => header.Code(random, 704, random.Next(3) == 0 ? 704 : random.Next(3, 60), 8, 136))];
        Tree[] distanceCodes = [.. Enumerable.Range(0, distanceTrees).Select(_ => header.Code(random, 16 + direct + (48 << postfix), random.Next(3) == 0 ? 16 + direct + (48 << postfix) : random.Next(1, 30), 16))];

        int start = output.Count;
        bool ending = false;
        while (!ending)
        {
            commands.Take(random, body);
            ending = output.Count - start >= least && random.Next(2) == 0;
            Tree tree = commandCodes[commands.Type];
            int symbol, insert, copy, insertExtra, copyExtra;
            (int Insert, int InsertBits, int Copy, int CopyBits) command;
            while (true)
            {
                symbol = tree.Symbols[random.Next(tree.Symbols.Length)];
                command = Command(symbol);
                insertExtra = random.Next(1 << Math.Min(command.InsertBits, 11));
                copyExtra = random.Next(1 << Math.Min(command.CopyBits, 12));
                insert = command.Insert + insertExtra;
                copy = command.Copy + copyExtra;
                bool there = output.Count + insert > 0 && (symbol >= 128 || distances[0] <= Math.Min(reach, output.Count + insert));
                if (insert <= least + 20_000 && (random.Next(20) == 0 || insert < 300) && (ending ? insert > 0 : there))
                {
                    break;
                }
            }

            body.Symbol(tree.Codes[symbol]).Add(insertExtra, command.InsertBits).Add(copyExtra, command.CopyBits);
            for (int i = 0; i < insert; i++)
            {
                literals.Take(random, body);
                int one = output.Count > 0 ? output[^1] : 0;
                int two = output.Count > 1 ? output[^2] : 0;
                int context = modes[literals.Type] switch { 0 => one & 63, 1 => one >> 2, _ => (Signed(one) << 3) | Signed(two) };
                Tree code = literalCodes[literalMap[(64 * literals.Type) + context]];
                int octet = code.Symbols[random.Next(code.Symbols.Length)];
                body.Symbol(code.Codes[octet]);
                output.Add((byte)octet);
            }

            if (ending)
            {
                break;
            }

            int distance = distances[0];
            if (symbol >= 128)
            {
                far.Take(random, body);
                Tree code = distanceCodes[distanceMap[(4 * far.Type) + Math.Min(copy - 2, 3)]];
                distance = Distance(random, code, body, postfix, direct, Math.Min(reach, output.Count));
            }

            for (int i = 0; i < copy; i++)
            {
                output.Add(output[^distance]);
            }

            ending = output.Count - start >= least && random.Next(2) == 0;
        }

        Meta(output.Count - start, last);
        Append(header);
        Append(body);
        return this;
    }

    /// <summary>What an octet gives to a context of the mode "Signed" (7.1: Lut2).</summary>
    /// <param name="octet">The octet.</param>
    /// <returns>0 to 7.</returns>
    private static int Signed(int octet) => octet switch { 0 => 0, < 16 => 1, < 64 => 2, < 128 => 3, < 192 => 4, < 240 => 5, < 255 => 6, _ => 7 };

    /// <summary>Draws a distance that reaches something from what a code has, writes it, and keeps it as the last one where the
    /// format does (4).</summary>
    /// <param name="random">The draw.</param>
    /// <param name="code">The code, which has symbol 16: a distance of 1 can always be written.</param>
    /// <param name="body">The meta-block's data.</param>
    /// <param name="postfix">NPOSTFIX.</param>
    /// <param name="direct">NDIRECT.</param>
    /// <param name="farthest">The farthest there is.</param>
    /// <returns>The distance.</returns>
    private int Distance(Random random, Tree code, BrotliCraft body, int postfix, int direct, int farthest)
    {
        for (int tries = 0; ; tries++)
        {
            int symbol = tries < 60 ? code.Symbols[random.Next(code.Symbols.Length)] : 16;
            int bits = symbol < 16 + direct ? 0 : 1 + ((symbol - direct - 16) >> (postfix + 1));
            int extra = tries < 60 ? (int)(random.NextInt64() & ((1L << bits) - 1)) : 0;
            long distance;
            if (symbol < 16)
            {
                int[] change = [0, 0, 0, 0, -1, 1, -2, 2, -3, 3, -1, 1, -2, 2, -3, 3];
                distance = distances[symbol < 4 ? symbol : symbol < 10 ? 0 : 1] + change[symbol];
            }
            else if (symbol < 16 + direct)
            {
                distance = symbol - 15;
            }
            else
            {
                int half = (symbol - direct - 16) >> postfix;
                distance = ((((2L + (half & 1)) << bits) - 4 + extra) << postfix) + ((symbol - direct - 16) & ((1 << postfix) - 1)) + direct + 1;
            }

            if (distance < 1 || distance > farthest)
            {
                continue;
            }

            body.Symbol(code.Codes[symbol]).Add(extra, bits);
            if (symbol != 0)
            {
                distances.Insert(0, (int)distance);
                distances.RemoveAt(4);
            }

            return (int)distance;
        }
    }
}
