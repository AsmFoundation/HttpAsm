using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>The decoder's dynamic table as httpasm_qpack_decoder_table reports it.</summary>
/// <param name="Size">The table's size (RFC 9204 3.2.1: name + value + 32 per entry).</param>
/// <param name="Capacity">Its capacity now (the encoder's last Set Dynamic Table Capacity).</param>
/// <param name="Inserted">The Insert Count: entries inserted so far.</param>
/// <param name="First">The absolute index of the oldest live entry (= the entries evicted).</param>
internal sealed record QpackTableState(uint Size, uint Capacity, ulong Inserted, ulong First);

/// <summary>
/// One QPACK decoder (httpasm_qpack_decoder_init) in native memory, with the calls the tests make on it. Strings are
/// Latin-1, one char per octet, as QPACK carries them; field records come back as <see cref="HpackField"/>, the
/// decoder writing HPACK's output record.
/// </summary>
internal sealed unsafe class QpackDecoder : IDisposable
{
    /// <summary>The decoder's memory, owned by this object (null once disposed).</summary>
    private byte* memory;

    /// <summary>Allocates and initializes a decoder.</summary>
    /// <param name="capacity">The SETTINGS_QPACK_MAX_TABLE_CAPACITY this side advertises.</param>
    /// <param name="blocked">The SETTINGS_QPACK_BLOCKED_STREAMS it advertises.</param>
    /// <exception cref="InvalidOperationException">httpasm_qpack_decoder_init refused the settings.</exception>
    public QpackDecoder(uint capacity, uint blocked = 16)
    {
        nuint size = Native.QpackDecoderSize(capacity, blocked);
        Size = size;

        // Filled with 0xA5 rather than zeros: init must not rely on zeroed memory (callers hand it any block).
        memory = (byte*)NativeMemory.Alloc(size == 0 ? 1 : size);
        new Span<byte>(memory, (int)Math.Max(size, 1)).Fill(0xA5);
        int result = Native.QpackDecoderInit(memory, size, capacity, blocked);
        if (result != 0)
        {
            NativeMemory.Free(memory);
            memory = null;
            throw new InvalidOperationException($"httpasm_qpack_decoder_init({capacity}, {blocked}): {result}");
        }
    }

    /// <summary>
    /// The records and the strings' memory of the last <see cref="Decode"/>, for the next one that asks for as much, whatever is in them: a corpus has a hundred thousand sections, and a megabyte for each was half of all that the suite allocated
    /// (160 GB of 322, 2026-12-27), with a full collection for every hundred, which stops every test that runs beside.
    /// </summary>
    private (HttpField[] Records, byte[] Strings) kept = ([], []);

    /// <summary>The octets httpasm_qpack_decoder_size asked for (the memory's size).</summary>
    public nuint Size { get; }

    /// <summary>The decoder's memory, for tests that pass it to the library themselves.</summary>
    public byte* Pointer => memory;

    /// <summary>Gives the encoder stream's octets to httpasm_qpack_decoder_feed.</summary>
    /// <param name="instructions">The octets.</param>
    /// <returns>The octets taken, or -HTTPASM_ERROR_QPACK_ENCODER_STREAM.</returns>
    public long Feed(ReadOnlySpan<byte> instructions)
    {
        // `fixed` on an empty span gives null; the library must take length 0 with any pointer, so a real one is given.
        byte one = 0;
        fixed (byte* p = instructions)
        {
            return Native.QpackDecoderFeed(memory, p == null ? &one : p, (nuint)instructions.Length);
        }
    }

    /// <summary>Decodes one field section of a stream.</summary>
    /// <param name="stream">The stream ID.</param>
    /// <param name="section">The section.</param>
    /// <param name="maxFields">The records' room.</param>
    /// <param name="space">The strings' room.</param>
    /// <param name="room">The strings' memory when the test inspects it afterwards (at least <paramref name="space"/>
    /// octets); null for this decoder's own.</param>
    /// <returns>What the call reported (records only for results 0 and 1).</returns>
    /// <exception cref="ArgumentException"><paramref name="room"/> is shorter than <paramref name="space"/>.</exception>
    public HpackDecoded Decode(ulong stream, byte[] section, int maxFields = 256, int space = 65536, byte[]? room = null)
    {
        if (room != null && room.Length < space)
        {
            throw new ArgumentException("The room is shorter than the space it must hold.", nameof(room));
        }

        // At least one octet everywhere, so `fixed` yields pointers even for an empty section or no space. (No longer than asked for: a write past the end meets whatever lies there, as in a fresh array.)
        if (kept.Records.Length != Math.Max(maxFields, 1))
        {
            kept.Records = new HttpField[Math.Max(maxFields, 1)];
        }

        if (room is null && kept.Strings.Length != Math.Max(space, 1))
        {
            kept.Strings = new byte[Math.Max(space, 1)];
        }

        HttpField[] records = kept.Records;
        room ??= kept.Strings;
        byte[] input = section.Length == 0 ? [0] : section;
        fixed (byte* s = input)
        fixed (HttpField* f = records)
        fixed (byte* r = room)
        {
            var output = new HpackOutput { Fields = f, Space = r, SpaceSize = (nuint)space, MaxFields = (uint)maxFields };
            long result = Native.QpackDecode(memory, stream, s, (nuint)section.Length, &output);
            var fields = new List<HpackField>();
            if (result is 0 or 1)
            {
                for (int i = 0; i < output.Count; i++)
                {
                    fields.Add(Copy(f[i]));
                }
            }

            return new HpackDecoded(result, fields, output.ListSize, output.SpaceUsed);
        }
    }

    /// <summary>httpasm_qpack_decode with a raw length, for the sections too long to hold (refused unread).</summary>
    /// <param name="section">Octets the call may read (it must not, past its first check).</param>
    /// <param name="length">The length claimed.</param>
    /// <returns>What it returned.</returns>
    public long DecodeLength(byte[] section, ulong length)
    {
        var records = new HttpField[1];
        byte[] room = new byte[1];
        fixed (byte* s = section)
        fixed (HttpField* f = records)
        fixed (byte* r = room)
        {
            var output = new HpackOutput { Fields = f, Space = r, SpaceSize = 1, MaxFields = 1 };
            return Native.QpackDecode(memory, 4, s, (nuint)length, &output);
        }
    }

    /// <summary>httpasm_qpack_decoder_cancel: the stream reset or abandoned.</summary>
    /// <param name="stream">The stream ID.</param>
    /// <returns>0, or -HTTPASM_ERROR_QPACK_LIMIT.</returns>
    public int Cancel(ulong stream) => Native.QpackDecoderCancel(memory, stream);

    /// <summary>httpasm_qpack_decoder_drain into a buffer of a given room.</summary>
    /// <param name="cap">The room offered (below HTTPASM_QPACK_DRAIN_MIN nothing moves).</param>
    /// <returns>The octets written.</returns>
    public byte[] Drain(int cap = 4096)
    {
        byte[] output = new byte[Math.Max(cap, 1)];
        fixed (byte* o = output)
        {
            nuint length = Native.QpackDecoderDrain(memory, o, (nuint)cap);
            return output[..(int)length];
        }
    }

    /// <summary>The table's state (httpasm_qpack_decoder_table).</summary>
    /// <returns>Size, capacity, Insert Count and the oldest live entry's absolute index.</returns>
    public QpackTableState Table()
    {
        uint capacity;
        ulong inserted, first;
        uint size = Native.QpackDecoderTable(memory, &capacity, &inserted, &first);
        return new QpackTableState(size, capacity, inserted, first);
    }

    /// <summary>The live entry at an absolute index, or null (httpasm_qpack_decoder_entry).</summary>
    /// <param name="index">The absolute index.</param>
    /// <returns>A copy of the entry, or null when none is live there.</returns>
    public HpackField? Entry(ulong index)
    {
        HttpField field;
        return Native.QpackDecoderEntry(memory, index, &field) == 0 ? Copy(field) : null;
    }

    /// <summary>Every live entry, oldest first, with its absolute index.</summary>
    /// <returns>The entries.</returns>
    /// <exception cref="InvalidOperationException">An index between the oldest and the Insert Count has no entry.</exception>
    public List<(ulong Absolute, HpackField Field)> Entries()
    {
        QpackTableState state = Table();
        var entries = new List<(ulong, HpackField)>();
        for (ulong index = state.First; index < state.Inserted; index++)
        {
            entries.Add((index, Entry(index) ?? throw new InvalidOperationException($"No live entry at {index}.")));
        }

        return entries;
    }

    /// <summary>Frees the memory.</summary>
    public void Dispose()
    {
        if (memory != null)
        {
            NativeMemory.Free(memory);
            memory = null;
        }
    }

    /// <summary>Copies a record into a managed field.</summary>
    /// <param name="f">The record.</param>
    /// <returns>The copy.</returns>
    private static HpackField Copy(HttpField f) =>
        new(Encoding.Latin1.GetString(f.Name, (int)f.NameLength), Encoding.Latin1.GetString(f.Value, (int)f.ValueLength), f.Flags, f.Id);
}

/// <summary>The encoder's dynamic table as httpasm_qpack_encoder_table reports it.</summary>
/// <param name="Size">The table's size.</param>
/// <param name="Capacity">The capacity this encoder set.</param>
/// <param name="Inserted">The Insert Count.</param>
/// <param name="First">The oldest live entry's absolute index.</param>
/// <param name="Known">The Known Received Count: insertions the peer's decoder acknowledged.</param>
internal sealed record QpackEncoderState(uint Size, uint Capacity, ulong Inserted, ulong First, ulong Known);

/// <summary>
/// One QPACK encoder (httpasm_qpack_encoder_init) in native memory, with the calls the tests make on it: sections encoded
/// from <see cref="HpackField"/> lists (their Flags are the encoder's instructions: NEVER_INDEXED, NO_INDEX), the encoder
/// stream drained, the peer's decoder stream fed.
/// </summary>
internal sealed unsafe class QpackEncoder : IDisposable
{
    /// <summary>The encoder's memory, owned by this object (null once disposed).</summary>
    private byte* memory;

    /// <summary>Allocates and initializes an encoder.</summary>
    /// <param name="capacity">The most dynamic table it will use (0: static only).</param>
    /// <param name="sections">The outstanding sections it can track.</param>
    /// <param name="flags">HTTPASM_QPACK_HUFFMAN, _DYNAMIC, _INDEX_ALL.</param>
    /// <exception cref="InvalidOperationException">httpasm_qpack_encoder_init refused the sizes.</exception>
    public QpackEncoder(uint capacity, uint sections = 64, uint flags = 0)
    {
        nuint size = Native.QpackEncoderSize(capacity, sections);
        memory = (byte*)NativeMemory.Alloc(size == 0 ? 1 : size);
        new Span<byte>(memory, (int)Math.Max(size, 1)).Fill(0xA5);   // init must not rely on zeroed memory
        int result = Native.QpackEncoderInit(memory, size, capacity, sections, flags);
        if (result != 0)
        {
            NativeMemory.Free(memory);
            memory = null;
            throw new InvalidOperationException($"httpasm_qpack_encoder_init({capacity}, {sections}, {flags}): {result}");
        }
    }

    /// <summary>The peer's settings (httpasm_qpack_encoder_settings).</summary>
    /// <param name="maxCapacity">Its SETTINGS_QPACK_MAX_TABLE_CAPACITY.</param>
    /// <param name="blocked">Its SETTINGS_QPACK_BLOCKED_STREAMS.</param>
    /// <returns>0, or -HTTPASM_ERROR_QPACK_LIMIT for a second call.</returns>
    public int Settings(ulong maxCapacity, ulong blocked) => Native.QpackEncoderSettings(memory, maxCapacity, blocked);

    /// <summary>Encodes fields as one section of a stream, into a buffer of the bound.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="fields">The fields (their Flags are the encoder's instructions).</param>
    /// <returns>The section.</returns>
    /// <exception cref="InvalidOperationException">The encoder answered anything but a length.</exception>
    public byte[] Encode(ulong stream, IReadOnlyList<HpackField> fields)
    {
        long length = EncodeInto(stream, fields, -1, out byte[] section);
        return length > 0 ? section[..(int)length] : throw new InvalidOperationException($"httpasm_qpack_encode: {length}");
    }

    /// <summary>httpasm_qpack_encode with a given room (-1: the bound), for the too-small and broken cases.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="fields">The fields.</param>
    /// <param name="cap">The room offered (-1: httpasm_qpack_encode_bound's).</param>
    /// <param name="output">The buffer written (cap octets, or the bound's).</param>
    /// <returns>What it returned.</returns>
    public long EncodeInto(ulong stream, IReadOnlyList<HpackField> fields, int cap, out byte[] output)
    {
        using var native = new NativeFields(fields.Select(f => (f.Name, f.Value)).ToArray());
        for (int i = 0; i < fields.Count; i++)
        {
            native.Pointer[i].Flags = (ushort)fields[i].Flags;
        }

        nuint bound = Native.QpackEncodeBound(native.Pointer, native.Count);
        int room = cap < 0 ? (int)bound : cap;
        output = new byte[Math.Max(room, 1)];
        fixed (byte* o = output)
        {
            return Native.QpackEncode(memory, stream, native.Pointer, native.Count, o, (nuint)room);
        }
    }

    /// <summary>The peer's decoder stream given to httpasm_qpack_encoder_feed.</summary>
    /// <param name="instructions">The octets.</param>
    /// <returns>The octets taken, or -HTTPASM_ERROR_QPACK_DECODER_STREAM.</returns>
    public long Feed(ReadOnlySpan<byte> instructions)
    {
        byte one = 0;
        fixed (byte* p = instructions)
        {
            return Native.QpackEncoderFeed(memory, p == null ? &one : p, (nuint)instructions.Length);
        }
    }

    /// <summary>The encoder stream's whole instructions that fit a room (httpasm_qpack_encoder_drain).</summary>
    /// <param name="cap">The room.</param>
    /// <returns>The octets moved.</returns>
    public byte[] Drain(int cap = 1 << 20)
    {
        byte[] output = new byte[Math.Max(cap, 1)];
        fixed (byte* o = output)
        {
            return output[..(int)Native.QpackEncoderDrain(memory, o, (nuint)cap)];
        }
    }

    /// <summary>The table's state (httpasm_qpack_encoder_table).</summary>
    /// <returns>Size, capacity, Insert Count, the oldest live entry's absolute index, the Known Received Count.</returns>
    public QpackEncoderState Table()
    {
        uint capacity;
        ulong inserted, first, known;
        uint size = Native.QpackEncoderTable(memory, &capacity, &inserted, &first, &known);
        return new QpackEncoderState(size, capacity, inserted, first, known);
    }

    /// <summary>Every live entry, oldest first, with its absolute index (httpasm_qpack_encoder_entry).</summary>
    /// <returns>The entries.</returns>
    /// <exception cref="InvalidOperationException">An index between the oldest and the Insert Count has no entry.</exception>
    public List<(ulong Absolute, HpackField Field)> Entries()
    {
        QpackEncoderState state = Table();
        var entries = new List<(ulong, HpackField)>();
        for (ulong index = state.First; index < state.Inserted; index++)
        {
            HttpField field;
            if (Native.QpackEncoderEntry(memory, index, &field) != 0)
            {
                throw new InvalidOperationException($"No live entry at {index}.");
            }

            entries.Add((index, new HpackField(
                Encoding.Latin1.GetString(field.Name, (int)field.NameLength), Encoding.Latin1.GetString(field.Value, (int)field.ValueLength), field.Flags, field.Id)));
        }

        return entries;
    }

    /// <summary>The encoder's memory, for tests that call the library on it themselves.</summary>
    public byte* Pointer => memory;

    /// <summary>Frees the memory.</summary>
    public void Dispose()
    {
        if (memory != null)
        {
            NativeMemory.Free(memory);
            memory = null;
        }
    }
}

/// <summary>
/// QPACK's wire forms written by hand (RFC 9204 4.1, 4.3-4.5), for tests that build encoder streams, field sections
/// and the decoder instructions they expect: prefixed integers of up to 64 bits, string literals raw or Huffman-coded
/// (RFC 7541 Appendix B's code, read from the pinned RFC file), every encoder instruction, every field line
/// representation and the section prefix.
/// </summary>
internal static partial class QpackWire
{
    /// <summary>RFC 7541 Appendix B's codes (symbol 256 is EOS), read from the pinned file once.</summary>
    private static readonly Lazy<(uint Code, int Length)[]> Codes = new(LoadCodes);

    /// <summary>An integer with an N-bit prefix (RFC 9204 4.1.1), the first octet's bits above the prefix given.</summary>
    /// <param name="value">The integer (any 64-bit value: tests write values past 62 bits on purpose).</param>
    /// <param name="prefix">The prefix's bits (1-8).</param>
    /// <param name="high">The first octet's bits above the prefix.</param>
    /// <returns>The octets.</returns>
    public static byte[] Integer(ulong value, int prefix, byte high)
    {
        ulong max = (1UL << prefix) - 1;
        if (value < max)
        {
            return [(byte)(high | (byte)value)];
        }

        var octets = new List<byte> { (byte)(high | (byte)max) };
        for (value -= max; value >= 128; value >>= 7)
        {
            octets.Add((byte)(0x80 | (value & 0x7F)));
        }

        octets.Add((byte)value);
        return [.. octets];
    }

    /// <summary>A string literal (RFC 9204 4.1.2): H above an N-bit prefix of its length, then its octets.</summary>
    /// <param name="text">The string (Latin-1).</param>
    /// <param name="prefix">The length's prefix bits (3, 5 or 7).</param>
    /// <param name="high">The first octet's bits above H.</param>
    /// <param name="huffman">Huffman-code it (RFC 7541 Appendix B), else raw.</param>
    /// <returns>The literal's octets.</returns>
    public static byte[] String(string text, int prefix, byte high, bool huffman = false)
    {
        byte[] octets = huffman ? Huffman(Encoding.Latin1.GetBytes(text)) : Encoding.Latin1.GetBytes(text);
        byte h = huffman ? (byte)(1 << prefix) : (byte)0;
        return [.. Integer((ulong)octets.Length, prefix, (byte)(high | h)), .. octets];
    }

    /// <summary>The Huffman code of a string (RFC 7541 Appendix B), padded with EOS's leading ones.</summary>
    /// <param name="octets">The string.</param>
    /// <returns>The coded octets.</returns>
    public static byte[] Huffman(byte[] octets)
    {
        var bits = new List<bool>();
        foreach (byte b in octets)
        {
            (uint code, int length) = Codes.Value[b];
            for (int i = length - 1; i >= 0; i--)
            {
                bits.Add(((code >> i) & 1) != 0);
            }
        }

        while (bits.Count % 8 != 0)
        {
            bits.Add(true);                         // padding: the most significant bits of EOS
        }

        byte[] data = new byte[bits.Count / 8];
        for (int i = 0; i < bits.Count; i++)
        {
            data[i / 8] |= (byte)((bits[i] ? 1 : 0) << (7 - (i % 8)));
        }

        return data;
    }

    /// <summary>Set Dynamic Table Capacity (001, a 5-bit capacity).</summary>
    /// <param name="capacity">The capacity.</param>
    /// <returns>The instruction.</returns>
    public static byte[] SetCapacity(ulong capacity) => Integer(capacity, 5, 0x20);

    /// <summary>Insert With Name Reference (1, T, a 6-bit index), then the value (H, a 7-bit length).</summary>
    /// <param name="isStatic">T: the static table's name (else a dynamic entry's, by relative index).</param>
    /// <param name="index">The static index, or the relative index (0: the newest entry).</param>
    /// <param name="value">The value.</param>
    /// <param name="huffman">Huffman-code the value.</param>
    /// <returns>The instruction.</returns>
    public static byte[] InsertNameReference(bool isStatic, ulong index, string value, bool huffman = false) =>
        [.. Integer(index, 6, (byte)(isStatic ? 0xC0 : 0x80)), .. String(value, 7, 0x00, huffman)];

    /// <summary>Insert With Literal Name (01, H, a 5-bit length), then the value (H, a 7-bit length).</summary>
    /// <param name="name">The name.</param>
    /// <param name="value">The value.</param>
    /// <param name="huffmanName">Huffman-code the name.</param>
    /// <param name="huffmanValue">Huffman-code the value.</param>
    /// <returns>The instruction.</returns>
    public static byte[] InsertLiteralName(string name, string value, bool huffmanName = false, bool huffmanValue = false) =>
        [.. String(name, 5, 0x40, huffmanName), .. String(value, 7, 0x00, huffmanValue)];

    /// <summary>Duplicate (000, a 5-bit relative index).</summary>
    /// <param name="relative">The relative index (0: the newest entry).</param>
    /// <returns>The instruction.</returns>
    public static byte[] Duplicate(ulong relative) => Integer(relative, 5, 0x00);

    /// <summary>A field section's prefix: the Required Insert Count encoded (8-bit prefix), Sign and Delta Base.</summary>
    /// <param name="encodedInsertCount">The encoded Required Insert Count (see <see cref="EncodeInsertCount"/>).</param>
    /// <param name="sign">The Sign bit (Base below the Required Insert Count).</param>
    /// <param name="deltaBase">The Delta Base (7-bit prefix).</param>
    /// <returns>The prefix.</returns>
    public static byte[] Prefix(ulong encodedInsertCount, bool sign, ulong deltaBase) =>
        [.. Integer(encodedInsertCount, 8, 0x00), .. Integer(deltaBase, 7, sign ? (byte)0x80 : (byte)0x00)];

    /// <summary>RFC 9204 4.5.1.1's encoding of a Required Insert Count: 0, or (count mod 2 * MaxEntries) + 1.</summary>
    /// <param name="requiredInsertCount">The Required Insert Count.</param>
    /// <param name="maxCapacity">The decoder's maximum table capacity (MaxEntries = capacity / 32).</param>
    /// <returns>The encoded value.</returns>
    public static ulong EncodeInsertCount(ulong requiredInsertCount, uint maxCapacity) =>
        requiredInsertCount == 0 ? 0 : (requiredInsertCount % (2UL * (maxCapacity / 32))) + 1;

    /// <summary>Indexed Field Line (1, T, a 6-bit index).</summary>
    /// <param name="isStatic">T: the static table (else dynamic, relative to the Base).</param>
    /// <param name="index">The index.</param>
    /// <returns>The representation.</returns>
    public static byte[] Indexed(bool isStatic, ulong index) => Integer(index, 6, (byte)(isStatic ? 0xC0 : 0x80));

    /// <summary>Indexed Field Line With Post-Base Index (0001, a 4-bit index).</summary>
    /// <param name="index">The post-Base index.</param>
    /// <returns>The representation.</returns>
    public static byte[] IndexedPostBase(ulong index) => Integer(index, 4, 0x10);

    /// <summary>Literal Field Line With Name Reference (01, N, T, a 4-bit index), then the value.</summary>
    /// <param name="never">N: never index this field.</param>
    /// <param name="isStatic">T: the static table's name (else dynamic, relative to the Base).</param>
    /// <param name="index">The name's index.</param>
    /// <param name="value">The value.</param>
    /// <param name="huffman">Huffman-code the value.</param>
    /// <returns>The representation.</returns>
    public static byte[] LiteralNameReference(bool never, bool isStatic, ulong index, string value, bool huffman = false) =>
        [.. Integer(index, 4, (byte)(0x40 | (never ? 0x20 : 0) | (isStatic ? 0x10 : 0))), .. String(value, 7, 0x00, huffman)];

    /// <summary>Literal Field Line With Post-Base Name Reference (0000, N, a 3-bit index), then the value.</summary>
    /// <param name="never">N: never index this field.</param>
    /// <param name="index">The name's post-Base index.</param>
    /// <param name="value">The value.</param>
    /// <param name="huffman">Huffman-code the value.</param>
    /// <returns>The representation.</returns>
    public static byte[] LiteralPostBaseNameReference(bool never, ulong index, string value, bool huffman = false) =>
        [.. Integer(index, 3, (byte)(never ? 0x08 : 0)), .. String(value, 7, 0x00, huffman)];

    /// <summary>Literal Field Line With Literal Name (001, N, H, a 3-bit length), then the value.</summary>
    /// <param name="never">N: never index this field.</param>
    /// <param name="name">The name.</param>
    /// <param name="value">The value.</param>
    /// <param name="huffmanName">Huffman-code the name.</param>
    /// <param name="huffmanValue">Huffman-code the value.</param>
    /// <returns>The representation.</returns>
    public static byte[] LiteralLiteralName(bool never, string name, string value, bool huffmanName = false, bool huffmanValue = false) =>
        [.. String(name, 3, (byte)(0x20 | (never ? 0x10 : 0)), huffmanName), .. String(value, 7, 0x00, huffmanValue)];

    /// <summary>Section Acknowledgment (1, a 7-bit stream ID).</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The instruction.</returns>
    public static byte[] SectionAcknowledgment(ulong stream) => Integer(stream, 7, 0x80);

    /// <summary>Stream Cancellation (01, a 6-bit stream ID).</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The instruction.</returns>
    public static byte[] StreamCancellation(ulong stream) => Integer(stream, 6, 0x40);

    /// <summary>Insert Count Increment (00, a 6-bit increment).</summary>
    /// <param name="increment">The increment.</param>
    /// <returns>The instruction.</returns>
    public static byte[] InsertCountIncrement(ulong increment) => Integer(increment, 6, 0x00);

    /// <summary>A code table row of RFC 7541 Appendix B: "(  0)  |11111111|11000   1ff8  [13]".</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"\(\s*(\d+)\)\s+\|[01|]+\s+([0-9a-f]+)\s+\[\s*(\d+)\]")]
    private static partial Regex HuffmanRow();

    /// <summary>Reads Appendix B's 257 codes from specs/rfc/rfc7541.txt.</summary>
    /// <returns>Each symbol's code and length.</returns>
    /// <exception cref="InvalidDataException">The table does not have 257 rows.</exception>
    private static (uint Code, int Length)[] LoadCodes()
    {
        string text = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "specs", "rfc", "rfc7541.txt"));
        var codes = new (uint, int)[257];
        int found = 0;
        foreach (Match m in HuffmanRow().Matches(text[text.IndexOf("Appendix B.  Huffman Code", StringComparison.Ordinal)..]))
        {
            codes[int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture)] =
                (Convert.ToUInt32(m.Groups[2].Value, 16), int.Parse(m.Groups[3].Value, CultureInfo.InvariantCulture));
            found++;
        }

        return found == 257 ? codes : throw new InvalidDataException($"RFC 7541 Appendix B: {found} codes, expected 257.");
    }
}

/// <summary>One entry of the encoder's dynamic table as an RFC 9204 Appendix B box prints it.</summary>
/// <param name="Absolute">Its absolute index ("Abs").</param>
/// <param name="Name">Its name.</param>
/// <param name="Value">Its value.</param>
internal sealed record QpackExampleEntry(ulong Absolute, string Name, string Value);

/// <summary>
/// One block of an RFC 9204 Appendix B example: the octets sent on one stream, what the interpretation column says the
/// fields are, and the encoder's dynamic table after it (the box that follows).
/// </summary>
/// <param name="Stream">"Encoder", "Decoder" or a request stream's number.</param>
/// <param name="Data">The octets.</param>
/// <param name="Fields">The "(name=value)" annotations, in order: a field section's decoded fields.</param>
/// <param name="Table">The box's entries, oldest first.</param>
/// <param name="Size">The box's "Size=".</param>
internal sealed record QpackExampleBlock(string Stream, byte[] Data, IReadOnlyList<HpackField> Fields, IReadOnlyList<QpackExampleEntry> Table, uint Size);

/// <summary>
/// RFC 9204 Appendix B's five examples - one connection's encoder stream, field sections and decoder stream, the
/// encoder's table after each - read from the pinned XML (specs/rfc/rfc9204.xml), so the tests check the official
/// text rather than a copy that could drift from it.
/// </summary>
internal static partial class Rfc9204
{
    /// <summary>The examples' section anchors, in the appendix's order.</summary>
    public static readonly string[] Anchors =
    [
        "literal-field-line-with-name-reference",
        "dynamic-table",
        "speculative-insert",
        "duplicate-instruction-stream-cancellation",
        "dynamic-table-insert-eviction",
    ];

    /// <summary>"Stream: Encoder", "Stream: 4".</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"^Stream: (\S+)\s*$")]
    private static partial Regex StreamLine();

    /// <summary>A box's entry: "  0   0  :authority  www.example.com".</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"^\s+(\d+)\s+\d+\s+(\S+)\s+(\S.*?)\s*$")]
    private static partial Regex EntryLine();

    /// <summary>A box's "Size=106".</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"^\s+Size=(\d+)\s*$")]
    private static partial Regex SizeLine();

    /// <summary>An interpretation's field: "(:path=/index.html)".</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"\(([^=()\s]+)=([^()\s]*)\)")]
    private static partial Regex FieldNote();

    /// <summary>A data line's hex part: groups of hex digits before the '|'.</summary>
    /// <returns>The pattern.</returns>
    [GeneratedRegex(@"^[0-9a-f]+( [0-9a-f]+)*$")]
    private static partial Regex HexGroups();

    /// <summary>One example's blocks, in order.</summary>
    /// <param name="anchor">The example's section anchor (<see cref="Anchors"/>).</param>
    /// <returns>Its blocks.</returns>
    /// <exception cref="InvalidDataException">The artwork does not have the expected parts.</exception>
    public static List<QpackExampleBlock> Blocks(string anchor)
    {
        string artwork = QuicVectors.Artworks(9204, anchor).Single();
        var blocks = new List<QpackExampleBlock>();
        string? stream = null;
        var data = new List<byte>();
        var fields = new List<HpackField>();
        var table = new List<QpackExampleEntry>();
        bool inBox = false;
        foreach (string line in artwork.Split('\n'))
        {
            Match streamLine = StreamLine().Match(line);
            if (streamLine.Success)
            {
                stream = streamLine.Groups[1].Value;
                data.Clear();
                fields.Clear();
                table.Clear();
                inBox = false;
                continue;
            }

            if (stream == null)
            {
                continue;                           // the "Data | Interpretation" heading
            }

            int bar = line.IndexOf('|', StringComparison.Ordinal);
            if (bar >= 0)
            {
                // A data line: hex groups (possibly none: a continued interpretation), then what they mean.
                string hex = line[..bar].Trim();
                if (hex.Length > 0)
                {
                    if (!HexGroups().IsMatch(hex))
                    {
                        throw new InvalidDataException($"RFC 9204 {anchor}: not a data line: \"{line}\".");
                    }

                    data.AddRange(Convert.FromHexString(hex.Replace(" ", "", StringComparison.Ordinal)));
                }

                foreach (Match note in FieldNote().Matches(line[(bar + 1)..]))
                {
                    fields.Add(new HpackField(note.Groups[1].Value, note.Groups[2].Value));
                }

                continue;
            }

            if (line.Contains("Abs Ref Name", StringComparison.Ordinal))
            {
                inBox = true;
                continue;
            }

            if (!inBox || line.Contains("acknowledged", StringComparison.Ordinal))
            {
                continue;                           // the Known Received Count's marker: the encoder's state
            }

            Match size = SizeLine().Match(line);
            if (size.Success)
            {
                blocks.Add(new QpackExampleBlock(stream, [.. data], [.. fields], [.. table], uint.Parse(size.Groups[1].Value, CultureInfo.InvariantCulture)));
                inBox = false;
                continue;
            }

            Match entry = EntryLine().Match(line);
            if (entry.Success)
            {
                table.Add(new QpackExampleEntry(ulong.Parse(entry.Groups[1].Value, CultureInfo.InvariantCulture), entry.Groups[2].Value, entry.Groups[3].Value));
            }
        }

        return blocks.Count > 0 ? blocks : throw new InvalidDataException($"RFC 9204 {anchor}: no blocks.");
    }
}
