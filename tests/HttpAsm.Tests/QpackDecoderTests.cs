using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// QPACK's decoder (RFC 9204; M4 step 7a) through the C ABI: Appendix B's connection replayed from the pinned RFC -
/// encoder stream, field sections, decoder stream, and the table after every block -; every field line representation
/// and encoder instruction; every refusal the RFC names, as the connection or stream error it asks for; blocked
/// streams; the decoder stream's instructions; instructions given an octet at a time; and random encoder streams and
/// sections held to a model of the table.
/// </summary>
public sealed class QpackDecoderTests
{
    /// <summary>Every representation (0-6, see <see cref="MeasuresEveryRepresentationOnceTheOutputCloses"/>) with the
    /// output closed each way.</summary>
    public static TheoryData<int, bool> ClosedForms
    {
        get
        {
            var data = new TheoryData<int, bool>();
            for (int form = 0; form < 7; form++)
            {
                data.Add(form, false);
                data.Add(form, true);
            }

            return data;
        }
    }

    /// <summary>The decoder's memory: its layout's size for a few settings, and nothing past the maximums.</summary>
    [Fact]
    public void SizesItsMemoryByTheSettings()
    {
        Platform.RequireLinuxX64();

        // 384 octets of header and queue, a ring of a power of two above capacity / 32 + 1 slots of 4 octets, 16 per
        // blocked stream, the scratch area (capacity, the data area 8-aligned) and the data area (2 * capacity + 64).
        Assert.Equal(456u, (uint)Native.QpackDecoderSize(0, 0));
        Assert.Equal(1160u, (uint)Native.QpackDecoderSize(220, 1));
        Assert.Equal(15360u, (uint)Native.QpackDecoderSize(4096, 100));
        Assert.Equal(55574976u, (uint)Native.QpackDecoderSize(Abi.QpackMaxCapacity, Abi.QpackMaxBlocked));
        Assert.Equal(0u, (uint)Native.QpackDecoderSize(Abi.QpackMaxCapacity + 1, 0));
        Assert.Equal(0u, (uint)Native.QpackDecoderSize(0, Abi.QpackMaxBlocked + 1));
    }

    /// <summary>Settings past the maximums, or memory smaller than the size asked, are refused and the memory left
    /// alone.</summary>
    [Fact]
    public unsafe void RefusesSettingsAndMemoryThatDoNotFit()
    {
        Platform.RequireLinuxX64();
        nuint size = Native.QpackDecoderSize(220, 4);
        byte[] memory = new byte[(int)size];
        Array.Fill(memory, (byte)0xEE);
        fixed (byte* m = memory)
        {
            Assert.Equal(-(int)ParseError.QpackLimit, Native.QpackDecoderInit(m, size - 1, 220, 4));
            Assert.Equal(-(int)ParseError.QpackLimit, Native.QpackDecoderInit(m, size, Abi.QpackMaxCapacity + 1, 4));
            Assert.Equal(-(int)ParseError.QpackLimit, Native.QpackDecoderInit(m, size, 220, Abi.QpackMaxBlocked + 1));
        }

        Assert.All(memory, b => Assert.Equal(0xEE, b));
        using var decoder = new QpackDecoder(220, 4);
        Assert.Equal(new QpackTableState(0, 0, 0, 0), decoder.Table());
    }

    /// <summary>
    /// RFC 9204 Appendix B, one connection: every encoder block taken whole, every field section decoded to the fields
    /// its interpretation names, every decoder block exactly what the decoder has to say then - a Section
    /// Acknowledgment after a section with dynamic references, an Insert Count Increment for a speculative insert, a
    /// Stream Cancellation for the stream B.4 abandons - and the table after each block the RFC's box. B.4's encoder
    /// data is delayed, as its text says: the section blocks and its stream is cancelled before the duplicate arrives.
    /// B.3's insertion is one no section references, the freedom RFC9204-2.1-2 gives an encoder (HttpAsm's own inserts
    /// only what it encodes): taken, and answered with an increment.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-2.2-2", "RFC9204-2.2.2.1-1", "RFC9204-3.2-2", "RFC9204-2.1-2")]
    public void ReplaysAppendixB()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(220, 1);
        foreach (string anchor in Rfc9204.Anchors)
        {
            Replay(decoder, anchor, delayed: anchor == "duplicate-instruction-stream-cancellation");
        }

        Assert.Equal(new QpackTableState(215, 220, 5, 1), decoder.Table());
    }

    /// <summary>
    /// B.4 without the cancellation: the section that blocked on the duplicate decodes once it arrives - to the fields
    /// B.4 names - and is acknowledged; the acknowledgment tells the encoder of the duplicate too, so no increment
    /// follows it.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-2.2.2.1-1")]
    public void DecodesAppendixBsBlockedSectionOnceTheDuplicateArrives()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(220, 1);
        foreach (string anchor in Rfc9204.Anchors[..3])
        {
            Replay(decoder, anchor, delayed: false);
        }

        List<QpackExampleBlock> b4 = Rfc9204.Blocks("duplicate-instruction-stream-cancellation");
        QpackExampleBlock section = b4.Single(b => b.Stream == "8");
        Assert.Equal(Abi.QpackBlocked, decoder.Decode(8, section.Data).Result);
        Assert.Equal(Abi.QpackBlocked, decoder.Decode(8, section.Data).Result);   // the same stream: still one
        Assert.Empty(decoder.Drain());

        QpackExampleBlock duplicate = b4.Single(b => b.Stream == "Encoder");
        Assert.Equal(duplicate.Data.Length, decoder.Feed(duplicate.Data));
        HpackDecoded decoded = decoder.Decode(8, section.Data);

        Assert.Equal(0, decoded.Result);
        AssertFields(section.Fields, decoded.Fields);
        Assert.Equal(Hex(QpackWire.SectionAcknowledgment(8)), Hex(decoder.Drain()));
    }

    /// <summary>
    /// Every representation of RFC 9204 4.5 in one section, in order, against a table of three entries: indexed
    /// (static, dynamic relative to the Base, post-Base), literal with a name reference (static with N, dynamic,
    /// post-Base with a Huffman value) and literal with a literal name (Huffman, with N). Static text is pointed at,
    /// the rest copied; the known-field ids come with the records; N becomes HTTPASM_FIELD_FLAG_NEVER_INDEXED.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-2.2-2")]
    public void DecodesEveryRepresentation()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("custom-a", "va"),
            QpackWire.InsertNameReference(true, 0, "example.org"), QpackWire.Duplicate(1));
        byte[] section =
        [
            .. QpackWire.Prefix(QpackWire.EncodeInsertCount(3, 4096), true, 0),     // Base = 3 - 0 - 1 = 2
            .. QpackWire.Indexed(true, 17),
            .. QpackWire.Indexed(false, 0),                                            // absolute 1
            .. QpackWire.IndexedPostBase(0),                                           // absolute 2
            .. QpackWire.LiteralNameReference(true, true, 44, "text/html"),
            .. QpackWire.LiteralNameReference(false, false, 1, "x"),                   // absolute 0's name
            .. QpackWire.LiteralPostBaseNameReference(false, 0, "y-value", huffman: true),
            .. QpackWire.LiteralLiteralName(true, "x-custom", "z", huffmanName: true),
        ];

        HpackDecoded decoded = decoder.Decode(4, section);

        Assert.Equal(0, decoded.Result);
        Assert.Equal(
            [
                new HpackField(":method", "GET", 0, KnownId(":method")),
                new HpackField(":authority", "example.org", 0, KnownId(":authority")),
                new HpackField("custom-a", "va", 0, 0),
                new HpackField("content-type", "text/html", Abi.FieldNeverIndexed, KnownId("content-type")),
                new HpackField("custom-a", "x", 0, 0),
                new HpackField("custom-a", "y-value", 0, 0),
                new HpackField("x-custom", "z", Abi.FieldNeverIndexed, 0),
            ],
            decoded.Fields);
        Assert.Equal((ulong)decoded.Fields.Sum(f => f.Name.Length + f.Value.Length + 32), decoded.ListSize);
        Assert.Equal(Hex(QpackWire.SectionAcknowledgment(4)), Hex(decoder.Drain()));
    }

    /// <summary>The 'N' bit of each literal form, set and clear, is the record's never-indexed flag (RFC 9204 4.5.4,
    /// 4.5.5, 4.5.6), so a forwarder can keep such a field literal.</summary>
    /// <param name="form">0: name reference; 1: post-Base name reference; 2: literal name.</param>
    /// <param name="never">The N bit.</param>
    [Theory]
    [InlineData(0, false)]
    [InlineData(0, true)]
    [InlineData(1, false)]
    [InlineData(1, true)]
    [InlineData(2, false)]
    [InlineData(2, true)]
    public void KeepsTheNeverIndexedBit(int form, bool never)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("authorization", "a"));
        byte[] line = form switch
        {
            0 => QpackWire.LiteralNameReference(never, false, 0, "secret"),
            1 => QpackWire.LiteralPostBaseNameReference(never, 0, "secret"),
            _ => QpackWire.LiteralLiteralName(never, "authorization", "secret"),
        };
        byte[] section = form == 0 ? [.. QpackWire.Prefix(2, false, 0), .. line]
            : form == 1 ? [.. QpackWire.Prefix(2, true, 0), .. line]
            : [.. QpackWire.Prefix(0, false, 0), .. line];

        HpackDecoded decoded = decoder.Decode(0, section);

        Assert.Equal(0, decoded.Result);
        HpackField field = Assert.Single(decoded.Fields);
        Assert.Equal(("authorization", "secret"), (field.Name, field.Value));
        Assert.Equal(never ? Abi.FieldNeverIndexed : 0, field.Flags);
    }

    /// <summary>
    /// Integers of up to 62 bits decode (RFC 9204 4.1.1), leading zero octets included up to the nine continuation
    /// octets 62 bits can need; one past 2^62 - 1, or a tenth continuation octet, in a field section is a value this
    /// decoder cannot decode: that stream's error, the decoder going on (RFC 9204 7.4) - while on the encoder stream
    /// it is a connection error.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-4.1.1-2", "RFC9204-7.4-3")]
    public void DecodesIntegersOf62Bits()
    {
        Platform.RequireLinuxX64();
        const ulong largest = (1UL << 62) - 1;
        byte[] path = QpackWire.Indexed(true, 1);
        using var decoder = new QpackDecoder(4096);

        // A Delta Base of 2^62 - 1 (Sign 0, no dynamic reference): a Base no reference uses, and nothing wrong.
        HpackDecoded big = decoder.Decode(0, [.. QpackWire.Prefix(0, false, largest), .. path]);
        Assert.Equal(0, big.Result);
        Assert.Equal(":path: /", Assert.Single(big.Fields).ToString());

        // Nine continuation octets, all but the last zero: 127 written long, still 127.
        byte[] overlong = [0x00, 0x7F, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, .. path];
        Assert.Equal(0, decoder.Decode(0, overlong).Result);

        // One past: a tenth continuation octet, 2^62, and 2^64 - 1 - each the stream's error alone.
        byte[] tenth = [0x00, 0x7F, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, .. path];
        Assert.Equal(-(int)ParseError.QpackTooLarge, decoder.Decode(0, tenth).Result);
        Assert.Equal(-(int)ParseError.QpackTooLarge, decoder.Decode(0, [.. QpackWire.Prefix(0, false, largest + 1), .. path]).Result);
        Assert.Equal(-(int)ParseError.QpackTooLarge, decoder.Decode(0, [.. QpackWire.Prefix(ulong.MaxValue, false, 0), .. path]).Result);
        Assert.Equal(-(int)ParseError.QpackTooLarge, decoder.Decode(0, [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Indexed(true, largest + 1)]).Result);
        byte[] longString = [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Integer(largest + 1, 3, 0x20)];
        Assert.Equal(-(int)ParseError.QpackTooLarge, decoder.Decode(0, longString).Result);

        // The decoder goes on after each.
        Assert.Equal(0, decoder.Decode(0, [.. QpackWire.Prefix(0, false, 0), .. path]).Result);

        // A static index or a string length of 2^62 - 1 decodes as an integer, then is what it is: past the static
        // table, past the section - malformed, the connection's error.
        Assert.Equal(-(int)ParseError.QpackDecompression, new QpackDecoder(4096).Using(d => d.Decode(0, [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Indexed(true, largest)]).Result));
        Assert.Equal(-(int)ParseError.QpackDecompression, new QpackDecoder(4096).Using(d => d.Decode(0, [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Integer(largest, 3, 0x20), 0x61]).Result));

        // On the encoder stream, past 62 bits is a connection error like any refusal there.
        using var encoderSide = new QpackDecoder(4096);
        Assert.Equal(-(int)ParseError.QpackEncoderStream, encoderSide.Feed(QpackWire.SetCapacity(largest + 1)));
        Assert.Equal(-(int)ParseError.QpackEncoderStream, encoderSide.Feed(QpackWire.SetCapacity(0)));
    }

    /// <summary>
    /// The Required Insert Count decoded as RFC 9204 4.5.1.1 does, wrapping included: a table of MaxEntries 2
    /// (capacity 64, FullRange 4) after a number of inserts, each section referencing the newest entry.
    /// </summary>
    /// <param name="inserts">Entries inserted (each evicts the one before: one fits).</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(10)]
    [InlineData(1000)]
    [Requirement("RFC9204-4.5.1.1-8")]
    public void DecodesTheRequiredInsertCountAcrossItsWrap(int inserts)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(64);
        Feed(decoder, QpackWire.SetCapacity(64));
        for (int i = 0; i < inserts; i++)
        {
            Feed(decoder, QpackWire.InsertLiteralName("n", i.ToString(CultureInfo.InvariantCulture)));
        }

        ulong ric = (ulong)inserts;
        HpackDecoded decoded = decoder.Decode(0, [.. QpackWire.Prefix(QpackWire.EncodeInsertCount(ric, 64), false, 0), .. QpackWire.Indexed(false, 0)]);

        Assert.Equal(0, decoded.Result);
        Assert.Equal($"n: {inserts - 1}", Assert.Single(decoded.Fields).ToString());
    }

    /// <summary>
    /// Encoded Required Insert Counts no encoder could send are malformed (RFC 9204 4.5.1.1): past FullRange; any
    /// nonzero value when the table's maximum is 0; one that would have wrapped below 0; one that decodes to 0.
    /// </summary>
    /// <param name="capacity">The decoder's maximum capacity.</param>
    /// <param name="inserts">Entries inserted first.</param>
    /// <param name="encoded">The encoded Required Insert Count.</param>
    [Theory]
    [InlineData(64u, 0, 5UL)]
    [InlineData(64u, 3, 5UL)]
    [InlineData(0u, 0, 1UL)]
    [InlineData(64u, 0, 4UL)]
    [InlineData(64u, 0, 1UL)]
    [InlineData(64u, 1, 1UL)]
    [Requirement("RFC9204-4.5.1.1-8")]
    public void RefusesRequiredInsertCountsNoEncoderSends(uint capacity, int inserts, ulong encoded)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(capacity);
        Feed(decoder, QpackWire.SetCapacity(capacity));
        for (int i = 0; i < inserts; i++)
        {
            Feed(decoder, QpackWire.InsertLiteralName("n", "v"));
        }

        Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(0, [.. QpackWire.Prefix(encoded, false, 0), .. QpackWire.Indexed(true, 1)]).Result);
    }

    /// <summary>
    /// The Base: Sign 1 with a Delta Base below the Required Insert Count puts it below, and post-Base indices reach
    /// the entries at and above it; Sign 1 with a Delta Base of at least the Required Insert Count would make it
    /// negative - malformed (RFC 9204 4.5.1.2).
    /// </summary>
    [Fact]
    [Requirement("RFC9204-4.5.1.2-5#2")]
    public void PlacesTheBaseBelowTheRequiredInsertCount()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("a", "0"), QpackWire.InsertLiteralName("b", "1"));
        ulong encoded = QpackWire.EncodeInsertCount(2, 4096);

        HpackDecoded zero = decoder.Decode(0, [.. QpackWire.Prefix(encoded, true, 1), .. QpackWire.IndexedPostBase(0), .. QpackWire.IndexedPostBase(1)]);
        HpackDecoded one = decoder.Decode(4, [.. QpackWire.Prefix(encoded, true, 0), .. QpackWire.Indexed(false, 0), .. QpackWire.IndexedPostBase(0)]);

        Assert.Equal(0, zero.Result);
        Assert.Equal(["a: 0", "b: 1"], zero.Fields.Select(f => f.ToString()));
        Assert.Equal(0, one.Result);
        Assert.Equal(["a: 0", "b: 1"], one.Fields.Select(f => f.ToString()));
        Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(8, [.. QpackWire.Prefix(encoded, true, 2), .. QpackWire.IndexedPostBase(0)]).Result);

        // A Delta Base equal to the count, on a decoder of its own (the refusal above broke this one): the Base would be
        // -1, where post-Base indices 1 and 2 would wrap around to entries 0 and 1 - reaching the count exactly - and it
        // is refused all the same (mutation testing's D56 of step 7a took it: the wrapped indices decoded).
        using var second = new QpackDecoder(4096);
        Feed(second, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("a", "0"), QpackWire.InsertLiteralName("b", "1"));
        Assert.Equal(-(int)ParseError.QpackDecompression,
            second.Decode(0, [.. QpackWire.Prefix(encoded, true, 2), .. QpackWire.IndexedPostBase(1), .. QpackWire.IndexedPostBase(2)]).Result);
    }

    /// <summary>An index past the static table's 99 entries, in an indexed line or a name reference, is malformed
    /// (RFC 9204 3.1); the last entry decodes.</summary>
    /// <param name="nameReference">A literal with a name reference, else an indexed line.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9204-3.1-4#1")]
    public void RefusesStaticIndicesPastTheTable(bool nameReference)
    {
        Platform.RequireLinuxX64();
        byte[] Line(ulong index) => nameReference ? QpackWire.LiteralNameReference(false, true, index, "v") : QpackWire.Indexed(true, index);
        using var decoder = new QpackDecoder(0);

        HpackDecoded last = decoder.Decode(0, [.. QpackWire.Prefix(0, false, 0), .. Line(98)]);
        Assert.Equal(0, last.Result);
        Assert.Equal(nameReference ? "x-frame-options: v" : "x-frame-options: sameorigin", Assert.Single(last.Fields).ToString());
        Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(0, [.. QpackWire.Prefix(0, false, 0), .. Line(99)]).Result);
    }

    /// <summary>
    /// A reference to an evicted entry, to one at or past the Required Insert Count (which is then smaller than the
    /// section needs), or below the Base's start, is malformed - in each representation that can make one (RFC 9204
    /// 2.2.3, 2.2.1). At the count where nothing is inserted yet, it is refused before the entry is read: the slot
    /// that would hold it was never written (mutation testing's D87 of step 7a let such a reference through to a read
    /// of a stale slot, its octets the caller's memory as given).
    /// </summary>
    /// <param name="line">Which reference.</param>
    [Theory]
    [InlineData("evicted indexed")]
    [InlineData("evicted name")]
    [InlineData("at the count, relative")]
    [InlineData("at the count, post-Base")]
    [InlineData("at the count, post-Base name")]
    [InlineData("at the count, nothing inserted there, relative")]
    [InlineData("at the count, nothing inserted there, post-Base")]
    [InlineData("below the Base, indexed")]
    [InlineData("below the Base, name")]
    [Requirement("RFC9204-2.2.3-1", "RFC9204-2.2.1-3#1")]
    public void RefusesReferencesToNoLiveEntry(string line)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(64);
        Feed(decoder, QpackWire.SetCapacity(64), QpackWire.InsertLiteralName("a", "0"), QpackWire.InsertLiteralName("b", "1"));
        Assert.Equal(new QpackTableState(34, 64, 2, 1), decoder.Table());    // "a" was evicted by "b"
        ulong two = QpackWire.EncodeInsertCount(2, 64), one = QpackWire.EncodeInsertCount(1, 64);
        byte[] section = line switch
        {
            "evicted indexed" => [.. QpackWire.Prefix(two, false, 0), .. QpackWire.Indexed(false, 1), .. QpackWire.Indexed(false, 0)],
            "evicted name" => [.. QpackWire.Prefix(two, false, 0), .. QpackWire.LiteralNameReference(false, false, 1, "v"), .. QpackWire.Indexed(false, 0)],
            "at the count, relative" => [.. QpackWire.Prefix(one, false, 1), .. QpackWire.Indexed(false, 0)],
            "at the count, post-Base" => [.. QpackWire.Prefix(one, true, 0), .. QpackWire.IndexedPostBase(1)],
            "at the count, post-Base name" => [.. QpackWire.Prefix(one, true, 0), .. QpackWire.LiteralPostBaseNameReference(false, 1, "v")],
            "at the count, nothing inserted there, relative" => [.. QpackWire.Prefix(two, false, 1), .. QpackWire.Indexed(false, 0)],  // Base 3: 2
            "at the count, nothing inserted there, post-Base" => [.. QpackWire.Prefix(two, true, 0), .. QpackWire.IndexedPostBase(1)],  // Base 1: 2
            "below the Base, indexed" => [.. QpackWire.Prefix(two, false, 0), .. QpackWire.Indexed(false, 2)],
            _ => [.. QpackWire.Prefix(two, false, 0), .. QpackWire.LiteralNameReference(false, false, 2, "v")],
        };

        Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(0, section).Result);
    }

    /// <summary>A Required Insert Count larger than the section's references need - by one, or with no dynamic
    /// reference at all - is malformed (RFC 9204 2.2.1's MAY, taken: it could only block the stream for nothing).</summary>
    /// <param name="withReference">The section references entry 0; else static fields only.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9204-2.2.1-3#2")]
    public void RefusesARequiredInsertCountLargerThanItsReferences(bool withReference)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("a", "0"), QpackWire.InsertLiteralName("b", "1"));
        byte[] line = withReference ? QpackWire.Indexed(false, 1) : QpackWire.Indexed(true, 1);    // absolute 0

        Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(0, [.. QpackWire.Prefix(QpackWire.EncodeInsertCount(2, 4096), false, 0), .. line]).Result);
    }

    /// <summary>
    /// Sections that end early or hold a bad string are malformed: nothing, a prefix alone or cut short, a line cut
    /// inside its integer (each representation's) or its string, a value missing after its name, a Huffman string
    /// with EOS in it or padding that is not EOS's leading ones or longer than 7 bits; and after any of them the
    /// decoder takes nothing more - sections and encoder stream alike.
    /// </summary>
    /// <param name="hex">The section.</param>
    [Theory]
    [InlineData("")]
    [InlineData("00")]
    [InlineData("007F")]
    [InlineData("0000FF")]
    [InlineData("00007F")]
    [InlineData("00001F")]
    [InlineData("000007")]
    [InlineData("00002F")]
    [InlineData("0000510B2F")]
    [InlineData("000051")]
    [InlineData("00002161")]
    [InlineData("00005184FFFFFFFF")]
    [InlineData("0000518118")]
    [InlineData("000051821FFF")]
    public void RefusesSectionsThatEndEarlyOrHoldABadString(string hex)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);

        Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(0, Convert.FromHexString(hex)).Result);
        Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(0, [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Indexed(true, 1)]).Result);
        Assert.Equal(-(int)ParseError.QpackEncoderStream, decoder.Feed(QpackWire.SetCapacity(0)));
    }

    /// <summary>A section of 2 GiB or more is refused as too large before a single octet is read - one stream's error
    /// - and the decoder goes on.</summary>
    /// <param name="length">The length claimed.</param>
    [Theory]
    [InlineData(0x80000000UL)]
    [InlineData(ulong.MaxValue)]
    [Requirement("RFC9204-7.4-3")]
    public void RefusesSectionsOfTwoGibibytesUnread(ulong length)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);

        Assert.Equal(-(int)ParseError.QpackTooLarge, decoder.DecodeLength([0x00], length));
        Assert.Equal(0, decoder.Decode(0, [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Indexed(true, 1)]).Result);
    }

    /// <summary>
    /// The output runs out as HPACK's does (1, the first records written, list_size counting every field): at
    /// max_fields; at a literal that does not fit the space, after which nothing more is written; static fields need no
    /// space at all; a dynamic entry's copies need exactly their length; and octets past the space are never touched.
    /// </summary>
    [Fact]
    public void StopsWritingWhenTheOutputRunsOut()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("abc", "defgh"));
        ulong one = QpackWire.EncodeInsertCount(1, 4096);
        byte[] statics = [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Indexed(true, 17), .. QpackWire.Indexed(true, 1), .. QpackWire.Indexed(true, 23)];

        HpackDecoded two = decoder.Decode(0, statics, maxFields: 2);
        Assert.Equal(1, two.Result);
        Assert.Equal([":method: GET", ":path: /"], two.Fields.Select(f => f.ToString()));
        Assert.Equal((ulong)(10 + 32 + 6 + 32 + 12 + 32), two.ListSize);

        HpackDecoded noSpace = decoder.Decode(0, statics, space: 0);
        Assert.Equal(0, noSpace.Result);
        Assert.Equal(3, noSpace.Fields.Count);
        Assert.Equal(0UL, noSpace.SpaceUsed);

        byte[] dynamicThenStatic = [.. QpackWire.Prefix(one, false, 0), .. QpackWire.Indexed(false, 0), .. QpackWire.Indexed(true, 17)];
        HpackDecoded exact = decoder.Decode(0, dynamicThenStatic, space: 8);
        Assert.Equal(0, exact.Result);
        Assert.Equal(["abc: defgh", ":method: GET"], exact.Fields.Select(f => f.ToString()));
        Assert.Equal(8UL, exact.SpaceUsed);

        byte[] room = new byte[16];
        Array.Fill(room, (byte)0xEE);
        HpackDecoded short1 = decoder.Decode(0, dynamicThenStatic, space: 7, room: room);
        Assert.Equal(1, short1.Result);
        Assert.Empty(short1.Fields);
        Assert.Equal((ulong)(3 + 5 + 32 + 7 + 3 + 32), short1.ListSize);
        Assert.All(room[7..], b => Assert.Equal(0xEE, b));

        byte[] literal = [.. QpackWire.Prefix(0, false, 0), .. QpackWire.LiteralLiteralName(false, "name", "value", huffmanName: true), .. QpackWire.Indexed(true, 17)];
        HpackDecoded literalShort = decoder.Decode(0, literal, space: 8, room: room);
        Assert.Equal(1, literalShort.Result);
        Assert.Empty(literalShort.Fields);
        Assert.All(room[8..], b => Assert.Equal(0xEE, b));
    }

    /// <summary>
    /// Once the output is closed - by max_fields reached, or by a field that did not fit before - every representation
    /// after it is only measured: nothing more is written, list_size still counts it, and the result is 1.
    /// </summary>
    /// <param name="form">The representation after the output closed: 0 indexed static, 1 indexed dynamic, 2 indexed
    /// post-Base, 3 literal with a static name, 4 with a dynamic name, 5 with a post-Base name, 6 with a literal name.</param>
    /// <param name="byOverflow">Closed by a field that did not fit before it (QF_OVERFLOW), else by max_fields alone.</param>
    [Theory]
    [MemberData(nameof(ClosedForms))]
    public void MeasuresEveryRepresentationOnceTheOutputCloses(int form, bool byOverflow)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("x-entry", "value"));
        byte[] line = form switch
        {
            0 => QpackWire.Indexed(true, 17),
            1 => QpackWire.Indexed(false, 0),
            2 => QpackWire.IndexedPostBase(0),
            3 => QpackWire.LiteralNameReference(false, true, 44, "text/html"),
            4 => QpackWire.LiteralNameReference(false, false, 0, "other"),
            5 => QpackWire.LiteralPostBaseNameReference(false, 0, "other"),
            _ => QpackWire.LiteralLiteralName(false, "x-literal", "other", huffmanName: true),
        };

        // A Required Insert Count of 1 only with a dynamic reference (Base 1 for the relative forms, 0 with Sign 1 for
        // the post-Base ones); the one field written first is static.
        bool dynamic = form is 1 or 2 or 4 or 5;
        byte[] prefix = !dynamic ? QpackWire.Prefix(0, false, 0) : form is 2 or 5 ? QpackWire.Prefix(2, true, 0) : QpackWire.Prefix(2, false, 0);
        byte[] first = QpackWire.Indexed(true, 1);
        byte[] section = byOverflow ? [.. prefix, .. first, .. first, .. line] : [.. prefix, .. first, .. line];

        // The space marked: nothing may be written into it, not even where the record would not keep it (mutation
        // testing's D72 of step 7a decoded a literal name after the close into it, its octets past the space used).
        byte[] room = new byte[64];
        Array.Fill(room, (byte)0xEE);
        HpackDecoded decoded = decoder.Decode(0, section, maxFields: 1, space: 64, room: room);

        Assert.Equal(1, decoded.Result);
        Assert.Equal(":path: /", Assert.Single(decoded.Fields).ToString());
        Assert.Equal(0UL, decoded.SpaceUsed);
        Assert.All(room, b => Assert.Equal(0xEE, b));
        int lineSize = form switch
        {
            0 => 7 + 3,
            1 or 2 => 7 + 5,
            3 => 12 + 9,
            4 or 5 => 7 + 5,
            _ => 9 + 5,
        };
        Assert.Equal((ulong)((byOverflow ? 2 : 1) * (5 + 1 + 32) + lineSize + 32), decoded.ListSize);
        // The acknowledgment tells the encoder of the insert; without one, an increment does.
        Assert.Equal(Hex(dynamic ? QpackWire.SectionAcknowledgment(0) : QpackWire.InsertCountIncrement(1)), Hex(decoder.Drain()));
    }

    /// <summary>A name that does not fit the space left - a dynamic entry's, or a literal one - closes the output
    /// there: its value is measured, nothing of the field is written, and the octets past the space stay untouched.</summary>
    /// <param name="literal">A literal name, else a dynamic entry's.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ClosesTheOutputAtANameThatDoesNotFit(bool literal)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("x-long-name", "v"));
        byte[] section = literal
            ? [.. QpackWire.Prefix(0, false, 0), .. QpackWire.LiteralLiteralName(false, "x-long-name", "value"), .. QpackWire.Indexed(true, 1)]
            : [.. QpackWire.Prefix(2, false, 0), .. QpackWire.LiteralNameReference(false, false, 0, "value"), .. QpackWire.Indexed(true, 1)];
        byte[] room = new byte[32];
        Array.Fill(room, (byte)0xEE);

        HpackDecoded decoded = decoder.Decode(0, section, space: 10, room: room);

        Assert.Equal(1, decoded.Result);
        Assert.Empty(decoded.Fields);
        Assert.Equal((ulong)(11 + 5 + 32 + 5 + 1 + 32), decoded.ListSize);
        Assert.All(room[10..], b => Assert.Equal(0xEE, b));
    }

    /// <summary>
    /// A section that references a large entry many times only measures the copies once the output is full: the
    /// result is 1, list_size counts every reference, and the space written stays within the space given (RFC 9204
    /// 7.4's limits; an amplification attack's references cost what any octet does).
    /// </summary>
    [Fact]
    public void MeasuresWhatItCannotWrite()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        string big = new('v', 4000);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("k", big));
        var section = new List<byte>(QpackWire.Prefix(QpackWire.EncodeInsertCount(1, 4096), false, 0));
        for (int i = 0; i < 10000; i++)
        {
            section.AddRange(QpackWire.Indexed(false, 0));
        }

        HpackDecoded decoded = decoder.Decode(0, [.. section], space: 9000);

        Assert.Equal(1, decoded.Result);
        Assert.Equal(2, decoded.Fields.Count);
        Assert.Equal(8002UL, decoded.SpaceUsed);
        Assert.Equal(10000UL * (1 + 4000 + 32), decoded.ListSize);
    }

    /// <summary>
    /// Blocked streams (RFC 9204 2.1.2, 2.2.1): a section needing entries not yet inserted waits and its stream counts
    /// as blocked once however often it is given; a stream past the promised count is malformed; a stream stops
    /// counting when its section decodes or it is cancelled, making room for another.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-2.1.2-4#2")]
    public void CountsBlockedStreamsUpToThePromise()
    {
        Platform.RequireLinuxX64();
        byte[] needsOne = [.. QpackWire.Prefix(QpackWire.EncodeInsertCount(1, 4096), false, 0), .. QpackWire.Indexed(false, 0)];

        using (var decoder = new QpackDecoder(4096, 2))
        {
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(0, needsOne).Result);
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(4, needsOne).Result);
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(0, needsOne).Result);
            Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(8, needsOne).Result);
        }

        using (var decoder = new QpackDecoder(4096, 2))
        {
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(0, needsOne).Result);
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(4, needsOne).Result);
            Assert.Equal(0, decoder.Cancel(4));
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(8, needsOne).Result);
            Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("a", "b"));
            Assert.Equal(0, decoder.Decode(0, needsOne).Result);
            byte[] needsTwo = [.. QpackWire.Prefix(QpackWire.EncodeInsertCount(2, 4096), false, 0), .. QpackWire.Indexed(false, 0)];
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(12, needsTwo).Result);   // stream 8 waits no more: not counted
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(16, needsTwo).Result);
            Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(20, needsTwo).Result);
        }

        using (var decoder = new QpackDecoder(4096, 2))
        {
            // Another stream's section decodes while one waits, and leaves the waiting one counted.
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(0, needsOne).Result);
            Assert.Equal(0, decoder.Decode(4, [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Indexed(true, 1)]).Result);
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(8, needsOne).Result);
            Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(12, needsOne).Result);
        }

        using (var decoder = new QpackDecoder(4096, 1))
        {
            // A stream whose entries have come is blocked no more (RFC 9204 2.2.1), its section given again or not: it
            // counts no more against the promise - as the encoder, told of the insertions, counts it no more.
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(0, needsOne).Result);
            Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("a", "b"));
            byte[] needsTwo = [.. QpackWire.Prefix(QpackWire.EncodeInsertCount(2, 4096), false, 0), .. QpackWire.Indexed(false, 0)];
            Assert.Equal(Abi.QpackBlocked, decoder.Decode(4, needsTwo).Result);
            Assert.Equal(0, decoder.Decode(0, needsOne).Result);
            Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(8, needsTwo).Result);   // stream 4 still waits
        }

        using (var decoder = new QpackDecoder(4096, 0))
        {
            Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(0, needsOne).Result);
        }
    }

    /// <summary>
    /// The decoder stream: a Section Acknowledgment only for a section with dynamic references, its stream ID written
    /// with the 7-bit prefix up to 62 bits (ten octets); an Insert Count Increment for entries the encoder was not
    /// told of, never one of 0; a Stream Cancellation with a 6-bit prefix - omitted when the table's maximum is 0
    /// (RFC 9204 2.2.2.2's MAY) -; and a buffer below HTTPASM_QPACK_DRAIN_MIN moves nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-2.2.2.1-1", "RFC9204-2.2.2.2-1")]
    public void SaysWhatTheEncoderMustKnow()
    {
        Platform.RequireLinuxX64();
        const ulong largest = (1UL << 62) - 1;
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("a", "0"), QpackWire.InsertLiteralName("b", "1"));
        Assert.Equal(Hex(QpackWire.InsertCountIncrement(2)), Hex(decoder.Drain(Abi.QpackDrainMin)));
        Assert.Empty(decoder.Drain());

        byte[] staticOnly = [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Indexed(true, 1)];
        Assert.Equal(0, decoder.Decode(1000, staticOnly).Result);
        Assert.Empty(decoder.Drain());

        Feed(decoder, QpackWire.InsertLiteralName("c", "2"));
        byte[] first = [.. QpackWire.Prefix(QpackWire.EncodeInsertCount(1, 4096), false, 0), .. QpackWire.Indexed(false, 0)];
        Assert.Equal(0, decoder.Decode(1000, first).Result);
        Assert.Equal(0, decoder.Decode(largest, first).Result);
        Assert.Equal(0, decoder.Cancel(largest));
        Assert.Empty(decoder.Drain(Abi.QpackDrainMin - 1));
        Assert.Equal(
            Hex([.. QpackWire.SectionAcknowledgment(1000), .. QpackWire.SectionAcknowledgment(largest), .. QpackWire.StreamCancellation(largest), .. QpackWire.InsertCountIncrement(1)]),
            Hex(decoder.Drain(Abi.QpackDrainMin)));
        Assert.Equal(10, QpackWire.SectionAcknowledgment(largest).Length);
        Assert.Equal("FFE906", Hex(QpackWire.SectionAcknowledgment(1000)));

        using var noTable = new QpackDecoder(0);
        Assert.Equal(0, noTable.Cancel(4));
        Assert.Empty(noTable.Drain());
    }

    /// <summary>
    /// The queue holds 25 of the longest acknowledgments; one more section that needs acknowledging is refused with
    /// nothing done - no fields, no acknowledgment - until the caller drains, as is a cancellation; then both go
    /// through.
    /// </summary>
    [Fact]
    public void WaitsForTheCallerToDrain()
    {
        Platform.RequireLinuxX64();
        const ulong far = (1UL << 62) - 1;
        using var decoder = new QpackDecoder(4096, 4);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("a", "0"));
        byte[] section = [.. QpackWire.Prefix(QpackWire.EncodeInsertCount(1, 4096), false, 0), .. QpackWire.Indexed(false, 0)];
        for (ulong i = 0; i < 25; i++)
        {
            Assert.Equal(0, decoder.Decode(far - i, section).Result);
        }

        HpackDecoded refused = decoder.Decode(far - 25, section);
        Assert.Equal(-(int)ParseError.QpackLimit, refused.Result);
        Assert.Empty(refused.Fields);
        Assert.Equal(-(int)ParseError.QpackLimit, decoder.Cancel(far - 25));

        byte[] drained = decoder.Drain(Abi.QpackDrainMin);
        Assert.Equal(250, drained.Length);
        Assert.Equal(Hex(QpackWire.SectionAcknowledgment(far - 24)), Hex(drained[240..]));
        Assert.Equal(0, decoder.Decode(far - 25, section).Result);
        Assert.Equal(0, decoder.Cancel(far - 25));
        Assert.Equal(Hex([.. QpackWire.SectionAcknowledgment(far - 25), .. QpackWire.StreamCancellation(far - 25)]), Hex(decoder.Drain()));
    }

    /// <summary>
    /// The queue takes an instruction while at most 246 octets wait - room for the longest, 10 octets, in its 256: with
    /// one-octet acknowledgments the 247th still goes in, 246 waiting, and the 248th is refused with nothing done (no
    /// fields); drained, all 247 come out in order. (<see cref="WaitsForTheCallerToDrain"/>'s ten-octet ones cross the
    /// limit at 240 and 250, never at it: mutation testing's D27 and D63 of step 7a, refusing at exactly 246, passed it.)
    /// </summary>
    [Fact]
    public void QueuesWhileTheLongestInstructionStillFits()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096, 4);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("a", "0"));
        for (int i = 0; i < 247; i++)
        {
            Assert.Equal(0, decoder.Decode(5, LastEntrySection(1)).Result);
        }

        HpackDecoded refused = decoder.Decode(5, LastEntrySection(1));
        Assert.Equal(-(int)ParseError.QpackLimit, refused.Result);
        Assert.Empty(refused.Fields);
        Assert.Equal(Hex([.. Enumerable.Repeat((byte)0x85, 247)]), Hex(decoder.Drain()));
    }

    /// <summary>
    /// The decoder stream's integers go in their shortest form (RFC 9204 4.1.1, after RFC 7541 5.1): a Section
    /// Acknowledgment for stream 254 - 127 fills the 7-bit prefix, 127 remains - is FF 7F, never the FF FF 00 a decoder
    /// would read as the same number.
    /// </summary>
    [Fact]
    public void WritesItsIntegersInTheirShortestForm()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("a", "0"));

        Assert.Equal(0, decoder.Decode(254, LastEntrySection(1)).Result);
        Assert.Equal("FF7F", Hex(decoder.Drain()));
    }

    /// <summary>
    /// The largest settings a decoder takes (HTTPASM_QPACK_MAX_CAPACITY and _MAX_BLOCKED, 55,574,976 octets) make one,
    /// whose table takes that capacity and an entry; past either it is refused (<see cref="SizesItsMemoryByTheSettings"/>).
    /// </summary>
    [Fact]
    public void TakesTheLargestSettings()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(Abi.QpackMaxCapacity, Abi.QpackMaxBlocked);
        Feed(decoder, QpackWire.SetCapacity(Abi.QpackMaxCapacity), QpackWire.InsertLiteralName("a", "0"));

        Assert.Equal(new QpackTableState(34, Abi.QpackMaxCapacity, 1, 0), decoder.Table());
    }

    /// <summary>
    /// A stream that blocks again - a newer section of it, with a larger Required Insert Count - waits for the newer
    /// count: when insertions reach only the older one it still counts as blocked, so a second stream past the one
    /// promised is refused (RFC 9204 2.1.2), not taken as if the first waited no more.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-2.1.2-4#2")]
    public void WaitsForTheNewestSectionOfAStreamThatBlocksAgain()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096, 1);
        Feed(decoder, QpackWire.SetCapacity(4096));

        Assert.Equal(Abi.QpackBlocked, decoder.Decode(0, LastEntrySection(1)).Result);
        Assert.Equal(Abi.QpackBlocked, decoder.Decode(0, LastEntrySection(2)).Result);
        Feed(decoder, QpackWire.InsertLiteralName("a", "0"));                     // the older count arrives, not the newer
        Assert.Equal(-(int)ParseError.QpackDecompression, decoder.Decode(4, LastEntrySection(3)).Result);
    }

    /// <summary>
    /// Set Dynamic Table Capacity (RFC 9204 4.3.1): up to the maximum advertised, a smaller one evicting what no longer
    /// fits and 0 emptying the table; past the maximum, a connection error on the encoder stream.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-4.3.1-3#2")]
    public void SetsTheCapacityUpToTheMaximum()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(220);
        Feed(decoder, QpackWire.SetCapacity(220), QpackWire.InsertLiteralName("a", "0"), QpackWire.InsertLiteralName("b", "1"), QpackWire.InsertLiteralName("c", "2"));
        Assert.Equal(new QpackTableState(102, 220, 3, 0), decoder.Table());

        Feed(decoder, QpackWire.SetCapacity(68));
        Assert.Equal(new QpackTableState(68, 68, 3, 1), decoder.Table());
        Feed(decoder, QpackWire.SetCapacity(0));
        Assert.Equal(new QpackTableState(0, 0, 3, 3), decoder.Table());
        Feed(decoder, QpackWire.SetCapacity(220), QpackWire.InsertLiteralName("d", "3"));
        Assert.Equal(["d: 3"], decoder.Entries().Select(e => e.Field.ToString()));
        Assert.Equal(3UL, decoder.Entries().Single().Absolute);

        Assert.Equal(-(int)ParseError.QpackEncoderStream, decoder.Feed(QpackWire.SetCapacity(221)));
        Assert.Equal(-(int)ParseError.QpackEncoderStream, decoder.Feed(QpackWire.SetCapacity(0)));
    }

    /// <summary>
    /// An entry fits when name + value + 32 is at most the capacity and is refused one octet past it (RFC 9204 3.2.2),
    /// for each insertion; with a capacity below 32 no insertion fits at all.
    /// </summary>
    /// <param name="form">0: literal name; 1: static name reference ("age"); 2: dynamic name reference.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [Requirement("RFC9204-3.2.2-2#2")]
    public void RefusesEntriesLargerThanTheCapacity(int form)
    {
        Platform.RequireLinuxX64();
        byte[] Insert(string value) => form switch
        {
            0 => QpackWire.InsertLiteralName("age", value),
            1 => QpackWire.InsertNameReference(true, 2, value),
            _ => QpackWire.InsertNameReference(false, 0, value),
        };
        byte[] seed = form == 2 ? QpackWire.InsertLiteralName("age", "") : [];

        using (var fits = new QpackDecoder(100))
        {
            Feed(fits, QpackWire.SetCapacity(100), seed, Insert(new string('x', 65)));
            Assert.Equal(100u, fits.Table().Size);
        }

        using (var past = new QpackDecoder(100))
        {
            Feed(past, QpackWire.SetCapacity(100), seed);
            Assert.Equal(-(int)ParseError.QpackEncoderStream, past.Feed(Insert(new string('x', 66))));
        }

        using var small = new QpackDecoder(100);
        Feed(small, QpackWire.SetCapacity(100), seed, QpackWire.SetCapacity(31));
        Assert.Equal(-(int)ParseError.QpackEncoderStream, small.Feed(Insert("")));
    }

    /// <summary>
    /// References on the encoder stream (RFC 9204 2.2.3, 3.1): a static name past the table's 99 entries; a dynamic
    /// name or a duplicate of an entry never inserted, or evicted - each a connection error.
    /// </summary>
    /// <param name="instruction">Which reference.</param>
    [Theory]
    [InlineData("static past the table")]
    [InlineData("name not inserted")]
    [InlineData("name evicted")]
    [InlineData("duplicate not inserted")]
    [InlineData("duplicate evicted")]
    [Requirement("RFC9204-3.1-4#2", "RFC9204-2.2.3-2")]
    public void RefusesInstructionsReferencingNoLiveEntry(string instruction)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(64);
        Feed(decoder, QpackWire.SetCapacity(64), QpackWire.InsertLiteralName("a", "0"), QpackWire.InsertLiteralName("b", "1"));
        byte[] bad = instruction switch
        {
            "static past the table" => QpackWire.InsertNameReference(true, 99, "v"),
            "name not inserted" => QpackWire.InsertNameReference(false, 5, "v"),
            "name evicted" => QpackWire.InsertNameReference(false, 1, "v"),
            "duplicate not inserted" => QpackWire.Duplicate(5),
            _ => QpackWire.Duplicate(1),
        };

        Assert.Equal(-(int)ParseError.QpackEncoderStream, decoder.Feed(bad));
    }

    /// <summary>
    /// Duplicates are no error (RFC 9204 3.2): the same entry inserted again and again, by Duplicate, by name
    /// reference and by literal name, each a live entry of its own; and Huffman names and values in insertions decode.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-3.2-2")]
    public void TakesDuplicateEntries()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(4096);
        Feed(decoder, QpackWire.SetCapacity(4096), QpackWire.InsertLiteralName("x-same", "value", huffmanName: true, huffmanValue: true));
        for (int i = 0; i < 10; i++)
        {
            Feed(decoder, QpackWire.Duplicate(0), QpackWire.InsertNameReference(false, 0, "value", huffman: true), QpackWire.InsertLiteralName("x-same", "value"));
        }

        Assert.Equal(31, decoder.Entries().Count);
        Assert.All(decoder.Entries(), e => Assert.Equal("x-same: value", e.Field.ToString()));
        Assert.Equal(31u * (6 + 5 + 32), decoder.Table().Size);
    }

    /// <summary>
    /// An insertion that evicts the very entry it takes its name or whole entry from (RFC 9204 3.2.2): the strings are
    /// copied before the eviction, so the new entry holds them.
    /// </summary>
    /// <param name="duplicate">A Duplicate, else an Insert With Name Reference.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CopiesWhatItsOwnInsertionEvicts(bool duplicate)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(100);
        Feed(decoder, QpackWire.SetCapacity(100), QpackWire.InsertLiteralName("name-0123456789", new string('v', 13)));    // size 60
        Feed(decoder, duplicate ? QpackWire.Duplicate(0) : QpackWire.InsertNameReference(false, 0, new string('w', 30)));

        var entries = decoder.Entries();
        Assert.Equal(1UL, Assert.Single(entries).Absolute);
        Assert.Equal(duplicate ? $"name-0123456789: {new string('v', 13)}" : $"name-0123456789: {new string('w', 30)}", entries[0].Field.ToString());
    }

    /// <summary>
    /// Instructions given an octet at a time: each call takes exactly the octets of the instructions it completed, the
    /// caller gives the rest again with the next octet, and the table ends as it does when the stream comes whole.
    /// </summary>
    [Fact]
    public void TakesInstructionsAnOctetAtATime()
    {
        Platform.RequireLinuxX64();
        // Every instruction's integers long enough to be cut: a capacity, indices past their prefixes (a static 70, a
        // relative 35 among the 40 entries before), lengths past theirs.
        byte[][] instructions =
        [
            QpackWire.SetCapacity(4096),
            .. Enumerable.Range(0, 40).Select(i => QpackWire.InsertLiteralName($"n{i}", "v")),
            QpackWire.InsertLiteralName("x-long-" + new string('n', 200), new string('v', 300), huffmanName: true),
            QpackWire.InsertNameReference(true, 70, "gzip"),
            QpackWire.InsertNameReference(true, 31, "gzip"),
            QpackWire.InsertNameReference(false, 0, "dynamic", huffman: true),
            QpackWire.InsertNameReference(false, 40, "far"),
            QpackWire.Duplicate(2),
            QpackWire.Duplicate(35),
            QpackWire.SetCapacity(1000),
            QpackWire.InsertLiteralName("short", ""),
        ];
        byte[] stream = [.. instructions.SelectMany(i => i)];
        var ends = new HashSet<int>();
        int end = 0;
        foreach (byte[] instruction in instructions)
        {
            end += instruction.Length;
            ends.Add(end);
        }

        using var whole = new QpackDecoder(4096);
        Assert.Equal(stream.Length, whole.Feed(stream));
        using var piecemeal = new QpackDecoder(4096);
        var pending = new List<byte>();
        int taken = 0;
        foreach (byte octet in stream)
        {
            pending.Add(octet);
            long result = piecemeal.Feed(pending.ToArray());
            Assert.True(result >= 0);
            if (result > 0)
            {
                taken += (int)result;
                Assert.Contains(taken, ends);
                pending.RemoveRange(0, (int)result);
            }
        }

        Assert.Empty(pending);
        Assert.Equal(whole.Table(), piecemeal.Table());
        Assert.Equal(whole.Entries(), piecemeal.Entries());
    }

    /// <summary>
    /// A string declared longer than any that could fit the table is refused as soon as its length is read, before its
    /// octets come; one at the bound waits for them: raw, the room itself; Huffman, four times the room and one.
    /// </summary>
    /// <param name="huffman">The name's H bit.</param>
    /// <param name="past">One past the bound, else at it.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void RefusesStringsThatCouldNeverFitBeforeTheyCome(bool huffman, bool past)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(220);
        Feed(decoder, QpackWire.SetCapacity(220));
        ulong room = 220 - 32;
        ulong length = (huffman ? (4 * room) + 1 : room) + (past ? 1UL : 0);
        byte[] header = QpackWire.Integer(length, 5, (byte)(0x40 | (huffman ? 0x20 : 0)));

        Assert.Equal(past ? -(int)ParseError.QpackEncoderStream : 0, decoder.Feed(header));
    }

    /// <summary>
    /// Strings on the encoder stream that cannot make an entry are connection errors (RFC 9204 4.3, 7.4): a Huffman
    /// name or value with EOS in it, a Huffman name that decodes past the room although its length was within the
    /// bound, and a length past 62 bits.
    /// </summary>
    /// <param name="hex">The instruction (the capacity is 220: the room is 188).</param>
    [Theory]
    [InlineData("64FFFFFFFF00")]
    [InlineData("C284FFFFFFFF")]
    [InlineData("7F80808080808080808040")]
    [InlineData("huffman-name")]
    [Requirement("RFC9204-7.4-3")]
    public void RefusesBadStringsOnTheEncoderStream(string hex)
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(220);
        Feed(decoder, QpackWire.SetCapacity(220));
        byte[] instruction = hex == "huffman-name"
            ? QpackWire.InsertLiteralName(new string('a', 200), "", huffmanName: true)     // 125 octets, 200 decoded
            : Convert.FromHexString(hex);

        Assert.Equal(-(int)ParseError.QpackEncoderStream, decoder.Feed(instruction));
    }

    /// <summary>httpasm_qpack_decoder_table takes NULL for any of its outputs; httpasm_qpack_decoder_entry answers only
    /// for live entries - not for one evicted, nor for one not inserted yet.</summary>
    [Fact]
    public unsafe void ReportsTheTableAndItsLiveEntries()
    {
        Platform.RequireLinuxX64();
        using var decoder = new QpackDecoder(64);
        Feed(decoder, QpackWire.SetCapacity(64), QpackWire.InsertLiteralName("a", "0"), QpackWire.InsertLiteralName("b", "1"));

        Assert.Equal(34u, Native.QpackDecoderTable(decoder.Pointer, null, null, null));
        HttpField field;
        Assert.Equal(-(int)ParseError.QpackDecompression, Native.QpackDecoderEntry(decoder.Pointer, 0, &field));
        Assert.Equal(-(int)ParseError.QpackDecompression, Native.QpackDecoderEntry(decoder.Pointer, 2, &field));
        Assert.Equal(-(int)ParseError.QpackDecompression, Native.QpackDecoderEntry(decoder.Pointer, ulong.MaxValue, &field));
        Assert.Equal(0, Native.QpackDecoderEntry(decoder.Pointer, 1, &field));
        Assert.Equal(new HpackField("b", "1", 0, 0), decoder.Entry(1));
    }

    /// <summary>
    /// Random encoder streams - capacities, insertions of every kind, Huffman or raw, duplicates - given in random
    /// pieces, then random sections referencing the table every way, held at every step to a model of RFC 9204's
    /// table: the entries, their absolute indices, the size, the decoded fields and the acknowledgments. Small tables
    /// make the data area compact and the ring wrap often.
    /// </summary>
    /// <param name="seed">The generator's seed.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void MatchesAModelOfTheTable(int seed)
    {
        Platform.RequireLinuxX64();
        var random = new Random(seed);
        const uint max = 300;
        using var decoder = new QpackDecoder(max, 8);
        var model = new TableModel(max);
        var pending = new List<byte>();
        for (int round = 0; round < 400; round++)
        {
            var batch = new List<byte>();
            for (int i = random.Next(1, 6); i > 0; i--)
            {
                batch.AddRange(model.RandomInstruction(random));
            }

            // Given in random pieces: whatever is not taken is given again with the next piece after it, so what is
            // offered only grows until an instruction completes (one may be longer than any piece).
            pending.AddRange(batch);
            int offered = 0;
            while (pending.Count > 0)
            {
                offered = Math.Min(pending.Count, offered + random.Next(1, 40));
                long taken = decoder.Feed(pending.ToArray().AsSpan(0, offered));
                Assert.True(taken >= 0, $"round {round}: feed {taken}");
                pending.RemoveRange(0, (int)taken);
                offered -= (int)taken;
                if (taken == 0 && offered == pending.Count)
                {
                    break;                          // everything offered and nothing whole: the assertion below says so
                }
            }

            Assert.Empty(pending);
            model.AssertSame(decoder);
            decoder.Drain();
            if (model.Live.Count > 0 || random.Next(4) == 0)
            {
                (byte[] section, List<HpackField> expected, bool dynamic) = model.RandomSection(random);
                HpackDecoded decoded = decoder.Decode((ulong)round * 4, section);
                Assert.Equal(0, decoded.Result);
                Assert.Equal(expected, decoded.Fields);
                Assert.Equal(dynamic ? Hex(QpackWire.SectionAcknowledgment((ulong)round * 4)) : "", Hex(decoder.Drain()));
            }
        }
    }

    /// <summary>Replays one Appendix B example on a decoder (the blocks in order, or B.4's with its encoder data
    /// delayed) and holds every block's result to the RFC.</summary>
    /// <param name="decoder">The connection's decoder.</param>
    /// <param name="anchor">The example.</param>
    /// <param name="delayed">The encoder block comes last, and the section that blocks on it is cancelled.</param>
    private static void Replay(QpackDecoder decoder, string anchor, bool delayed)
    {
        List<QpackExampleBlock> blocks = Rfc9204.Blocks(anchor);
        if (delayed)
        {
            blocks = [.. blocks.Where(b => b.Stream != "Encoder"), .. blocks.Where(b => b.Stream == "Encoder")];
        }

        ulong? blocked = null;
        foreach (QpackExampleBlock block in blocks)
        {
            switch (block.Stream)
            {
                case "Encoder":
                    Assert.Equal(block.Data.Length, decoder.Feed(block.Data));
                    break;
                case "Decoder":
                    if (blocked is ulong stream)
                    {
                        Assert.Equal(0, decoder.Cancel(stream));
                        blocked = null;
                    }

                    Assert.Equal(Hex(block.Data), Hex(decoder.Drain()));
                    break;
                default:
                    ulong id = ulong.Parse(block.Stream, CultureInfo.InvariantCulture);
                    HpackDecoded decoded = decoder.Decode(id, block.Data);
                    if (delayed)
                    {
                        Assert.Equal(Abi.QpackBlocked, decoded.Result);
                        blocked = id;
                    }
                    else
                    {
                        Assert.Equal(0, decoded.Result);
                        AssertFields(block.Fields, decoded.Fields);
                    }

                    break;
            }

            // The boxes show the encoder's table: with the encoder data delayed, the decoder's matches it once that
            // data has come.
            if (!delayed || block.Stream == "Encoder")
            {
                Assert.Equal(block.Table.Select(e => (e.Absolute, $"{e.Name}: {e.Value}")), decoder.Entries().Select(e => (e.Absolute, e.Field.ToString())));
                Assert.Equal(block.Size, decoder.Table().Size);
            }
        }
    }

    /// <summary>
    /// A section of one indexed line whose Required Insert Count is <paramref name="count"/> (encoded for a table of
    /// 4,096 octets): the Base at the count, the line relative index 0 - the entry the count's last insertion made, so
    /// the count is exactly what the section needs.
    /// </summary>
    /// <param name="count">The Required Insert Count (at least 1).</param>
    /// <returns>The section.</returns>
    private static byte[] LastEntrySection(ulong count) =>
        [.. QpackWire.Prefix(QpackWire.EncodeInsertCount(count, 4096), false, 0), .. QpackWire.Indexed(false, 0)];

    /// <summary>Feeds instructions that must all be taken whole.</summary>
    /// <param name="decoder">The decoder.</param>
    /// <param name="instructions">The instructions, in order.</param>
    private static void Feed(QpackDecoder decoder, params byte[][] instructions)
    {
        byte[] stream = [.. instructions.SelectMany(i => i)];
        Assert.Equal(stream.Length, decoder.Feed(stream));
    }

    /// <summary>Two field lists are equal: names and values, in order.</summary>
    /// <param name="expected">The list expected.</param>
    /// <param name="actual">The list decoded.</param>
    private static void AssertFields(IReadOnlyList<HpackField> expected, IReadOnlyList<HpackField> actual) =>
        Assert.Equal(expected.Select(f => f.ToString()), actual.Select(f => f.ToString()));

    /// <summary>Octets as upper-case hex, for comparisons that print well.</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>The hex.</returns>
    private static string Hex(byte[] octets) => Convert.ToHexString(octets);

    /// <summary>
    /// The known-field id a decoder reports for a name: the pseudo-fields' own ids (1-5, from the generated table),
    /// else httpasm_field_id, which takes token names only (as HpackTests' KnownId).
    /// </summary>
    /// <param name="name">The name.</param>
    /// <returns>Its id, 0 when unknown.</returns>
    private static unsafe int KnownId(string name)
    {
        int pseudo = Array.IndexOf([":authority", ":method", ":path", ":scheme", ":status"], name);
        if (pseudo >= 0)
        {
            return pseudo + 1;
        }

        byte[] octets = Encoding.Latin1.GetBytes(name);
        fixed (byte* p = octets)
        {
            return (int)Native.FieldId(p, (nuint)octets.Length);
        }
    }

    /// <summary>
    /// RFC 9204's dynamic table as a model: entries oldest first, the Insert Count, the capacity; insertion evicting the
    /// oldest until it fits. It also writes random valid instructions and sections against itself, with the fields they
    /// must decode to.
    /// </summary>
    /// <param name="maxCapacity">The decoder's maximum capacity.</param>
    private sealed class TableModel(uint maxCapacity)
    {
        /// <summary>Names the generator picks from, known fields and not.</summary>
        private static readonly string[] Names = ["x-a", "x-bb", "content-type", "cookie", "x-custom-header", "accept", "via", "x"];

        /// <summary>The live entries, oldest first: name, value and the id the decoder must report.</summary>
        public List<(string Name, string Value, int Id)> Live { get; } = [];

        /// <summary>The capacity the encoder set.</summary>
        public uint Capacity { get; private set; }

        /// <summary>The Insert Count.</summary>
        public ulong Inserted { get; private set; }

        /// <summary>The oldest live entry's absolute index.</summary>
        public ulong First => Inserted - (ulong)Live.Count;

        /// <summary>The table's size (name + value + 32 per entry).</summary>
        public uint Size => (uint)Live.Sum(e => e.Name.Length + e.Value.Length + 32);

        /// <summary>A random valid instruction, applied to the model.</summary>
        /// <param name="random">The generator.</param>
        /// <returns>Its octets.</returns>
        public byte[] RandomInstruction(Random random)
        {
            int kind = random.Next(10);
            if (kind == 0 || Capacity < 64)
            {
                uint capacity = (uint)random.Next(64, (int)maxCapacity + 1);
                Capacity = capacity;
                Evict();
                return QpackWire.SetCapacity(capacity);
            }

            bool huffman = random.Next(2) == 0;
            string value = RandomValue(random, (int)Math.Min(40, Capacity - 32 - 15));
            if (kind <= 3 || Live.Count == 0)
            {
                string name = Names[random.Next(Names.Length)];
                Insert(name, value);
                return QpackWire.InsertLiteralName(name, value, random.Next(2) == 0, huffman);
            }

            if (kind <= 5)
            {
                ulong index = (ulong)random.Next(99);
                string name = StaticName(index);
                if (name.Length + value.Length + 32 > Capacity)
                {
                    value = "";
                }

                if (name.Length + 32 > Capacity)
                {
                    return QpackWire.SetCapacity(Capacity);
                }

                Insert(name, value);
                return QpackWire.InsertNameReference(true, index, value, huffman);
            }

            int relative = random.Next(Live.Count);
            var entry = Live[Live.Count - 1 - relative];
            if (kind <= 7)
            {
                if (entry.Name.Length + value.Length + 32 > Capacity)
                {
                    value = "";
                }

                Insert(entry.Name, value);
                return QpackWire.InsertNameReference(false, (ulong)relative, value, huffman);
            }

            Insert(entry.Name, entry.Value);
            return QpackWire.Duplicate((ulong)relative);
        }

        /// <summary>A random section of static and dynamic references in every representation, with a random Base.</summary>
        /// <param name="random">The generator.</param>
        /// <returns>The section, the fields it decodes to, and whether it references the dynamic table.</returns>
        public (byte[] Section, List<HpackField> Fields, bool Dynamic) RandomSection(Random random)
        {
            var picks = new List<(ulong? Absolute, ulong Static, int Form, string Value, bool Never)>();
            for (int i = random.Next(1, 8); i > 0; i--)
            {
                bool dynamic = Live.Count > 0 && random.Next(3) != 0;
                picks.Add((dynamic ? First + (ulong)random.Next(Live.Count) : null, (ulong)random.Next(99), random.Next(3), RandomValue(random, 20), random.Next(2) == 0));
            }

            ulong ric = picks.Where(p => p.Absolute.HasValue).Select(p => p.Absolute!.Value + 1).DefaultIfEmpty(0UL).Max();
            ulong baseIndex = ric == 0 ? (ulong)random.Next(3) : (ulong)random.Next((int)(ric - First) + 1) + First;
            byte[] prefix = baseIndex >= ric
                ? QpackWire.Prefix(QpackWire.EncodeInsertCount(ric, maxCapacity), false, baseIndex - ric)
                : QpackWire.Prefix(QpackWire.EncodeInsertCount(ric, maxCapacity), true, ric - baseIndex - 1);
            var section = new List<byte>(prefix);
            var fields = new List<HpackField>();
            foreach (var pick in picks)
            {
                if (pick.Absolute is not ulong absolute)
                {
                    string name = StaticName(pick.Static);
                    if (pick.Form == 0)
                    {
                        section.AddRange(QpackWire.Indexed(true, pick.Static));
                        fields.Add(new HpackField(name, StaticValue(pick.Static), 0, KnownId(name)));
                    }
                    else if (pick.Form == 1)
                    {
                        section.AddRange(QpackWire.LiteralNameReference(pick.Never, true, pick.Static, pick.Value, random.Next(2) == 0));
                        fields.Add(new HpackField(name, pick.Value, pick.Never ? Abi.FieldNeverIndexed : 0, KnownId(name)));
                    }
                    else
                    {
                        section.AddRange(QpackWire.LiteralLiteralName(pick.Never, name, pick.Value, random.Next(2) == 0, random.Next(2) == 0));
                        fields.Add(new HpackField(name, pick.Value, pick.Never ? Abi.FieldNeverIndexed : 0, KnownId(name)));
                    }

                    continue;
                }

                var entry = Live[(int)(absolute - First)];
                bool before = absolute < baseIndex;
                if (pick.Form == 0)
                {
                    section.AddRange(before ? QpackWire.Indexed(false, baseIndex - 1 - absolute) : QpackWire.IndexedPostBase(absolute - baseIndex));
                    fields.Add(new HpackField(entry.Name, entry.Value, 0, entry.Id));
                }
                else
                {
                    section.AddRange(before
                        ? QpackWire.LiteralNameReference(pick.Never, false, baseIndex - 1 - absolute, pick.Value)
                        : QpackWire.LiteralPostBaseNameReference(pick.Never, absolute - baseIndex, pick.Value));
                    fields.Add(new HpackField(entry.Name, pick.Value, pick.Never ? Abi.FieldNeverIndexed : 0, entry.Id));
                }
            }

            return ([.. section], fields, ric > 0);
        }

        /// <summary>Holds the decoder's table to the model's.</summary>
        /// <param name="decoder">The decoder.</param>
        public void AssertSame(QpackDecoder decoder)
        {
            Assert.Equal(new QpackTableState(Size, Capacity, Inserted, First), decoder.Table());
            Assert.Equal(
                Live.Select((e, i) => (First + (ulong)i, new HpackField(e.Name, e.Value, 0, e.Id))),
                decoder.Entries());
        }

        /// <summary>A static entry's name, from the decoder's own table (an indexed line's record).</summary>
        /// <param name="index">The static index.</param>
        /// <returns>The name.</returns>
        private static string StaticName(ulong index) => StaticEntry(index).Name;

        /// <summary>A static entry's value.</summary>
        /// <param name="index">The static index.</param>
        /// <returns>The value.</returns>
        private static string StaticValue(ulong index) => StaticEntry(index).Value;

        /// <summary>A static entry, read once through a decoder with no table (Appendix A's rows themselves are held
        /// to the RFC by the generator's own test).</summary>
        /// <param name="index">The static index.</param>
        /// <returns>The entry.</returns>
        /// <exception cref="InvalidOperationException">The index does not decode.</exception>
        private static HpackField StaticEntry(ulong index)
        {
            using var reader = new QpackDecoder(0);
            HpackDecoded decoded = reader.Decode(0, [.. QpackWire.Prefix(0, false, 0), .. QpackWire.Indexed(true, index)]);
            return decoded.Result == 0 ? decoded.Fields[0] : throw new InvalidOperationException($"static {index}: {decoded.Result}");
        }

        /// <summary>A random value of visible ASCII and some obs-text.</summary>
        /// <param name="random">The generator.</param>
        /// <param name="longest">The longest it may be.</param>
        /// <returns>The value.</returns>
        private static string RandomValue(Random random, int longest)
        {
            var s = new StringBuilder();
            for (int i = random.Next(Math.Max(longest, 0) + 1); i > 0; i--)
            {
                s.Append((char)(random.Next(10) == 0 ? random.Next(0x80, 0x100) : random.Next(0x20, 0x7F)));
            }

            return s.ToString();
        }

        /// <summary>Inserts an entry: it becomes the newest, then the oldest go until the table fits.</summary>
        /// <param name="name">The name.</param>
        /// <param name="value">The value.</param>
        private void Insert(string name, string value)
        {
            Live.Add((name, value, KnownId(name)));
            Inserted++;
            Evict();
        }

        /// <summary>Evicts the oldest entries until the size is within the capacity.</summary>
        private void Evict()
        {
            while (Size > Capacity)
            {
                Live.RemoveAt(0);
            }
        }
    }
}

/// <summary>Small helpers the QPACK tests share.</summary>
internal static class QpackDecoderExtensions
{
    /// <summary>Runs a call on a decoder made for it alone, then frees it: one-line checks of a fresh decoder.</summary>
    /// <typeparam name="T">The call's result.</typeparam>
    /// <param name="decoder">The fresh decoder (disposed afterwards).</param>
    /// <param name="call">The call.</param>
    /// <returns>Its result.</returns>
    public static T Using<T>(this QpackDecoder decoder, Func<QpackDecoder, T> call)
    {
        using (decoder)
        {
            return call(decoder);
        }
    }
}
