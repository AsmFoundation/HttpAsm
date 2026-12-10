using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// QPACK's encoder (RFC 9204; M4 step 7a) through the C ABI: RFC 9204 Appendix B's encoder side byte for byte (B.1 static,
/// B.2 with the dynamic table: the encoder stream and the section); the static mode's forms; the dynamic table's rules -
/// nothing evicted before it is acknowledged and unreferenced, never more sections that may block than the peer allows,
/// a section with every record taken referencing nothing dynamic -; the decoder stream's refusals; the queue drained by
/// whole instructions; and random connections, sections and acknowledgments delivered in every order, where the
/// encoder's and the decoder's tables must stay the same and every field come back.
/// </summary>
public sealed class QpackEncoderTests
{
    /// <summary>The encoder's memory: its layout's size for a few sizes, and nothing past the maximums.</summary>
    [Fact]
    public void SizesItsMemory()
    {
        Platform.RequireLinuxX64();

        // 128 octets of header, the ring (a power of two above capacity / 32 + 1 slots of 4), 24 a section, the queue
        // (2 * capacity + 64, the data area 8-aligned after it) and the data area (2 * capacity + 64).
        Assert.Equal(264u, (uint)Native.QpackEncoderSize(0, 0));
        Assert.Equal(19200u, (uint)Native.QpackEncoderSize(4096, 64));
        Assert.Equal(0u, (uint)Native.QpackEncoderSize(Abi.QpackMaxCapacity + 1, 0));
        Assert.Equal(0u, (uint)Native.QpackEncoderSize(0, Abi.QpackMaxSections + 1));
        Assert.True(Native.QpackEncoderSize(Abi.QpackMaxCapacity, Abi.QpackMaxSections) > 0);
    }

    /// <summary>Sizes past the maximums, or memory smaller than asked, are refused and the memory left alone.</summary>
    [Fact]
    public unsafe void RefusesSizesAndMemoryThatDoNotFit()
    {
        Platform.RequireLinuxX64();
        nuint size = Native.QpackEncoderSize(220, 4);
        byte[] memory = new byte[(int)size];
        Array.Fill(memory, (byte)0xEE);
        fixed (byte* m = memory)
        {
            Assert.Equal(-(int)ParseError.QpackLimit, Native.QpackEncoderInit(m, size - 1, 220, 4, 0));
            Assert.Equal(-(int)ParseError.QpackLimit, Native.QpackEncoderInit(m, size, Abi.QpackMaxCapacity + 1, 4, 0));
            Assert.Equal(-(int)ParseError.QpackLimit, Native.QpackEncoderInit(m, size, 220, Abi.QpackMaxSections + 1, 0));
        }

        Assert.All(memory, b => Assert.Equal(0xEE, b));
    }

    /// <summary>B.1: the static table alone, a literal with a static name reference - the RFC's section, octet for
    /// octet (no Huffman: the example's strings are raw).</summary>
    [Fact]
    [Requirement("RFC9204-2.1-3")]
    public void EncodesAppendixB1()
    {
        Platform.RequireLinuxX64();
        QpackExampleBlock section = Rfc9204.Blocks("literal-field-line-with-name-reference").Single();
        using var encoder = new QpackEncoder(0);

        Assert.Equal(Hex(section.Data), Hex(encoder.Encode(0, section.Fields)));
        Assert.Empty(encoder.Drain());
    }

    /// <summary>
    /// B.2: with the dynamic table (the peer's maximum 220, one blocked stream allowed), the encoder sets the capacity,
    /// inserts both fields by their static names and references them post-Base in a section that may block - the RFC's
    /// encoder stream and section octet for octet; the decoder's acknowledgment raises the Known Received Count to 2
    /// and leaves nothing outstanding.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-3.2.3-1", "RFC9204-2.1-3")]
    public void EncodesAppendixB2()
    {
        Platform.RequireLinuxX64();
        List<QpackExampleBlock> b2 = Rfc9204.Blocks("dynamic-table");
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic | Abi.QpackIndexAll);
        Assert.Equal(0, encoder.Settings(220, 1));

        byte[] section = encoder.Encode(4, b2.Single(b => b.Stream == "4").Fields);

        Assert.Equal(Hex(b2.Single(b => b.Stream == "Encoder").Data), Hex(encoder.Drain()));
        Assert.Equal(Hex(b2.Single(b => b.Stream == "4").Data), Hex(section));
        Assert.Equal(new QpackEncoderState(106, 220, 2, 0, 0), encoder.Table());
        byte[] acknowledgment = b2.Single(b => b.Stream == "Decoder").Data;
        Assert.Equal(acknowledgment.Length, encoder.Feed(acknowledgment));
        Assert.Equal(new QpackEncoderState(106, 220, 2, 0, 2), encoder.Table());
        Assert.Equal(-(int)ParseError.QpackDecoderStream, encoder.Feed(acknowledgment));   // nothing outstanding on 4 now
    }

    /// <summary>
    /// (M4 step 12a) A field that arrived as a literal with the 'N' bit keeps a literal form when it is forwarded (RFC 9204
    /// 4.5.4, 7.1.3) - this library as an intermediary's codecs, the forwarding itself the caller's, which keeps the form
    /// by passing the decoded records on: decoded, the field carries HTTPASM_FIELD_FLAG_NEVER_INDEXED; re-encoded by a
    /// QPACK encoder that inserts every field it may (dynamic, index-all), it goes as a literal with the 'N' bit and enters
    /// no table, where the field beside it without the bit is inserted; re-encoded by HPACK, it goes as the never-indexed
    /// literal (RFC 7541 6.2.3), and enters no table either. Each is decoded again on the far side, the flag still set.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-4.5.4-3#2", "RFC9204-7.1.3-3#1", "RFC9204-7.1.3-3#2", "RFC9204-7.1.3-3#3")]
    public void ForwardsANeverIndexedFieldAsALiteral()
    {
        Platform.RequireLinuxX64();
        using var upstream = new QpackDecoder(0);
        byte[] incoming = [.. QpackWire.Prefix(0, false, 0), .. QpackWire.LiteralLiteralName(true, "x-token", "secret"),
            .. QpackWire.LiteralLiteralName(false, "x-plain", "v")];
        HpackDecoded decoded = upstream.Decode(0, incoming);
        Assert.Equal(0, decoded.Result);
        Assert.Equal(new[] { Abi.FieldNeverIndexed, 0 }, decoded.Fields.Select(f => f.Flags));

        // QPACK, every field it may inserted: the plain one is, the flagged one goes as a literal with N.
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic | Abi.QpackIndexAll);
        Assert.Equal(0, encoder.Settings(4096, 16));
        byte[] section = encoder.Encode(4, decoded.Fields);
        byte[] instructions = encoder.Drain();
        Assert.Equal(new[] { "x-plain" }, encoder.Entries().Select(e => e.Field.Name));
        using var downstream = new QpackDecoder(4096);
        Assert.Equal(instructions.Length, downstream.Feed(instructions));
        HpackDecoded forwarded = downstream.Decode(4, section);
        Assert.Equal(0, forwarded.Result);
        Assert.Equal(new[] { ("x-token", "secret", Abi.FieldNeverIndexed), ("x-plain", "v", 0) },
            forwarded.Fields.Select(f => (f.Name, f.Value, f.Flags)));

        // HPACK: the never-indexed literal, outside the table; the plain field indexed as usual.
        using var hpack = new HpackTable(4096);
        byte[] block = hpack.Encode(decoded.Fields);
        using var peer = new HpackTable(4096);
        HpackDecoded overHttp2 = peer.Decode(block);
        Assert.Equal(0, overHttp2.Result);
        Assert.Equal(new[] { ("x-token", "secret", Abi.FieldNeverIndexed), ("x-plain", "v", 0) },
            overHttp2.Fields.Select(f => (f.Name, f.Value, f.Flags)));
        Assert.Equal(0x10, block[0] & 0xF0);                       // 0001: the never-indexed literal, a new name
    }

    /// <summary>
    /// The static mode's forms: an exact static match indexed; a static name with a literal value; a literal name; the
    /// 'N' bit and the literal form for a field flagged never-indexed and for credentials - authorization,
    /// proxy-authorization, a cookie shorter than 20 octets - even when the static table holds the field exactly; and
    /// nothing ever on the encoder stream.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-4.5.4-3#1", "RFC9204-3.2.3-4#1")]
    public void EncodesWithTheStaticTableAlone()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: 0);   // no DYNAMIC: the settings change nothing
        Assert.Equal(0, encoder.Settings(4096, 100));
        HpackField[] fields =
        [
            new(":method", "GET"),
            new(":path", "/index.html"),
            new("x-custom", "v"),
            new("authorization", "secret"),
            new("cookie", "short"),
            new("cookie", "a-cookie-of-twenty-octets"),
            new(":method", "GET", Abi.FieldNeverIndexed),
            new("proxy-authorization", "p"),
        ];

        byte[] section = encoder.Encode(0, fields);

        string expected = "0000"
            + "D1"                                                      // Indexed, static 17
            + "51" + "0B" + Hex(Encoding.ASCII.GetBytes("/index.html")) // name 1, literal value
            + "2701" + Hex(Encoding.ASCII.GetBytes("x-custom")) + "01" + "76"   // literal name: 001 0 0 111, 8 - 7
            + "7F45" + "06" + Hex(Encoding.ASCII.GetBytes("secret"))    // N, name 84 (15 + 69)
            + "75" + "05" + Hex(Encoding.ASCII.GetBytes("short"))       // N, name 5 (cookie)
            + "55" + "19" + Hex(Encoding.ASCII.GetBytes("a-cookie-of-twenty-octets"))
            + "7F00" + "03" + Hex(Encoding.ASCII.GetBytes("GET"))       // N, the first :method entry's name (15)
            + "370C" + Hex(Encoding.ASCII.GetBytes("proxy-authorization")) + "01" + "70";  // N, literal (no static entry)
        Assert.Equal(expected, Hex(section));
        Assert.Empty(encoder.Drain());
        Assert.Equal(new QpackEncoderState(0, 0, 0, 0, 0), encoder.Table());

        using var decoder = new QpackDecoder(0);
        HpackDecoded decoded = decoder.Decode(0, section);
        Assert.Equal(0, decoded.Result);
        Assert.Equal(fields.Select(f => f.ToString()), decoded.Fields.Select(f => f.ToString()));
        Assert.Equal([0, 0, 0, Abi.FieldNeverIndexed, Abi.FieldNeverIndexed, 0, Abi.FieldNeverIndexed, Abi.FieldNeverIndexed], decoded.Fields.Select(f => f.Flags));
    }

    /// <summary>A value as long as a static entry's but not equal goes as a literal with the first static name of its
    /// field (":status 201": the name of :status 103, index 24).</summary>
    [Fact]
    public void NamesAValueTheStaticTableLacks()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(0);

        Assert.Equal("0000" + "5F09" + "03" + Hex(Encoding.ASCII.GetBytes("201")), Hex(encoder.Encode(0, [new HpackField(":status", "201")])));
    }

    /// <summary>
    /// The fields that rarely repeat are not inserted - they would only push useful entries out (HPACK's rule): each
    /// goes as a literal and the table stays empty; with HTTPASM_QPACK_INDEX_ALL each is inserted.
    /// </summary>
    /// <param name="name">The field.</param>
    /// <param name="all">HTTPASM_QPACK_INDEX_ALL.</param>
    [Theory]
    [InlineData(":path", false)]
    [InlineData("age", false)]
    [InlineData("content-length", false)]
    [InlineData("etag", false)]
    [InlineData("if-modified-since", false)]
    [InlineData("if-none-match", false)]
    [InlineData("location", false)]
    [InlineData("set-cookie", false)]
    [InlineData("set-cookie", true)]
    [InlineData("location", true)]
    public void KeepsRarelyRepeatingFieldsOutOfTheTable(string name, bool all)
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic | (all ? Abi.QpackIndexAll : 0));
        Assert.Equal(0, encoder.Settings(4096, 10));

        encoder.Encode(0, [new HpackField(name, "a-value-of-some-length")]);

        Assert.Equal(all ? 1UL : 0UL, encoder.Table().Inserted);
    }

    /// <summary>
    /// A known name with no static entry (host) is found again in the dynamic table by its spelling, octet for octet: the
    /// same field is indexed, while "Host" - the same known name, another spelling - is an entry of its own, so the
    /// peer's table gives each back as it was written.
    /// </summary>
    [Fact]
    public void MatchesAKnownNameWithoutAStaticEntryBySpelling()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
        using var decoder = new QpackDecoder(4096, 10);
        Assert.Equal(0, encoder.Settings(4096, 10));
        HpackField[] fields = [new("host", "example.com"), new("host", "example.com"), new("Host", "example.com")];

        byte[] section = encoder.Encode(0, fields);

        Assert.Equal(2UL, encoder.Table().Inserted);
        byte[] stream = encoder.Drain();
        Assert.Equal(stream.Length, decoder.Feed(stream));
        HpackDecoded decoded = decoder.Decode(0, section);
        Assert.Equal(0, decoded.Result);
        Assert.Equal(fields.Select(f => f.ToString()), decoded.Fields.Select(f => f.ToString()));
    }

    /// <summary>
    /// (M4 step 10f) The encoder's dynamic-table search compares a field's value with every entry's of its length - eight
    /// octets a compare since step 10f (hpack.asm's ha_octets_equal: qwords, the last one overlapping; two dwords under
    /// eight; octet by octet under four). At every length class the same field a second time inserts nothing (the
    /// entry found), and a field one octet off anywhere - start, middle, end - is inserted as an entry of its own, after
    /// which the first is still found behind it. Lengths 0 (the empty value, which every compare must call equal to an
    /// empty one: mutation testing's Q7 sent it to the octet loop, which read on past both strings), 1 to 3, 4 to 7,
    /// exactly 8 and 16, and the ones that end in an overlap; the decoder takes the encoder stream and gets every
    /// section's field back.
    /// </summary>
    [Fact]
    public void MatchesTableEntriesOctetForOctetAtEveryLength()
    {
        Platform.RequireLinuxX64();
        var random = new Random(1011);
        foreach (int length in new[] { 0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 23, 29, 64, 100 })
        {
            using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
            using var decoder = new QpackDecoder(4096, 10);
            Assert.Equal(0, encoder.Settings(4096, 10));
            char[] text = new char[length];
            for (int i = 0; i < length; i++)
            {
                text[i] = (char)random.Next(0x21, 0x7F);
            }

            HpackField field = new("x-t", new string(text));
            ulong stream = 0;
            void Section(HpackField f, ulong inserted)
            {
                byte[] section = encoder.Encode(stream, [f]);
                Assert.True(encoder.Table().Inserted == inserted, $"length {length}, {f}: {encoder.Table().Inserted} inserted");
                byte[] instructions = encoder.Drain();
                Assert.Equal(instructions.Length, decoder.Feed(instructions));
                HpackDecoded decoded = decoder.Decode(stream, section);
                Assert.Equal(0, decoded.Result);
                Assert.Equal(f.ToString(), Assert.Single(decoded.Fields).ToString());
                stream += 4;
            }

            Section(field, 1);                                              // inserted
            Section(field, 1);                                              // found: nothing more inserted
            ulong expected = 1;
            foreach (int at in length == 0 ? [] : new[] { 0, length / 2, length - 1 }.Distinct())
            {
                char[] octets = field.Value.ToCharArray();
                octets[at] = octets[at] == 'a' ? 'b' : 'a';
                Section(new HpackField("x-t", new string(octets)), ++expected); // one octet off: an entry of its own
                Section(field, expected);                                   // the first still found behind it
            }
        }
    }

    /// <summary>httpasm_qpack_encoder_table takes NULL for any of its outputs.</summary>
    [Fact]
    public unsafe void ReportsItsTableThroughAnyOfItsOutputs()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(4096, 10));
        encoder.Encode(0, [new HpackField("x-a", "1")]);

        Assert.Equal(36u, Native.QpackEncoderTable(encoder.Pointer, null, null, null, null));
    }

    /// <summary>
    /// Huffman-coded strings when the option asks and that is not longer: names and values in every literal form, raw
    /// where the code would be longer - and the decoder gets every field back.
    /// </summary>
    [Fact]
    public void HuffmanCodesWhatItShortens()
    {
        Platform.RequireLinuxX64();
        using var plain = new QpackEncoder(0);
        using var coded = new QpackEncoder(0, flags: Abi.QpackHuffman);
        HpackField[] fields =
        [
            new(":path", "/a/long/path/that/codes/well"),
            new("x-literal-name", "lower case text codes short"),
            new("x-binary", "ÿþýü"),         // longer coded: raw
        ];

        byte[] raw = plain.Encode(0, fields);
        byte[] huffman = coded.Encode(0, fields);

        Assert.True(huffman.Length < raw.Length, $"{huffman.Length} >= {raw.Length}");
        using var decoder = new QpackDecoder(0);
        HpackDecoded decoded = decoder.Decode(0, huffman);
        Assert.Equal(0, decoded.Result);
        Assert.Equal(fields.Select(f => f.ToString()), decoded.Fields.Select(f => f.ToString()));
        Assert.Contains(Hex(Encoding.Latin1.GetBytes("ÿþýü")), Hex(huffman));
    }

    /// <summary>
    /// A buffer below the bound gets nothing written and leaves the encoder as it was (no insertion queued, no table
    /// change); the bound's own size takes the section.
    /// </summary>
    [Fact]
    public unsafe void WritesNothingIntoABufferBelowTheBound()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(4096, 10));
        encoder.Drain();
        HpackField[] fields = [new("x-a", "1"), new("x-b", "2")];
        using var native = new NativeFields(fields.Select(f => (f.Name, f.Value)).ToArray());
        int bound = (int)Native.QpackEncodeBound(native.Pointer, native.Count);
        Assert.Equal(20 + 4 + 12 + 4 + 12, bound);

        Assert.Equal(0, encoder.EncodeInto(0, fields, bound - 1, out _));
        Assert.Empty(encoder.Drain());
        Assert.Equal(0UL, encoder.Table().Inserted);
        Assert.True(encoder.EncodeInto(0, fields, bound, out _) > 0);
        Assert.Equal(2UL, encoder.Table().Inserted);
    }

    /// <summary>
    /// The peer's settings: once (a second call refused, nothing changed); the capacity the smaller of the peer's
    /// maximum and the encoder's own, announced once; a maximum of 0, or one below an entry's 32 octets, inserts
    /// nothing and sends nothing on the encoder stream (RFC 9204 3.2.3). So the capacity the encoder sets never passes
    /// the peer's limit (RFC9204-4.3.1-3#1), and it is set once, before the first insertion, never changed after: no
    /// Set Dynamic Table Capacity of this encoder can evict an entry at all, evictable or not (RFC9204-4.3.1-4).
    /// </summary>
    /// <param name="peer">The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY.</param>
    /// <param name="capacity">The capacity expected.</param>
    [Theory]
    [InlineData(0UL, 0u)]
    [InlineData(31UL, 31u)]
    [InlineData(220UL, 220u)]
    [InlineData(1000000UL, 4096u)]
    [InlineData(ulong.MaxValue >> 2, 4096u)]
    [Requirement("RFC9204-3.2.3-1", "RFC9204-3.2.3-4#1", "RFC9204-3.2.3-4#2", "RFC9204-4.3.1-3#1", "RFC9204-4.3.1-4")]
    public void TakesThePeersSettingsOnce(ulong peer, uint capacity)
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic | Abi.QpackIndexAll);

        Assert.Equal(0, encoder.Settings(peer, 5));
        Assert.Equal(-(int)ParseError.QpackLimit, encoder.Settings(4096, 5));

        Assert.Equal(capacity, encoder.Table().Capacity);
        Assert.Equal(capacity == 0 ? "" : Hex(QpackWire.SetCapacity(capacity)), Hex(encoder.Drain()));
        byte[] section = encoder.Encode(0, [new HpackField("x-field", "value")]);
        Assert.Equal(capacity >= 32 + 12 ? 1UL : 0UL, encoder.Table().Inserted);
        if (capacity < 32)
        {
            Assert.Empty(encoder.Drain());
            Assert.Equal("0000", Hex(section[..2]));
        }
    }

    /// <summary>
    /// An entry is evicted only once its insertion is acknowledged and no outstanding section references it (RFC 9204
    /// 2.1.1): an insertion that would need more is not made - the field goes as a literal, the encoder stream says
    /// nothing; acknowledged by an increment but still referenced by an unacknowledged section, still not; once that
    /// section is acknowledged too, the next field evicts it - the encoder causes no eviction of an entry that is not
    /// evictable (RFC9204-3.2.2-2#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9204-2.1.1-3", "RFC9204-3.2.2-2#1")]
    public void EvictsOnlyAcknowledgedUnreferencedEntries()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(100, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(100, 1));
        encoder.Drain();
        HpackField first = new("x-one", new string('a', 30));        // 67 octets: two never fit
        HpackField second = new("x-two", new string('b', 30));

        encoder.Encode(0, [first]);                                    // inserted, referenced (may block: 1 allowed)
        encoder.Drain();
        Assert.Equal(new QpackEncoderState(67, 100, 1, 0, 0), encoder.Table());

        byte[] literal = encoder.Encode(4, [second]);                  // no room: entry 0 unacknowledged
        Assert.Empty(encoder.Drain());
        Assert.Equal(1UL, encoder.Table().Inserted);
        Assert.Equal("0000", Hex(literal[..2]));

        Assert.Equal(1, encoder.Feed(QpackWire.InsertCountIncrement(1)));  // acknowledged, still referenced by stream 0
        encoder.Encode(8, [second]);
        Assert.Empty(encoder.Drain());
        Assert.Equal(1UL, encoder.Table().Inserted);

        Assert.Equal(1, encoder.Feed(QpackWire.SectionAcknowledgment(0)));
        encoder.Encode(12, [second]);
        Assert.NotEmpty(encoder.Drain());
        Assert.Equal(new QpackEncoderState(67, 100, 2, 1, 1), encoder.Table());
    }

    /// <summary>
    /// Never more outstanding sections that may block than the peer's SETTINGS_QPACK_BLOCKED_STREAMS (RFC 9204 2.1.2):
    /// with 1, a second stream's section references no unacknowledged entry (Required Insert Count within the Known
    /// Received Count) while the first is outstanding, and may again once it is acknowledged; the first stream's own
    /// later section may (its stream counts already); with 0, no section ever references an unacknowledged entry.
    /// </summary>
    /// <param name="allowed">The peer's blocked streams.</param>
    [Theory]
    [InlineData(0UL)]
    [InlineData(1UL)]
    [Requirement("RFC9204-2.1.2-4#1")]
    public void BlocksNoMoreStreamsThanThePeerAllows(ulong allowed)
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
        using var decoder = new QpackDecoder(4096, (uint)allowed);
        Assert.Equal(0, encoder.Settings(4096, allowed));

        byte[] zero = encoder.Encode(0, [new HpackField("x-a", "1")]);
        byte[] four = encoder.Encode(4, [new HpackField("x-b", "2")]);
        byte[] zeroAgain = encoder.Encode(0, [new HpackField("x-c", "3")]);

        // Delivered without the encoder stream: a section that may block does block; one that may not decodes.
        Assert.Equal(allowed == 1 ? Abi.QpackBlocked : 0, decoder.Decode(0, zero).Result);
        Assert.Equal(0, decoder.Decode(4, four).Result);
        Assert.Equal(allowed == 1 ? Abi.QpackBlocked : 0, decoder.Decode(0, zeroAgain).Result);

        byte[] stream = encoder.Drain();
        Assert.Equal(stream.Length, decoder.Feed(stream));
        Assert.Equal(0, decoder.Decode(0, zero).Result);
        Assert.Equal(0, decoder.Decode(0, zeroAgain).Result);
        byte[] answers = decoder.Drain();
        Assert.Equal(answers.Length, encoder.Feed(answers));

        // Both of stream 0's sections acknowledged: stream 4 may block now (with 1 allowed).
        byte[] fourAgain = encoder.Encode(4, [new HpackField("x-d", "4")]);
        Assert.Equal(allowed == 1 ? Abi.QpackBlocked : 0, decoder.Decode(4, fourAgain).Result);
    }

    /// <summary>With every section record taken, a section references nothing dynamic: its Required Insert Count is 0
    /// (insertions still go out, for later sections), until an acknowledgment frees a record.</summary>
    [Fact]
    public void ReferencesNothingDynamicWithEveryRecordTaken()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, sections: 1, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(4096, 10));
        encoder.Drain();

        Assert.NotEqual("0000", Hex(encoder.Encode(0, [new HpackField("x-a", "1")])[..2]));
        Assert.Equal("0000", Hex(encoder.Encode(4, [new HpackField("x-a", "1"), new HpackField("x-b", "2")])[..2]));
        Assert.Equal(2UL, encoder.Table().Inserted);
        Assert.Equal(1, encoder.Feed(QpackWire.SectionAcknowledgment(0)));
        Assert.NotEqual("0000", Hex(encoder.Encode(8, [new HpackField("x-b", "2")])[..2]));
    }

    /// <summary>
    /// The decoder stream's refusals (RFC 9204 4.4): a Section Acknowledgment for a stream with nothing outstanding, an
    /// Insert Count Increment of 0 or past the insertions sent, an integer past 62 bits - each a connection error,
    /// after which the encoder takes and encodes nothing more; a Stream Cancellation for any stream is no error.
    /// </summary>
    /// <param name="hex">The instruction.</param>
    [Theory]
    [InlineData("84")]
    [InlineData("00")]
    [InlineData("02")]
    [InlineData("7F80808080808080808001")]
    [InlineData("FF80808080808080808001")]
    [InlineData("3F80808080808080808001")]
    [Requirement("RFC9204-4.4.1-4", "RFC9204-4.4.3-3", "RFC9204-7.4-3")]
    public void RefusesWhatNoDecoderSays(string hex)
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(4096, 10));
        encoder.Encode(0, [new HpackField("x-a", "1")]);               // one insertion, one section on stream 0
        Assert.Equal(2, encoder.Feed(QpackWire.StreamCancellation(77)));   // (no section there: no error)
        Assert.Equal(0, encoder.Feed([0x3F]));                              // an increment cut short: taken later
        Assert.Equal(0, encoder.Feed([0xFF, 0x80]));                        // an acknowledgment cut short

        Assert.Equal(-(int)ParseError.QpackDecoderStream, encoder.Feed(Convert.FromHexString(hex)));
        Assert.Equal(-(int)ParseError.QpackDecoderStream, encoder.Feed(QpackWire.SectionAcknowledgment(0)));
        Assert.Equal(-(int)ParseError.QpackDecoderStream, encoder.EncodeInto(4, [new HpackField("x-b", "2")], -1, out _));
    }

    /// <summary>
    /// Decoder instructions given an octet at a time are taken as each completes; a cancellation forgets every
    /// outstanding section of its stream, whose entries then evict; the queue drains by whole instructions only - none
    /// when the first does not fit, exactly one when the room is its length. The room is what the caller may write on
    /// the encoder stream now - HTTP/3 passes the stream's and the connection's flow-control credit (step 7c) - so no
    /// instruction is written without the credit for all of it (RFC9204-2.1.3-4).
    /// </summary>
    [Fact]
    [Requirement("RFC9204-2.1.3-4")]
    public void TakesDecoderInstructionsAndDrainsWholeOnes()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(4096, 10));
        byte[] capacity = QpackWire.SetCapacity(4096);
        Assert.Empty(encoder.Drain(capacity.Length - 1));
        Assert.Equal(Hex(capacity), Hex(encoder.Drain(capacity.Length)));

        encoder.Encode(1000, [new HpackField("x-a", "1"), new HpackField("x-b", "2")]);
        encoder.Encode(1000, [new HpackField("x-c", "3")]);
        byte[] first = QpackWire.InsertLiteralName("x-a", "1");
        Assert.Equal(Hex(first), Hex(encoder.Drain(first.Length + 1)));   // the second does not fit beside it
        Assert.Equal(2, encoder.Drain().Length / first.Length);

        byte[] cancel = QpackWire.StreamCancellation(1000);
        Assert.True(cancel.Length > 1);
        for (int i = 0; i < cancel.Length - 1; i++)
        {
            Assert.Equal(0, encoder.Feed(cancel.AsSpan(0, i + 1)));
        }

        Assert.Equal(cancel.Length, encoder.Feed(cancel));
        Assert.Equal(-(int)ParseError.QpackDecoderStream, encoder.Feed(QpackWire.SectionAcknowledgment(1000)));
    }

    /// <summary>
    /// The queue holds a table's worth of insertions: past that, without a drain, fields go as literals and nothing
    /// more is queued; drained, insertions resume.
    /// </summary>
    [Fact]
    public void InsertsNoMoreThanTheQueueHolds()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(256, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(256, 0));
        var queued = new List<byte>(encoder.Drain());
        for (int i = 0; i < 40; i++)
        {
            encoder.Encode((ulong)i * 4, [new HpackField($"x-{i:D2}", new string('v', 100))]);
            Assert.Equal(0, encoder.Feed(Array.Empty<byte>()));
            if (encoder.Table().Known < encoder.Table().Inserted)
            {
                Assert.Equal(1, encoder.Feed(QpackWire.InsertCountIncrement(encoder.Table().Inserted - encoder.Table().Known)));
            }
        }

        // Insertions of 106 octets each (a literal name of 4, a value of 100, two one-octet lengths), each needing room
        // for its longest form (126) in a queue of 2 * 256 + 64 = 576 octets: 5 of them.
        Assert.Equal(5UL, encoder.Table().Inserted);
        queued.AddRange(encoder.Drain());
        encoder.Encode(400, [new HpackField("x-after", "drained")]);
        Assert.Equal(6UL, encoder.Table().Inserted);
    }

    /// <summary>
    /// With Huffman coding asked, a string whose code is exactly as long as itself is coded all the same - the rule is
    /// "unless that is longer" - so "XZXZ" (an 8-bit code each) goes with the H bit and its code; the name, shorter
    /// coded, is coded too.
    /// </summary>
    [Fact]
    public void HuffmanCodesAStringItsCodeDoesNotLengthen()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(0, flags: Abi.QpackHuffman);

        byte[] section = encoder.Encode(0, [new HpackField("x-symbols", "XZXZ")]);

        Assert.Equal(Hex([.. QpackWire.Prefix(0, false, 0), .. QpackWire.LiteralLiteralName(false, "x-symbols", "XZXZ", huffmanName: true, huffmanValue: true)]),
            Hex(section));
    }

    /// <summary>
    /// A cookie shorter than 20 octets is a credential - a literal with the 'N' bit, never inserted (HPACK's rule) -
    /// and one of 20 is not: with the static table alone, 19 octets go as 75 (N set, static name 5) and 20 as 55.
    /// </summary>
    [Fact]
    public void TakesCookiesOfTwentyOctetsForNoCredential()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(0);
        string nineteen = new('a', 19), twenty = new('a', 20);

        Assert.Equal(Hex([.. QpackWire.Prefix(0, false, 0), .. QpackWire.LiteralNameReference(true, true, 5, nineteen)]),
            Hex(encoder.Encode(0, [new HpackField("cookie", nineteen)])));
        Assert.Equal(Hex([.. QpackWire.Prefix(0, false, 0), .. QpackWire.LiteralNameReference(false, true, 5, twenty)]),
            Hex(encoder.Encode(4, [new HpackField("cookie", twenty)])));
    }

    /// <summary>
    /// A field flagged HTTPASM_FIELD_FLAG_NO_INDEX is never inserted - the encoder stream says nothing after the
    /// capacity - while the same field without the flag is.
    /// </summary>
    [Fact]
    public void InsertsNoFieldFlaggedNoIndex()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(4096, 10));
        encoder.Drain();

        encoder.Encode(0, [new HpackField("x-flagged", "value", Abi.FieldNoIndex)]);
        Assert.Empty(encoder.Drain());
        Assert.Equal(0UL, encoder.Table().Inserted);
        encoder.Encode(4, [new HpackField("x-flagged", "value")]);
        Assert.Equal(1UL, encoder.Table().Inserted);
    }

    /// <summary>
    /// No insertion takes more than 3/4 of the table (HPACK's rule: one would push every useful entry out): with a
    /// capacity of 100, an entry of 75 octets is inserted and one of 76 goes as a literal.
    /// </summary>
    [Fact]
    public void InsertsNoEntryOfMoreThanThreeQuartersOfTheTable()
    {
        Platform.RequireLinuxX64();
        using var fits = new QpackEncoder(100, flags: Abi.QpackDynamic);
        using var over = new QpackEncoder(100, flags: Abi.QpackDynamic);
        Assert.Equal(0, fits.Settings(100, 10));
        Assert.Equal(0, over.Settings(100, 10));

        fits.Encode(0, [new HpackField("x-size", new string('v', 75 - 32 - 6))]);      // 6 + 37 + 32 = 75
        over.Encode(0, [new HpackField("x-size", new string('v', 76 - 32 - 6))]);      // 76

        Assert.Equal(1UL, fits.Table().Inserted);
        Assert.Equal(0UL, over.Table().Inserted);
    }

    /// <summary>
    /// An entry that fills exactly the room left fits without evicting anything: with a capacity of 100 and an
    /// unacknowledged entry of 40 octets (referenced, so not evictable), one of 60 is inserted too, the table full.
    /// </summary>
    [Fact]
    public void InsertsAnEntryThatFillsTheRoomLeftExactly()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(100, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(100, 10));

        encoder.Encode(0, [new HpackField("x-a", new string('a', 40 - 32 - 3))]);  // 3 + 5 + 32 = 40
        encoder.Encode(4, [new HpackField("x-b", new string('b', 60 - 32 - 3))]);  // 60: the room left, exactly

        Assert.Equal(new QpackEncoderState(100, 100, 2, 0, 0), encoder.Table());
    }

    /// <summary>
    /// Room is reckoned with each evictable entry's whole size, its 32 octets of overhead included (RFC 9204 3.2.1):
    /// with a capacity of 100, an acknowledged and unreferenced entry of 40 octets makes room for one of 70 - 60 free, 40
    /// more once it goes - which is inserted, evicting it.
    /// </summary>
    [Fact]
    public void CountsAnEvictableEntrysWholeSizeAsRoom()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(100, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(100, 10));

        encoder.Encode(0, [new HpackField("x-a", new string('a', 40 - 32 - 3))]);  // 40, referenced by stream 0's section
        Assert.Equal(1, encoder.Feed(QpackWire.SectionAcknowledgment(0)));        // acknowledged, unreferenced: evictable
        encoder.Encode(4, [new HpackField("x-b", new string('b', 70 - 32 - 3))]);  // 70: fits once it goes

        Assert.Equal(new QpackEncoderState(70, 100, 2, 1, 1), encoder.Table());
    }

    /// <summary>
    /// A section whose Required Insert Count the encoder knows received - told by an Insert Count Increment, its own
    /// acknowledgment still to come - cannot block, so it does not count against the peer's blocked streams (RFC 9204
    /// 2.1.2): with one allowed, another stream's section may still reference a newer, unacknowledged entry.
    /// </summary>
    [Fact]
    [Requirement("RFC9204-2.1.2-4#1")]
    public void CountsNoSectionWhoseEntriesAreKnownReceived()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(4096, 1));

        encoder.Encode(0, [new HpackField("x-a", "1")]);                        // inserted and referenced: it may block
        Assert.Equal(1, encoder.Feed(QpackWire.InsertCountIncrement(1)));       // known 1: no longer
        byte[] four = encoder.Encode(4, [new HpackField("x-b", "2")]);           // a newer entry, unacknowledged

        // The count 2 - the newer entry referenced - with the Base 1 below it (Sign 1, Delta Base 0): the entry this
        // section's own insertion made is referenced post-Base.
        Assert.Equal(Hex(QpackWire.Prefix(QpackWire.EncodeInsertCount(2, 4096), true, 0)), Hex(four[..2]));
    }

    /// <summary>
    /// A known name inserted by its static entry's name - "Content-Type" with a value no static entry has - goes into
    /// the encoder's table as the decoder's does, in the static table's spelling: both read ("content-type",
    /// "text/x-custom"), the tables the same entry for entry.
    /// </summary>
    [Fact]
    public void InsertsAKnownNameInTheStaticTablesSpelling()
    {
        Platform.RequireLinuxX64();
        using var encoder = new QpackEncoder(4096, flags: Abi.QpackDynamic);
        using var decoder = new QpackDecoder(4096, 10);
        Assert.Equal(0, encoder.Settings(4096, 10));

        encoder.Encode(0, [new HpackField("Content-Type", "text/x-custom")]);
        byte[] stream = encoder.Drain();
        Assert.Equal(stream.Length, decoder.Feed(stream));

        Assert.Equal(["content-type: text/x-custom"], encoder.Entries().Select(e => e.Field.ToString()));
        Assert.Equal(encoder.Entries().Select(e => e.Field.ToString()), decoder.Entries().Select(e => e.Field.ToString()));
    }

    /// <summary>
    /// Random connections, end to end: an encoder and a decoder with random settings exchange random field sections
    /// on random streams - the encoder stream delivered in random pieces, sometimes after the sections it unblocks,
    /// sections decoded in random order, the decoder stream fed back in random pieces - and every section decodes to its
    /// fields, the decoder never meets more blocked streams than it promised, and the two tables stay the same entry
    /// for entry. Every section decoding at a decoder that refuses a negative Base
    /// (<see cref="QpackDecoderTests.PlacesTheBaseBelowTheRequiredInsertCount"/>) proves the encoder never writes one
    /// (RFC9204-4.5.1.2-5#1).
    /// </summary>
    /// <param name="seed">The generator's seed.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [Requirement("RFC9204-2.1.1-3", "RFC9204-2.1.2-4#1", "RFC9204-2.1-3", "RFC9204-4.5.1.2-5#1")]
    public void RoundTripsRandomConnections(int seed)
    {
        Platform.RequireLinuxX64();
        var random = new Random(seed);
        uint capacity = (uint)random.Next(0, 3) switch { 0 => 0, 1 => 300, _ => 4096 };
        uint blocked = (uint)random.Next(0, 4);
        uint flags = Abi.QpackDynamic | (random.Next(2) == 0 ? Abi.QpackHuffman : 0) | (random.Next(2) == 0 ? Abi.QpackIndexAll : 0);
        using var encoder = new QpackEncoder(4096, sections: (uint)random.Next(1, 20), flags: flags);
        using var decoder = new QpackDecoder(capacity, blocked);
        Assert.Equal(0, encoder.Settings(capacity, blocked));
        string[] names = ["x-a", "x-bb", "content-type", "accept", "user-agent", ":authority", ":path", "cookie", "authorization", "x-ccc"];
        var waiting = new List<(ulong Stream, byte[] Section, List<HpackField> Fields)>();
        var encoderStream = new List<byte>();
        var decoderStream = new List<byte>();
        for (int round = 0; round < 300; round++)
        {
            ulong stream = (ulong)random.Next(0, 12) * 4;
            if (waiting.Any(w => w.Stream == stream))
            {
                stream = (ulong)(round + 100) * 4;                      // a stream's sections decode in order: a new one
            }

            var fields = new List<HpackField>();
            for (int i = random.Next(0, 8); i > 0; i--)
            {
                string name = names[random.Next(names.Length)];
                string value = random.Next(3) == 0 ? "" : $"v{random.Next(0, 6)}";
                int flag = random.Next(10) switch { 0 => Abi.FieldNeverIndexed, 1 => Abi.FieldNoIndex, _ => 0 };
                fields.Add(new HpackField(name, value, flag));
            }

            waiting.Add((stream, encoder.Encode(stream, fields), fields));
            bool drainedAll = random.Next(0, 3) != 0;                   // else a room of up to 200: some may stay queued
            encoderStream.AddRange(encoder.Drain(drainedAll ? 1 << 20 : random.Next(1, 200)));

            // The encoder stream in a random piece (what is not taken waits with the rest).
            if (encoderStream.Count > 0 && random.Next(3) != 0)
            {
                int offered = random.Next(1, encoderStream.Count + 1);
                long taken = decoder.Feed(encoderStream.ToArray().AsSpan(0, offered));
                Assert.True(taken >= 0, $"round {round}: decoder feed {taken}");
                encoderStream.RemoveRange(0, (int)taken);
            }

            // Sections, in random order: blocked ones wait.
            for (int i = waiting.Count - 1; i >= 0; i--)
            {
                if (random.Next(2) == 0)
                {
                    continue;
                }

                var (s, section, expected) = waiting[i];
                if (waiting.Take(i).Any(w => w.Stream == s))
                {
                    continue;                                           // an earlier section of the stream comes first
                }

                HpackDecoded decoded = decoder.Decode(s, section);
                Assert.True(decoded.Result is 0 or 2,
                    $"round {round}: decode {decoded.Result} of stream {s}'s section {Hex(section)} ({string.Join(", ", expected)}); " +
                    $"decoder {decoder.Table()}, encoder {encoder.Table()}; settings {capacity}/{blocked}, flags {flags}");
                if (decoded.Result == 0)
                {
                    Assert.Equal(expected.Select(f => f.ToString()), decoded.Fields.Select(f => f.ToString()));
                    waiting.RemoveAt(i);
                }
            }

            decoderStream.AddRange(decoder.Drain());
            if (decoderStream.Count > 0 && random.Next(3) != 0)
            {
                int offered = random.Next(1, decoderStream.Count + 1);
                long taken = encoder.Feed(decoderStream.ToArray().AsSpan(0, offered));
                Assert.True(taken >= 0, $"round {round}: encoder feed {taken}");
                decoderStream.RemoveRange(0, (int)taken);
            }

            // Everything the encoder queued drained and taken by the decoder: the two tables are the same.
            if (drainedAll && encoderStream.Count == 0)
            {
                Assert.Equal(encoder.Entries().Select(e => (e.Absolute, e.Field.ToString())), decoder.Entries().Select(e => (e.Absolute, e.Field.ToString())));
            }
        }
    }

    /// <summary>Octets as upper-case hex, for comparisons that print well.</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>The hex.</returns>
    private static string Hex(byte[] octets) => Convert.ToHexString(octets);
}
