namespace HttpAsm.Tests;

/// <summary>
/// httpasm_quic_frame_read and httpasm_quic_frame_write (RFC 9000 12.4, 12.5, 19; RFC 9221 4) through the C ABI (M4 step
/// 4a): RFC 9001 Appendix A's own payloads read and written back; every frame type, random fields in random encodings,
/// against <see cref="QuicModel"/>'s independent reading; the packet-type matrix of Table 3 and 12.5; the type's one-octet
/// rule; every field cut short; each value rule of section 19 at its boundary; PADDING runs at every length and
/// alignment; random mutations of real payloads judged alike by the library and the model. Every input sits at the end of
/// a page followed by an unmapped one, so a read past it faults the test.
/// </summary>
public sealed unsafe class QuicFrameTests
{
    /// <summary>Every frame type the library knows.</summary>
    private static readonly ulong[] Types = [.. Enumerable.Range(0, 0x1f).Select(t => (ulong)t), 0x30, 0x31];

    /// <summary>
    /// The ABI: httpasm_quic_frame, httpasm_quic_params and httpasm_quic_header_view registered as struct ids 84 to 86 (80,
    /// 272 and 56 octets, the C# mirrors' sizes). (The table's end moved on with 4a-2's ids: QuicConnTests checks it.)
    /// </summary>
    [Fact]
    public void StructuresMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((80u, 272u, 56u), (Native.StructSize(84), Native.StructSize(85), Native.StructSize(86)));
        Assert.Equal(((uint)sizeof(QuicFrame), (uint)sizeof(QuicParams), (uint)sizeof(QuicHeaderView)),
            (Native.StructSize(84), Native.StructSize(85), Native.StructSize(86)));
    }

    /// <summary>
    /// RFC 9001 A.2's client Initial payload - a CRYPTO frame of 241 octets, then PADDING to 1,162 - A.3's server Initial
    /// payload - an ACK of packet 0 and a CRYPTO frame of 90 octets - and A.5's PING, read at their levels into the frames
    /// the appendix describes, each written back octet for octet.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.4-3#2", "RFC9000-12.5-2.1", "RFC9000-12.5-2.3")]
    public void ReadsTheRfcsPayloads()
    {
        Platform.RequireLinuxX64();
        byte[] client = new byte[1162];
        byte[] crypto = QuicVectors.Hex(QuicVectors.Artworks(9001, "sample-client-initial")[0]);
        crypto.CopyTo(client, 0);
        List<(long Taken, QuicFrame Frame, byte[] Octets)> frames = ReadAll(client, level: 0);
        Assert.Equal(2, frames.Count);
        Assert.Equal(0x06UL, frames[0].Frame.Type);
        Assert.Equal(0UL, frames[0].Frame.V1);
        Assert.Equal(241UL, frames[0].Frame.Length);
        Assert.Equal(crypto.Length, frames[0].Taken);
        Assert.Equal(0UL, frames[1].Frame.Type);
        Assert.Equal((ulong)(1162 - crypto.Length), frames[1].Frame.V1);   // one PADDING view for the whole run

        byte[] server = QuicVectors.Hex(QuicVectors.Artworks(9001, "server-initial")[0]);
        frames = ReadAll(server, level: 0);
        Assert.Equal(2, frames.Count);
        Assert.Equal(0x02UL, frames[0].Frame.Type);
        Assert.Equal((0UL, 0UL, 0UL, 0UL), (frames[0].Frame.V1, frames[0].Frame.V2, frames[0].Frame.V3, frames[0].Frame.V4));
        Assert.Equal(0x06UL, frames[1].Frame.Type);
        Assert.Equal(90UL, frames[1].Frame.Length);

        byte[] ping = QuicVectors.Assignments(QuicVectors.Artworks(9001, "chacha20-poly1305-short-header-packet")[1])["payload plaintext"];
        frames = ReadAll(ping, level: 3);
        Assert.Single(frames);
        Assert.Equal(0x01UL, frames[0].Frame.Type);

        // Each frame written back from its view is the octets it was read from.
        foreach (byte[] payload in new[] { client, server, ping })
        {
            int level = payload == ping ? 3 : 0;
            List<byte> rewritten = new();
            foreach ((_, QuicFrame f, byte[] octets) in ReadAll(payload, level))
            {
                Assert.Equal(Convert.ToHexString(octets), Convert.ToHexString(Write(f)));
                rewritten.AddRange(octets);
            }

            Assert.Equal(Convert.ToHexString(payload), Convert.ToHexString([.. rewritten]));
        }
    }

    /// <summary>
    /// Every frame type, 300 times each with random fields - integers of every size in randomly longer encodings than
    /// needed (legal for a field: RFC 9000 16), octets fields of random lengths, ACK ranges that stay at or above packet 0 -
    /// read in a payload followed by a PING: the library's view equals the model's, field by field, the frame's octets are
    /// the encoding's, and the PING after it is found.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.3-1#1", "RFC9000-12.4-3#2")]
    public void ReadsEveryFrameAsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        Random random = new(4101);
        foreach (ulong type in Types)
        {
            for (int i = 0; i < 300; i++)
            {
                byte[] frame = RandomFrame(random, type, longerEncodings: true);
                bool toEnd = type is 0x30 || (type is >= 0x08 and <= 0x0f && (type & 0x02) == 0);
                byte[] payload = toEnd ? frame : [.. frame, 0x01];
                long expected = QuicModel.ReadFrame(payload, 3, out QuicModel.Frame? model);
                Assert.True(expected == frame.Length, $"model {expected} for {Convert.ToHexString(frame)}");
                (long taken, QuicFrame view) = Read(payload, 3);
                Assert.True(taken == frame.Length, $"{taken} for {Convert.ToHexString(frame)}");
                AssertSame(model!, view);
                if (!toEnd)
                {
                    (long next, QuicFrame pingView) = Read(payload.AsSpan((int)taken).ToArray(), 3);
                    Assert.Equal(1, next);
                    Assert.Equal(0x01UL, pingView.Type);
                }
            }
        }
    }

    /// <summary>
    /// The writer: every frame type with random fields written by the library in every integer's shortest encoding - the
    /// model's encoding octet for octet - and read back to the same view; a frame type in one octet always
    /// (RFC9000-12.4-18#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.4-18#1")]
    public void WritesEveryFrameInItsShortestEncoding()
    {
        Platform.RequireLinuxX64();
        Random random = new(4102);
        foreach (ulong type in Types)
        {
            for (int i = 0; i < 200; i++)
            {
                byte[] encoded = RandomFrame(random, type, longerEncodings: false);
                Assert.Equal(encoded.Length, QuicModel.ReadFrame(encoded, 3, out QuicModel.Frame? model));
                Assert.Equal(Convert.ToHexString(QuicModel.WriteFrame(model!)), Convert.ToHexString(encoded));
                (long taken, QuicFrame view) = Read(encoded, 3);
                Assert.Equal(encoded.Length, taken);
                byte[] written = Write(view);
                Assert.Equal(Convert.ToHexString(encoded), Convert.ToHexString(written));
                Assert.Equal((byte)type, written[0]);                                     // the type: its one octet, first
            }
        }
    }

    /// <summary>
    /// Where frames may appear (RFC 9000 12.4 Table 3, 12.5; RFC 9221 4): each known type in a packet of each encryption
    /// level is read, or refused PROTOCOL_VIOLATION before its fields, exactly as the table says - Initial and Handshake
    /// take PADDING, PING, ACK, CRYPTO and CONNECTION_CLOSE 0x1c alone (0x1d only in 0-RTT and 1-RTT); 0-RTT refuses ACK,
    /// CRYPTO, NEW_TOKEN, PATH_RESPONSE, HANDSHAKE_DONE and, by 12.5's MAY, RETIRE_CONNECTION_ID; DATAGRAM only in 0-RTT and
    /// 1-RTT. A level outside 0-3 permits nothing.
    /// (M4 step 12a) Handshake packets take CONNECTION_CLOSE 0x1c (RFC 9000 17.2.4-6#1) and refuse every other frame
    /// but theirs (17.2.4-6#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.4-12", "RFC9000-12.5-2.1", "RFC9000-12.5-2.2#1", "RFC9000-12.5-2.2#2", "RFC9000-12.5-2.3",
        "RFC9000-12.5-2.4", "RFC9000-12.5-3", "RFC9221-5-3", "RFC9221-6-1")]
    [Requirement("RFC9000-17.2.4-6#1", "RFC9000-17.2.4-6#2")]
    public void RefusesFramesTheirPacketTypeDoesNotTake()
    {
        Platform.RequireLinuxX64();
        Random random = new(4103);
        ulong[] zeroRttRefused = [0x02, 0x03, 0x06, 0x07, 0x19, 0x1b, 0x1e];
        foreach (ulong type in Types)
        {
            byte[] frame = RandomFrame(random, type, longerEncodings: false);
            for (int level = 0; level < 4; level++)
            {
                bool permitted = level switch
                {
                    0 or 2 => type is 0x00 or 0x01 or 0x02 or 0x03 or 0x06 or 0x1c,
                    1 => !zeroRttRefused.Contains(type),
                    _ => true,
                };
                Assert.Equal(permitted, QuicModel.Permitted(type, level));
                (long taken, _) = Read(frame, level);
                Assert.True(permitted ? taken == frame.Length : taken == -QuicModel.ProtocolViolation,
                    $"type {type:x} level {level}: {taken}");
            }

            foreach (int level in new[] { -1, 4, 99 })
            {
                Assert.Equal(-QuicModel.ProtocolViolation, Read(frame, level).Taken);
            }
        }

        // Judged from the type alone: a refused frame whose fields are cut short is still PROTOCOL_VIOLATION.
        Assert.Equal(-QuicModel.ProtocolViolation, Read([0x18], 0).Taken);
        Assert.Equal(-QuicModel.ProtocolViolation, Read([0x06], 1).Taken);
    }

    /// <summary>
    /// The type in one octet (RFC 9000 12.4): each known type sent in two, four or eight octets is PROTOCOL_VIOLATION
    /// (12.4-18#2's MAY, taken); a type the library does not know is FRAME_ENCODING_ERROR (12.4-16) in any length - every
    /// one-octet value from 0x1f to 0x2f and 0x32 to 0x3f, two-octet ones, the largest eight-octet one - and so is a type cut
    /// short.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.4-16", "RFC9000-12.4-18#2")]
    public void TakesEveryTypeInOneOctetAlone()
    {
        Platform.RequireLinuxX64();
        foreach (ulong type in Types)
        {
            foreach (int octets in new[] { 2, 4, 8 })
            {
                List<byte> longer = new();
                QuicModel.PutVarint(longer, type, octets);
                longer.AddRange(new byte[24]);
                Assert.Equal(-QuicModel.ProtocolViolation, Read([.. longer], 3).Taken);
                Assert.Equal(-QuicModel.ProtocolViolation, QuicModel.ReadFrame([.. longer], 3, out _));
            }
        }

        List<ulong> unknown = [.. Enumerable.Range(0x1f, 0x30 - 0x1f).Select(t => (ulong)t), .. Enumerable.Range(0x32, 0x40 - 0x32).Select(t => (ulong)t),
            0x40, 0x3fff, 0x4000, 0x3fffffff, QuicModel.VarintMax];
        foreach (ulong type in unknown)
        {
            foreach (int octets in new[] { 1, 2, 4, 8 })
            {
                if (octets < QuicModel.VarintSize(type))
                {
                    continue;
                }

                List<byte> encoded = new();
                QuicModel.PutVarint(encoded, type, octets);
                encoded.AddRange(new byte[8]);
                Assert.Equal(-QuicModel.FrameEncodingError, Read([.. encoded], 3).Taken);
            }
        }

        foreach (byte[] cut in new byte[][] { [0x40], [0x80, 0, 0], [0xc0, 0, 0, 0, 0, 0, 0] })
        {
            Assert.Equal(-QuicModel.FrameEncodingError, Read(cut, 3).Taken);
        }
    }

    /// <summary>
    /// (M4 step 10e) A type cut short leaves the view's type 0 - RFC 9000 19.19's frame type for an unknown one, which the
    /// connection's CONNECTION_CLOSE then names - never what the view held before: each of the three multi-octet lengths
    /// cut at every length short of it, at every level, into a view filled with 0xA5 first. (Unwritten, the type was the
    /// caller's stack contents, which a connection sent to its peer: the quic_conn fuzzer's tiers disagreed on it once
    /// the receive path's tiers left different contents there.)
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.4-16")]
    public void LeavesTheTypeZeroWhenItIsCutShort()
    {
        Platform.RequireLinuxX64();
        foreach (byte first in new byte[] { 0x40, 0x80, 0xc0 })
        {
            int whole = 1 << (first >> 6);
            for (int length = 1; length < whole; length++)
            {
                byte[] cut = new byte[length];
                cut[0] = first;
                for (int level = 0; level < 4; level++)
                {
                    using GuardedBuffer guarded = new();
                    byte* start = guarded.AtPageEnd(cut);
                    QuicFrame view;
                    new Span<byte>(&view, sizeof(QuicFrame)).Fill(0xA5);
                    long taken = Native.QuicFrameRead(start, (nuint)length, level, &view);
                    Assert.Equal(-QuicModel.FrameEncodingError, taken);
                    Assert.True(view.Type == 0, $"first octet {first:x2}, {length} of {whole}, level {level}: type {view.Type:x}");
                }
            }
        }
    }

    /// <summary>
    /// Every frame of every type cut at every length short of its end: FRAME_ENCODING_ERROR, or - where a frame's end is
    /// the payload's (STREAM without LEN, DATAGRAM 0x30, a PADDING run) - the shorter frame the cut leaves, exactly as the
    /// model reads it. No read passes the cut: each sits against the guard page.
    /// </summary>
    [Fact]
    public void RefusesAFrameCutShort()
    {
        Platform.RequireLinuxX64();
        Random random = new(4104);
        foreach (ulong type in Types)
        {
            for (int i = 0; i < 20; i++)
            {
                byte[] frame = RandomFrame(random, type, longerEncodings: random.Next(2) == 0);
                for (int cut = 1; cut < frame.Length; cut++)
                {
                    byte[] part = frame.AsSpan(0, cut).ToArray();
                    long expected = QuicModel.ReadFrame(part, 3, out QuicModel.Frame? model);
                    (long taken, QuicFrame view) = Read(part, 3);
                    Assert.True(expected == taken, $"type {type:x} cut {cut} of {Convert.ToHexString(frame)}: {taken}, model {expected}");
                    if (taken > 0)
                    {
                        AssertSame(model!, view);
                    }
                    else
                    {
                        Assert.Equal(-QuicModel.FrameEncodingError, taken);
                    }
                }
            }
        }
    }

    /// <summary>
    /// ACK ranges below packet number 0 (RFC9000-19.3.1-14): a First ACK Range past Largest Acknowledged, a Gap that takes
    /// the next range below 0, an ACK Range Length that does, each FRAME_ENCODING_ERROR - and the same frames one less,
    /// reaching packet 0 exactly, read. A Range Count the payload cannot hold is refused at once, however large.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.3.1-14")]
    public void RefusesAckRangesBelowZero()
    {
        Platform.RequireLinuxX64();
        // Largest 10, first range 10: packets 0-10.
        AssertFrame(Ack(10, 10), expectTaken: true);
        AssertFrame(Ack(10, 11), expectTaken: false);
        // Largest 10, first range 2 (8-10), gap 4 (next largest 8 - 4 - 2 = 2), range 2 (0-2).
        AssertFrame(Ack(10, 2, (4, 2)), expectTaken: true);
        AssertFrame(Ack(10, 2, (4, 3)), expectTaken: false);
        AssertFrame(Ack(10, 2, (6, 0)), expectTaken: true);      // next largest 0
        AssertFrame(Ack(10, 2, (7, 0)), expectTaken: false);     // next largest -1
        // A count of 2^62 - 1 with four octets left: refused without walking it.
        List<byte> huge = [0x02, 10, 0, .. VarintBytes(QuicModel.VarintMax), 0, 0, 0, 0, 0];
        Assert.Equal(-QuicModel.FrameEncodingError, Read([.. huge], 3).Taken);
        Assert.Equal(-QuicModel.FrameEncodingError, QuicModel.ReadFrame([.. huge], 3, out _));
        // ACK_ECN with its counts, and cut before them.
        byte[] ecn = [0x03, 5, 0, 0, 5, 1, 2, 3];
        (long taken, QuicFrame view) = Read(ecn, 3);
        Assert.Equal(ecn.Length, taken);
        Assert.Equal((1UL, 2UL, 3UL), (view.Ecn[0], view.Ecn[1], view.Ecn[2]));
        Assert.Equal(-QuicModel.FrameEncodingError, Read(ecn.AsSpan(0, 7).ToArray(), 3).Taken);
    }

    /// <summary>
    /// CRYPTO and STREAM data may not reach past 2^62 - 1 (RFC9000-19.6-7, 19.8-9): an offset and length summing to 2^62 -
    /// 1 are read; to 2^62, FRAME_ENCODING_ERROR (the library's choice of the two codes each row permits), with and without
    /// STREAM's Length field.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.6-7", "RFC9000-19.8-9")]
    public void BoundsCryptoAndStreamDataAt2To62()
    {
        Platform.RequireLinuxX64();
        foreach (int length in new[] { 0, 1, 5 })
        {
            ulong last = QuicModel.VarintMax - (ulong)length;
            byte[] data = new byte[length];
            AssertFrame([0x06, .. VarintBytes(last), .. VarintBytes((ulong)length), .. data], expectTaken: true);
            AssertFrame([0x0e, 4, .. VarintBytes(last), .. VarintBytes((ulong)length), .. data], expectTaken: true);
            AssertFrame([0x0c, 4, .. VarintBytes(last), .. data], expectTaken: true);
            if (length > 0)
            {
                AssertFrame([0x06, .. VarintBytes(last + 1), .. VarintBytes((ulong)length), .. data], expectTaken: false);
                AssertFrame([0x0e, 4, .. VarintBytes(last + 1), .. VarintBytes((ulong)length), .. data], expectTaken: false);
                AssertFrame([0x0c, 4, .. VarintBytes(last + 1), .. data], expectTaken: false);
            }
        }
    }

    /// <summary>An empty NEW_TOKEN (RFC9000-19.7-5.4.1#2) is FRAME_ENCODING_ERROR; a one-octet one is read; the writer
    /// refuses to write an empty one (19.7-5.4.1#1).</summary>
    [Fact]
    [Requirement("RFC9000-19.7-5.4.1#1", "RFC9000-19.7-5.4.1#2")]
    public void RefusesAnEmptyNewToken()
    {
        Platform.RequireLinuxX64();
        AssertFrame([0x07, 0x00], expectTaken: false);
        AssertFrame([0x07, 0x01, 0xaa], expectTaken: true);
        QuicFrame empty = new() { Type = 0x07 };
        Assert.Equal(-1, WriteRaw(empty, 64));
    }

    /// <summary>MAX_STREAMS and STREAMS_BLOCKED, both directions: 2^60 read, 2^60 + 1 FRAME_ENCODING_ERROR
    /// (RFC9000-19.11-5.2.1, 19.14-6.2.1: the library's choice of that row's two codes).
    /// (M4 step 12a) In a frame such a count is RFC 9000 4.6-2's FRAME_ENCODING_ERROR.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.11-5.2.1", "RFC9000-19.14-6.2.1")]
    [Requirement("RFC9000-4.6-2")]
    public void BoundsStreamCountsAt2To60()
    {
        Platform.RequireLinuxX64();
        foreach (byte type in new byte[] { 0x12, 0x13, 0x16, 0x17 })
        {
            AssertFrame([type, .. VarintBytes(1UL << 60)], expectTaken: true);
            AssertFrame([type, .. VarintBytes((1UL << 60) + 1)], expectTaken: false);
            AssertFrame([type, .. VarintBytes(QuicModel.VarintMax)], expectTaken: false);
        }
    }

    /// <summary>
    /// NEW_CONNECTION_ID's own fields (RFC 9000 19.15): an ID of 1 and of 20 octets read, of 0 and 21 FRAME_ENCODING_ERROR
    /// (19.15-5.6.1); Retire Prior To equal to the sequence read, past it FRAME_ENCODING_ERROR (19.15-9#2); the token's 16
    /// octets required after the ID; the writer refuses an ID of 0 or 21 octets.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.15-5.6.1", "RFC9000-19.15-9#2")]
    public void ChecksANewConnectionIdsOwnFields()
    {
        Platform.RequireLinuxX64();
        byte[] token = Enumerable.Range(0x40, 16).Select(i => (byte)i).ToArray();
        foreach (int length in new[] { 0, 1, 8, 20, 21 })
        {
            byte[] id = Enumerable.Range(1, length).Select(i => (byte)i).ToArray();
            AssertFrame([0x18, 5, 3, (byte)length, .. id, .. token], expectTaken: length is >= 1 and <= 20);
        }

        AssertFrame([0x18, 5, 5, 8, .. new byte[8], .. token], expectTaken: true);
        AssertFrame([0x18, 5, 6, 8, .. new byte[8], .. token], expectTaken: false);
        AssertFrame([0x18, 5, 0, 8, .. new byte[8], .. token.AsSpan(0, 15).ToArray()], expectTaken: false);
        AssertFrame([0x18, 5, 0], expectTaken: false);

        fixed (byte* data = new byte[40])
        {
            foreach (int length in new[] { 0, 21 })
            {
                QuicFrame f = new() { Type = 0x18, V1 = 1, Data = data, Length = (ulong)length };
                Assert.Equal(-1, WriteRaw(f, 128));
            }
        }
    }

    /// <summary>
    /// PADDING runs of 1 to 80 octets, followed by a PING or by the payload's end, from every alignment: one view for the
    /// whole run (v1 its octets), then the PING; a 1,500-octet run, and one that fills a page to its guard.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.4-3#2")]
    public void TakesAPaddingRunWhole()
    {
        Platform.RequireLinuxX64();
        for (int run = 1; run <= 80; run++)
        {
            foreach (bool ping in new[] { false, true })
            {
                byte[] payload = new byte[run + (ping ? 1 : 0)];
                if (ping)
                {
                    payload[run] = 0x01;
                }

                (long taken, QuicFrame view) = Read(payload, 0);
                Assert.Equal(run, taken);
                Assert.Equal((ulong)run, view.V1);
            }
        }

        foreach (int run in new[] { 1500, GuardedBuffer.PageSize })
        {
            (long taken, QuicFrame view) = Read(new byte[run], 2);
            Assert.Equal(run, taken);
            Assert.Equal((ulong)run, view.V1);
        }
    }

    /// <summary>
    /// Every length boundary of the variable-length integer (RFC 9000 16, Table 4) - 0, 63, 64, 16,383, 16,384, 2^30 - 1,
    /// 2^30, 2^62 - 1 - written by the library in a MAX_DATA frame and as a CRYPTO frame's offset: the model's shortest
    /// encoding octet for octet, and read back to the same value.
    /// </summary>
    [Fact]
    public void WritesEachIntegerBoundary()
    {
        Platform.RequireLinuxX64();
        ulong[] boundaries = [0, 63, 64, 16383, 16384, (1UL << 30) - 1, 1UL << 30, QuicModel.VarintMax];
        byte data = 0x5a;
        foreach (ulong value in boundaries)
        {
            QuicFrame max = new() { Type = 0x10, V1 = value };
            byte[] written = Write(max);
            List<byte> expected = [0x10];
            QuicModel.PutVarint(expected, value);
            Assert.Equal(Convert.ToHexString([.. expected]), Convert.ToHexString(written));
            Assert.Equal(value, Read(written, 3).View.V1);

            QuicFrame crypto = new() { Type = 0x06, V1 = value, Data = &data, Length = value == QuicModel.VarintMax ? 0UL : 1 };
            written = Write(crypto);
            Assert.Equal(written.Length, Read(written, 3).Taken);
            Assert.Equal(value, Read(written, 3).View.V1);
        }
    }

    /// <summary>An empty payload holds no frame: the reader answers 0 and leaves the view as it was.</summary>
    [Fact]
    public void ReadsNothingFromAnEmptyPayload()
    {
        Platform.RequireLinuxX64();
        QuicFrame view = new() { Type = 0x77, V1 = 5, Length = 9 };
        using GuardedBuffer guarded = new();
        byte* end = guarded.AtPageEnd([]);
        Assert.Equal(0, Native.QuicFrameRead(end, 0, 3, &view));
        Assert.Equal((0x77UL, 5UL, 9UL), (view.Type, view.V1, view.Length));
    }

    /// <summary>
    /// What the writer refuses: an unknown type, an integer past 2^62 - 1, no room (every capacity short of the frame,
    /// each refused), PADDING of 0 octets, PATH_* data not 8 octets.
    /// </summary>
    [Fact]
    public void RefusesWhatTheWriterCannotWrite()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(-1, WriteRaw(new QuicFrame { Type = 0x1f }, 64));
        Assert.Equal(-1, WriteRaw(new QuicFrame { Type = 0x40 }, 64));
        Assert.Equal(-1, WriteRaw(new QuicFrame { Type = 0x10, V1 = QuicModel.VarintMax + 1 }, 64));
        Assert.Equal(-1, WriteRaw(new QuicFrame { Type = 0x00, V1 = 0 }, 64));
        fixed (byte* data = new byte[16])
        {
            Assert.Equal(-1, WriteRaw(new QuicFrame { Type = 0x1a, Data = data, Length = 7 }, 64));
            Assert.Equal(-1, WriteRaw(new QuicFrame { Type = 0x1b, Data = data, Length = 9 }, 64));
        }

        Random random = new(4105);
        foreach (ulong type in Types)
        {
            byte[] encoded = RandomFrame(random, type, longerEncodings: false);
            (_, QuicFrame view) = Read(encoded, 3);
            for (int capacity = 0; capacity < encoded.Length; capacity++)
            {
                Assert.Equal(-1, WriteRaw(view, capacity));
            }

            Assert.Equal(encoded.Length, WriteRaw(view, encoded.Length));
        }
    }

    /// <summary>
    /// Real payloads - sequences of random frames - mutated at random (octets flipped, replaced, cut, inserted) and read frame
    /// by frame at each level: the library and the model agree on every frame's octets or error and on every field, 20,000
    /// payloads in all.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.4-12", "RFC9000-12.4-16")]
    public void JudgesMutatedPayloadsAsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        Random random = new(4106);
        for (int i = 0; i < 20000; i++)
        {
            List<byte> payload = new();
            int count = random.Next(1, 5);
            for (int f = 0; f < count; f++)
            {
                ulong type = Types[random.Next(Types.Length)];
                if (type is 0x30 || (type is >= 0x08 and <= 0x0f && (type & 0x02) == 0))
                {
                    type = 0x01;            // only the last frame may run to the end
                }

                payload.AddRange(RandomFrame(random, type, longerEncodings: random.Next(4) == 0));
            }

            byte[] mutated = Mutate(random, [.. payload]);
            int level = random.Next(4);
            int at = 0;
            while (at < mutated.Length)
            {
                byte[] rest = mutated.AsSpan(at).ToArray();
                long expected = QuicModel.ReadFrame(rest, level, out QuicModel.Frame? model);
                (long taken, QuicFrame view) = Read(rest, level);
                Assert.True(expected == taken, $"level {level} at {at} of {Convert.ToHexString(mutated)}: {taken}, model {expected}");
                if (taken <= 0)
                {
                    break;
                }

                AssertSame(model!, view);
                at += (int)taken;
            }
        }
    }

    /// <summary>
    /// Writes tests/fuzz/quic_codec.c's seeds into the folder HTTPASM_QUIC_CODEC_SEEDS names (explicit: run once, the files
    /// committed). An input is octet 0 (the codec: 0 frames, 1 transport parameters, 2 headers), octet 1 (the level; whether
    /// a server sent them; our IDs' length), then what the codec reads: RFC 9001 Appendix A's payloads and a few frames of
    /// every type at the levels that take them; a client's and a server's full parameters, written by the library; RFC 9001's
    /// and RFC 9369's packets, a coalesced datagram, an unknown version's 1,200-octet datagram. Nothing random beyond a fixed
    /// seed: writing them again changes no committed one.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_QUIC_CODEC_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheCodecFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_QUIC_CODEC_SEEDS")
            ?? throw new InvalidOperationException("HTTPASM_QUIC_CODEC_SEEDS: the seeds' folder (tests/fuzz/seeds/quic_codec)");
        Directory.CreateDirectory(folder);

        void Seed(string name, byte codec, byte parameter, byte[] body) =>
            File.WriteAllBytes(Path.Combine(folder, name + ".bin"), [codec, parameter, .. body]);

        byte[] client = new byte[1162];
        QuicVectors.Hex(QuicVectors.Artworks(9001, "sample-client-initial")[0]).CopyTo(client, 0);
        Seed("frames-rfc9001-a2", 0, 0, client);
        Seed("frames-rfc9001-a3", 0, 0, QuicVectors.Hex(QuicVectors.Artworks(9001, "server-initial")[0]));
        Random random = new(4107);
        for (int level = 0; level < 4; level++)
        {
            List<byte> payload = new();
            foreach (ulong type in Types.Where(t => QuicModel.Permitted(t, level) && t is not 0x30 and not (>= 0x08 and <= 0x0f)))
            {
                payload.AddRange(RandomFrame(random, type, longerEncodings: false));
            }

            Seed($"frames-level{level}", 0, (byte)level, [.. payload]);
        }

        foreach (ulong type in Types)
        {
            Seed($"frames-type{type:x2}", 0, 3, RandomFrame(random, type, longerEncodings: type % 3 == 0));
        }

        foreach (bool server in new[] { false, true })
        {
            byte[] encoded = ParamsSeed(server);
            Seed(server ? "params-server" : "params-client", 1, (byte)(server ? 1 : 0), encoded);
        }

        foreach ((int rfc, string version) in new[] { (9001, "v1"), (9369, "v2") })
        {
            Seed($"headers-{version}-client-initial", 2, 8, QuicVectors.Hex(QuicVectors.Artworks(rfc, "sample-client-initial")[3]));
            Seed($"headers-{version}-server-initial", 2, 8, QuicVectors.Hex(QuicVectors.Artworks(rfc, "server-initial")[3]));
            Seed($"headers-{version}-retry", 2, 8, QuicVectors.Hex(QuicVectors.Artworks(rfc, "retry")[0]));
            Seed($"headers-{version}-short", 2, 0,
                QuicVectors.Assignments(QuicVectors.Artworks(rfc, "chacha20-poly1305-short-header-packet")[3])["packet"]);
        }

        byte[] cid = [1, 2, 3, 4, 5, 6, 7, 8];
        List<byte> coalesced = [0xc0, 0, 0, 0, 1, 8, .. cid, 2, 9, 9, 1, 0xaa, 20, .. new byte[20]];
        coalesced.AddRange([0xe0, 0, 0, 0, 1, 8, .. cid, 2, 9, 9, 30, .. new byte[30]]);
        coalesced.AddRange([0x40, .. cid, .. new byte[33]]);
        Seed("headers-coalesced", 2, 8, [.. coalesced]);
        byte[] unknown = new byte[1200];
        byte[] start = [0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, .. cid, 2, 9, 9];
        start.CopyTo(unknown, 0);
        Seed("headers-unknown-version", 2, 8, unknown);
    }

    /// <summary>A full set of transport parameters, as a client or a server sends them, written by the library.</summary>
    /// <param name="server">Whether a server's (the server-only parameters too).</param>
    /// <returns>The encoding.</returns>
    private static byte[] ParamsSeed(bool server)
    {
        QuicParams p = default;
        p.MaxIdleTimeout = 30000;
        p.MaxUdpPayloadSize = 1472;
        p.InitialMaxData = 1 << 20;
        p.InitialMaxStreamDataBidiLocal = 1 << 18;
        p.InitialMaxStreamDataBidiRemote = 1 << 18;
        p.InitialMaxStreamDataUni = 1 << 16;
        p.InitialMaxStreamsBidi = 100;
        p.InitialMaxStreamsUni = 3;
        p.AckDelayExponent = 3;
        p.MaxAckDelay = 25;
        p.ActiveConnectionIdLimit = 4;
        p.MaxDatagramFrameSize = 65535;
        p.InitialScidLength = 8;
        // 0x01, 0x03-0x0b, 0x0c, 0x0e, 0x0f, version_information, max_datagram_frame_size, grease_quic_bit
        p.Present = 0b1101_1111_1111_1010 | (1UL << 0x11) | (1UL << 0x20) | (1UL << 33);
        if (server)
        {
            p.OriginalDcidLength = 8;
            p.Present |= (1UL << 0x00) | (1UL << 0x02) | (1UL << 0x10);
        }

        p.ReservedId = 31 * 7 + 27;
        byte[] versions = [0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf];
        byte[] output = new byte[1024];
        fixed (byte* v = versions, o = output)
        {
            p.AvailableVersions = v;
            p.AvailableCount = 2;
            p.ChosenVersion = 1;
            long written = Native.QuicParamsWrite(&p, server ? 1 : 0, o, (nuint)output.Length);
            Assert.True(written > 0, $"params {written}");
            return output.AsSpan(0, (int)written).ToArray();
        }
    }

    /// <summary>Reads one frame of payload, placed against a guard page, at a level.</summary>
    /// <param name="payload">The payload's rest (at most a page).</param>
    /// <param name="level">The packet's encryption level.</param>
    /// <returns>The reader's answer and its view (its octets field rebased onto a pinned copy of the payload).</returns>
    private static (long Taken, QuicFrame View) Read(byte[] payload, int level)
    {
        using GuardedBuffer guarded = new();
        byte* start = guarded.AtPageEnd(payload);
        QuicFrame view;
        long taken = Native.QuicFrameRead(start, (nuint)payload.Length, level, &view);

        // The view's octets field points into the guarded copy, which is unmapped at the end of this call: rebase it onto
        // a pinned copy the caller can read.
        if (taken > 0 && view.Data != null)
        {
            long offset = view.Data - start;
            fixed (byte* copy = PinnedCopies.Of(payload))
            {
                view.Data = copy + offset;      // (pinned on the pinned object heap: valid past this block)
            }
        }

        return (taken, view);
    }

    /// <summary>Reads every frame of a payload at a level, asserting each succeeds.</summary>
    /// <param name="payload">The payload.</param>
    /// <param name="level">The packet's encryption level.</param>
    /// <returns>Each frame's octets taken, its view and its octets.</returns>
    private static List<(long Taken, QuicFrame Frame, byte[] Octets)> ReadAll(byte[] payload, int level)
    {
        List<(long, QuicFrame, byte[])> frames = new();
        int at = 0;
        while (at < payload.Length)
        {
            byte[] rest = payload.AsSpan(at).ToArray();
            (long taken, QuicFrame view) = Read(rest, level);
            Assert.True(taken > 0, $"at {at}: {taken}");
            frames.Add((taken, view, rest.AsSpan(0, (int)taken).ToArray()));
            at += (int)taken;
        }

        return frames;
    }

    /// <summary>Writes a view with the library into a buffer of the frame's own size or more.</summary>
    /// <param name="view">The frame.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Write(QuicFrame view)
    {
        byte[] output = new byte[8192];
        fixed (byte* o = output)
        {
            long written = Native.QuicFrameWrite(&view, o, (nuint)output.Length);
            Assert.True(written > 0, $"write {written}");
            return output.AsSpan(0, (int)written).ToArray();
        }
    }

    /// <summary>Writes a view with the library into a buffer of exactly capacity octets against a guard page.</summary>
    /// <param name="view">The frame.</param>
    /// <param name="capacity">The room.</param>
    /// <returns>The writer's answer.</returns>
    private static long WriteRaw(QuicFrame view, int capacity)
    {
        using GuardedBuffer guarded = new();
        byte* output = guarded.AtPageEnd(new byte[capacity]);
        return Native.QuicFrameWrite(&view, output, (nuint)capacity);
    }

    /// <summary>Asserts the library and the model read a whole frame alike, or refuse it alike (FRAME_ENCODING_ERROR).</summary>
    /// <param name="frame">The frame's octets, alone.</param>
    /// <param name="expectTaken">Whether it should be read.</param>
    private static void AssertFrame(byte[] frame, bool expectTaken)
    {
        long expected = QuicModel.ReadFrame(frame, 3, out QuicModel.Frame? model);
        (long taken, QuicFrame view) = Read(frame, 3);
        Assert.Equal(expected, taken);
        Assert.Equal(expectTaken ? frame.Length : -QuicModel.FrameEncodingError, taken);
        if (expectTaken)
        {
            AssertSame(model!, view);
        }
    }

    /// <summary>Asserts the library's view holds the model's frame, field by field (octets fields by content).</summary>
    /// <param name="model">The model's frame.</param>
    /// <param name="view">The library's view.</param>
    private static void AssertSame(QuicModel.Frame model, QuicFrame view)
    {
        string where = model.ToString();
        Assert.True(model.Type == view.Type, where);
        Assert.True((model.V1, model.V2, model.V3, model.V4) == (view.V1, view.V2, view.V3, view.V4),
            $"{where}: {view.V1} {view.V2} {view.V3} {view.V4}");
        Assert.True((model.Ecn[0], model.Ecn[1], model.Ecn[2]) == (view.Ecn[0], view.Ecn[1], view.Ecn[2]), where);
        if (model.Data is null)
        {
            Assert.True(view.Data == null && view.Length == 0, where);
            return;
        }

        Assert.True(view.Data != null, where);
        Assert.Equal(Convert.ToHexString(model.Data), Convert.ToHexString(new ReadOnlySpan<byte>(view.Data, (int)view.Length)));
        if (model.Token is not null)
        {
            Assert.Equal(Convert.ToHexString(model.Token), Convert.ToHexString(new ReadOnlySpan<byte>(view.Data + view.Length, 16)));
        }
    }

    /// <summary>The shortest encoding of a value, as octets.</summary>
    /// <param name="value">The integer.</param>
    /// <returns>Its encoding.</returns>
    private static byte[] VarintBytes(ulong value)
    {
        List<byte> o = new();
        QuicModel.PutVarint(o, value);
        return [.. o];
    }

    /// <summary>An ACK frame with a largest, a first range and (gap, length) ranges, shortest encodings.</summary>
    /// <param name="largest">Largest Acknowledged.</param>
    /// <param name="first">First ACK Range.</param>
    /// <param name="ranges">The further ranges.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Ack(ulong largest, ulong first, params (ulong Gap, ulong Length)[] ranges)
    {
        List<byte> o = [0x02];
        QuicModel.PutVarint(o, largest);
        QuicModel.PutVarint(o, 0);
        QuicModel.PutVarint(o, (ulong)ranges.Length);
        QuicModel.PutVarint(o, first);
        foreach ((ulong gap, ulong length) in ranges)
        {
            QuicModel.PutVarint(o, gap);
            QuicModel.PutVarint(o, length);
        }

        return [.. o];
    }

    /// <summary>
    /// A random valid frame of a type: random integers of every size, put in their shortest encodings or (when asked) in
    /// randomly longer ones; octets fields of random lengths; ACK ranges that keep every packet number at or above 0; values
    /// within every rule of RFC 9000 19.
    /// </summary>
    /// <param name="random">The source.</param>
    /// <param name="type">The frame type.</param>
    /// <param name="longerEncodings">Whether fields may take longer encodings than needed.</param>
    /// <returns>The frame's octets.</returns>
    private static byte[] RandomFrame(Random random, ulong type, bool longerEncodings)
    {
        List<byte> o = [(byte)type];

        void Put(ulong value)
        {
            int size = QuicModel.VarintSize(value);
            if (longerEncodings)
            {
                int[] sizes = new[] { 1, 2, 4, 8 }.Where(s => s >= size).ToArray();
                size = sizes[random.Next(sizes.Length)];
            }

            QuicModel.PutVarint(o, value, size);
        }

        ulong Any(ulong max = QuicModel.VarintMax) => random.Next(5) switch
        {
            0 => (ulong)random.Next(64) % (max + 1),
            1 => (ulong)random.Next(16384) % (max + 1),
            2 => (ulong)random.NextInt64(1L << 30) % (max + 1),
            3 => max,
            _ => (ulong)random.NextInt64(long.MaxValue) % (max + 1),
        };

        byte[] Bytes(int max) => Enumerable.Range(0, random.Next(max + 1)).Select(_ => (byte)random.Next(256)).ToArray();

        switch (type)
        {
            case 0x00:
                o.AddRange(new byte[random.Next(30)]);
                break;
            case 0x01:
            case 0x1e:
                break;
            case 0x02:
            case 0x03:
            {
                ulong largest = Any();
                ulong first = Any(largest);
                ulong smallest = largest - first;
                List<(ulong, ulong)> ranges = new();
                while (random.Next(3) != 0 && smallest >= 2)
                {
                    ulong gap = Any(smallest - 2);
                    ulong next = smallest - gap - 2;
                    ulong length = Any(next);
                    ranges.Add((gap, length));
                    smallest = next - length;
                }

                Put(largest);
                Put(Any());
                Put((ulong)ranges.Count);
                Put(first);
                foreach ((ulong gap, ulong length) in ranges)
                {
                    Put(gap);
                    Put(length);
                }

                if (type == 0x03)
                {
                    Put(Any());
                    Put(Any());
                    Put(Any());
                }

                break;
            }

            case 0x04:
                Put(Any());
                Put(Any());
                Put(Any());
                break;
            case 0x05:
            case 0x11:
            case 0x15:
                Put(Any());
                Put(Any());
                break;
            case 0x06:
            {
                byte[] data = Bytes(40);
                Put(Any(QuicModel.VarintMax - (ulong)data.Length));
                Put((ulong)data.Length);
                o.AddRange(data);
                break;
            }

            case 0x07:
            {
                byte[] token = Bytes(40);
                if (token.Length == 0)
                {
                    token = [0x5a];
                }

                Put((ulong)token.Length);
                o.AddRange(token);
                break;
            }

            case >= 0x08 and <= 0x0f:
            {
                byte[] data = Bytes(40);
                Put(Any());
                if ((type & 0x04) != 0)
                {
                    Put(Any(QuicModel.VarintMax - (ulong)data.Length));
                }

                if ((type & 0x02) != 0)
                {
                    Put((ulong)data.Length);
                }

                o.AddRange(data);
                break;
            }

            case 0x10:
            case 0x14:
            case 0x19:
                Put(Any());
                break;
            case 0x12:
            case 0x13:
            case 0x16:
            case 0x17:
                Put(Any(1UL << 60));
                break;
            case 0x18:
            {
                ulong sequence = Any();
                Put(sequence);
                Put(Any(sequence));
                int length = random.Next(1, 21);
                o.Add((byte)length);
                o.AddRange(Enumerable.Range(0, length + 16).Select(_ => (byte)random.Next(256)));
                break;
            }

            case 0x1a:
            case 0x1b:
                o.AddRange(Enumerable.Range(0, 8).Select(_ => (byte)random.Next(256)));
                break;
            case 0x1c:
            case 0x1d:
            {
                Put(Any());
                if (type == 0x1c)
                {
                    Put(Any());
                }

                byte[] reason = Bytes(30);
                Put((ulong)reason.Length);
                o.AddRange(reason);
                break;
            }

            case 0x30:
                o.AddRange(Bytes(40));
                break;
            case 0x31:
            {
                byte[] data = Bytes(40);
                Put((ulong)data.Length);
                o.AddRange(data);
                break;
            }
        }

        return [.. o];
    }

    /// <summary>One to three random mutations of octets: a flip, a replacement, a cut, an insertion.</summary>
    /// <param name="random">The source.</param>
    /// <param name="input">The octets.</param>
    /// <returns>The mutated copy.</returns>
    private static byte[] Mutate(Random random, byte[] input)
    {
        List<byte> o = [.. input];
        int count = random.Next(1, 4);
        for (int i = 0; i < count && o.Count > 0; i++)
        {
            int at = random.Next(o.Count);
            switch (random.Next(4))
            {
                case 0:
                    o[at] ^= (byte)(1 << random.Next(8));
                    break;
                case 1:
                    o[at] = (byte)random.Next(256);
                    break;
                case 2:
                    o.RemoveRange(at, o.Count - at);
                    break;
                default:
                    o.Insert(at, (byte)random.Next(256));
                    break;
            }
        }

        return [.. o];
    }
}
