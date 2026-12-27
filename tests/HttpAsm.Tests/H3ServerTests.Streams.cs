using System.Collections.Concurrent;

namespace HttpAsm.Tests;

/// <summary>(M4 step 7c) The engine's unidirectional streams and connection errors: the peer's control stream and its
/// frames (RFC 9114 6.2.1, 7.2), the QPACK streams both ways (RFC 9204 4.2-4.4), critical streams closed or stopped, a
/// second instance of one, streams of unknown types, and what the peer's transport parameters must allow.</summary>
public sealed partial class H3ServerTests
{
    /// <summary>
    /// (M5's client, C4g) An upload of 512 KiB whose first packet the network loses, every copy of it, until the server acknowledged 500,000 octets
    /// behind it: the server holds them, sixteen times what config.reassembly has for them, in memory of its configuration's room, or of the
    /// heap where that names none, and the handler sees the body whole once the first octets came. (Until 2026-12-23 a server held 32 KiB and
    /// dropped the rest unacknowledged: .NET's client, which sends new data before what it lost, waited for ever.)
    /// </summary>
    /// <param name="own">The configuration names a room of its own.</param>
    /// <returns>A task.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9000-2.2-2")]
    public async Task HoldsAnUploadBehindALostPacket(bool own)
    {
        Platform.RequireLinuxX64();
        using var room = new RoomKeeper();
        using QuicServerConfig quic = OfOneMiB(own ? room : null);
        byte[] body = HttpsServerTests.Pattern(512 * 1024);
        byte[]? seen = null;
        using (var server = new TestServer(x =>
        {
            seen = x.Body;
            x.Respond(200, "whole");
        }, workers: 1, edit: quic.Options()))
        {
            using var client = new H3Client(server.Port);
            Assert.True(client.Connect());
            var lost = new FirstLost(client.Quic.Connection, true, 0, 500_000);
            client.Quic.DropOutgoing = lost.Judge;
            Assert.Equal(0UL, client.Send(H3Client.Request("POST", "/up"), body));
            Assert.Equal("whole", client.Await(0, 60_000).Text);                // (each copy that is lost halves the client's window: it goes a few packets at a time, a busy machine's round trip for each few)
            Assert.True(lost.Passed && lost.Lost > 0, $"{lost.Lost} lost, passed: {lost.Passed}");
            Assert.True(body.AsSpan().SequenceEqual(seen), $"the body differs at {body.AsSpan().CommonPrefixLength(seen)}");
            await StopPromptly(server, client, TestContext.Current.CancellationToken);
        }

        Assert.Equal(own, room.Asked.Count > 0);
        Assert.Equal(0, room.Out);
        Assert.Empty(room.Failures);
    }

    /// <summary>A configuration that lets 1 MiB of a request, and of a connection, come before it is read.</summary>
    /// <param name="room">Its room (null: it names none).</param>
    /// <returns>The configuration.</returns>
    private static unsafe QuicServerConfig OfOneMiB(RoomKeeper? room) => H3Config(c =>
    {
        c->Params.InitialMaxData = 1 << 20;
        c->Params.InitialMaxStreamDataBidiRemote = 1 << 20;
        room?.Settings(c);
    });

    /// <summary>A second control stream, QPACK encoder stream or QPACK decoder stream from the client is a connection error
    /// (H3_STREAM_CREATION_ERROR: RFC9114-6.2.1-2#3, RFC9204-4.2-3#2), as is a push stream from a client
    /// (RFC9114-6.2.2-3).</summary>
    /// <param name="type">The stream type sent twice (or the push stream's, once).</param>
    [Theory]
    [InlineData(H3.ControlStream)]
    [InlineData(H3.EncoderStream)]
    [InlineData(H3.DecoderStream)]
    [InlineData(H3.PushStream)]
    [Requirement("RFC9114-6.2.1-2#3")]
    [Requirement("RFC9114-6.2.2-3")]
    [Requirement("RFC9204-4.2-3#2")]
    [Requirement("RFC9204-4.2-7")]
    public unsafe void ClosesOnASecondCriticalStream(ulong type)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config(c => c->Params.InitialMaxStreamsUni = 8);
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, configure: c => c->Params.InitialMaxStreamsUni = 8);
        Assert.True(client.Connect());
        byte[] first = type == H3.ControlStream ? H3Wire.Join(H3Wire.Varint(type), H3Wire.Settings()) : H3Wire.Varint(type);
        if (type is H3.EncoderStream or H3.DecoderStream)
        {
            client.OpenUni(first);                                  // the first is welcome
            client.Quic.Run(50);
            Assert.Null(client.Closed);
        }

        client.OpenUni(first);
        QuicSeen closed = client.AwaitClose();
        Assert.Equal((ulong)H3Codes.StreamCreationError, closed.A);
    }

    /// <summary>A critical stream of the client's - its control stream, its QPACK streams - that ends or is reset closes
    /// the connection (H3_CLOSED_CRITICAL_STREAM: RFC9114-6.2.1-2#6, RFC9204-4.2-4#3); so does a STOP_SENDING on one of
    /// the server's own (RFC9114-6.2.1-2#5, RFC9204-4.2-4#2: the core reset it).</summary>
    /// <param name="type">The stream's type: control, encoder, decoder.</param>
    /// <param name="how">"fin", "reset", or "stop" (the server's stream of that type).</param>
    [Theory]
    [InlineData(H3.ControlStream, "fin")]
    [InlineData(H3.ControlStream, "reset")]
    [InlineData(H3.EncoderStream, "fin")]
    [InlineData(H3.EncoderStream, "reset")]
    [InlineData(H3.DecoderStream, "fin")]
    [InlineData(H3.DecoderStream, "reset")]
    [InlineData(H3.ControlStream, "stop")]
    [InlineData(H3.DecoderStream, "stop")]
    [Requirement("RFC9114-6.2.1-2#4")]
    [Requirement("RFC9114-6.2.1-2#5")]
    [Requirement("RFC9114-6.2.1-2#6")]
    [Requirement("RFC9204-4.2-4#1")]
    [Requirement("RFC9204-4.2-4#2")]
    [Requirement("RFC9204-4.2-4#3")]
    public unsafe void ClosesWhenACriticalStreamCloses(ulong type, string how)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config(c => c->Params.InitialMaxStreamsUni = 8);
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, configure: c => c->Params.InitialMaxStreamsUni = 8);
        Assert.True(client.Connect());
        client.AwaitSettings();
        if (how == "stop")
        {
            ulong ours = client.ServerStreams().Single(s => s.Value[0] == type).Key;
            Assert.Equal(0, client.Quic.Connection.StopStream(ours, H3Codes.NoError));
        }
        else
        {
            ulong stream = type == H3.ControlStream ? client.Control!.Value : client.OpenUni(H3Wire.Varint(type));
            client.Quic.Run(50);
            if (how == "fin")
            {
                client.Write(stream, [], fin: true);
            }
            else
            {
                Assert.Equal(0, client.Quic.Connection.ResetStream(stream, H3Codes.NoError));
            }
        }

        QuicSeen closed = client.AwaitClose();
        Assert.Equal((ulong)H3Codes.ClosedCriticalStream, closed.A);
    }

    /// <summary>Unidirectional streams of unknown or reserved types (RFC 9114 6.2, 6.2.3) are no error (6.2-7#3): each is
    /// stopped with H3_STREAM_CREATION_ERROR (6.2-7#1, #2) and forgotten; one that ends or is reset before its type came
    /// is tolerated (6.2-10); requests are served all along. One whose type, the octets after it and its FIN come in a
    /// single STREAM event is forgotten at its type, the rest of the event with it - nothing is read on (its reader went
    /// with it: reading on and taking its FIN would free it twice, mutation testing's UD3 of step 7c, which glibc's
    /// double-free check turns into an abort); its stop the core sends no more, every octet having come.</summary>
    [Fact]
    [Requirement("RFC9114-6.2-7#1")]
    [Requirement("RFC9114-6.2-7#2")]
    [Requirement("RFC9114-6.2-7#3")]
    [Requirement("RFC9114-6.2-10")]
    [Requirement("RFC9114-6.2.3-1#2")]
    [Requirement("RFC9114-9-4#2")]
    public unsafe void StopsStreamsOfUnknownTypes()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config(c => c->Params.InitialMaxStreamsUni = 16);
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, configure: c => c->Params.InitialMaxStreamsUni = 16);
        Assert.True(client.Connect());
        ulong reserved = client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.Grease(3)), "what follows means nothing"u8.ToArray()));
        ulong unknown = client.OpenUni(H3Wire.Varint(0x1234, 4));
        ulong endsEarly = client.OpenUni([0x40], fin: true);          // the first octet of a two-octet type, then its FIN
        ulong resetEarly = client.OpenUni([]);
        ulong whole = client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.Grease(5)), "its type, these octets and its FIN at once"u8.ToArray()),
            fin: true);
        client.Quic.Flush();
        Assert.Equal(0, client.Quic.Connection.ResetStream(resetEarly, 0x21));
        client.Quic.Pump(() => new[] { reserved, unknown }.All(s => client.Quic.Connection.Events.Any(e =>
            e.Kind == QuicApi.EventStopSending && e.A == s)), what: "the two STOP_SENDINGs");
        foreach (ulong s in new[] { reserved, unknown })
        {
            Assert.Equal((ulong)H3Codes.StreamCreationError, client.Quic.Connection.Events.First(e =>
                e.Kind == QuicApi.EventStopSending && e.A == s).B);
        }

        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/")).Code);
        Assert.Null(client.Closed);
        _ = endsEarly;
        _ = whole;
    }

    /// <summary>The server's decoder stream tells the client's encoder of its insertions at once (RFC 9204 2.2.2.3's
    /// timeliest feedback: an Insert Count Increment after each event of the encoder stream, RFC 9204 4.4.3) - not only
    /// when a section referencing them is acknowledged: two insertions no request references raise the increments to 2
    /// with no request sent. (Mutation testing's EI4 of step 7c held the increment back until the next section's
    /// decode: every other test referenced its entries, and a Section Acknowledgment tells the encoder as much.)</summary>
    [Fact]
    [Requirement("RFC9204-4.2-6")]
    public void AcknowledgesInsertionsAtOnce()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        client.AwaitSettings();
        client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.EncoderStream), QpackWire.SetCapacity(4096),
            QpackWire.InsertLiteralName("x-first", "one"), QpackWire.InsertLiteralName("x-second", "two")));
        client.Quic.Flush();
        client.Quic.Pump(() => ServerDecoderStream(client).Increments >= 2, what: "the insertions' Insert Count Increment");
        (List<ulong> acknowledged, List<ulong> cancelled, ulong increments) = ServerDecoderStream(client);
        Assert.Equal(2UL, increments);
        Assert.Empty(acknowledged);
        Assert.Empty(cancelled);
        Assert.Null(client.Closed);
    }

    /// <summary>The control stream's frames (RFC 9114 7.2): its first must be SETTINGS (H3_MISSING_SETTINGS, 6.2.1-2#2),
    /// a second SETTINGS is H3_FRAME_UNEXPECTED (7.2.4-2#3), as is DATA there (7.2.1-2#2); a client's GOAWAY may repeat or
    /// fall but never rise (H3_ID_ERROR, 5.2-7#3); MAX_PUSH_ID may rise but never fall (7.2.7-6); a CANCEL_PUSH names a
    /// push never promised (7.2.3-8).</summary>
    /// <param name="frames">What the control stream carries after its type.</param>
    /// <param name="code">The connection error, or 0 when the connection lives on.</param>
    [Theory]
    [InlineData("goaway", 0)]
    [InlineData("data", H3Codes.MissingSettings)]
    [InlineData("settings-twice", H3Codes.FrameUnexpected)]
    [InlineData("data-after", H3Codes.FrameUnexpected)]
    [InlineData("goaway-rises", H3Codes.IdError)]
    [InlineData("max-push", 0)]
    [InlineData("max-push-falls", H3Codes.IdError)]
    [InlineData("cancel-push", H3Codes.IdError)]
    [Requirement("RFC9114-5.2-7#3")]
    [Requirement("RFC9114-5.2-9")]
    [Requirement("RFC9114-6.2.1-2#2")]
    [Requirement("RFC9114-7.2.1-2#2")]
    [Requirement("RFC9114-7.2.3-7")]
    [Requirement("RFC9114-7.2.3-8")]
    [Requirement("RFC9114-7.2.4-2#3")]
    [Requirement("RFC9114-7.2.7-6")]
    public void ChecksTheControlStreamsFrames(string frames, int code)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Quic.Connect());
        byte[] settings = H3Wire.Settings((H3.MaxFieldSectionSize, 100_000));
        byte[] payload = frames switch
        {
            "goaway" => H3Wire.Join(settings, H3Wire.Value(H3.Goaway, 8), H3Wire.Value(H3.Goaway, 8), H3Wire.Value(H3.Goaway, 4)),
            "data" => H3Wire.Frame(H3.Data, "x"u8),
            "settings-twice" => H3Wire.Join(settings, settings),
            "data-after" => H3Wire.Join(settings, H3Wire.Frame(H3.Data, "x"u8)),
            "goaway-rises" => H3Wire.Join(settings, H3Wire.Value(H3.Goaway, 4), H3Wire.Value(H3.Goaway, 5)),
            "max-push" => H3Wire.Join(settings, H3Wire.Value(H3.MaxPushId, 3), H3Wire.Value(H3.MaxPushId, 3), H3Wire.Value(H3.MaxPushId, 9)),
            "max-push-falls" => H3Wire.Join(settings, H3Wire.Value(H3.MaxPushId, 3), H3Wire.Value(H3.MaxPushId, 2)),
            _ => H3Wire.Join(settings, H3Wire.Value(H3.MaxPushId, 3), H3Wire.Value(H3.CancelPush, 1)),
        };
        client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.ControlStream), payload));
        if (code == 0)
        {
            Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/")).Code);
            Assert.Null(client.Closed);
            return;
        }

        QuicSeen closed = client.AwaitClose();
        Assert.Equal((ulong)code, closed.A);
    }

    /// <summary>The client's QPACK dynamic table (RFC 9204 2.1-4.4): its encoder stream feeds the server's decoder - its
    /// instructions cut at every octet among STREAM events, the rest of one waiting for the octets that complete it - and
    /// sections referencing the table decode; the server's decoder stream tells the client's encoder each acknowledged
    /// section and the insertions (its Known Received Count rises to every entry).</summary>
    [Fact]
    [Requirement("RFC9204-2.2.2.1-1")]
    [Requirement("RFC9204-4.2-6")]
    [Requirement("RFC9204-3.2.3-1")]
    public void DecodesAgainstTheClientsDynamicTable()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        var seen = new ConcurrentBag<string>();
        using var server = new TestServer(x =>
        {
            seen.Add(x.Field("x-token") ?? "");
            x.Respond(200, x.Field("x-token") ?? "");
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, dynamicTable: 4096);
        Assert.True(client.Connect());
        client.AwaitSettings();
        client.Encoder.Settings(4096, 0);                          // the server's SETTINGS: its table, no blocked stream
        for (int round = 0; round < 3; round++)
        {
            // The first round's insertions go an octet at a time, each its own STREAM event: the server's decoder takes
            // each instruction only once whole, the rest waiting in its tail.
            client.InsertOctetByOctet = round == 0;
            List<HpackField> fields = H3Client.Request("GET", "/dyn", ("x-token", $"value-{round % 2}"), ("x-same", "repeated"));
            ulong stream = client.NewStream();
            byte[] head = client.Headers(stream, fields);
            client.Quic.Flush();
            client.Write(stream, head, fin: true);
            H3Answer answer = client.Await(stream);
            Assert.Equal($"value-{round % 2}", answer.Text);
            client.Quic.Pump(() => { client.FeedServerDecoderStream(); return client.Encoder.Table().Known == client.Encoder.Table().Inserted; },
                what: "the server's acknowledgments");
        }

        QpackEncoderState table = client.Encoder.Table();
        Assert.True(table.Inserted > 0);
        Assert.Equal(table.Inserted, table.Known);
    }

    /// <summary>A section that references an entry the server's decoder does not have yet would block - and this server
    /// allows no blocked stream (SETTINGS_QPACK_BLOCKED_STREAMS 0): QPACK_DECOMPRESSION_FAILED (RFC9204-2.1.2-4#2).</summary>
    [Fact]
    [Requirement("RFC9204-2.1.2-4#2")]
    [Requirement("RFC9204-2.2.1-2")]
    public void ClosesOnASectionThatWouldBlock()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var encoder = new QpackEncoder(4096, 64, Abi.QpackDynamic);
        Assert.Equal(0, encoder.Settings(4096, 16));                // as if the server allowed blocked streams
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        ulong stream = client.NewStream();
        byte[] section = encoder.Encode(stream, H3Client.Request("GET", "/", ("x-new", "inserted-now")));
        // The section goes; its insertions never do.
        client.Write(stream, H3Wire.Frame(H3.Headers, section), fin: true);
        Assert.Equal((ulong)H3Codes.QpackDecompressionFailed, client.AwaitClose().A);
    }

    /// <summary>A section holding a value too large to decode (an integer past 62 bits) is that stream's error alone
    /// (RFC9204-7.4-3): reset and stopped with QPACK_DECOMPRESSION_FAILED, the connection serving on; an instruction the
    /// decoder refuses on the encoder stream - an entry past the table's capacity - is QPACK_ENCODER_STREAM_ERROR for the
    /// connection (RFC9204-3.2.2-2#2).</summary>
    [Fact]
    [Requirement("RFC9204-7.4-3")]
    [Requirement("RFC9204-3.2.2-2#2")]
    [Requirement("RFC9204-4.3.1-3#2")]
    public void RefusesWhatQpackCannotTake()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        byte[] tooLarge = [0x00, 0x00, 0xFF, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
        ulong stream = client.Open(H3Wire.Frame(H3.Headers, tooLarge), fin: false);
        H3Answer answer = client.Await(stream);
        Assert.Equal((ulong)H3Codes.QpackDecompressionFailed, answer.Reset);
        client.Quic.Pump(() => client.Answer(stream).Stopped is not null, what: "the STOP_SENDING");
        Assert.Equal((ulong)H3Codes.QpackDecompressionFailed, client.Answer(stream).Stopped);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/")).Code);
        // A capacity past the server's maximum (4,096) on the encoder stream.
        client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.EncoderStream), QpackWire.SetCapacity(4097)));
        Assert.Equal((ulong)H3Codes.QpackEncoderStreamError, client.AwaitClose().A);
    }

    /// <summary>The client's decoder stream, to the server's encoder (RFC 9204 4.4): the server's sections reference no
    /// dynamic entry, so a Stream Cancellation - even one cut among STREAM events - changes nothing, while a Section
    /// Acknowledgment (RFC9204-4.4.1-4) or an Insert Count Increment (4.4.3-3) is QPACK_DECODER_STREAM_ERROR - also one
    /// cut after its first octet (its prefix full, so more must come), which the encoder refuses only once it is whole:
    /// from the hold, the octets that completed it in the next event.</summary>
    /// <param name="instruction">What the decoder stream carries after the cancellations.</param>
    [Theory]
    [InlineData("none")]
    [InlineData("acknowledgment")]
    [InlineData("increment")]
    [InlineData("acknowledgment-cut")]
    [InlineData("increment-cut")]
    [Requirement("RFC9204-4.4.1-4")]
    [Requirement("RFC9204-4.4.3-3")]
    [Requirement("RFC9204-2.2.2.2-1")]
    public void ChecksTheClientsDecoderStream(string instruction)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        // Stream Cancellations (01, a 6-bit stream ID). One written long - stream 63 with its nine continuation octets,
        // the longest an instruction not whole can be - is cut among three STREAM events: its first three octets after a
        // whole one (held), four more (the hold takes them all: still not whole), then the rest with 20 whole ones after
        // (more than the hold's room: it takes what fits, the event's remainder read where the instruction ended). Then
        // one cut after its prefix octet, completed by an event of its last octet alone; then one whole.
        byte[] longCancel = [0x7F, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
        byte[] cancel8 = QpackWire.Integer(8, 6, 0x40);
        ulong decoder = client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.DecoderStream), QpackWire.Integer(4, 6, 0x40), longCancel[..3]));
        client.Quic.Flush();
        client.Write(decoder, longCancel[3..7]);
        client.Quic.Flush();
        client.Write(decoder, H3Wire.Join(longCancel[7..], [.. Enumerable.Range(0, 20).SelectMany(_ => cancel8)]));
        client.Quic.Flush();
        client.Write(decoder, [0x7F]);
        client.Quic.Flush();
        client.Write(decoder, [0x00]);                              // 63 + 0: stream 63 again
        client.Quic.Flush();
        client.Write(decoder, QpackWire.Integer(12, 6, 0x40));
        client.Quic.Run(50);
        Assert.Null(client.Closed);
        if (instruction == "none")
        {
            Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/")).Code);
            return;
        }

        if (instruction.EndsWith("-cut", StringComparison.Ordinal))
        {
            // The first octet alone - a Section Acknowledgment's 7-bit prefix full (127 and more), an Insert Count
            // Increment's 6-bit one (63 and more) - held, the connection alive; then its last octet in an event of its own.
            bool acknowledgment = instruction == "acknowledgment-cut";
            client.Write(decoder, [acknowledgment ? (byte)0xFF : (byte)0x3F]);
            client.Quic.Flush();
            client.Quic.Run(30);
            Assert.Null(client.Closed);
            client.Write(decoder, [acknowledgment ? (byte)0x00 : (byte)0x05]);
            Assert.Equal((ulong)H3Codes.QpackDecoderStreamError, client.AwaitClose().A);
            return;
        }

        client.Write(decoder, instruction == "acknowledgment" ? QpackWire.Integer(0, 7, 0x80) : QpackWire.Integer(1, 6, 0x00));
        Assert.Equal((ulong)H3Codes.QpackDecoderStreamError, client.AwaitClose().A);
    }

    /// <summary>A client whose transport parameters let the server open fewer than the two unidirectional streams it
    /// needs (RFC9114-6.2-5#1 asks every endpoint for three) gets the connection closed with H3_GENERAL_PROTOCOL_ERROR:
    /// HTTP/3 cannot run.</summary>
    /// <param name="streams">initial_max_streams_uni the client sends.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [Requirement("RFC9114-6.2-5#1")]
    public unsafe void ClosesWhenThePeerAllowsTooFewStreams(int streams)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, configure: c => c->Params.InitialMaxStreamsUni = (ulong)streams);
        Assert.True(client.Quic.Connect());
        Assert.Equal((ulong)H3Codes.GeneralProtocolError, client.AwaitClose().A);
    }

    /// <summary>A 0-RTT context of the caller's own, for <see cref="RefusesAConfigurationWithoutRoomForTheClientsStreams"/>'s
    /// "own-context": pinned, because the QUIC configuration keeps its address (a connection's accept copies the octets
    /// from it) and the configuration's init accepts it - create alone refuses it, for being there at all; its content
    /// is no matter.</summary>
    private static readonly byte[] OwnContext = GC.AllocateArray<byte>(8, pinned: true);

    /// <summary>The server's own side of the same rule: a server that offers HTTP/3 must let the client open its three
    /// unidirectional streams - control, QPACK encoder, QPACK decoder (RFC9114-6.2-5#1) - with 1,024 octets of credit
    /// each (#2). Create refuses (-EINVAL) parameters that allow fewer streams or less credit, or that leave either
    /// parameter out (the client then reads 0); it takes exactly 3 and 1,024 (and HTTP/3 runs on them), and anything from
    /// a server that offers no "h3" - hq-interop alone, or a draft's "h3-29", whose first two octets are not the name.
    /// The ALPN list is read whole: "h3" after a two-octet name that is not it still counts. And the 0-RTT context is
    /// the server's to set (its HTTP/3 settings): a configuration carrying a context of the caller's is refused.</summary>
    /// <param name="variant">What the configuration does.</param>
    /// <param name="accepted">Whether create takes it.</param>
    [Theory]
    [InlineData("streams-2", false)]
    [InlineData("streams-absent", false)]
    [InlineData("credit-1023", false)]
    [InlineData("credit-absent", false)]
    [InlineData("after-h2", false)]
    [InlineData("own-context", false)]
    [InlineData("least", true)]
    [InlineData("hq-only", true)]
    [InlineData("h3-draft", true)]
    [Requirement("RFC9114-6.2-5#1")]
    [Requirement("RFC9114-6.2-5#2")]
    public unsafe void RefusesAConfigurationWithoutRoomForTheClientsStreams(string variant, bool accepted)
    {
        Platform.RequireLinuxX64();
        string[] protocols = variant switch
        {
            "hq-only" => ["hq-interop"],
            "after-h2" => ["h2", "h3"],
            "h3-draft" => ["h3-29"],
            _ => ["h3"],
        };
        using var quic = new QuicServerConfig(protocols: protocols, configure: c =>
        {
            switch (variant)
            {
                case "streams-2" or "after-h2" or "hq-only" or "h3-draft":
                    c->Params.InitialMaxStreamsUni = 2;
                    break;
                case "own-context":
                    c->Context = (byte*)System.Runtime.InteropServices.Marshal.UnsafeAddrOfPinnedArrayElement(OwnContext, 0);
                    c->ContextLength = (uint)OwnContext.Length;
                    break;
                case "streams-absent":
                    c->Params.Present &= ~(1UL << 0x09);                // initial_max_streams_uni not sent
                    break;
                case "credit-1023":
                    c->Params.InitialMaxStreamDataUni = 1023;
                    break;
                case "credit-absent":
                    c->Params.Present &= ~(1UL << 0x07);                // initial_max_stream_data_uni not sent
                    break;
                case "least":
                    c->Params.InitialMaxStreamsUni = 3;
                    c->Params.InitialMaxStreamDataUni = 1024;
                    break;
            }
        });
        Assert.Equal(0, quic.Answer);                                   // the QUIC configuration's own init takes each
        if (!accepted)
        {
            var refused = Assert.Throws<InvalidOperationException>(() =>
                new TestServer(x => x.Respond(200, "never"), workers: 1, edit: quic.Options()));
            Assert.Contains("httpasm_server_create: -22", refused.Message);
            return;
        }

        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1, edit: quic.Options());
        if (variant == "h3-draft")
        {
            // Served as far as the server goes: its ALPN chooses "h3-29" for a client offering it, and the connection is
            // closed with CRYPTO_ERROR(no_application_protocol) - no application of the server's runs it - so create had
            // nothing of HTTP/3's to hold the configuration to.
            using var world = new QuicWorld(Protocols.List("h3-29"));
            using var draft = new QuicUdpClient(world, server.Port);
            draft.Pump(() => draft.Closed is not null, what: "the close");
            Assert.Equal(0x100UL + 120, draft.Closed!.A);
        }

        if (variant == "least")
        {
            using var client = new H3Client(server.Port, dynamicTable: 4096);
            Assert.True(client.Connect());
            client.AwaitSettings();
            client.Encoder.Settings(4096, 0);
            Assert.Equal("ok", client.Exchange(H3Client.Request("GET", "/", ("x-inserted", "on the encoder stream"))).Text);
        }
    }

    /// <summary>The server's decoder stream when its writes outrun the acknowledgments: with a server that keeps two
    /// unacknowledged writes a stream (config.segments), many sections referencing the client's table at once leave
    /// writes the stream refuses - the instructions wait in the pending chunk (grown past its first 512 octets as more
    /// come: 250 acknowledgments of streams up to 1,000 are some 650 octets) and go as acknowledgments free the segments;
    /// every section is acknowledged in the end, each once (RFC9204-2.2.2.1-1).</summary>
    [Fact]
    [Requirement("RFC9204-2.2.2.1-1")]
    public unsafe void WritesItsDecoderStreamAsSegmentsFree()
    {
        Platform.RequireLinuxX64();
        // 300 requests at once: the server lets the client open them all, the client keeps their slots and its encoder
        // stream's 300 writes unacknowledged - and its encoder tracks 300 sections, so every one of the 250 below references
        // the table (with the encoder's 64, those past the 64th went without references, unacknowledged: 64 acknowledgments,
        // under 100 octets, never filled the chunk's first room).
        using var quic = H3Config(c =>
        {
            c->Segments = 2;
            c->Params.InitialMaxStreamsBidi = 300;
        });
        using var server = new TestServer(x => x.Respond(200, x.Field("x-n") ?? ""), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, dynamicTable: 4096, sections: 300, configure: c =>
        {
            c->Segments = 4096;
            c->Streams = 400;
        });
        Assert.True(client.Connect());
        client.AwaitSettings();
        client.Encoder.Settings(4096, 0);
        // The entries first, acknowledged, so every section after may reference them without blocking.
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/", ("x-n", "warm"), ("x-shared", "one"))).Code);
        client.Quic.Pump(() => { client.FeedServerDecoderStream(); return client.Encoder.Table().Known > 0; }, what: "the insertions' acknowledgment");
        // 250 of the server's 300 (the warm-up's stream counts until the server's MAX_STREAMS gives it back), all sent
        // before the client reads a datagram: the server decodes them in a turn or two, and their acknowledgments pile up
        // behind its two segments - the pending chunk grows past its first room - until the client's acknowledgments,
        // once it reads again, free the segments.
        ulong[] streams = [.. Enumerable.Range(0, 250).Select(i => client.Send(H3Client.Request("GET", "/", ("x-n", $"{i}"), ("x-shared", "one"))))];
        for (int i = 0; i < 40; i++)
        {
            client.Quic.Flush();                                    // sent as the pacer lets it, nothing read
            Thread.Sleep(2);
        }

        client.Quic.Pump(() => streams.All(client.Answered), 20000, "250 answers");
        for (int i = 0; i < streams.Length; i += 37)
        {
            Assert.Equal($"{i}", client.Answer(streams[i]).Text);
        }

        // Every section's acknowledgment came, each once, none cancelled: nothing the pending chunk held was lost or sent
        // twice as it grew and waited (the warm-up's section referenced nothing: the server allows no blocked stream, so
        // its own insertions could not be referenced yet - only an Insert Count Increment answered them).
        List<ulong> acknowledged = [];
        List<ulong> cancelled = [];
        client.Quic.Pump(() =>
        {
            client.FeedServerDecoderStream();
            (acknowledged, cancelled, _) = ServerDecoderStream(client);
            return acknowledged.Count >= streams.Length;
        }, what: "every section's acknowledgment");
        Assert.Empty(cancelled);
        Assert.Equal(streams.Order(), acknowledged.Order());
    }

    /// <summary>A decoder stream write is kept until every octet of it is acknowledged - the core sends a lost write again
    /// from the engine's memory (RFC 9000 13.3). Seven hundred deferred requests referencing the client's table pile their
    /// acknowledgments behind the server's two segments into one chunk of some 2,000 octets, which goes out in two
    /// datagrams once the client acknowledges the first writes; the client drops the second datagram - and whatever comes
    /// in the 150 ms after - and acknowledges the first, so the server holds a chunk whose first octets are acknowledged
    /// and whose last are lost. Its retransmission must carry the same octets: every section acknowledged, each once.
    /// Run again under glibc's checked allocator with MALLOC_PERTURB_ (run_heap), where a chunk freed at the partial
    /// acknowledgment - mutation testing's A1 of step 7c - would go out as the perturb octet's 0xA5s.</summary>
    /// <remarks>Run again under glibc's checked allocator (run_heap: the "Heap" trait).</remarks>
    [Fact]
    [Trait("Heap", "checked")]
    [Requirement("RFC9204-2.2.2.1-1")]
    public unsafe void KeepsItsDecoderStreamUntilEveryOctetIsAcknowledged()
    {
        Platform.RequireLinuxX64();
        const int count = 700;
        using var quic = H3Config(c =>
        {
            c->Segments = 2;
            c->Params.InitialMaxStreamsBidi = count + 100;
        });
        var owed = new ConcurrentQueue<Exchange>();
        using var server = new TestServer(x =>
        {
            if (x.Field("x-n") == "warm")
            {
                x.Respond(200, "warm");
                return;
            }

            Assert.Equal(0, x.Defer());                             // no answer data beside the decoder stream's
            owed.Enqueue(x);
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, dynamicTable: 4096, sections: count + 100, configure: c =>
        {
            c->Segments = 4096;
            c->Streams = count + 200;
        });
        Assert.True(client.Connect());
        client.AwaitSettings();
        client.Encoder.Settings(4096, 0);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/", ("x-n", "warm"), ("x-shared", "one"))).Code);
        client.Quic.Pump(() => { client.FeedServerDecoderStream(); return client.Encoder.Table().Known > 0; }, what: "the insertions' acknowledgment");
        ulong decoder = client.ServerStreams().First(s => s.Value.Length > 0 && s.Value[0] == H3.DecoderStream).Key;
        ulong[] streams = [.. Enumerable.Range(0, count).Select(i => client.Send(H3Client.Request("GET", "/", ("x-n", $"{i}"), ("x-shared", "one"))))];
        for (int i = 0; i < 60; i++)
        {
            client.Quic.Flush();                                    // sent as the pacer lets it, nothing read
            Thread.Sleep(2);
        }

        // The loss: the datagram after the one that brought the big chunk's first part (400 octets of the decoder stream
        // or more at once - the small writes before bring a few each), and all that comes in the 150 ms after it.
        int before = client.Quic.Connection.Delivered(decoder).Data.Length;
        long dropUntil = 0;
        client.Quic.DropIncoming = _ =>
        {
            if (dropUntil != 0)
            {
                return System.Diagnostics.Stopwatch.GetTimestamp() < dropUntil;
            }

            if (client.Quic.Connection.Delivered(decoder).Data.Length - before < 400)
            {
                return false;
            }

            dropUntil = System.Diagnostics.Stopwatch.GetTimestamp() + System.Diagnostics.Stopwatch.Frequency * 150 / 1000;
            return true;
        };
        List<ulong> acknowledged = [];
        List<ulong> cancelled = [];
        client.Quic.Pump(() =>
        {
            client.FeedServerDecoderStream();
            (acknowledged, cancelled, _) = ServerDecoderStream(client);
            return acknowledged.Count >= count;
        }, 20000, "every section's acknowledgment, through the loss");
        Assert.True(client.Quic.Dropped > 0, "nothing was dropped: the chunk never came in more than one datagram");
        Assert.Empty(cancelled);
        Assert.Equal(streams.Order(), acknowledged.Order());
        client.Quic.DropIncoming = null;
        foreach (Exchange x in owed)
        {
            Assert.Equal(0, x.Respond(200, "late"));
        }

        client.Quic.Pump(() => streams.All(client.Answered), 20000, "the answers");
    }

    /// <summary>The server's QPACK decoder stream as it came so far, read back (<see cref="DecoderInstructions"/>):
    /// nothing until the stream came. (Internal since M4 step 8c: H3PushTests holds push streams to it - a push stream
    /// has no section of the client's to cancel.)</summary>
    /// <param name="client">The client.</param>
    /// <returns>The acknowledged streams, the cancelled streams, and the insert count increments' total.</returns>
    internal static (List<ulong> Acknowledged, List<ulong> Cancelled, ulong Increments) ServerDecoderStream(H3Client client)
    {
        byte[]? octets = client.ServerStreams().Values.FirstOrDefault(o => o.Length > 0 && o[0] == H3.DecoderStream);
        return octets is null ? ([], [], 0) : DecoderInstructions(octets.AsSpan(1));
    }

    /// <summary>Pumps until the server's decoder stream cancelled a stream for the client's encoder (RFC 9204 4.4.2: a
    /// stream reset before its sections were all processed, or one whose reading the server abandoned): mutation
    /// testing's P7, SR2 and RR2 of step 7c each dropped one such cancellation.</summary>
    /// <param name="client">The client.</param>
    /// <param name="stream">The stream.</param>
    /// <exception cref="TimeoutException">No cancellation of it came within the pump's 5 s.</exception>
    private static void AwaitCancellation(H3Client client, ulong stream) =>
        client.Quic.Pump(() => ServerDecoderStream(client).Cancelled.Contains(stream), what: $"stream {stream}'s Stream Cancellation");

    /// <summary>A QPACK decoder stream's instructions (RFC 9204 4.4) read back: the stream IDs of its Section
    /// Acknowledgments (1, a 7-bit prefix), in order; those of its Stream Cancellations (01, a 6-bit prefix), in order; and
    /// the total its Insert Count Increments (00, a 6-bit prefix) add. An instruction cut at the octets' end is left unread
    /// (more of the stream may come).</summary>
    /// <param name="octets">The stream's octets after its type.</param>
    /// <returns>The acknowledged streams, the cancelled streams, and the increments' total.</returns>
    private static (List<ulong> Acknowledged, List<ulong> Cancelled, ulong Increments) DecoderInstructions(ReadOnlySpan<byte> octets)
    {
        List<ulong> acknowledged = [];
        List<ulong> cancelled = [];
        ulong increments = 0;
        int at = 0;
        while (at < octets.Length)
        {
            byte first = octets[at];
            int bits = (first & 0x80) != 0 ? 7 : 6;
            ulong mask = (1UL << bits) - 1;
            ulong value = first & mask;
            int next = at + 1;
            if (value == mask)
            {
                // RFC 7541 5.1's continuation: seven bits an octet, least significant first, the top bit set but on the last
                int shift = 0;
                while (true)
                {
                    if (next >= octets.Length)
                    {
                        return (acknowledged, cancelled, increments);  // cut: the rest has not come yet
                    }

                    byte b = octets[next++];
                    value += (ulong)(b & 0x7F) << shift;
                    shift += 7;
                    if ((b & 0x80) == 0)
                    {
                        break;
                    }
                }
            }

            if (bits == 7)
            {
                acknowledged.Add(value);
            }
            else if ((first & 0x40) != 0)
            {
                cancelled.Add(value);
            }
            else
            {
                increments += value;
            }

            at = next;
        }

        return (acknowledged, cancelled, increments);
    }
}
