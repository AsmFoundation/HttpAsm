namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's frames and packets at their edges (M4 step 4a-2), each met by a forged peer on a link the
/// library's own two sides set up: a packet without frames, frames while closing, the frames later steps act on taken as
/// ack-eliciting, frames a role may not receive, acknowledgments of every shape (ACK_ECN, ranges in every varint
/// width, a space nothing was sent in) and the RTT samples they give, CRYPTO data out of order, again, past a hello's
/// room or broken, Version Negotiation and Retry in the shapes a client discards, and long headers a connection drops.
/// </summary>
public sealed unsafe class QuicConnFrameTests
{
    /// <summary>PROTOCOL_VIOLATION.</summary>
    private const ulong ProtocolViolation = 0x0a;

    /// <summary>CRYPTO_BUFFER_EXCEEDED.</summary>
    private const ulong CryptoBufferExceeded = 0x0d;

    /// <summary>A client and a server of the library, connected (the client's last datagrams crossed: nothing owed).</summary>
    /// <param name="world">The world.</param>
    /// <param name="server">The server's side.</param>
    /// <param name="client">The client's side.</param>
    /// <returns>The link.</returns>
    private static QuicLink Connected(QuicWorld world, QuicSide server, QuicSide client)
    {
        var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return link;
    }

    /// <summary>A 1-RTT packet forged from the server to the client, under the server's 1-RTT key.</summary>
    /// <param name="link">The link.</param>
    /// <param name="pn">The packet number.</param>
    /// <param name="payload">The frames.</param>
    /// <param name="pnLength">The number's octets.</param>
    /// <returns>The packet.</returns>
    private static byte[] ToClient(QuicLink link, ulong pn, byte[] payload, int pnLength = 2)
    {
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        return QuicWire.Short(QuicApi.V1, link.Client.Scid, pn, payload, suite, secret, pnLength: pnLength);
    }

    /// <summary>A 1-RTT packet forged from the client to the server, under the client's 1-RTT key.</summary>
    /// <param name="link">The link.</param>
    /// <param name="pn">The packet number.</param>
    /// <param name="payload">The frames.</param>
    /// <returns>The packet.</returns>
    private static byte[] ToServer(QuicLink link, ulong pn, byte[] payload)
    {
        (byte[] secret, int suite) = link.SealedUnder(true, 3)!.Value;
        return QuicWire.Short(QuicApi.V1, link.Server!.Scid, pn, payload, suite, secret);
    }

    /// <summary>Frames padded with PADDING to 32 octets.</summary>
    /// <param name="frames">The frames.</param>
    /// <returns>The payload.</returns>
    private static byte[] Padded(params byte[] frames) => [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]];

    /// <summary>The one CLOSED event's error a side reported, or null.</summary>
    /// <param name="e">The side.</param>
    /// <returns>The error.</returns>
    private static ulong? Error(QuicEndpoint e) => e.Events.FirstOrDefault(v => v.Kind == QuicApi.EventClosed)?.A;

    /// <summary>A packet with no frame at all is PROTOCOL_VIOLATION (RFC 9000 12.4-3#3): a 1-RTT packet whose 4-octet
    /// number leaves the sample its room with an empty payload.</summary>
    [Fact]
    [Requirement("RFC9000-12.4-3#3")]
    public void ClosesOnAPacketWithoutFrames()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(world, server, client);
        link.Client.Receive(ToClient(link, 1, [], pnLength: 4), link.Now);
        Assert.Equal(ProtocolViolation, Error(link.Client));
    }

    /// <summary>
    /// While closing, only a peer's CONNECTION_CLOSE is acted on (RFC 9000 10.2.1-4#2, 10.2.2-3): a CRYPTO frame and a PING
    /// before it are let be, and the close takes the client to draining - without a CLOSED event (the application closed
    /// first: it knows) - after which it sends nothing (10.2.2-1).
    /// </summary>
    /// <param name="type">The peer's close: 0x1c or 0x1d.</param>
    [Theory]
    [InlineData(0x1c)]
    [InlineData(0x1d)]
    [Requirement("RFC9000-10.2.2-3", "RFC9000-10.2.1-4#2")]
    public void DrainsOnThePeersCloseWhileItCloses(byte type)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(world, server, client);
        Assert.Equal(0, link.Client.Close(9, true));
        byte[] close = type == 0x1c ? [0x1c, 0x00, 0x00, 0x00] : [0x1d, 0x00, 0x00];
        link.Client.Receive(ToClient(link, 1, Padded([0x06, 0x00, 0x01, 0x16, 0x01, .. close])), link.Now);
        Assert.Equal(QuicApi.StateDraining, link.Client.State);
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventClosed);
        Assert.Empty(link.Client.Send(link.Now));
    }

    /// <summary>
    /// Every frame but PADDING, ACK and CONNECTION_CLOSE is ack-eliciting: each one in a 1-RTT packet leaves the client
    /// connected with an acknowledgment owed by its max_ack_delay - 4b's stream and flow control frames, named here on
    /// the server's first bidirectional stream (1), which they may open (RFC 9000 3.2), and 4c's: a NEW_CONNECTION_ID the
    /// client may hold (its sequence 1, within the limit of 2), a PATH_CHALLENGE (answered) and a PATH_RESPONSE that
    /// answers nothing (ignored). (Until 4b the stream frames named stream 0, the client's own: now a STREAM_STATE_ERROR
    /// while it is not opened - QuicStreamTests. Until 4c a RETIRE_CONNECTION_ID of sequence 0 was here too: retiring
    /// the ID its own packet is sent to is a PROTOCOL_VIOLATION now - QuicIdTests.)
    /// </summary>
    /// <param name="frame">The frame, hex.</param>
    [Theory]
    [InlineData("0401000000")]
    [InlineData("050100")]
    [InlineData("0801")]
    [InlineData("1001")]
    [InlineData("110101")]
    [InlineData("1201")]
    [InlineData("1401")]
    [InlineData("150101")]
    [InlineData("1601")]
    [InlineData("1801000400000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    [InlineData("1a0102030405060708")]
    [InlineData("1b0102030405060708")]
    public void TakesLaterFramesAsAckEliciting(string frame)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(world, server, client);
        link.Client.Receive(ToClient(link, 1, Padded(Convert.FromHexString(frame))), link.Now);
        Assert.True(link.Client.State == QuicApi.StateConnected, $"{frame}: {Error(link.Client):x}");
        Assert.Equal(link.Now + 25_000, link.Client.Deadline());
    }

    /// <summary>
    /// Frames a role may not receive: a server's HANDSHAKE_DONE (19.20-4#2) and NEW_TOKEN (19.7-7#2) are PROTOCOL_VIOLATION
    /// at the server; a DATAGRAM to a side that advertised no max_datagram_frame_size is PROTOCOL_VIOLATION (RFC 9221
    /// 3-3#3), as is one larger than the size it advertised - the frame whole, type and length with the data (3-3#4) -
    /// and one of exactly that size is taken as ack-eliciting.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.20-4#2", "RFC9000-19.7-7#2", "RFC9221-3-3#3", "RFC9221-3-3#4")]
    public void RefusesFramesItsRoleMayNotTake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        foreach (byte[] frame in new byte[][] { [0x1e], [0x07, 0x01, 0xaa] })
        {
            using QuicLink link = Connected(world, server, client);
            link.Server!.Receive(ToServer(link, 10, Padded(frame)), link.Now);
            Assert.Equal(ProtocolViolation, Error(link.Server));
        }

        using (QuicLink link = Connected(world, server, client))
        {
            link.Client.Receive(ToClient(link, 1, Padded(0x31, 0x01, 0xaa)), link.Now);
            Assert.Equal(ProtocolViolation, Error(link.Client));
        }

        QuicParams withDatagrams = QuicSide.DefaultParams();
        withDatagrams.MaxDatagramFrameSize = 10;
        withDatagrams.Present |= 1UL << 0x20;
        using var datagrams = new QuicSide(world, false, parameters: withDatagrams);
        using (QuicLink link = Connected(world, server, datagrams))
        {
            link.Client.Receive(ToClient(link, 1, Padded([0x31, 0x08, .. new byte[8]])), link.Now);
            Assert.Equal(QuicApi.StateConnected, link.Client.State);
            Assert.NotEqual(ulong.MaxValue, link.Client.Deadline());
            link.Client.Receive(ToClient(link, 2, Padded([0x31, 0x09, .. new byte[9]])), link.Now);
            Assert.Equal(ProtocolViolation, Error(link.Client));
        }
    }

    /// <summary>Two NEW_TOKEN frames in one call give one NEW_TOKEN event, the later token's (httpasm.h: a later one of a
    /// kind replaces the call's earlier).</summary>
    [Fact]
    public void GivesTheLaterOfTwoTokensInOneCall()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(world, server, client);
        List<QuicSeen> events = link.Client.Receive(ToClient(link, 1, Padded(0x07, 0x02, 0xaa, 0xbb, 0x07, 0x02, 0xcc, 0xdd)), link.Now);
        QuicSeen token = Assert.Single(events);
        Assert.Equal(QuicApi.EventNewToken, token.Kind);
        Assert.Equal([0xcc, 0xdd], token.Data);
    }

    /// <summary>
    /// Acknowledgments of every shape the client must read (RFC 9000 19.3): after the server's PINGs made it send six
    /// ACK-only packets, one ACK names 6, 3 and 1 with its Gap and ACK Range fields in 2-, 4- and 8-octet encodings; an
    /// ACK_ECN with its counts; an ACK in the Handshake space, where the client sent nothing yet, is PROTOCOL_VIOLATION
    /// (13.1-3: it names a packet never sent).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.1-3")]
    public void ReadsAcknowledgmentsOfEveryShape()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(world, server, client);
        for (ulong pn = 1; pn <= 12; pn++)
        {
            link.Client.Receive(ToClient(link, pn, Padded(0x01)), link.Now);
            link.Client.Send(link.Now);
        }

        // largest 6, delay 0, 2 more ranges, first 0 (6); gap 1 (2 octets: 0x4001), range 0 (4 octets) -> 3; gap 0 (8
        // octets), range 0 (1 octet) -> 1
        byte[] ack = [0x02, 0x06, 0x00, 0x02, 0x00, 0x40, 0x01, 0x80, 0x00, 0x00, 0x00, 0xc0, 0, 0, 0, 0, 0, 0, 0x00, 0x00];
        link.Client.Receive(ToClient(link, 13, Padded(ack)), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        link.Client.Receive(ToClient(link, 14, Padded(0x03, 0x06, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03)), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);

        // a fresh client, before any Handshake packet of its own: the forged server's Handshake ACK names nothing sent
        using var forged = new QuicSide(world, false);
        using var fresh = new QuicLink(forged, server, now: link.Now + 1_000_000);
        List<byte[]> flight = fresh.Client.Send(fresh.Now);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var fake = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id)));
        fresh.Client.Receive(fake.Answer(flight, odcid, fresh.Client.Scid), fresh.Now);
        (_, _, byte[] write, _, int suite) = fake.Last;
        byte[] handshakeAck = QuicWire.Long(2, QuicApi.V1, fresh.Client.Scid, ForgedServer.Id, [], 1, Padded(0x02, 0x05, 0x00, 0x00, 0x00),
            suite, write);
        fresh.Client.Receive(handshakeAck, fresh.Now);
        Assert.Equal(ProtocolViolation, Error(fresh.Client));
    }

    /// <summary>
    /// RTT samples from acknowledgments (RFC 9002 5): the server's 1-RTT HANDSHAKE_DONE packet acknowledged (the client's
    /// own ACK held back) with an ACK Delay past the client's max_ack_delay is capped at it once confirmed (5.3), and
    /// a delay that would take the sample under min_rtt is not subtracted (5.3: MUST NOT); a smaller one is. Each
    /// leaves the server connected - the sample's arithmetic is the server's own.
    /// </summary>
    /// <param name="delay">The ACK Delay field (units of 2^3 us: the client's default exponent).</param>
    [Theory]
    [InlineData(0UL)]
    [InlineData(1UL)]
    [InlineData(1UL << 30)]
    [Requirement("RFC9002-5.3-7.3", "RFC9002-5.3-7.4")]
    public void TakesRttSamplesWithTheirAckDelay(ulong delay)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server)
        {
            // the client's 1-RTT ACK of the HANDSHAKE_DONE packet held back: the test sends its own
            Tamper = (fromClient, d) => fromClient && (d[0] & 0x80) == 0 ? null : d,
        };
        link.Run();
        Assert.Equal(QuicApi.StateConnected, link.Server!.State);
        link.Now += 40_000;
        link.Server.Receive(ToServer(link, 20, Padded([0x02, 0x00, .. TlsQuic.Varint(delay), 0x00, 0x00])), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Server.State);
    }

    /// <summary>
    /// CRYPTO data out of order and again (RFC 9000 19.6, 7.5): a forged server's ServerHello in two CRYPTO frames, the
    /// second half first (kept in the ring), then the first half (both given to TLS, the ring drained), then the first
    /// octets once more (below what TLS took: let be) - and the client completes the handshake on the rest of the flight.
    /// </summary>
    [Fact]
    public void TakesCryptoDataOutOfOrderAndAgain()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(client, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var fake = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id)));
        fake.Answer(flight, odcid, endpoint.Scid);
        (byte[] hello, byte[] rest, byte[] write, _, int suite) = fake.Last;
        byte[] initial = QuicWire.InitialSecrets(QuicApi.V1, odcid).Server;
        int half = hello.Length / 2;
        byte[] Crypto(int offset, byte[] data) => [0x06, .. TlsQuic.Varint((ulong)offset), .. TlsQuic.Varint((ulong)data.Length), .. data];
        byte[] Initial(ulong pn, byte[] payload) => QuicWire.Long(0, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], pn, payload,
            QuicProtectTests.Aes128, initial);
        endpoint.Receive(Initial(0, Crypto(half, hello[half..])), 1_010_000);
        endpoint.Receive(Initial(1, Crypto(0, hello[..half])), 1_010_000);
        endpoint.Receive(Initial(2, Crypto(0, hello[..8])), 1_010_000);
        Assert.Equal(QuicApi.StateHandshake, endpoint.State);
        Assert.DoesNotContain(endpoint.Events, e => e.Kind == QuicApi.EventClosed);
        endpoint.Receive(QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 0, Crypto(0, rest), suite, write), 1_020_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
    }

    /// <summary>
    /// (M4 step 12c's coverage) TLS's failure on CRYPTO data that waited in the ring closes with CRYPTO_ERROR as on data
    /// that came in order (RFC 9001 4.8): a forged server's ServerHello in two CRYPTO frames, the second half first - every
    /// octet of it 0xff, so the extensions' lengths it holds run past the message - then the first half: given to TLS,
    /// the ring is drained after it, and TLS refuses the whole message only then. The connection closes with a TLS alert
    /// as its CRYPTO_ERROR (0x100 + the alert), and nothing of the handshake goes on.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.8-3")]
    public void ClosesWithATlsAlertOnHeldCryptoData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(client, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var fake = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id)));
        fake.Answer(flight, odcid, endpoint.Scid);
        (byte[] hello, _, _, _, _) = fake.Last;
        byte[] initial = QuicWire.InitialSecrets(QuicApi.V1, odcid).Server;
        int half = hello.Length / 2;
        byte[] broken = Enumerable.Repeat((byte)0xff, hello.Length - half).ToArray();
        byte[] Crypto(int offset, byte[] data) => [0x06, .. TlsQuic.Varint((ulong)offset), .. TlsQuic.Varint((ulong)data.Length), .. data];
        byte[] Initial(ulong pn, byte[] payload) => QuicWire.Long(0, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], pn, payload,
            QuicProtectTests.Aes128, initial);
        endpoint.Receive(Initial(0, Crypto(half, broken)), 1_010_000);
        Assert.DoesNotContain(endpoint.Events, e => e.Kind == QuicApi.EventClosed);
        endpoint.Receive(Initial(1, Crypto(0, hello[..half])), 1_010_000);
        ulong? error = endpoint.Events.FirstOrDefault(e => e.Kind == QuicApi.EventClosed)?.A;
        Assert.True(error is >= 0x100 and <= 0x1ff, $"{error:x}");
        Assert.NotEqual(QuicApi.StateConnected, endpoint.State);
    }

    /// <summary>
    /// TLS's own failure on a broken message in CRYPTO data closes with CRYPTO_ERROR (RFC 9001 4.8: 0x100 + the alert): a
    /// forged server Initial whose CRYPTO frame carries a ServerHello of garbage.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.8-3")]
    public void ClosesWithTlsAlertsAsCryptoErrors()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(client, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        byte[] garbage = [0x02, 0x00, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef];
        byte[] packet = QuicWire.Long(0, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 0,
            [0x06, 0x00, (byte)garbage.Length, .. garbage, .. new byte[16]], QuicProtectTests.Aes128,
            QuicWire.InitialSecrets(QuicApi.V1, odcid).Server);
        endpoint.Receive(packet, 1_010_000);
        ulong? error = endpoint.Events.FirstOrDefault(e => e.Kind == QuicApi.EventClosed)?.A;
        Assert.True(error is >= 0x100 and <= 0x1ff, $"{error:x}");
    }

    /// <summary>
    /// A server holds its Initial CRYPTO stream until the ClientHello is whole (quic_crypto's hold): CRYPTO data under the
    /// hello's 4-octet header waits; a hello whose length passes the room, or data past it, closes with
    /// CRYPTO_BUFFER_EXCEEDED (RFC 9000 7.5).
    /// </summary>
    /// <param name="what">The case.</param>
    [Theory]
    [InlineData("header cut")]
    [InlineData("length past the room")]
    [InlineData("data past the room")]
    [Requirement("RFC9000-7.5-3")]
    public void HoldsTheClientHelloWithinItsRoom(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        byte[] dcid = [9, 8, 7, 6, 5, 4, 3, 2];
        byte[] scid = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] frame = what switch
        {
            "header cut" => [0x06, 0x00, 0x02, 0x01, 0x00],
            "length past the room" => [0x06, 0x00, 0x04, 0x01, 0x7f, 0xff, 0xff],
            _ => [0x06, .. TlsQuic.Varint(1 << 20), 0x01, 0x01],
        };
        byte[] payload = [.. frame, .. new byte[1200 - 44 - frame.Length]];
        byte[] datagram = QuicWire.Long(0, QuicApi.V1, dcid, scid, [], 0, payload, QuicProtectTests.Aes128,
            QuicWire.InitialSecrets(QuicApi.V1, dcid).Client);
        using QuicEndpoint e = QuicEndpoint.Accept(server, datagram, 1_000_000);
        if (what == "header cut")
        {
            Assert.Equal((0, QuicApi.StateHandshake), (e.StartAnswer, e.State));
            return;
        }

        Assert.Equal(-2, e.StartAnswer);
        byte[] answer = Assert.Single(e.Send(1_000_000));
        QuicWire.Packet p = QuicWire.Read(answer, false, null, [dcid], 8, new QuicWire.Track())[0];
        Assert.Equal(CryptoBufferExceeded, Assert.Single(p.Frames, f => f.Type == 0x1c).V1);
    }

    /// <summary>
    /// (M5's client, C4g) A client's first datagram may end the connection it begins: its Initial carries a CONNECTION_CLOSE.
    /// httpasm_quic_accept has no events array and answers -2, started and over; the next call, due at once, tells CLOSED with the
    /// client's error, the frame it blames and whose close it is - once, its reason gone with the datagram. Nothing is sent to a peer that
    /// left, and the connection is closed when its draining ends. (Until 2026-12-23 that CLOSED was never told, for all that a program of the C
    /// API frees a connection's state on it: the connection fuzzer's finding.)
    /// </summary>
    /// <param name="application">The close is the application's (0x1d), which RFC 9000 10.2.3 lets no Initial carry: our own error,
    /// told the same way.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TellsTheCloseItsFirstDatagramBrought(bool application)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        byte[] dcid = [9, 8, 7, 6, 5, 4, 3, 2];
        byte[] close = application ? [0x1d, 0x07, 0x03, (byte)'b', (byte)'y', (byte)'e'] : [0x1c, 0x07, 0x06, 0x03, (byte)'b', (byte)'y', (byte)'e'];
        byte[] datagram = QuicWire.Long(0, QuicApi.V1, dcid, [1, 2, 3, 4, 5, 6, 7, 8], [], 0, [.. close, .. new byte[1200 - 44 - close.Length]],
            QuicProtectTests.Aes128, QuicWire.InitialSecrets(QuicApi.V1, dcid).Client);
        ulong now = 1_000_000;
        using QuicEndpoint e = QuicEndpoint.Accept(server, datagram, now);
        Assert.Equal((-2, application ? QuicApi.StateClosing : QuicApi.StateDraining), (e.StartAnswer, e.State));
        Assert.Equal(0UL, e.Deadline());
        QuicSeen closed = Assert.Single(e.Expire(now));
        Assert.Equal((QuicApi.EventClosed, application ? 0U : QuicApi.EfPeer, application ? 0x0aUL : 7UL, application ? 0x1dUL : 6UL, 0UL),
            (closed.Kind, closed.Flags, closed.A, closed.B, closed.Length));
        Assert.Empty(e.Expire(now));
        Assert.Equal(application ? 1 : 0, e.Send(now).Count);
        Assert.Empty(e.Expire(now = e.Deadline()));
        Assert.Equal(QuicApi.StateClosed, e.State);
    }

    /// <summary>
    /// (M5's client, C4g) An events array of one slot, fewer than the four events told once a call may need (HTTPASM_QUIC_EVENTS_RESERVE; a
    /// caller is asked for HTTPASM_QUIC_EVENTS_MIN): what has no slot is not written behind the array. A token or a session is then lost, which
    /// the connection does without; CLOSED, on which a program frees the connection's state, is owed to the next call - the peer's close and our
    /// own failure alike -, its error, frame and flags kept.
    /// </summary>
    /// <param name="ours">The datagram ends in a frame no frame is, our failure; not in the server's CONNECTION_CLOSE.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public unsafe void KeepsTheCloseAFullArrayHadNoRoomFor(bool ours)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Client.Capacity = 1;
        link.Run();
        Assert.Equal((QuicApi.StateConnected, QuicApi.StateConnected), (link.Client.State, link.Server!.State));

        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        byte[] token = [0x07, 0x02, 0xaa, 0xbb];
        byte[] end = ours ? [0x21] : [0x1c, 0x07, 0x06, 0x03, (byte)'b', (byte)'y', (byte)'e'];
        byte[] datagram = QuicWire.Short(QuicApi.V1, link.Client.Scid, 1000, [.. token, .. end, .. new byte[32]], suite, secret);
        QuicEvent* events = stackalloc QuicEvent[2];
        new Span<byte>(events, 2 * sizeof(QuicEvent)).Fill(0xA5);
        QuicPath path = QuicPaths.SlotPath(link.Client, QuicPaths.ActiveSlot(link.Client));
        fixed (byte* d = datagram)
        {
            Assert.Equal(1, Native.QuicReceive(link.Client.Connection, d, (nuint)datagram.Length, &path, 0, link.Now, events, 1));
        }

        Assert.Equal((QuicApi.EventNewToken, 2UL), (events[0].Kind, events[0].Length));
        Assert.Equal(-1, new ReadOnlySpan<byte>(events + 1, sizeof(QuicEvent)).IndexOfAnyExcept((byte)0xA5));
        Assert.Equal(ours ? QuicApi.StateClosing : QuicApi.StateDraining, link.Client.State);
        Assert.Equal(0UL, link.Client.Deadline());
        QuicSeen closed = Assert.Single(link.Client.Expire(link.Now));
        Assert.Equal((QuicApi.EventClosed, ours ? 0U : QuicApi.EfPeer, 7UL, ours ? 0x21UL : 6UL, 0UL),
            (closed.Kind, closed.Flags, closed.A, closed.B, closed.Length));
        Assert.Empty(link.Client.Expire(link.Now));
    }

    /// <summary>
    /// (M5's client, C4g) The same array of one slot through a handshake whose server gives a token and a session in one datagram: the client
    /// is told of one of them, and the connection stands and carries data.
    /// </summary>
    [Fact]
    public void GoesOnWithoutTheEventAFullArrayHadNoRoomFor()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var roomy = new QuicLink(client, server);
        roomy.Run();
        Assert.Contains(roomy.Client.Events, e => e.Kind == QuicApi.EventNewToken);
        Assert.Contains(roomy.Client.Events, e => e.Kind == QuicApi.EventSession);

        using var link = new QuicLink(client, server);
        link.Client.Capacity = 1;
        link.Run();
        Assert.Equal((QuicApi.StateConnected, QuicApi.StateConnected), (link.Client.State, link.Server!.State));
        Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected);
        Assert.Single(link.Client.Events, e => e.Kind is QuicApi.EventNewToken or QuicApi.EventSession);
    }

    /// <summary>
    /// Version Negotiation in the shapes a client discards (RFC 9000 6.2, RFC 8999 6): its Source ID not our first
    /// Destination ID, no version listed, a list cut inside a version, and one coalesced after another packet (it is only
    /// ever a datagram's first and only) - each leaves the client as it was; and a server discards any Version Negotiation.
    /// </summary>
    [Fact]
    [Requirement("RFC8999-6-5")]
    public void DiscardsVersionNegotiationInShapesItMayNotTake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        byte[] Vn(byte[] scid, params byte[][] tail) =>
            [0xC5, 0, 0, 0, 0, (byte)link.Client.Scid.Length, .. link.Client.Scid, (byte)scid.Length, .. scid, .. tail.SelectMany(t => t)];
        byte[] v2 = [0x6b, 0x33, 0x43, 0xcf];
        link.Client.Receive(Vn([1, 2, 3, 4, 5, 6, 7, 8], v2), link.Now);
        link.Client.Receive(Vn(odcid[..7], v2), link.Now);
        link.Client.Receive(Vn(odcid), link.Now);
        link.Client.Receive(Vn(odcid, v2[..3]), link.Now);
        byte[] ping = QuicWire.Long(0, QuicApi.V1, link.Client.Scid, ForgedServer.Id, [], 0, Padded(0x01), QuicProtectTests.Aes128,
            QuicWire.InitialSecrets(QuicApi.V1, [0, 0, 0, 0, 0, 0, 0, 0]).Server);
        link.Client.Receive([.. ping, .. Vn(odcid, v2)], link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Client.State);
        Assert.Empty(link.Client.Events);
        Assert.Empty(link.Client.Send(link.Now));                // no new first flight: no Version Negotiation taken
        foreach (byte[] d in flight)
        {
            link.Cross(true, d);
        }

        link.Server!.Receive(Vn(odcid, v2), link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Server.State);
    }

    /// <summary>
    /// Retries a client discards (RFC 9000 17.2.5.2; RFC 9369 4.1-2#1: a Retry keeps the original version): one in another
    /// version, one whose token passes what a client keeps (1,024 octets) - while one whose Source ID differs from our
    /// first Destination ID only in its length is taken, and the handshake then completes with a server whose IDs are 4
    /// octets (its Retry's ID, which accept takes on the token's word though it is under 8).
    /// </summary>
    [Fact]
    [Requirement("RFC9369-4.1-2#2", "RFC9000-17.2.5.1-2#3")]
    public void DiscardsRetriesInOtherShapesAndTakesAShortId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, cidLength: 4);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        byte[] Retry(uint version, byte[] scid, byte[] token)
        {
            int bits = version == QuicApi.V1 ? 3 : 0;
            byte[] body = [(byte)(0xC0 | (bits << 4) | 0x0f), (byte)(version >> 24), (byte)(version >> 16), (byte)(version >> 8), (byte)version,
                (byte)link.Client.Scid.Length, .. link.Client.Scid, (byte)scid.Length, .. scid, .. token];
            byte[] tag = new byte[16];
            fixed (byte* o = odcid, b = body, t = tag)
            {
                Assert.Equal(0, Native.QuicRetryTag(version, o, (nuint)odcid.Length, b, (nuint)body.Length, t));
            }

            return [.. body, .. tag];
        }

        link.Client.Receive(Retry(QuicApi.V2, [7, 7, 7, 7], [1]), link.Now);
        link.Client.Receive(Retry(QuicApi.V1, [7, 7, 7, 7], new byte[1025]), link.Now);
        Assert.Empty(link.Client.Send(link.Now));
        link.Gate = d =>
        {
            fixed (byte* p = d)
            {
                QuicHeaderView view;
                Assert.Equal(0, Native.QuicHeader(p, (nuint)d.Length, 4, &view));
                if (view.TokenLength != 0)
                {
                    return null;
                }

                byte[] answer = new byte[256];
                QuicPath path = QuicLink.ServerPath;
                fixed (byte* a = answer)
                {
                    long n = Native.QuicSendRetry(server.Config, &view, &path, link.Now, a, 256);
                    Assert.True(n > 0);
                    return answer[..(int)n];
                }
            }
        };
        foreach (byte[] d in flight)
        {
            link.Cross(true, d);
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(4, link.Server.Scid.Length);
    }

    /// <summary>
    /// What a connection drops before opening (RFC 9000 5.2, 7.2, 12.2): a datagram whose first packet is to another ID
    /// (not ours: the whole datagram), one cut inside its second packet's header (the walk stops: the first is taken), a
    /// server's long header from another Source ID once its first Initial set it (7.2-7), and a long header in another
    /// version than the connection's (5.2.1).
    /// (M4 step 12a) The first packet decides for the whole datagram (RFC 9000 12.2-4#1's MAY, taken); a client
    /// discards a packet in another version than the one it took (5.2.1-3).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.2-7")]
    [Requirement("RFC9000-5.2.1-3", "RFC9000-12.2-4#1")]
    public void DropsPacketsNotItsOwn()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        using QuicLink link = Connected(world, server, client);
        byte[] close = Padded(0x1c, 0x0a, 0x00, 0x00);
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        link.Client.Receive(QuicWire.Short(QuicApi.V1, [9, 9, 9, 9, 9, 9, 9, 9], 1, close, suite, secret), link.Now);
        byte[] ping = ToClient(link, 2, Padded(0x01));
        link.Client.Receive([.. ping, 0xC0, 0x00], link.Now);
        byte[] initial = QuicWire.InitialSecrets(QuicApi.V1, link.OriginalDcid).Server;
        link.Client.Receive(QuicWire.Long(0, QuicApi.V1, link.Client.Scid, [1, 1, 1, 1, 1, 1, 1, 1], [], 5, close,
            QuicProtectTests.Aes128, initial), link.Now);
        link.Client.Receive(QuicWire.Long(0, QuicApi.V2, link.Client.Scid, link.Server!.Scid, [], 5, close,
            QuicProtectTests.Aes128, QuicWire.InitialSecrets(QuicApi.V2, link.OriginalDcid).Server), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventClosed && e.A == ProtocolViolation);
    }
}
