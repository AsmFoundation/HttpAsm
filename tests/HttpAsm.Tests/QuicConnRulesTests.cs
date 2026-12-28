using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's receive rules (M4 step 4a-2), each met by a forged peer: packets the tests build and protect
/// themselves (<see cref="QuicWire.Long"/>, <see cref="QuicWire.Short"/>: keys from the tests' own HKDF and the secrets
/// the link captured) carrying what a real peer would not send - frames a level forbids, reserved bits, a server's
/// token, acknowledgments of packets never sent, CRYPTO data past the room, a peer's close - and the stateless packets
/// a client must judge: Version Negotiation and Retry in every shape RFC 9000 6.2, 17.2.5 and RFC 9368 4 name.
/// </summary>
public sealed unsafe class QuicConnRulesTests
{
    /// <summary>PROTOCOL_VIOLATION (RFC 9000 20.1).</summary>
    private const ulong ProtocolViolation = 0x0a;

    /// <summary>FRAME_ENCODING_ERROR.</summary>
    private const ulong FrameEncodingError = 0x07;

    /// <summary>CRYPTO_BUFFER_EXCEEDED.</summary>
    private const ulong CryptoBufferExceeded = 0x0d;

    /// <summary>INVALID_TOKEN.</summary>
    private const ulong InvalidToken = 0x0b;

    /// <summary>VERSION_NEGOTIATION_ERROR (RFC 9368 10.2).</summary>
    private const ulong VersionNegotiationError = 0x11;

    /// <summary>A server's Source Connection ID for forged packets.</summary>
    private static readonly byte[] ForgedScid = [0x5e, 0x77, 1, 2, 3, 4, 5, 6];

    /// <summary>A client whose first flight was written (and kept off the wire): its original Destination ID known, no
    /// server packet seen yet.</summary>
    /// <param name="world">The world.</param>
    /// <param name="flags">The client's HTTPASM_QUIC_CF_* flags.</param>
    /// <returns>The link (its server side never started) and the first flight.</returns>
    private static (QuicLink Link, QuicSide Server, QuicSide Client, List<byte[]> Flight) Started(QuicWorld world, uint flags = 0)
    {
        var server = new QuicSide(world, true);
        var client = new QuicSide(world, false, flags: flags);
        var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        link.Wire.AddRange(flight.Select(d => (true, d)));
        return (link, server, client, flight);
    }

    /// <summary>A server Initial forged to the started client: to its Source ID, from <see cref="ForgedScid"/>, under the
    /// server's Initial key from the client's first Destination ID.</summary>
    /// <param name="link">The link.</param>
    /// <param name="payload">The frames.</param>
    /// <param name="pn">The packet number.</param>
    /// <param name="bits">First-octet bits XORed in (reserved bits, the QUIC bit).</param>
    /// <param name="token">A token (a server's Initial carries none).</param>
    /// <returns>The packet.</returns>
    private static byte[] ServerInitial(QuicLink link, byte[] payload, ulong pn = 0, byte bits = 0, byte[]? token = null) =>
        QuicWire.Long(0, QuicApi.V1, link.Client.Scid, ForgedScid, token ?? [], pn, payload, QuicProtectTests.Aes128,
            QuicWire.InitialSecrets(QuicApi.V1, link.OriginalDcid).Server, bits);

    /// <summary>Frames padded with PADDING to 32 octets (the header protection sample is always there).</summary>
    /// <param name="frames">The frames.</param>
    /// <returns>The payload.</returns>
    private static byte[] Padded(params byte[] frames) => [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]];

    /// <summary>A variable-length integer's shortest encoding.</summary>
    /// <param name="value">The value.</param>
    /// <returns>Its octets.</returns>
    private static byte[] V(ulong value)
    {
        List<byte> o = [];
        QuicModel.PutVarint(o, value);
        return [.. o];
    }

    /// <summary>The one CLOSED event a side reported.</summary>
    /// <param name="e">The side.</param>
    /// <param name="link">The link (for the failure's message).</param>
    /// <returns>The event.</returns>
    private static QuicSeen Closed(QuicEndpoint e, QuicLink link)
    {
        QuicSeen? closed = e.Events.SingleOrDefault(v => v.Kind == QuicApi.EventClosed);
        Assert.True(closed is not null, link.Describe());
        return closed!;
    }

    /// <summary>
    /// Frames an Initial packet may not carry (RFC 9000 12.4, 12.5: Initial takes PADDING, PING, ACK, CRYPTO and
    /// CONNECTION_CLOSE 0x1c alone) - HANDSHAKE_DONE, NEW_TOKEN (with a token: the type is judged first), MAX_DATA,
    /// CONNECTION_CLOSE 0x1d - close the client with PROTOCOL_VIOLATION naming the frame's type (12.4-12); a type it does
    /// not know (0x1f) with FRAME_ENCODING_ERROR (12.4-16); a known type in two octets (PADDING as 0x4000) with
    /// PROTOCOL_VIOLATION (12.4-18#2's choice); (M4 step 10e) a two-octet type cut short at the payload's end - 31
    /// octets of PADDING, then 0x40 alone - with FRAME_ENCODING_ERROR naming frame type 0 (RFC 9000 19.19: an unknown
    /// type's; it was the stack's contents before); and its next datagram carries that close in an Initial.
    /// (M4 step 12a) An error found while processing an Initial's contents is a connection error (RFC 9000 5.2-6#2),
    /// told to the peer (11-1) with the code its rule names (11-2#1), in a CONNECTION_CLOSE (11.1-1).
    /// </summary>
    /// <param name="frame">The frame's octets, in hex.</param>
    /// <param name="error">The error expected.</param>
    /// <param name="type">The frame type the close names.</param>
    [Theory]
    [InlineData("1e", ProtocolViolation, 0x1eUL)]
    [InlineData("0701aa", ProtocolViolation, 0x07UL)]
    [InlineData("1001", ProtocolViolation, 0x10UL)]
    [InlineData("1d0000", ProtocolViolation, 0x1dUL)]
    [InlineData("1f", FrameEncodingError, 0x1fUL)]
    [InlineData("4000", ProtocolViolation, 0x00UL)]
    [InlineData("0000000000000000000000000000000000000000000000000000000000000040", FrameEncodingError, 0x00UL)]
    [Requirement("RFC9000-12.4-12", "RFC9000-12.4-16")]
    [Requirement("RFC9000-5.2-6#2", "RFC9000-11-1", "RFC9000-11-2#1", "RFC9000-11.1-1")]
    public void ClosesOnAFrameAnInitialMayNotCarry(string frame, ulong error, ulong type)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, _) = Started(world);
        using (link)
        using (server)
        using (client)
        {
            link.Client.Receive(ServerInitial(link, Padded(Convert.FromHexString(frame))), link.Now);
            QuicSeen closed = Closed(link.Client, link);
            Assert.Equal((error, type, 0u), (closed.A, closed.B, closed.Flags));
            Assert.Equal(QuicApi.StateClosing, link.Client.State);
            byte[] answer = Assert.Single(link.Client.Send(link.Now));
            link.Wire.Add((true, answer));
            QuicWire.Packet p = Assert.Single(QuicWire.Read(answer, true, link, link.InitialIds, 8, new QuicWire.Track()));
            QuicModel.Frame close = Assert.Single(p.Frames, f => f.Type == 0x1c);
            Assert.Equal((error, type), (close.V1, close.V2));
        }
    }

    /// <summary>
    /// A packet's reserved bits, unprotected, must be 0 (RFC 9000 17.2-8.2.1#2, 17.3.1): a forged server Initial with them
    /// set opens and closes the client with PROTOCOL_VIOLATION.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.2-8.2.1#2")]
    public void ClosesOnReservedBits()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, _) = Started(world);
        using (link)
        using (server)
        using (client)
        {
            link.Client.Receive(ServerInitial(link, Padded(0x01), bits: 0x0C), link.Now);
            Assert.Equal(ProtocolViolation, Closed(link.Client, link).A);
        }
    }

    /// <summary>
    /// The QUIC bit at 0 is taken only from a peer we told we accept it (RFC 9287 3: an endpoint that advertises
    /// grease_quic_bit MUST accept it; RFC 9000 17.2: otherwise the packet is discarded): a forged server Initial carrying a
    /// CONNECTION_CLOSE with the bit cleared drains a client that advertised it, and is dropped by one that did not.
    /// (M4 step 12a) The drop is RFC 9000 17.2-3.4.1's discard.
    /// </summary>
    /// <param name="advertised">The client advertised grease_quic_bit.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9287-3-2")]
    [Requirement("RFC9000-17.2-3.4.1")]
    public void TakesAClearedQuicBitOnlyWhenItAdvertisedIt(bool advertised)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, _) = Started(world, advertised ? QuicApi.CfGreaseBit : 0);
        using (link)
        using (server)
        using (client)
        {
            link.Client.Receive(ServerInitial(link, Padded(0x1c, 0x0a, 0x00, 0x00), bits: 0x40), link.Now);
            Assert.Equal(advertised ? QuicApi.StateDraining : QuicApi.StateHandshake, link.Client.State);
        }
    }

    /// <summary>
    /// A 1-RTT packet's reserved bits, unprotected, must be 0 (RFC 9000 17.3.1): every short header packet either side
    /// sent through the handshake and after carried them 0 (17.3.1-4.8.1#1, read back from the wire); a client's packet
    /// forged under its real 1-RTT key with them set opens and closes the server with PROTOCOL_VIOLATION
    /// (17.3.1-4.8.1#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.3.1-4.8.1#1", "RFC9000-17.3.1-4.8.1#2")]
    public void ClosesOnReservedBitsInAShortHeader()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        List<(bool FromClient, QuicPath Path, int Datagram, QuicWire.Packet Packet)> sent =
            [.. QuicPaths.Packets(link).Where(p => p.Packet.Header.Type == 3)];
        Assert.Contains(sent, p => p.FromClient);
        Assert.Contains(sent, p => !p.FromClient);
        Assert.All(sent, p => Assert.Equal(0, p.Packet.First & 0x18));
        (byte[] secret, int suite) = link.SealedUnder(true, 3)!.Value;
        QuicEndpoint s = link.Server!;
        s.Receive(QuicWire.Short(QuicApi.V1, s.Scid, 400, Padded(0x01), suite, secret, bits: 0x18), link.Now);
        QuicSeen closed = Assert.Single(s.Events, v => v.Kind == QuicApi.EventClosed);
        Assert.Equal(ProtocolViolation, closed.A);
    }

    /// <summary>
    /// A 1-RTT packet with the QUIC bit at 0 is taken only by a side that advertised grease_quic_bit (RFC 9287 3; RFC 9000
    /// 17.3.1-4.4.1: otherwise it is no valid packet of this version, and is discarded): a client's packet forged with the
    /// bit cleared, carrying a STREAM frame, delivers its octets to a server that advertised it and nothing to one that did
    /// not - which stays connected, the packet dropped unread.
    /// </summary>
    /// <param name="advertised">The server advertised grease_quic_bit.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9000-17.3.1-4.4.1")]
    public void TakesAClearedQuicBitInAShortHeaderOnlyWhenItAdvertisedIt(bool advertised)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, flags: advertised ? QuicApi.CfGreaseBit : 0);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        (byte[] secret, int suite) = link.SealedUnder(true, 3)!.Value;
        QuicEndpoint s = link.Server!;
        s.Receive(QuicWire.Short(QuicApi.V1, s.Scid, 400, Padded(0x0b, 0x00, 0x03, (byte)'b', (byte)'i', (byte)'t'), suite,
            secret, bits: 0x40), link.Now);
        Assert.Equal(advertised ? "bit"u8.ToArray() : Array.Empty<byte>(), s.Delivered(0).Data);
        Assert.Equal(QuicApi.StateConnected, s.State);
    }

    /// <summary>
    /// (M4 step 12a) The latency spin bit is not taken (RFC 9000 17.4-3#1), so it is disabled (17.4-3#2) as 17.4-5 lets it
    /// be: each short header's Spin bit is drawn at random for each packet (17.4-5#3's RECOMMENDED value, one 17.4-5#1
    /// permits), and whatever the peer's says is ignored (17.4-5#2) - over a connection that carries 100,000 octets each
    /// way, each side's short headers, 64 at least, carry both values (one value alone by chance: 2^-63), and each side takes
    /// every one of the other's: both streams arrive whole.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.4-3#2", "RFC9000-17.4-5#1", "RFC9000-17.4-5#2", "RFC9000-17.4-5#3")]
    public void SetsTheSpinBitAtRandomAndIgnoresIt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        byte[] up = new byte[100_000], down = new byte[100_000];
        new Random(17).NextBytes(up);
        new Random(18).NextBytes(down);
        long mine = link.Client.OpenStream(), theirs = link.Server!.OpenStream();
        Assert.Equal(0, link.Client.Write((ulong)mine, up, fin: true));
        Assert.Equal(0, link.Server.Write((ulong)theirs, down, fin: true));
        QuicPaths.Drive(link);
        Assert.Equal(up, link.Server.Delivered((ulong)mine).Data);
        Assert.Equal(down, link.Client.Delivered((ulong)theirs).Data);
        foreach (bool fromClient in new[] { true, false })
        {
            List<byte> spins = [.. QuicPaths.Packets(link).Where(p => p.FromClient == fromClient && p.Packet.Header.Type == 3)
                .Select(p => (byte)(p.Packet.First & 0x20))];
            Assert.True(spins.Count >= 64, $"{spins.Count} short headers");
            Assert.Contains((byte)0, spins);
            Assert.Contains((byte)0x20, spins);
        }
    }

    /// <summary>
    /// (M4 step 12a) 2^62 - 1 is never sent (RFC 9000 12.3-10#2): the client's Application space set white-box to its last
    /// usable number, 2^62 - 2, a PING goes in it - one packet - and the next send, a PING owed again, sends nothing: the
    /// connection drains (no CONNECTION_CLOSE, no other packet), its CLOSED - INTERNAL_ERROR, no frame type, no flag - due at
    /// once and told by the next call, and three PTOs on it is closed. A connection the application closed meanwhile -
    /// its CONNECTION_CLOSE the packet that finds the numbers spent - only drains: no packet, its closing period's end
    /// kept, no CLOSED event (the application's own close gets none), its error not replaced.
    /// </summary>
    /// <param name="closing">Whether the application closes the connection before the send that finds them spent.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9000-12.3-10#2")]
    public void EndsSilentlyAtItsLastPacketNumber(bool closing)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        QuicPaths.SetNextPn(c, (1UL << 62) - 2);
        Assert.Equal(0, c.Ping());
        Assert.NotEmpty(c.SendAll(link.Now));
        Assert.Equal((1UL << 62) - 1, QuicPaths.NextPn(c));
        if (closing)
        {
            Assert.Equal(0, c.Close(0x10, application: true));
            ulong end = c.Deadline();
            Assert.True(end > link.Now && end != ulong.MaxValue, $"{end} at {link.Now}");
            Assert.Empty(c.SendAll(link.Now));
            Assert.Equal(QuicApi.StateDraining, c.State);
            Assert.Equal(end, c.Deadline());
            Assert.DoesNotContain(c.Expire(link.Now), e => e.Kind == QuicApi.EventClosed);
            Assert.Empty(c.SendAll(link.Now));
            link.Now = end;
            Assert.DoesNotContain(c.Expire(link.Now), e => e.Kind == QuicApi.EventClosed);
            Assert.Equal(QuicApi.StateClosed, c.State);
            return;
        }

        Assert.Equal(0, c.Ping());
        Assert.Empty(c.SendAll(link.Now));
        Assert.Equal(QuicApi.StateDraining, c.State);
        Assert.Equal(0UL, c.Deadline());
        QuicSeen closed = Assert.Single(c.Expire(link.Now), e => e.Kind == QuicApi.EventClosed);
        Assert.Equal((1UL, 0UL, 0u), (closed.A, closed.B, closed.Flags));
        Assert.Empty(c.SendAll(link.Now));
        ulong drained = c.Deadline();                                  // the draining period's end: three PTOs on
        Assert.True(drained > link.Now && drained != ulong.MaxValue, $"{drained} at {link.Now}");
        c.Expire(drained - 1);
        Assert.Equal(QuicApi.StateDraining, c.State);
        link.Now = drained;
        c.Expire(link.Now);
        Assert.Equal(QuicApi.StateClosed, c.State);
    }

    /// <summary>A server's Initial carries no token (RFC 9000 17.2.2: a client MUST discard one that does, or close):
    /// the client discards it - a CONNECTION_CLOSE inside changes nothing.</summary>
    [Fact]
    [Requirement("RFC9000-17.2.2-4.2.1#2")]
    public void DiscardsAServerInitialWithAToken()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, _) = Started(world);
        using (link)
        using (server)
        using (client)
        {
            link.Client.Receive(ServerInitial(link, Padded(0x1c, 0x0a, 0x00, 0x00), token: [1, 2, 3]), link.Now);
            Assert.Equal(QuicApi.StateHandshake, link.Client.State);
            Assert.Empty(link.Client.Events);
        }
    }

    /// <summary>
    /// A peer's CONNECTION_CLOSE during the handshake (RFC 9000 10.2.2): the client reports CLOSED with the peer's error,
    /// frame type and reason (PEER), drains, and sends nothing (10.2.2-1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2.2-1")]
    public void ReportsThePeersCloseAndDrains()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, _) = Started(world);
        using (link)
        using (server)
        using (client)
        {
            link.Client.Receive(ServerInitial(link, Padded(0x1c, 0x0a, 0x06, 0x03, (byte)'b', (byte)'y', (byte)'e')), link.Now);
            QuicSeen closed = Closed(link.Client, link);
            Assert.Equal((QuicApi.EfPeer, ProtocolViolation, 6UL), (closed.Flags, closed.A, closed.B));
            Assert.Equal("bye"u8.ToArray(), closed.Data);
            Assert.Equal(QuicApi.StateDraining, link.Client.State);
            Assert.Empty(link.Client.Send(link.Now));
        }
    }

    /// <summary>An acknowledgment of a packet the client never sent closes it with PROTOCOL_VIOLATION (RFC 9000 13.1: an
    /// endpoint SHOULD treat it so).</summary>
    [Fact]
    [Requirement("RFC9000-13.1-3")]
    public void ClosesOnAnAcknowledgmentOfAPacketNeverSent()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, List<byte[]> flight) = Started(world);
        using (link)
        using (server)
        using (client)
        {
            // the client sent packets 0 .. flight.Count - 1; acknowledge 5
            link.Client.Receive(ServerInitial(link, Padded(0x02, 0x05, 0x00, 0x00, 0x00)), link.Now);
            QuicSeen closed = Closed(link.Client, link);
            Assert.Equal((ProtocolViolation, 0x02UL), (closed.A, closed.B));
        }
    }

    /// <summary>CRYPTO data past what the client keeps out of order closes it with CRYPTO_BUFFER_EXCEEDED (RFC 9000 7.5),
    /// naming the CRYPTO frame.</summary>
    [Fact]
    [Requirement("RFC9000-7.5-3")]
    public void ClosesWhenCryptoDataPassesItsRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, _) = Started(world);
        using (link)
        using (server)
        using (client)
        {
            link.Client.Receive(ServerInitial(link, Padded([0x06, .. V(1 << 20), 0x01, 0xAA])), link.Now);
            QuicSeen closed = Closed(link.Client, link);
            Assert.Equal((CryptoBufferExceeded, 0x06UL), (closed.A, closed.B));
        }
    }

    /// <summary>
    /// A server takes no Initial carried in a datagram under 1,200 octets (RFC 9000 14.1-4#1): a client's forged Initial
    /// with a CONNECTION_CLOSE, in a 600-octet datagram, leaves the accepted server as it was; padded to 1,200 octets the
    /// same packet drains it.
    /// (M4 step 12a) The small datagram is discarded and the connection goes on (RFC 9000 14-8).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-14.1-4#1")]
    [Requirement("RFC9000-14-8#1", "RFC9000-14-8#2")]
    public void ServerDiscardsInitialsInSmallDatagrams()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        Assert.Equal(QuicApi.StateHandshake, link.Server!.State);
        byte[] clientInitial = QuicWire.InitialSecrets(QuicApi.V1, link.OriginalDcid).Client;
        byte[] Close(int size) => QuicWire.Long(0, QuicApi.V1, link.OriginalDcid, link.Client.Scid, [], 40, Padded(0x1c, 0x0a, 0x00, 0x00),
            QuicProtectTests.Aes128, clientInitial) is { } p ? [.. p, .. new byte[Math.Max(0, size - p.Length)]] : [];
        link.Server.Receive(Close(600), link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Server.State);
        link.Server.Receive(Close(1200), link.Now);
        Assert.Equal(QuicApi.StateDraining, link.Server.State);
    }

    /// <summary>
    /// (M4 step 12a) A server keeps the client's first Initial's Source ID: a later client Initial from another Source ID
    /// is discarded (RFC 9000 7.2-8#3; the server addresses the first one's, 7.2-8#2) - a forged one carrying a
    /// CONNECTION_CLOSE, its Source ID the client's but for its last octet (or a shorter one), padded to 1,200 octets, leaves
    /// the accepted server in its handshake; the same packet from the client's own Source ID drains it.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.2-8#2", "RFC9000-7.2-8#3")]
    public void ServerDiscardsInitialsFromAnotherSourceId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        Assert.Equal(QuicApi.StateHandshake, link.Server!.State);
        byte[] clientInitial = QuicWire.InitialSecrets(QuicApi.V1, link.OriginalDcid).Client;
        byte[] Close(byte[] scid) => QuicWire.Long(0, QuicApi.V1, link.OriginalDcid, scid, [], 41, Padded(0x1c, 0x0a, 0x00, 0x00),
            QuicProtectTests.Aes128, clientInitial) is { } p ? [.. p, .. new byte[Math.Max(0, 1200 - p.Length)]] : [];
        byte[] other = [.. link.Client.Scid];
        other[^1] ^= 1;
        link.Server.Receive(Close(other), link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Server.State);
        link.Server.Receive(Close(link.Client.Scid[..^1]), link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Server.State);
        link.Server.Receive(Close(link.Client.Scid), link.Now);
        Assert.Equal(QuicApi.StateDraining, link.Server.State);
    }

    /// <summary>
    /// Coalesced packets after the first one must carry its Destination ID (RFC 9000 12.2-4#3: receivers SHOULD ignore
    /// others): a forged datagram of a server Initial (PING) followed by a second Initial (CONNECTION_CLOSE) to another
    /// ID takes the first and ignores the second.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.2-4#3")]
    public void IgnoresCoalescedPacketsToAnotherId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, _) = Started(world);
        using (link)
        using (server)
        using (client)
        {
            byte[] secret = QuicWire.InitialSecrets(QuicApi.V1, link.OriginalDcid).Server;
            byte[] first = ServerInitial(link, Padded(0x01));
            byte[] other = QuicWire.Long(0, QuicApi.V1, [9, 9, 9, 9, 9, 9, 9, 9], ForgedScid, [], 1, Padded(0x1c, 0x0a, 0x00, 0x00),
                QuicProtectTests.Aes128, secret);
            link.Client.Receive([.. first, .. other], link.Now);
            Assert.Equal(QuicApi.StateHandshake, link.Client.State);
            Assert.Empty(link.Client.Events);
        }
    }

    /// <summary>
    /// A coalesced packet that fails to open does not stop the datagram (RFC 9000 12.2-5#3: the receiver MUST attempt to
    /// process the remaining packets): a garbage Initial (its tag broken) followed by a valid one with a CONNECTION_CLOSE
    /// drains the client.
    /// (M4 step 12a) The broken Initial is discarded with no error (RFC 9000 5.2-6#1 and 11.1-5's MAY, taken;
    /// 12.2-5#2's discard).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.2-5#3")]
    [Requirement("RFC9000-5.2-6#1", "RFC9000-11.1-5", "RFC9000-12.2-5#2")]
    public void ProcessesThePacketsAfterOneThatDoesNotOpen()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, _) = Started(world);
        using (link)
        using (server)
        using (client)
        {
            byte[] broken = ServerInitial(link, Padded(0x01), pn: 0);
            broken[^1] ^= 1;
            byte[] close = ServerInitial(link, Padded(0x1c, 0x0a, 0x00, 0x00), pn: 1);
            link.Client.Receive([.. broken, .. close], link.Now);
            Assert.Equal(QuicApi.StateDraining, link.Client.State);
        }
    }

    /// <summary>
    /// A duplicate packet is not taken again (RFC 9000 12.3-11: judged only after it opened): the same forged Initial
    /// with a CRYPTO frame delivered twice leaves the client as once - and no error from the repeated CRYPTO.
    /// (M4 step 12a) RFC 9000 12.3-11#2: judged once the packet's protection is off.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.3-11#1")]
    [Requirement("RFC9000-12.3-11#2")]
    public void DropsADuplicatePacket()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client, _) = Started(world);
        using (link)
        using (server)
        using (client)
        {
            byte[] ping = ServerInitial(link, Padded(0x01), pn: 7);
            link.Client.Receive(ping, link.Now);
            link.Client.Receive(ping, link.Now);
            Assert.Equal(QuicApi.StateHandshake, link.Client.State);
            Assert.Empty(link.Client.Events);
        }
    }

    /// <summary>A Version Negotiation is answered (RFC 9000 6.2) only when it lists none of the client's chosen version
    /// (6.2-2#3, RFC9368-4-2#1: a downgrade's mark) and comes before any other server packet (6.2-2#2): one listing
    /// version 1 is ignored, as is one after the server's Initial.</summary>
    [Fact]
    [Requirement("RFC9000-6.2-2#2", "RFC9000-6.2-2#3", "RFC9368-4-2#1")]
    public void IgnoresVersionNegotiationItMayNotTake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        link.Wire.AddRange(flight.Select(d => (true, d)));
        byte[] Vn(params uint[] versions)
        {
            List<byte> o = [0xC5, 0, 0, 0, 0, (byte)link.Client.Scid.Length, .. link.Client.Scid, (byte)link.OriginalDcid.Length, .. link.OriginalDcid];
            foreach (uint v in versions)
            {
                o.AddRange([(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v]);
            }

            return [.. o];
        }

        link.Client.Receive(Vn(QuicApi.V2, QuicApi.V1), link.Now);     // lists our version: ignored
        Assert.Equal(QuicApi.StateHandshake, link.Client.State);
        foreach (byte[] d in flight)
        {
            link.Cross(true, d);
        }

        foreach (byte[] d in link.Server!.Send(link.Now))
        {
            link.Cross(false, d);
        }

        link.Client.Receive(Vn(QuicApi.V2), link.Now);                 // after the server's Initial: ignored
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.V1, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
    }

    /// <summary>
    /// (M4 step 12a) A client that started again on a Version Negotiation's word ignores any Version Negotiation that answers
    /// the new attempt (RFC 9368 4-2#2): its version 1 Initial is answered by one listing version 2, its version 2 Initial
    /// by one listing no version of the client's at all - which, acted on, would end the attempt (RFC 9368 2.1-3#2:
    /// CLOSED, REFUSED). The client keeps waiting instead; its Initial sent again at its probe timeout reaches the server,
    /// which speaks version 2 alone, and both connect in version 2 - the server's two Version Negotiations on the wire.
    /// </summary>
    [Fact]
    [Requirement("RFC9368-4-2#2")]
    public void IgnoresVersionNegotiationForItsNewAttempt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server);
        bool answered = false;
        link.Gate = d =>
        {
            if (QuicModel.ReadHeader(d, 8)!.Version == QuicApi.V1)
            {
                return QuicConnTests.VersionGate(d, QuicApi.V2);                // the first attempt's: listing 2
            }

            if (answered)
            {
                return null;                                                // the new attempt's Initial again: accepted
            }

            answered = true;
            return QuicConnTests.VersionGate(d, 0xff00001d);                // the new attempt's first: none of ours
        };
        link.Run();
        Assert.True(answered, link.Describe());
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventClosed);
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.V2, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        // the Version Negotiations on the wire: each of the first attempt's datagrams answered (listing 2), and the new
        // attempt's first (listing none of the client's) - the one the client ignored
        static uint[] Listed(byte[] vn)
        {
            int at = 5 + 1 + vn[5];
            at += 1 + vn[at];
            return [.. Enumerable.Range(0, (vn.Length - at) / 4).Select(i => BinaryPrimitives.ReadUInt32BigEndian(vn.AsSpan(at + (4 * i))))];
        }

        List<uint[]> lists = [.. link.Wire.Where(w => !w.FromClient && QuicModel.ReadHeader(w.Datagram, 8)!.Type == 5).Select(w => Listed(w.Datagram))];
        Assert.Single(lists, l => l.Contains(0xff00001du) && !l.Contains(QuicApi.V1) && !l.Contains(QuicApi.V2));
        Assert.All(lists.Where(l => !l.Contains(0xff00001du)), l => Assert.Contains(QuicApi.V2, l));
    }

    /// <summary>
    /// (M5's client, C4e) What a client asked of TLS holds for the attempt a Version Negotiation begins: its new ClientHello names
    /// the server as the first did - without the name no server of many could choose its certificate, and no client with a trust
    /// store would start. It takes nothing else over: no session and no early data, which were the connection's that is over (RFC 9368
    /// 6-4), and no address token, which is the first version's (RFC 9369 5). What went early is reset, as a server's refusal
    /// resets it.
    /// </summary>
    [Fact]
    [Requirement("RFC9368-6-4", "RFC9369-5-1")]
    public void AsksForTheSameServerInItsNewAttempt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var store = new TicketStore();                        // (both servers', and it tells which ticket a hello named)
        using var both = new QuicSide(world, true, versions: [QuicApi.V1, QuicApi.V2], maxEarlyData: 16384, serverTls: UpstreamH3Tests.Storing(store, 1));
        using var alone = new QuicSide(world, true, versions: [QuicApi.V2], maxEarlyData: 16384, serverTls: UpstreamH3Tests.Storing(store, 1));
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, both))
        {
            first.Run();
            session = first.Client.Sessions[0];
            later = first.Now + 1_000_000;
        }

        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        using var link = new QuicLink(client, alone, now: later, session: session, early: true);
        Assert.Equal(0, link.Client.SetToken([1, 2, 3, 4]));
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "early"u8.ToArray(), fin: true));
        link.Gate = d => QuicConnTests.VersionGate(d, QuicApi.V2);
        link.Run(rounds: 1);                                        // (the Version Negotiation came)
        Assert.Equal(4, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(4, "later"u8.ToArray(), fin: true));
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal("localhost", TlsServerHarness.NameOf(link.Server!.Tls, &Native.Tls13ServerName));
        QuicSeen connected = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected);
        Assert.Equal((QuicApi.V2, QuicApi.EfRejected), (connected.A, connected.Flags));
        Assert.DoesNotContain(link.Server.Events, e => e.Kind == QuicApi.EventStream);
        Assert.Empty(store.Asked);
        // each attempt's packets: the first's Initials with the token, its 0-RTT packets with the early data; the second's Initials without
        // one, and no 0-RTT packet under the key of a session it did not offer
        List<QuicModel.Header> packets = [.. link.Wire.Where(w => w.FromClient).SelectMany(w => Packets(w.Datagram))];
        Assert.All(packets.Where(h => h.Type == 0), h => Assert.Equal(h.Version == QuicApi.V1 ? "01020304" : "", Convert.ToHexString(h.Token)));
        Assert.Equal([QuicApi.V1, QuicApi.V2], packets.Where(h => h.Type == 0).Select(h => h.Version).Distinct());
        Assert.Equal([QuicApi.V1], packets.Where(h => h.Type == 1).Select(h => h.Version).Distinct());

        static IEnumerable<QuicModel.Header> Packets(byte[] datagram)
        {
            for (int at = 0; at < datagram.Length && (datagram[at] & 0x80) != 0 && QuicModel.ReadHeader(datagram.AsSpan(at), 8) is { } header; at += header.Length)
            {
                yield return header;
            }
        }
    }

    /// <summary>
    /// (M4 step 12a) Version Negotiation goes one way alone (RFC 9368 2.1-5): a server's connection ignores one - a Version
    /// Negotiation addressed to its ID in the handshake, listing version 1, changes nothing, no event, nothing to send -
    /// and a client answers a packet of a version it does not know with nothing, never a Version Negotiation of its own
    /// (the library's writer of them, httpasm_quic_version_negotiation, is a server driver's stateless answer). The
    /// handshake then completes.
    /// </summary>
    [Fact]
    [Requirement("RFC9368-2.1-5#1", "RFC9368-2.1-5#2")]
    public void SendsVersionNegotiationOneWayAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        QuicEndpoint s = link.Server!;
        byte[] vn = [0xC5, 0, 0, 0, 0, (byte)s.Scid.Length, .. s.Scid, (byte)link.Client.Scid.Length, .. link.Client.Scid, 0, 0, 0, 1];
        int told = s.Events.Count;
        s.Receive(vn, link.Now);
        Assert.Equal(QuicApi.StateHandshake, s.State);
        Assert.Equal(told, s.Events.Count);

        // a long header of a version nobody speaks, to the client's ID: dropped, unanswered
        byte[] unknown = [0xC0, 0x1a, 0x2a, 0x3a, 0x4a, (byte)link.Client.Scid.Length, .. link.Client.Scid, 8, .. new byte[8],
            .. new byte[1200]];
        told = link.Client.Events.Count;
        link.Client.Receive(unknown, link.Now);
        Assert.Equal(told, link.Client.Events.Count);
        Assert.Empty(link.Client.Send(link.Now));
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && s.State == QuicApi.StateConnected, link.Describe());
    }

    /// <summary>
    /// A forged Version Negotiation that leaves out a version both sides speak (RFC 9368 4: a downgrade) is caught: the
    /// client, which prefers 1, is sent to version 2 by a Version Negotiation listing 2 alone; the server it then reaches
    /// speaks both (preferring 2, so it keeps 2) and lists both in its version_information - from that list the client
    /// would have taken 1 - so the client closes with VERSION_NEGOTIATION_ERROR (4-9#2). (M4 step 12a) That is how the
    /// client authenticates what a Version Negotiation said once it attempted another version on its word (RFC 8999 7):
    /// the server's own list, under the handshake's keys, against the one the packet gave.
    /// </summary>
    [Fact]
    [Requirement("RFC9368-4-9#1", "RFC9368-4-9#2", "RFC8999-7-3")]
    public void CatchesADowngradeByVersionNegotiation()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2, QuicApi.V1]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server);
        link.Gate = d =>
        {
            fixed (byte* p = d)
            {
                QuicHeaderView view;
                Assert.Equal(0, Native.QuicHeader(p, (nuint)d.Length, 8, &view));
                if (view.Version != QuicApi.V1)
                {
                    return null;                    // the new attempt, in 2: accepted
                }

                byte[] answer = new byte[256];
                uint v2 = QuicApi.V2;
                fixed (byte* a = answer)
                {
                    // as if the server spoke 2 alone (the builder answers a version 1 Initial with it)
                    long n = Native.QuicVersionNegotiation(&view, (nuint)d.Length, &v2, 1, 7, a, 256);
                    Assert.True(n > 0);
                    return answer[..(int)n];
                }
            }
        };
        link.Run();
        QuicSeen closed = Closed(link.Client, link);
        Assert.Equal(VersionNegotiationError, closed.A);
    }

    /// <summary>
    /// Retry packets a client must discard (RFC 9000 17.2.5): one whose Source ID is the client's own Destination ID
    /// (17.2.5.1-2#2), one with an empty token (17.2.5.2-2#2), one whose integrity tag does not verify (17.2.5.2-2#1), one
    /// after the server's Initial (17.2.5.2-1#2) - none changes the client, which completes its handshake.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.2.5.1-2#2", "RFC9000-17.2.5.2-2#1", "RFC9000-17.2.5.2-2#2", "RFC9000-17.2.5.2-1#2")]
    public void DiscardsRetriesItMayNotTake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        link.Wire.AddRange(flight.Select(d => (true, d)));
        byte[] Retry(byte[] scid, byte[] token, bool breakTag)
        {
            List<byte> o = [0xFF, 0, 0, 0, 1, (byte)link.Client.Scid.Length, .. link.Client.Scid, (byte)scid.Length, .. scid, .. token];
            byte[] body = [.. o];
            byte[] tag = new byte[16];
            fixed (byte* odcid = link.OriginalDcid)
            fixed (byte* b = body)
            fixed (byte* t = tag)
            {
                Assert.Equal(0, Native.QuicRetryTag(QuicApi.V1, odcid, (nuint)link.OriginalDcid.Length, b, (nuint)body.Length, t));
            }

            tag[0] ^= breakTag ? (byte)1 : (byte)0;
            return [.. body, .. tag];
        }

        link.Client.Receive(Retry(link.OriginalDcid, [1, 2, 3], false), link.Now);  // its own Destination ID
        link.Client.Receive(Retry([7, 7, 7, 7, 7, 7, 7, 7], [], false), link.Now);  // no token
        link.Client.Receive(Retry([7, 7, 7, 7, 7, 7, 7, 7], [1, 2, 3], true), link.Now); // a broken tag
        Assert.Equal(QuicApi.StateHandshake, link.Client.State);
        List<byte[]> again = link.Client.Send(link.Now);
        Assert.Empty(again);                                       // nothing new: no Retry was taken
        foreach (byte[] d in flight)
        {
            link.Cross(true, d);
        }

        foreach (byte[] d in link.Server!.Send(link.Now))
        {
            link.Cross(false, d);
        }

        link.Client.Receive(Retry([7, 7, 7, 7, 7, 7, 7, 7], [1, 2, 3], false), link.Now); // after the server's Initial
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server.State == QuicApi.StateConnected, link.Describe());
    }

    /// <summary>
    /// (M4 step 12a) A client takes one Retry an attempt (RFC 9000 17.2.5.2-1#1): a valid Retry - Source ID 71 01 ..., token
    /// 1, 2, 3 - is taken, and the client's Initials go again to that ID with that token; a second valid Retry after it, to
    /// another ID with another token, changes nothing - no Initial goes again for it, and the probe the client's next PTO
    /// sends still goes to the first Retry's ID with the first token.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.2.5.2-1#1")]
    public void TakesOneRetryAnAttempt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        link.Wire.AddRange(flight.Select(d => (true, d)));          // (the link learns the original ID from its wire)
        byte[] Retry(byte[] scid, byte[] token)
        {
            byte[] body = [0xFF, 0, 0, 0, 1, (byte)link.Client.Scid.Length, .. link.Client.Scid, (byte)scid.Length, .. scid, .. token];
            byte[] tag = new byte[16];
            fixed (byte* odcid = link.OriginalDcid)
            fixed (byte* b = body)
            fixed (byte* t = tag)
            {
                Assert.Equal(0, Native.QuicRetryTag(QuicApi.V1, odcid, (nuint)link.OriginalDcid.Length, b, (nuint)body.Length, t));
            }

            return [.. body, .. tag];
        }

        // Every Initial of a send to the first Retry's ID, with its token.
        byte[] firstId = [0x71, 1, 2, 3, 4, 5, 6, 7];
        void AssertSentToTheFirst(List<byte[]> datagrams)
        {
            Assert.NotEmpty(datagrams);
            foreach (byte[] d in datagrams)
            {
                QuicModel.Header h = QuicModel.ReadHeader(d, 8)!;
                Assert.Equal((0, Convert.ToHexString(firstId), "010203"), (h.Type, Convert.ToHexString(h.Dcid), Convert.ToHexString(h.Token)));
            }
        }

        link.Client.Receive(Retry(firstId, [1, 2, 3]), link.Now);
        AssertSentToTheFirst(link.Client.Send(link.Now));
        link.Client.Receive(Retry([0x72, 1, 2, 3, 4, 5, 6, 7], [4, 5, 6]), link.Now);
        Assert.Empty(link.Client.Send(link.Now));                  // not taken: nothing goes again for it
        Assert.Equal(QuicApi.StateHandshake, link.Client.State);
        // the timers until the PTO's probe goes (its deadline the first that sends anything)
        List<byte[]> probe = [];
        for (int i = 0; i < 4 && probe.Count == 0; i++)
        {
            link.Now = Math.Max(link.Now + 1, link.Client.Deadline());
            link.Client.Expire(link.Now);
            probe = link.Client.Send(link.Now);
        }

        AssertSentToTheFirst(probe);
    }

    /// <summary>
    /// A Retry token that no longer holds closes the server's new connection with INVALID_TOKEN (RFC 9000 8.1.2-5: the
    /// client takes no second Retry): the client's Initial with the token arrives past the server's Retry lifetime (10
    /// seconds), and the client reports the server's close.
    /// (M4 step 12a) A token's expiry (RFC 9000 8.1.3-3), which limits its replay (8.1.4-5#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1.2-5", "RFC9000-8.1.4-5#2")]
    [Requirement("RFC9000-8.1.3-3", "RFC9000-8.1.4-5#1")]
    public void ClosesOnARetryTokenPastItsLife()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Gate = d =>
        {
            fixed (byte* p = d)
            {
                QuicHeaderView view;
                Assert.Equal(0, Native.QuicHeader(p, (nuint)d.Length, 8, &view));
                if (view.TokenLength != 0)
                {
                    return null;                    // the token's Initial: to accept
                }

                byte[] answer = new byte[256];
                QuicPath path = QuicLink.ServerPath;
                fixed (byte* a = answer)
                {
                    long n = Native.QuicSendRetry(link.ServerSide.Config, &view, &path, link.Now, a, 256);
                    return answer[..(int)n];
                }
            }
        };
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        link.Now += 11_000_000;                                    // past the Retry token's 10 seconds
        link.Run();
        QuicEndpoint accepted = Assert.Single(link.Accepted);
        Assert.Equal(-2, accepted.StartAnswer);
        Assert.Equal(InvalidToken, Closed(link.Client, link).A);
    }

    /// <summary>
    /// (M4 step 12a) A server takes 0-RTT only under the transport parameters its ticket was issued with (the early-data
    /// context holds them: httpasm_tls13_quic_server_init): a session from a server of the default parameters resumes at a
    /// server of the same ones with its 0-RTT (RESUMED, EARLY), and at one whose initial_max_data is a single octet lower,
    /// whose max_idle_timeout is shorter, whose max_udp_payload_size is smaller, or that sends disable_active_migration,
    /// without it (RESUMED, REJECTED): no 0-RTT data is ever taken under limits lower than those the client may have used
    /// (RFC 9000 7.4.1-6#1), and the three values 7.4.1-10 names are among those remembered (its MAY, taken - and wider:
    /// any change refuses 0-RTT).
    /// </summary>
    /// <param name="what">"same", or the parameter the second server changes.</param>
    [Theory]
    [InlineData("same")]
    [InlineData("initial_max_data")]
    [InlineData("max_idle_timeout")]
    [InlineData("max_udp_payload_size")]
    [InlineData("disable_active_migration")]
    [Requirement("RFC9000-7.4.1-6#1", "RFC9000-7.4.1-10")]
    public void RefusesEarlyDataUnderOtherParameters(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            session = first.Client.Sessions[0];
            world.Tickets.Server.Now += 1000;
            world.Tickets.Client.Now += 1000;
            later = first.Now + 1_000_000;
        }

        QuicParams changed = QuicSide.DefaultParams();
        switch (what)
        {
            case "initial_max_data":
                changed.InitialMaxData -= 1;
                break;
            case "max_idle_timeout":
                changed.MaxIdleTimeout = 20_000;
                break;
            case "max_udp_payload_size":
                changed.MaxUdpPayloadSize = 1300;
                changed.Present |= 1UL << 0x03;
                break;
            case "disable_active_migration":
                changed.Present |= 1UL << 0x0c;
                break;
        }

        using var other = new QuicSide(world, true, maxEarlyData: 16384, parameters: changed);
        using var link = new QuicLink(client, other, now: later, session: session, early: true);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "early"u8.ToArray(), fin: true));
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
        uint expected = QuicApi.EfResumed | (what == "same" ? QuicApi.EfEarly : QuicApi.EfRejected);
        Assert.Equal(expected, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags);
    }

    /// <summary>
    /// (2026-12-28) Streams that a client opened early and its server refused give their places back: any slot of the client's table serves any
    /// stream, and the table has as many as both sides' limits together. So all of these are opened at once after the refusal - three of the
    /// client's own, as many as it had opened early, and two of each kind of the server's -, and each carries its octets.
    /// </summary>
    [Fact]
    public void HasEveryStreamSlotAgainAfterRefusedEarlyData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams few = QuicSide.DefaultParams();
        few.InitialMaxStreamsBidi = 2;
        few.InitialMaxStreamsUni = 2;
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false, parameters: few, configure: c => c->Streams = 3);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            session = first.Client.Sessions[0];
            world.Tickets.Server.Now += 1000;
            world.Tickets.Client.Now += 1000;
            later = first.Now + 1_000_000;
        }

        QuicParams changed = QuicSide.DefaultParams();
        changed.InitialMaxData -= 1;
        using var other = new QuicSide(world, true, maxEarlyData: 16384, parameters: changed);
        using var link = new QuicLink(client, other, now: later, session: session, early: true);
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(i * 4, link.Client.OpenStream());
            Assert.Equal(0, link.Client.Write((ulong)i * 4, "early"u8.ToArray()));
        }

        link.Run();
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfRejected, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags);
        List<(QuicEndpoint From, QuicEndpoint To, long Stream)> opened = [];
        for (int i = 0; i < 3; i++)
        {
            opened.Add((link.Client, link.Server!, link.Client.OpenStream()));
        }

        Assert.Equal(-1, link.Client.OpenStream());                     // (its own are spent: config.streams)
        for (int i = 0; i < 2; i++)
        {
            opened.Add((link.Server!, link.Client, link.Server!.OpenStream()));
            opened.Add((link.Server!, link.Client, link.Server.OpenStream(unidirectional: true)));
        }

        foreach ((QuicEndpoint from, _, long stream) in opened)
        {
            Assert.True(stream >= 0, $"{stream}: {link.Describe()}");
            Assert.Equal(0, from.Write((ulong)stream, System.Text.Encoding.ASCII.GetBytes($"stream {stream}")));
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
        foreach ((_, QuicEndpoint to, long stream) in opened)
        {
            Assert.Equal($"stream {stream}", System.Text.Encoding.ASCII.GetString(to.Delivered((ulong)stream).Data));
        }
    }

    /// <summary>
    /// A session from one connection resumes the next (RFC 9001 4.5, httpasm_quic_session_save): RESUMED, and with 0-RTT
    /// offered and allowed, EARLY; a version 1 session is not offered on a version 2 connection (RFC9369-5-1: the client
    /// starts a full handshake instead).
    /// </summary>
    [Fact]
    [Requirement("RFC9369-5-1")]
    public void ResumesASessionWithItsEarlyData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V1, QuicApi.V2], maxEarlyData: 16384);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            Assert.True(Assert.Single(first.Client.Events, e => e.Kind == QuicApi.EventSession).A >= 1);
            // (7c) the session saved as its ticket came: the ticket's octets lie in the datagram that carried it
            session = first.Client.Sessions[0];
            Assert.NotNull(session);
            Assert.Null(first.Client.SaveSession(99));                         // (refused before any ticket is read)
            Assert.Null(first.Server!.SaveSession(0));
            later = first.Now + 1_000_000;
        }

        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        using (var resumed = new QuicLink(client, server, now: later, session: session, early: true))
        {
            resumed.Run();
            Assert.True(resumed.Client.State == QuicApi.StateConnected, resumed.Describe());
            Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, Assert.Single(resumed.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags);
            Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, Assert.Single(resumed.Server!.Events, e => e.Kind == QuicApi.EventConnected).Flags);
        }

        using var v2 = new QuicSide(world, false, versions: [QuicApi.V2, QuicApi.V1], version: QuicApi.V2);
        using var other = new QuicLink(v2, server, now: later + 1_000_000, session: session);
        other.Run();
        Assert.True(other.Client.State == QuicApi.StateConnected, other.Describe());
        Assert.Equal(0u, Assert.Single(other.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags & QuicApi.EfResumed);
    }

    /// <summary>
    /// (M4 step 12a) 0-RTT stays in the original version through a compatible switch (RFC 9369 4.1): a version 1
    /// session, resumed with 0-RTT toward a server that prefers version 2, 2,000 octets written on a stream before the
    /// handshake. The client's first flight carries them in 0-RTT, version 1; the server switches the connection to 2
    /// (and, the ticket being version 1's, resumes nothing: RFC 9369 5); every 0-RTT packet the client sent is version 1 -
    /// its 0-RTT keys are the original version's alone, never the negotiated one's.
    /// </summary>
    [Fact]
    [Requirement("RFC9369-4.1-9")]
    public void KeepsZeroRttInTheOriginalVersion()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var v1Server = new QuicSide(world, true, versions: [QuicApi.V1], maxEarlyData: 16384);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, v1Server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            session = first.Client.Sessions[0];
            later = first.Now + 1_000_000;
        }

        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        using var v2Server = new QuicSide(world, true, versions: [QuicApi.V2, QuicApi.V1], maxEarlyData: 16384);
        using var resumed = new QuicLink(client, v2Server, now: later, session: session, early: true);
        Assert.Equal(0, resumed.Client.OpenStream());              // something for the 0-RTT packets to carry
        Assert.Equal(0, resumed.Client.Write(0, new byte[2000]));
        resumed.Run();
        Assert.True(resumed.Client.State == QuicApi.StateConnected, resumed.Describe());
        Assert.Equal(QuicApi.V2, Assert.Single(resumed.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        // Every packet of every client datagram, walked by its long header's Length (no key needed): the 0-RTT ones'
        // versions.
        var zeroRtt = new List<uint>();
        var seen = new List<string>();
        foreach ((bool fromClient, byte[] d) in resumed.Wire)
        {
            if (!fromClient)
            {
                continue;
            }

            fixed (byte* p = d)
            {
                nuint at = 0;
                QuicHeaderView view;
                while (at < (nuint)d.Length && (p[at] & 0x80) != 0 && Native.QuicHeader(p + at, (nuint)d.Length - at, 8, &view) == 0)
                {
                    seen.Add($"{view.Type}/{view.Version:x}/{view.Length}");
                    if (view.Type == 1)
                    {
                        zeroRtt.Add(view.Version);
                    }

                    at += (nuint)view.Length;
                }
            }
        }

        Assert.True(zeroRtt.Count > 0, $"no 0-RTT packet among the client's: {string.Join(" ", seen)}; {resumed.Describe()}");
        Assert.All(zeroRtt, v => Assert.Equal(QuicApi.V1, v));
    }

    /// <summary>
    /// (M4 step 12a) 0-RTT's keys go once 1-RTT runs (RFC 9001 4.9.3): a resuming client sends 0-RTT data with its first
    /// flight, and more in a 0-RTT packet of its own while the handshake runs - which is held back; the server's flight
    /// acknowledges the first 0-RTT packet (its 0-RTT key opened it). Once the handshake completes, the client has discarded
    /// its 0-RTT key with TLS's secret as it installed its 1-RTT write key (4.9.3-2), and the server its own at the
    /// client's first 1-RTT packet (4.9.3-3#1: at once, which holds 3#3's "within a short time" - three PTOs, 3#4 - to its
    /// earliest). The held 0-RTT packet, delivered then, is dropped unopened: the server's next acknowledgment - of a PING
    /// the client sends after it - names the PING and not the held packet's number. And no packet of the server's is a 0-RTT
    /// one (5.6-8#1): its 0-RTT key only ever read, its acknowledgments of 0-RTT packets in 1-RTT ones.
    /// (M4 step 12a) A client sends no 0-RTT packet once it takes 1-RTT packets: its 0-RTT key is gone by then (RFC
    /// 9000 17.2.3-7#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.9.3-2", "RFC9001-4.9.3-3#1", "RFC9001-4.9.3-3#3", "RFC9001-4.9.3-3#4", "RFC9001-5.6-8#1")]
    [Requirement("RFC9000-17.2.3-7#1")]
    public void DiscardsTheZeroRttKeysOnce1RttRuns()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            session = first.Client.Sessions[0];
            later = first.Now + 1_000_000;
        }

        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[100]));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.Equal(0, c.Write(0, new byte[100], fin: true));
        (byte[] held, QuicPath _) = Assert.Single(c.SendAll(link.Now));
        Assert.Equal(1, QuicModel.ReadHeader(held, 8)!.Type);                // a 0-RTT packet alone
        ulong heldPn = QuicPaths.NextPn(c) - 1;
        link.Run();
        Assert.True(c.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        QuicEndpoint s = link.Server;
        static bool Acknowledges(QuicModel.Frame ack, ulong pn) => QuicWire.AckRanges(ack).Any(r => r.Low <= pn && pn <= r.High);
        // the server's acknowledgments in 1-RTT packets: the Application space's, 0-RTT's numbers among them
        List<QuicModel.Frame> AppAcks(int from) => [.. QuicPaths.Packets(link, from).Where(x => !x.FromClient && x.Packet.Header.Type == 3)
            .SelectMany(x => x.Packet.Frames.Where(f => f.Type is 0x02 or 0x03))];
        List<QuicModel.Frame> acks = AppAcks(0);
        Assert.Contains(acks, a => Acknowledges(a, 0));                       // the first 0-RTT packet: opened
        Assert.DoesNotContain(acks, a => Acknowledges(a, heldPn));
        Assert.Null(c.Secret(1, true));
        Assert.Null(s.Secret(1, false));

        s.Receive(held, link.Now);
        int mark = link.Wire.Count;
        Assert.Equal(0, c.Ping());
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        link.Now += 50_000;                                                  // past the server's max_ack_delay
        s.Expire(link.Now);
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        ulong ping = QuicPaths.Packets(link, mark).Last(x => x.FromClient).Packet.Pn;
        List<QuicModel.Frame> after = AppAcks(mark);
        Assert.Contains(after, a => Acknowledges(a, ping));
        Assert.DoesNotContain(after, a => Acknowledges(a, heldPn));          // the late 0-RTT packet: never opened
        // and the server's 0-RTT key was a read key alone: none of its packets is a 0-RTT one (RFC 9001 5.6-8#1 - it
        // acknowledged the client's 0-RTT packets in 1-RTT ones, above)
        Assert.DoesNotContain(link.Wire, w => !w.FromClient && LongTypes(w.Datagram).Contains(1));
    }

    /// <summary>
    /// (M4 step 12a) 0-RTT carries application data only when the application asks (RFC 9001 5.6-2): a session whose ticket
    /// allows early data, resumed without HTTPASM_TLS_RESUME_EARLY_DATA: no stream opens before the handshake (only 0-RTT's
    /// remembered limits would allow one: RFC 9000 7.4.1), both sides report the resumption without EARLY, the stream
    /// opened after it carries its octets in 1-RTT, and no 0-RTT packet ever leaves the client.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-5.6-2")]
    public void SendsZeroRttOnlyWhenAsked()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            session = first.Client.Sessions[0];
            later = first.Now + 1_000_000;
        }

        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        using var link = new QuicLink(client, server, now: later, session: session);
        Assert.Equal(-1, link.Client.OpenStream());          // no stream before the handshake: 0-RTT's limits alone allow one
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.EfResumed, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags);
        Assert.Equal(QuicApi.EfResumed, Assert.Single(link.Server.Events, e => e.Kind == QuicApi.EventConnected).Flags);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "asked for nothing"u8.ToArray(), fin: true));
        link.Run();
        Assert.DoesNotContain(link.Wire, w => w.FromClient && LongTypes(w.Datagram).Contains(1));
        (byte[] data, bool fin) = link.Server.Delivered(0);
        Assert.Equal("asked for nothing"u8.ToArray(), data);
        Assert.True(fin);
    }

    /// <summary>
    /// (M4 step 12a) A packet that opens on a path the connection does not know moves it only when it is a 1-RTT one - the
    /// handshake runs on the path it began on (quic_recv.asm: the new path's slot is taken for 1-RTT alone). A server whose
    /// handshake completed - the client's Finished taken, no 1-RTT packet of the client's yet, so its 0-RTT key is still
    /// there (4.9.3-3#1: it goes at the first) - is sent one of the client's 0-RTT packets, held back until then, from
    /// another address: it opens, and is dropped there - its stream data never delivered, no path made, no move.
    /// </summary>
    [Fact]
    public void DropsAZeroRttPacketFromANewAddress()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            session = first.Client.Sessions[0];
            later = first.Now + 1_000_000;
        }

        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[100]));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                         // the ClientHello and 0-RTT
        }

        Assert.Equal(0, c.Write(0, new byte[100], fin: true));
        (byte[] held, QuicPath _) = Assert.Single(c.SendAll(link.Now));
        Assert.Equal(1, QuicModel.ReadHeader(held, 8)!.Type);                // a 0-RTT packet alone, held back
        link.Now += link.Delay;
        QuicEndpoint s = link.Server!;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);                                        // the server's flight
        }

        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            int cut = LongPart(d);
            if (cut > 0)
            {
                link.Cross(true, d[..cut], p);                              // the client's Finished: long headers alone
            }
        }

        Assert.Equal(QuicApi.StateConnected, s.State);
        Assert.NotNull(s.Secret(1, false));                                 // no 1-RTT packet yet: the 0-RTT key stays
        QuicPath home = QuicPaths.SlotPath(s, QuicPaths.ActiveSlot(s));
        int told = s.Events.Count;
        s.Receive(held, link.Now, QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere));
        Assert.DoesNotContain(s.Events.Skip(told), e => e.Kind is QuicApi.EventStream or QuicApi.EventMigrated);
        Assert.True(QuicPaths.Same(home.Remote, QuicPaths.SlotPath(s, QuicPaths.ActiveSlot(s)).Remote));
        Assert.Equal(-1, QuicPaths.SlotOf(s, QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere)));
    }

    /// <summary>Where a datagram's long-header packets end: the octets of all of them, each walked by its Length (no key
    /// needed) - the datagram's length when no short header follows.</summary>
    /// <param name="d">The datagram.</param>
    /// <returns>The offset.</returns>
    private static int LongPart(byte[] d)
    {
        fixed (byte* p = d)
        {
            nuint at = 0;
            QuicHeaderView view;
            while (at < (nuint)d.Length && (p[at] & 0x80) != 0 && Native.QuicHeader(p + at, (nuint)d.Length - at, 8, &view) == 0
                && view.Type <= 2)
            {
                at += (nuint)view.Length;
            }

            return (int)at;
        }
    }

    /// <summary>The types of a datagram's long-header packets, each walked by its Length (no key needed): 0 Initial, 1
    /// 0-RTT, 2 Handshake; a short header ends the walk.</summary>
    /// <param name="d">The datagram.</param>
    /// <returns>The types, in order.</returns>
    private static List<int> LongTypes(byte[] d)
    {
        List<int> types = [];
        fixed (byte* p = d)
        {
            nuint at = 0;
            QuicHeaderView view;
            while (at < (nuint)d.Length && (p[at] & 0x80) != 0 && Native.QuicHeader(p + at, (nuint)d.Length - at, 8, &view) == 0
                && view.Type <= 2)
            {
                types.Add(view.Type);
                at += (nuint)view.Length;
            }
        }

        return types;
    }

    /// <summary>
    /// (M4 step 7c) A server's 0-RTT is bound to its application context too (config.context: what its 0-RTT relies on
    /// beside the transport, HTTP/3's settings - RFC9114-7.2.4.2-7): a ticket issued under one context resumes a server
    /// of another - the same keys, the same parameters - without its early data (RESUMED, the client's 0-RTT REJECTED),
    /// and a server of the same context takes it (RESUMED and EARLY both sides). The octets count, not where they lie.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-7.2.4.2-7")]
    public void BindsEarlyDataToTheApplicationsContext()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte* first = (byte*)NativeMemory.Alloc(16), same = (byte*)NativeMemory.Alloc(16), changed = (byte*)NativeMemory.Alloc(16);
        try
        {
            "h3 settings 4096"u8.CopyTo(new Span<byte>(first, 16));
            "h3 settings 4096"u8.CopyTo(new Span<byte>(same, 16));
            "h3 settings 2048"u8.CopyTo(new Span<byte>(changed, 16));
            QuicConfigSetter Context(byte* octets) => c =>
            {
                c->Context = octets;
                c->ContextLength = 16;
            };

            using var issuing = new QuicSide(world, true, maxEarlyData: 16384, configure: Context(first));
            using var client = new QuicSide(world, false);
            byte[] session;
            ulong later;
            using (var link = new QuicLink(client, issuing))
            {
                link.Run();
                Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
                session = link.Client.Sessions[0];
                later = link.Now + 1_000_000;
            }

            world.Tickets.Server.Now += 1000;
            world.Tickets.Client.Now += 1000;
            using (var other = new QuicSide(world, true, maxEarlyData: 16384, configure: Context(changed)))
            using (var resumed = new QuicLink(client, other, now: later, session: session, early: true))
            {
                resumed.Run();
                Assert.True(resumed.Client.State == QuicApi.StateConnected, resumed.Describe());
                Assert.Equal(QuicApi.EfResumed | QuicApi.EfRejected, Assert.Single(resumed.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags);
                Assert.Equal(QuicApi.EfResumed, Assert.Single(resumed.Server!.Events, e => e.Kind == QuicApi.EventConnected).Flags);
            }

            using (var again = new QuicSide(world, true, maxEarlyData: 16384, configure: Context(same)))
            using (var resumed = new QuicLink(client, again, now: later + 1_000_000, session: session, early: true))
            {
                resumed.Run();
                Assert.True(resumed.Client.State == QuicApi.StateConnected, resumed.Describe());
                Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, Assert.Single(resumed.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags);
                Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, Assert.Single(resumed.Server!.Events, e => e.Kind == QuicApi.EventConnected).Flags);
            }
        }
        finally
        {
            NativeMemory.Free(first);
            NativeMemory.Free(same);
            NativeMemory.Free(changed);
        }
    }

    /// <summary>
    /// A configuration httpasm_quic_config_init refuses (httpasm.h's list): no role's TLS configuration, both, an unknown
    /// flag, an ID longer than 20, no random source, a version the library does not speak, one twice or after the list's
    /// end, a client's first version not among its versions, a server without its reset key, a CRYPTO room under 4,096,
    /// a server-only parameter in a client's; (M4 step 7c) a server's application context past HTTPASM_QUIC_CONTEXT_MAX
    /// octets, a context length without its octets, and a client's context (a client sends none).
    /// </summary>
    /// <param name="what">The fault.</param>
    [Theory]
    [InlineData("no tls")]
    [InlineData("both tls")]
    [InlineData("flag")]
    [InlineData("cid 21")]
    [InlineData("no random")]
    [InlineData("version 3")]
    [InlineData("twice")]
    [InlineData("after end")]
    [InlineData("first not listed")]
    [InlineData("no reset key")]
    [InlineData("room")]
    [InlineData("server parameter")]
    [InlineData("context past max")]
    [InlineData("context without octets")]
    [InlineData("client context")]
    public void RefusesAConfiguration(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var other = new QuicSide(world, true);
        bool server = what is "no reset key" or "both tls" or "context past max" or "context without octets";
        using var side = new QuicSide(world, server, configure: c =>
        {
            switch (what)
            {
                case "no tls":
                    c->TlsClient = null;
                    break;
                case "both tls":
                    c->TlsClient = (TlsClientConfig*)other.TlsServer;
                    break;
                case "flag":
                    c->Flags |= 0x100;
                    break;
                case "cid 21":
                    c->CidLength = 21;
                    break;
                case "no random":
                    c->Random = null;
                    break;
                case "version 3":
                    c->Versions[0] = 3;
                    break;
                case "twice":
                    c->Versions[0] = 1;
                    c->Versions[1] = 1;
                    break;
                case "after end":
                    c->Versions[0] = 1;
                    c->Versions[1] = 0;
                    c->Versions[2] = QuicApi.V2;
                    break;
                case "first not listed":
                    c->Versions[0] = QuicApi.V2;
                    c->Version = QuicApi.V1;
                    break;
                case "no reset key":
                    c->ResetKey = null;
                    break;
                case "room":
                    c->CryptoRoom = 4095;
                    break;
                case "server parameter":
                    c->Params.Present |= 1UL << 0x02;     // stateless_reset_token
                    break;
                case "context past max":
                    c->Context = (byte*)Marshal.UnsafeAddrOfPinnedArrayElement(ContextOctets, 0);
                    c->ContextLength = QuicApi.ContextMax + 1;
                    break;
                case "context without octets":
                    c->Context = null;
                    c->ContextLength = 1;
                    break;
                case "client context":
                    c->Context = (byte*)Marshal.UnsafeAddrOfPinnedArrayElement(ContextOctets, 0);
                    c->ContextLength = 1;
                    break;
            }
        });
        Assert.Equal(0, side.TlsAnswer);
        Assert.Equal(-1, side.Answer);
    }

    /// <summary>(M4 step 7c) Octets for a configuration's application context: pinned for the process's life (a
    /// configuration keeps the pointer), one past HTTPASM_QUIC_CONTEXT_MAX long.</summary>
    private static readonly byte[] ContextOctets = GC.AllocateArray<byte>((int)QuicApi.ContextMax + 1, pinned: true);

    /// <summary>
    /// What httpasm_quic_config_init fills in: an ID length of 8 for 0, version 1 alone for no list, a client's first
    /// version 1, a CRYPTO room of 4,096 for 0 and the next power of two for another, the four parameters with defaults
    /// at their defaults when absent (present bits left clear), and the memory a connection needs.
    /// </summary>
    [Fact]
    public void FillsInTheDefaults()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false, configure: c => c->CryptoRoom = 5000);
        Assert.Equal(0, client.Answer);
        QuicConfig c = *client.Config;
        Assert.Equal((8u, QuicApi.V1, 0u, QuicApi.V1, 8192u), (c.CidLength, c.Versions[0], c.Versions[1], c.Version, c.CryptoRoom));
        Assert.Equal((65527UL, 3UL, 25UL, 2UL), (c.Params.MaxUdpPayloadSize, c.Params.AckDelayExponent, c.Params.MaxAckDelay,
            c.Params.ActiveConnectionIdLimit));
        Assert.Equal(0UL, c.Params.Present & ((1UL << 0x03) | (1UL << 0x0a) | (1UL << 0x0b) | (1UL << 0x0e)));
        Assert.True(c.Memory > 0);
    }

    /// <summary>
    /// The calls' refusals: connect with a server's configuration or too little memory; accept of a datagram under 1,200
    /// octets, of one whose first packet is no Initial, of a version the server does not accept, or with a Destination ID
    /// under 8 octets (RFC 9000 7.2-3#1); set_token on a server's connection, past 1,024 octets, or after the client sent.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.2-3#1")]
    public void RefusesToStart()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var v2 = new QuicSide(world, true, versions: [QuicApi.V2]);
        using var client = new QuicSide(world, false);
        using (QuicEndpoint e = QuicEndpoint.Connect(server, 1000))
        {
            Assert.Equal(-1, e.StartAnswer);
        }

        using (QuicEndpoint e = QuicEndpoint.Connect(client, 1000, memoryLength: (nuint)client.Config->Memory - 1))
        {
            Assert.Equal(-1, e.StartAnswer);
        }

        using var link = new QuicLink(client, server);
        Assert.Equal(-1, link.Client.SetToken(new byte[1025]));
        List<byte[]> flight = link.Client.Send(link.Now);
        Assert.Equal(-1, link.Client.SetToken([1]));
        byte[] first = flight[0];
        using (QuicEndpoint e = QuicEndpoint.Accept(server, first[..1199], link.Now))
        {
            Assert.Equal(-1, e.StartAnswer);
        }

        using (QuicEndpoint e = QuicEndpoint.Accept(v2, first, link.Now))
        {
            Assert.Equal(-1, e.StartAnswer);
        }

        byte[] shortId = QuicWire.Long(0, QuicApi.V1, [1, 2, 3, 4, 5, 6, 7], link.Client.Scid, [], 0, Padded(0x01), QuicProtectTests.Aes128,
            QuicWire.InitialSecrets(QuicApi.V1, [1, 2, 3, 4, 5, 6, 7]).Client);
        using (QuicEndpoint e = QuicEndpoint.Accept(server, [.. shortId, .. new byte[1200 - shortId.Length]], link.Now))
        {
            Assert.Equal(-1, e.StartAnswer);
        }

        byte[] handshake = QuicWire.Long(2, QuicApi.V1, link.OriginalDcid, link.Client.Scid, [], 0, Padded(0x01), QuicProtectTests.Aes128,
            new byte[32]);
        using (QuicEndpoint e = QuicEndpoint.Accept(server, [.. handshake, .. new byte[1200 - handshake.Length]], link.Now))
        {
            Assert.Equal(-1, e.StartAnswer);
        }

        using (QuicEndpoint e = QuicEndpoint.Accept(server, first, link.Now, memoryLength: (nuint)server.Config->Memory - 1))
        {
            Assert.Equal(-1, e.StartAnswer);
        }

        // An Initial whose seal does not hold - one octet of it is another, or all behind the header is noise - starts nothing, and what was
        // made for it is wiped: all of the memory that a connection would have had holds numbers alone.
        byte[] broken = [.. first[..^1], (byte)(first[^1] ^ 1)];
        byte[] noise = [.. first[..60], .. System.Security.Cryptography.RandomNumberGenerator.GetBytes(1140)];
        foreach (byte[] datagram in new[] { broken, noise })
        {
            using QuicEndpoint e = QuicEndpoint.Accept(server, datagram, link.Now);
            Assert.Equal(-1, e.StartAnswer);
            Assert.Equal(QuicApi.StateClosed, e.State);
            Assert.Empty(QuicWipeTests.Octets(e.Memory));
        }

        // The second of two Initials in one datagram opens, though the first does not: a client's word, and a connection.
        byte[] id = QuicModel.ReadHeader(first, 8)!.Dcid;
        byte[] ping = QuicWire.Long(0, QuicApi.V1, id, link.Client.Scid, [], 5, [0x01, .. new byte[700]], QuicProtectTests.Aes128,
            QuicWire.InitialSecrets(QuicApi.V1, id).Client);
        byte[] shut = [.. ping[..^1], (byte)(ping[^1] ^ 1)];
        using (QuicEndpoint e = QuicEndpoint.Accept(server, [.. shut, .. ping], link.Now))
        {
            Assert.Equal((0, QuicApi.StateHandshake), (e.StartAnswer, e.State));
        }

        using (QuicEndpoint e = QuicEndpoint.Accept(server, first, link.Now))
        {
            Assert.Equal(0, e.StartAnswer);
            Assert.Equal(-1, e.SetToken([1]));
        }
    }

    /// <summary>
    /// The events a call gives (httpasm.h: HTTPASM_QUIC_EVENTS_MIN): no call gives more than four, each kind at most once;
    /// an array of one keeps the first and loses the rest - the CONNECTED of a client's last handshake datagram, the
    /// SESSION and NEW_TOKEN after it gone.
    /// </summary>
    [Fact]
    public void GivesEachKindOfEventOnceACall()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
        Assert.All(link.Client.Events.GroupBy(e => e.Kind), g => Assert.Single(g));
        using var small = new QuicLink(client, server, now: link.Now + 1_000_000);
        for (int r = 0; r < 8 && small.Client.State == QuicApi.StateHandshake; r++)
        {
            foreach (byte[] d in small.Client.Send(small.Now))
            {
                small.Cross(true, d);
            }

            if (small.Server is null)
            {
                continue;
            }

            foreach (byte[] d in small.Server.Send(small.Now))
            {
                small.Wire.Add((false, d));
                small.Client.Receive(d, small.Now, capacity: 1);
                Assert.True(small.Client.ReceiveAnswer <= 1);
            }
        }

        Assert.Equal(QuicApi.StateConnected, small.Client.State);
        Assert.Equal(QuicApi.EventConnected, Assert.Single(small.Client.Events).Kind);
    }

    /// <summary>
    /// Acknowledgments in 1-RTT wait for max_ack_delay (RFC 9000 13.2.1-2): one ack-eliciting packet from the server (a
    /// forged PING) leaves the client's ACK owed until its deadline, 25 ms on; a second makes it due at once (13.2.2-4).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.1-2", "RFC9000-13.2.2-4")]
    public void DelaysAcknowledgmentsUpToMaxAckDelay()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        ulong now = link.Now;
        Assert.Equal(ulong.MaxValue, link.Client.TimerDeadline());      // (4d: no timer but the idle timeout's)
        // the server's 1-RTT numbers go on from its last (0, the HANDSHAKE_DONE packet's): a gap would be acknowledged at
        // once (13.2.1-7)
        link.Client.Receive(QuicWire.Short(QuicApi.V1, link.Client.Scid, 1, Padded(0x01), suite, secret), now);
        Assert.Empty(link.Client.Send(now));
        Assert.Equal(now + 25_000, link.Client.Deadline());
        link.Client.Receive(QuicWire.Short(QuicApi.V1, link.Client.Scid, 2, Padded(0x01), suite, secret), now + 1000);
        Assert.Single(link.Client.Send(now + 1000));
        Assert.Equal(ulong.MaxValue, link.Client.TimerDeadline());
        link.Client.Receive(QuicWire.Short(QuicApi.V1, link.Client.Scid, 3, Padded(0x01), suite, secret), now + 2000);
        Assert.Empty(link.Client.Send(now + 2000));
        link.Client.Expire(now + 2000 + 25_000);
        Assert.Single(link.Client.Send(now + 2000 + 25_000));
    }

    /// <summary>A stateless reset is matched only by its token (RFC 9000 10.3.1): a datagram whose last 16 octets are not
    /// the server's token, or one too short to be a reset, leaves the client as it was.</summary>
    [Fact]
    [Requirement("RFC9000-10.3.1-2#2")]
    public void TakesOnlyItsOwnStatelessReset()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        byte[] noise = [0x41, .. System.Security.Cryptography.RandomNumberGenerator.GetBytes(60)];
        link.Client.Receive(noise, link.Now);
        link.Client.Receive(noise[..20], link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventClosed);
    }

    /// <summary>httpasm_quic_wipe leaves a connection closed, its TLS secrets gone; every call then refuses.</summary>
    [Fact]
    public void WipesAConnection()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Native.QuicWipe(link.Client.Connection);
        Assert.Equal(QuicApi.StateClosed, link.Client.State);
        Assert.Null(link.Client.Secret(3, true));
        link.Client.Send(link.Now);
        Assert.Equal(-1, link.Client.SendAnswer);
        link.Client.Receive(link.Wire[^1].Datagram, link.Now);
        Assert.Equal(-1, link.Client.ReceiveAnswer);
        Assert.Equal(-1, link.Client.Close(1, false));
    }

    /// <summary>
    /// A server checks the client's transport parameters as soon as TLS read the ClientHello (RFC 9000 7.3, 18.2) - before
    /// anything of its own goes out. A hello from the step 3 harness's TLS client (its parameters chosen here, its key
    /// share X25519 alone so it fits one packet) forged into a client Initial: an initial_source_connection_id other than
    /// the packet's Source ID (7.3-5), none (7.3-4), or a parameter only a server sends (18.2-8#2) closes the server with
    /// TRANSPORT_PARAMETER_ERROR - accept's -2, its CONNECTION_CLOSE in an Initial - and the right one starts the
    /// handshake.
    /// (M4 step 12a) RFC 9000 7.3-3#2: the IDs received checked against the parameters received.
    /// </summary>
    /// <param name="what">The parameters' fault, or "right".</param>
    [Theory]
    [InlineData("mismatch")]
    [InlineData("missing")]
    [InlineData("server only")]
    [InlineData("right")]
    [Requirement("RFC9000-7.3-4", "RFC9000-7.3-5", "RFC9000-18.2-8#2")]
    [Requirement("RFC9000-7.3-3#2")]
    public void ServerChecksTheClientsTransportParameters(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        byte[] scid = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] dcid = [9, 8, 7, 6, 5, 4, 3, 2];
        List<(ulong Id, byte[] Value)> entries = [(0x01, TlsQuic.Varint(30_000)), (0x04, TlsQuic.Varint(1 << 20))];
        if (what != "missing")
        {
            entries.Add((0x0f, what == "mismatch" ? [7, 7, 7, 7, 7, 7, 7, 7] : scid));
        }

        if (what == "server only")
        {
            entries.Add((0x02, new byte[16]));
        }

        using TlsClientHarness tls = world.Client(parameters: TlsQuic.Parameters([.. entries]), groups: [0x001d]);
        Assert.Equal(0, tls.InitAnswer);
        byte[] hello = Assert.Single(tls.QuicTake()).Octets;
        byte[] crypto = [0x06, 0x00, .. TlsQuic.Varint((ulong)hello.Length), .. hello];
        (byte[] clientSecret, _) = QuicWire.InitialSecrets(QuicApi.V1, dcid);
        byte[] payload = [.. crypto, .. new byte[1200 - 44 - crypto.Length]];
        byte[] datagram = QuicWire.Long(0, QuicApi.V1, dcid, scid, [], 0, payload, QuicProtectTests.Aes128, clientSecret);
        Assert.Equal(1200, datagram.Length);
        using QuicEndpoint e = QuicEndpoint.Accept(server, datagram, 1_000_000);
        if (what == "right")
        {
            Assert.Equal((0, QuicApi.StateHandshake), (e.StartAnswer, e.State));
            return;
        }

        Assert.Equal((-2, QuicApi.StateClosing), (e.StartAnswer, e.State));
        // its close in every packet type it can write (10.2.3: the client may lack the later keys) - the Initial one the
        // forged client reads
        byte[] answer = Assert.Single(e.Send(1_000_000));
        List<QuicWire.Packet> packets = QuicWire.Read(answer, false, null, [dcid], 8, new QuicWire.Track());
        Assert.Equal([0, 2, 3], packets.Select(p => p.Header.Type));
        QuicModel.Frame close = Assert.Single(packets[0].Frames, f => f.Type == 0x1c);
        Assert.Equal(0x08UL, close.V1);                             // TRANSPORT_PARAMETER_ERROR
    }

    /// <summary>Reads a big-endian 32-bit integer (kept for the forged packets' assertions).</summary>
    /// <param name="o">The octets.</param>
    /// <returns>The integer.</returns>
    private static uint U32(ReadOnlySpan<byte> o) => BinaryPrimitives.ReadUInt32BigEndian(o);
}
