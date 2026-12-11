namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection (M4 step 4a-2; RFC 9000, 9001, 9369, 9368, 9287): handshakes between the library's client and
/// server over a simulated network (<see cref="QuicLink"/>), every datagram on the wire opened by the tests' own reader
/// (<see cref="QuicWire"/>: .NET's HKDF and AEADs, the independent C# model's headers and frames) and judged against the
/// RFCs' rules (<see cref="Judge"/>), then each scenario's own: versions and their negotiation, Retry, address tokens,
/// the amplification limit, packets held for keys, closing, stateless resets, the greased QUIC bit.
/// </summary>
public sealed unsafe class QuicConnTests
{
    /// <summary>The frame types that do not elicit an acknowledgment (RFC 9002 2): PADDING, ACK, ACK_ECN,
    /// CONNECTION_CLOSE.</summary>
    /// <param name="type">A frame type.</param>
    /// <returns>Whether a packet of only such frames is not ack-eliciting.</returns>
    private static bool NotEliciting(ulong type) => type is 0x00 or 0x02 or 0x03 or 0x1c or 0x1d;

    /// <summary>One datagram as <see cref="Judge"/> read it.</summary>
    /// <param name="FromClient">The client sent it.</param>
    /// <param name="Datagram">Its octets.</param>
    /// <param name="Packets">Its packets, opened (none for a Retry or a Version Negotiation).</param>
    private sealed record Seen(bool FromClient, byte[] Datagram, List<QuicWire.Packet> Packets);

    /// <summary>
    /// Opens every datagram of a link's wire with the tests' reader and judges the rules every exchange keeps: each
    /// packet opens with keys the tests derived themselves and its frames take its whole payload, each frame allowed at
    /// its level (RFC9000-12.4); a datagram's packets fill it and share one Destination ID (RFC9000-12.2-4#2); reserved
    /// bits are 0 (RFC9000-17.2, 17.3.1) and the QUIC bit 1 unless greasing is on; packet numbers grow in each space
    /// (RFC9000-12.3); a short header packet holds its sender's ID length + 22 octets (RFC9000-10.3-11#1); a client's
    /// datagram with an Initial and a server's with an ack-eliciting one are 1,200 octets at least (RFC9000-14.1-1);
    /// before a client's Handshake packet validates its address, the server sends at most three times what it received
    /// (RFC9000-8.1-4#1); no Initial follows a client's first Handshake packet nor the server's processing of one
    /// (RFC9001-4.9.1-2); no Handshake packet follows a side's confirmation (RFC9001-4.9.2-1). (M4 step 12a) Every packet
    /// holds a frame at least (RFC9000-12.4-3#1); a server's Initial carries no token (RFC9000-17.2.2-4.2.1#1); and on a
    /// wire that starts with the client's first Initial, every long header the client sends before the server's first
    /// datagram carries one Destination ID (RFC9000-7.2-3#2) - a wire captured later starts past that rule's reach. Every
    /// packet carries its number in four octets, whatever the number and the peer's acknowledgments, so that nothing of a
    /// packet's construction can reveal the number's encoded size (RFC9001-9.5-2: HA_QUIC_PN_OCTETS).
    /// </summary>
    /// <param name="link">The link whose wire is judged.</param>
    /// <param name="greased">The QUIC bit may be 0 (both sides grease it).</param>
    /// <param name="validated">The server's address validation came from a token (Retry, NEW_TOKEN): no limit.</param>
    /// <returns>Every datagram, read.</returns>
    private static List<Seen> Judge(QuicLink link, bool greased = false, bool validated = false)
    {
        var track = new QuicWire.Track();
        List<byte[]> ids = link.InitialIds;
        var lastPn = new Dictionary<(bool, int), ulong>();
        long clientOctets = 0, serverOctets = 0;
        bool clientHandshakeSent = false, serverHandshakeTaken = false, serverConfirmed = false, clientConfirmed = false;
        List<Seen> seen = [];
        string wire = link.Describe();
        // (M4 step 12a) 7.2-3#2's Destination ID: judged only on a wire that begins with the client's first Initial (a
        // capture taken later may begin with the client's Handshake packets, rightly to the server's own ID by then).
        byte[]? clientFirstDcid = null;
        bool serverSpoke = link.Wire.Count == 0 || !link.Wire[0].FromClient
            || QuicModel.ReadHeader(link.Wire[0].Datagram, (int)link.ServerSide.Config->CidLength)?.Type != 0;
        foreach ((bool fromClient, byte[] d) in link.Wire)
        {
            int cidLength = (int)(fromClient ? link.ServerSide.Config->CidLength : link.ClientSide.Config->CidLength);
            int ownLength = (int)(fromClient ? link.ClientSide.Config->CidLength : link.ServerSide.Config->CidLength);
            QuicModel.Header? first = QuicModel.ReadHeader(d, cidLength);
            Assert.True(first is not null, wire);
            serverSpoke |= !fromClient;     // (a Retry or a Version Negotiation is the server's first packet too)
            if (first!.Type > 3)
            {
                seen.Add(new Seen(fromClient, d, []));
                validated |= first.Type == 4;      // a Retry: the next Initial's token validates the address
                continue;
            }

            List<QuicWire.Packet> packets = QuicWire.Read(d, fromClient, link, ids, cidLength, track);
            Assert.True(packets.Sum(p => p.Size) == d.Length, $"the packets do not fill the datagram\n{wire}");
            foreach (QuicWire.Packet p in packets)
            {
                Assert.True(p.Pn != ulong.MaxValue, $"a packet does not open\n{wire}");
                Assert.True(p.PnLength == 4, $"a packet number in {p.PnLength} octets, not 4\n{wire}");
                Assert.True(p.Whole, $"a packet's frames do not read whole\n{wire}");
                Assert.True(p.Frames.Any(), $"a packet without a frame\n{wire}");
                Assert.True(fromClient || p.Header.Type != 0 || p.Header.Token is not { Length: > 0 }, $"a server's Initial with a token\n{wire}");
                if (fromClient && !serverSpoke && p.Header.Type is 0 or 1 or 2)
                {
                    clientFirstDcid ??= p.Header.Dcid;
                    Assert.True(p.Header.Dcid.AsSpan().SequenceEqual(clientFirstDcid), $"the client changed its Destination ID unanswered\n{wire}");
                }

                Assert.True(p.Header.Dcid.AsSpan().SequenceEqual(packets[0].Header.Dcid), $"two Destination IDs in a datagram\n{wire}");
                Assert.True((p.First & (p.Header.Type == 3 ? 0x18 : 0x0C)) == 0, $"reserved bits set\n{wire}");
                Assert.True(greased || (p.First & 0x40) != 0, $"the QUIC bit cleared\n{wire}");
                int space = p.Header.Type switch { 0 => 0, 2 => 1, _ => 2 };
                Assert.True(!lastPn.TryGetValue((fromClient, space), out ulong last) || p.Pn > last, $"a packet number did not grow\n{wire}");
                lastPn[(fromClient, space)] = p.Pn;
                Assert.True(p.Header.Type != 3 || p.Size >= ownLength + 22, $"a short header packet under ID + 22 octets\n{wire}");
                if (p.Header.Type == 0)
                {
                    Assert.True(fromClient ? !clientHandshakeSent : !serverHandshakeTaken, $"an Initial after the keys' discard\n{wire}");
                }

                if (p.Header.Type == 2)
                {
                    Assert.True(fromClient ? !clientConfirmed : !serverConfirmed, $"a Handshake packet after confirmation\n{wire}");
                }
            }

            bool initial = packets.Any(p => p.Header.Type == 0);
            bool eliciting = packets.Any(p => p.Header.Type == 0 && p.Frames.Any(f => !NotEliciting(f.Type)));
            Assert.True(!(fromClient ? initial : eliciting) || d.Length >= QuicApi.MinDatagram, $"an Initial datagram under 1,200\n{wire}");
            if (fromClient)
            {
                clientOctets += d.Length;
                bool handshake = packets.Any(p => p.Header.Type == 2);
                clientHandshakeSent |= handshake;
                if (handshake)
                {
                    // the server takes it before it sends again: validated, its Initial keys gone, and (TLS complete
                    // with the client's Finished in it) confirmed
                    validated = serverHandshakeTaken = true;
                    serverConfirmed |= packets.Any(p => p.Header.Type == 2 && p.Frames.Any(f => f.Type == 0x06));
                }
            }
            else
            {
                if (!validated)
                {
                    serverOctets += d.Length;
                    Assert.True(serverOctets <= 3 * clientOctets, $"the server sent {serverOctets} of {clientOctets} received\n{wire}");
                }

                clientConfirmed |= packets.Any(p => p.Header.Type == 3 && p.Frames.Any(f => f.Type == 0x1e));
            }

            seen.Add(new Seen(fromClient, d, packets));
        }

        return seen;
    }

    /// <summary>The server's stateless Version Negotiation for a client datagram whose first packet is in a version the
    /// server does not accept (RFC 9000 6.1): its versions, in its preference. Shared with the other connection tests (a
    /// link's <see cref="QuicLink.Gate"/>; M4 step 5a's recovery tests start a client over with it).</summary>
    /// <param name="datagram">The client's datagram.</param>
    /// <param name="versions">The server's versions.</param>
    /// <returns>The Version Negotiation, or null when the packet's version is one of them (accept it).</returns>
    internal static byte[]? VersionGate(byte[] datagram, params uint[] versions)
    {
        fixed (byte* d = datagram)
        {
            QuicHeaderView view;
            if (Native.QuicHeader(d, (nuint)datagram.Length, 8, &view) != 0 || versions.Contains(view.Version))
            {
                return null;
            }

            byte[] answer = new byte[1500];
            fixed (uint* v = versions)
            fixed (byte* a = answer)
            {
                long n = Native.QuicVersionNegotiation(&view, (nuint)datagram.Length, v, (nuint)versions.Length, 0x1a2a3a4a, a,
                    (nuint)answer.Length);
                return n < 0 ? null : answer[..(int)n];
            }
        }
    }

    /// <summary>
    /// A short header packet is at least our ID's length + 22 octets (RFC 9000 10.3-11#1: a stateless reset, which must
    /// look like one, then always fits): a client of 20-octet IDs to a server of 4-octet ones - its 1-RTT ACKs, a few
    /// dozen octets to a 4-octet ID, padded to 42 - and the handshake completes, every datagram judged.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.3-11#1")]
    public void PadsShortHeadersToItsOwnIdPlus22()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, cidLength: 4);
        using var client = new QuicSide(world, false, cidLength: 20);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        List<Seen> wire = Judge(link);
        Assert.Contains(wire, d => d.FromClient && d.Packets.Any(p => p.Header.Type == 3));
    }

    /// <summary>The server's stateless Retry (httpasm_quic_send_retry) for a client datagram whose Initial carries no
    /// token: a datagram with one goes to accept. Shared with the other connection tests (a link's <see
    /// cref="QuicLink.Gate"/>).</summary>
    /// <param name="link">The link (the server's configuration, the clock).</param>
    /// <param name="datagram">The client's datagram.</param>
    /// <returns>The Retry, or null to accept.</returns>
    internal static byte[]? RetryGate(QuicLink link, byte[] datagram)
    {
        fixed (byte* d = datagram)
        {
            QuicHeaderView view;
            if (Native.QuicHeader(d, (nuint)datagram.Length, 8, &view) != 0 || view.TokenLength != 0)
            {
                return null;
            }

            byte[] answer = new byte[1500];
            QuicPath path = QuicLink.ServerPath;
            fixed (byte* a = answer)
            {
                long n = Native.QuicSendRetry(link.ServerSide.Config, &view, &path, link.Now, a, (nuint)answer.Length);
                Assert.True(n > 0);
                return answer[..(int)n];
            }
        }
    }

    /// <summary>A certificate chain long enough that the server's first flight passes the amplification limit of two
    /// client datagrams (7,200 octets) on its own: the P-256 leaf repeated (the client checks no chain here).</summary>
    /// <returns>The certificates after the leaf.</returns>
    private static byte[][] LongChain()
    {
        byte[] leaf = QuicWorld.P256.Certificate;
        return Enumerable.Repeat(leaf, (9000 / leaf.Length) + 1).ToArray();
    }

    /// <summary>The structures 4a-2 adds have the sizes the C header gives them, and the bindings' copies match: 87
    /// httpasm_quic_address, 88 httpasm_quic_path, 89 httpasm_quic_config (472 octets since M4 step 12a's NEW_TOKEN claims register, 464 with 7c's application
    /// context, 448 with 5d's Careful Resume fields), 90
    /// httpasm_quic_event, 91 httpasm_quic_burst, 92 the opaque connection (HTTPASM_QUIC_CONNECTION_SIZE, which the core's
    /// build checks against its layout).</summary>
    [Fact]
    public void StructuresMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(24u, Native.StructSize(87));
        Assert.Equal((uint)sizeof(QuicAddress), Native.StructSize(87));
        Assert.Equal(48u, Native.StructSize(88));
        Assert.Equal((uint)sizeof(QuicPath), Native.StructSize(88));
        Assert.Equal(472u, Native.StructSize(89));
        Assert.Equal((uint)sizeof(QuicConfig), Native.StructSize(89));
        Assert.Equal(40u, Native.StructSize(90));
        Assert.Equal((uint)sizeof(QuicEvent), Native.StructSize(90));
        Assert.Equal(48u, Native.StructSize(91));
        Assert.Equal((uint)sizeof(QuicBurst), Native.StructSize(91));
        Assert.Equal((uint)QuicApi.ConnectionSize, Native.StructSize(92));
        Assert.NotEqual(0u, Native.StructSize(93));                 // M4 step 7b's ids follow (H3FrameTests: 93-95, 96 none)
    }

    /// <summary>
    /// A client and a server of the library complete a handshake in version 1: both end CONNECTED with "h3"; the server
    /// sends HANDSHAKE_DONE once (RFC9001-4.1.2-1), a NEW_TOKEN and its tickets in 1-RTT; the client reports the token and
    /// the tickets; each side's Handshake keys are gone (its TLS no longer gives the secrets: RFC9001-4.9.2-1); and every
    /// datagram keeps the wire's rules - (M4 step 12a) among them RFC 9001 9.3-2's: the ClientHello's packets go in
    /// datagrams padded to 1,200 octets (RFC 9000 14.1).
    /// (M4 step 12a) The client's first datagrams are 1,200 octets, the larger minimum of its two versions (RFC 9000
    /// 6-2: the same for both); until the server's first packet every client packet carries one Destination ID
    /// (7.2-3#2), and the server's carry the Source ID of the client's first Initial (7.2-8#2); each side's IDs are
    /// what its transport parameters name, which the other checks (7.3-3#1); packet numbers grow by one at least and
    /// never repeat (12.3-8, 12.3-10#1); every packet holds a frame (12.4-3#1); reserved bits are 0 (17.2-8.2.1#1); a
    /// server's Initial carries no token (17.2.2-4.2.1#1); and every packet of either side, in every space, carries its
    /// number in four octets (RFC 9001 9.5-2: no construction of it can reveal the number's encoded size).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.1.2-1", "RFC9001-4.9.1-2#1", "RFC9001-4.9.1-2#2", "RFC9001-4.9.1-2#3", "RFC9001-4.9.2-1", "RFC9001-9.3-2")]
    [Requirement("RFC9000-14.1-1#1", "RFC9000-14.1-1#2", "RFC9000-12.2-2", "RFC9000-12.2-4#2", "RFC9000-12.2-5#1")]
    [Requirement("RFC9000-8.1-4#1", "RFC9000-8.1-5", "RFC9001-4.1.4-3#1")]
    [Requirement("RFC9000-6-2", "RFC9000-7.2-3#2", "RFC9000-7.2-8#2", "RFC9000-7.3-3#1", "RFC9000-12.3-8",
        "RFC9000-12.3-10#1", "RFC9000-12.4-3#1", "RFC9000-17.2-8.2.1#1", "RFC9000-17.2.2-4.2.1#1")]
    [Requirement("RFC9001-9.5-2")]
    public void CompletesAHandshake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        Assert.Equal(0, server.Answer);
        Assert.Equal(0, client.Answer);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        QuicSeen c = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected);
        QuicSeen s = Assert.Single(link.Server!.Events, e => e.Kind == QuicApi.EventConnected);
        Assert.Equal((QuicApi.V1, 0u), (c.A, c.Flags));
        Assert.Equal("h3"u8.ToArray(), c.Data);
        Assert.Equal((QuicApi.V1, 0u), (s.A, s.Flags));
        Assert.Equal("h3"u8.ToArray(), s.Data);
        QuicSeen token = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventNewToken);
        Assert.Equal(41, token.Data!.Length);
        QuicSeen tickets = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventSession);
        Assert.True(tickets.A >= 1);
        Assert.DoesNotContain(link.Server.Events, e => e.Kind is QuicApi.EventNewToken or QuicApi.EventSession or QuicApi.EventClosed);
        List<Seen> wire = Judge(link);
        Assert.Single(wire.Where(d => !d.FromClient).SelectMany(d => d.Packets).SelectMany(p => p.Frames), f => f.Type == 0x1e);
        foreach (QuicEndpoint e in new[] { link.Client, link.Server })
        {
            Assert.Null(e.Secret(2, true));
            Assert.Null(e.Secret(2, false));
            Assert.NotNull(e.Secret(3, true));
        }
    }

    /// <summary>
    /// Both sides speak version 2 alone (RFC 9369): the handshake completes with every long header carrying version 2,
    /// its packet types numbered as 3.2 says, the Initial keys from version 2's salt and every key from its labels - the
    /// tests' reader opens nothing otherwise - and CONNECTED names version 2.
    /// </summary>
    [Fact]
    [Requirement("RFC9369-3-1", "RFC9369-4-2")]
    public void CompletesAHandshakeInVersion2()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V2], version: QuicApi.V2);
        Assert.Equal(0, server.Answer);
        Assert.Equal(0, client.Answer);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.V2, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        Assert.Equal(QuicApi.V2, Assert.Single(link.Server!.Events, e => e.Kind == QuicApi.EventConnected).A);
        List<Seen> wire = Judge(link);
        List<QuicWire.Packet> longs = wire.SelectMany(d => d.Packets).Where(p => p.Header.Type != 3).ToList();
        Assert.All(longs, p => Assert.Equal(QuicApi.V2, p.Header.Version));
        // version 2's type bits: Initial 0b01, Handshake 0b11 (the model read the type from them)
        Assert.All(longs.Where(p => p.Header.Type == 0), p => Assert.Equal(0x10, p.First & 0x30));
        Assert.All(longs.Where(p => p.Header.Type == 2), p => Assert.Equal(0x30, p.First & 0x30));
    }

    /// <summary>
    /// Compatible version negotiation (RFC 9368 2.3, RFC 9369 4): a client whose first flight is version 1, offering 2
    /// too, meets a server preferring 2. The server answers in version 2 at once - its Initials under version 2's keys
    /// from the client's original ID - the client follows, and both report version 2; the client's first Initials are
    /// version 1's and its Handshake packets version 2's. (M4 step 12a) The server parsed the client's Chosen Version and
    /// established the connection in another compatible version (RFC 9368 2-4's MAY), by its own preference - the client's
    /// Available Versions put 1 first (3-7.2.1#2: a client's preference is advisory).
    /// </summary>
    [Fact]
    [Requirement("RFC9368-2.3-2", "RFC9369-4.1-4", "RFC9369-4.1-7#1", "RFC9369-4.1-8#1", "RFC9369-4-3", "RFC9368-2-4",
        "RFC9368-3-7.2.1#2")]
    public void SwitchesToTheServersPreferredVersion()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2, QuicApi.V1]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.V2, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        Assert.Equal(QuicApi.V2, Assert.Single(link.Server!.Events, e => e.Kind == QuicApi.EventConnected).A);
        List<Seen> wire = Judge(link);
        Assert.Equal(QuicApi.V1, wire[0].Packets[0].Header.Version);
        Assert.All(wire.Where(d => !d.FromClient).SelectMany(d => d.Packets).Where(p => p.Header.Type != 3),
            p => Assert.Equal(QuicApi.V2, p.Header.Version));
        Assert.All(wire.Where(d => d.FromClient).SelectMany(d => d.Packets).Where(p => p.Header.Type == 2),
            p => Assert.Equal(QuicApi.V2, p.Header.Version));
    }

    /// <summary>
    /// (M4 step 9d, found by mutation testing's C4 through the HTTP/3 client, whose control stream would not open) After
    /// a compatible switch to version 2 (as <see cref="SwitchesToTheServersPreferredVersion"/>), each side takes the
    /// other's transport parameters as a version 1 handshake does: the client opens a bidirectional and a unidirectional
    /// stream within the server's limits, the server one of its own, and every stream's octets arrive.
    /// </summary>
    [Fact]
    public void OpensStreamsAfterSwitchingVersions()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2, QuicApi.V1]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.V2, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        long bidi = link.Client.OpenStream();
        long uni = link.Client.OpenStream(unidirectional: true);
        long served = link.Server!.OpenStream(unidirectional: true);
        Assert.Equal((0L, 2L, 3L), (bidi, uni, served));
        Assert.Equal(0, link.Client.Write((ulong)bidi, "bidi"u8.ToArray(), fin: true));
        Assert.Equal(0, link.Client.Write((ulong)uni, "uni"u8.ToArray(), fin: true));
        Assert.Equal(0, link.Server.Write((ulong)served, "served"u8.ToArray(), fin: true));
        link.Run();
        Assert.Equal("bidi"u8.ToArray(), link.Server.Delivered(0).Data);
        Assert.Equal("uni"u8.ToArray(), link.Server.Delivered(2).Data);
        Assert.Equal("served"u8.ToArray(), link.Client.Delivered(3).Data);
    }

    /// <summary>
    /// (M4 step 9d) The HTTP/3 client's own moment: a client configured as httpasm_client_connect_quic configures its
    /// connection (versions 1 and 2 offered, no version named - the first is used) opens its unidirectional control
    /// stream right after the receive that reported CONNECTED, before it sends again - here after a compatible switch to
    /// version 2 and, as the control, in version 1 - against a server configured as the tests' scripted HTTP/3 server is
    /// (64 streams and segments, a 1,500-octet MTU). (Written while a switch over that server's real UDP socket failed,
    /// which this in-memory link does not reproduce: DESIGN.md's 9d record keeps that open.)
    /// </summary>
    /// <param name="preferred">The version the server prefers: 2 (the switch) or 1 (none).</param>
    [Theory]
    [InlineData(2u)]
    [InlineData(1u)]
    public unsafe void OpensAStreamAtTheConnectAfterSwitchingVersions(uint preferred)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        uint[] order = preferred == 2 ? [QuicApi.V2, QuicApi.V1] : [QuicApi.V1, QuicApi.V2];
        using var server = new QuicSide(world, true, versions: order, configure: c =>
        {
            c->Streams = 64;
            c->Segments = 64;
            c->Mtu = 1500;
        });
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        long uni = long.MinValue;
        for (int round = 0; round < 32 && uni == long.MinValue; round++)
        {
            link.Run(rounds: 1);
            if (link.Client.Events.Any(e => e.Kind == QuicApi.EventConnected))
            {
                uni = link.Client.OpenStream(unidirectional: true);
            }
        }

        Assert.True(uni >= 0, $"the control stream at CONNECTED: {uni}; {link.Describe()}");
        Assert.Equal(preferred == 2 ? QuicApi.V2 : QuicApi.V1, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
    }

    /// <summary>
    /// (M4 step 9d) A compatible switch to version 2 whose server answers the client's first datagram before the second
    /// came - as over a real socket, where the scripted HTTP/3 server's switch stalled: the first datagram holds part of
    /// the ClientHello, so the server cannot choose the version yet and acknowledges it in version 1 (no CRYPTO frame);
    /// RFC 9369 4: "The client learns the negotiated version by observing the first long header Version field that
    /// differs from the original version. If the client receives a CRYPTO frame from the server in the original version,
    /// it indicates that the negotiated version is equal to the original version" - an acknowledgment alone in version 1
    /// decides nothing. The second datagram then comes, the server switches, and the handshake completes in version 2.
    /// </summary>
    [Fact]
    public void SwitchesVersionsWhenTheServerAnswersTheFirstDatagramAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2, QuicApi.V1]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server);
        ulong now = link.Now;
        List<byte[]> flight = link.Client.Send(now);
        Assert.True(flight.Count >= 2, $"the client's first flight is {flight.Count} datagram(s): the case needs two");
        QuicEndpoint s = QuicEndpoint.Accept(server, flight[0], now, QuicLink.ServerPath);
        Assert.NotEqual(-1, s.StartAnswer);
        // each datagram's first long header's version and type, for the failure's message: who sent what in which version
        var wire = new List<string>();
        string Describe(bool fromClient, byte[] d) =>
            $"{(fromClient ? "c" : "s")}:{((d[0] & 0x80) != 0 ? $"{System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(d.AsSpan(1)):x8}/{(d[0] >> 4) & 3}" : "short")}";
        try
        {
            wire.AddRange(flight.Select(d => Describe(true, d)));
            foreach (byte[] d in s.Send(now))
            {
                wire.Add(Describe(false, d));
                link.Client.Receive(d, now);
            }

            foreach (byte[] d in flight.Skip(1))
            {
                s.Receive(d, now, QuicLink.ServerPath);
            }

            for (int round = 0; round < 32 && !(link.Client.State == QuicApi.StateConnected && s.State == QuicApi.StateConnected); round++)
            {
                now += 10_000;
                foreach (byte[] d in s.Send(now))
                {
                    wire.Add(Describe(false, d));
                    link.Client.Receive(d, now);
                }

                foreach (byte[] d in link.Client.Send(now))
                {
                    wire.Add(Describe(true, d));
                    s.Receive(d, now, QuicLink.ServerPath);
                }

                link.Client.Expire(now);
                s.Expire(now);
            }

            Assert.True(link.Client.State == QuicApi.StateConnected, $"client {link.Client.State}, server {s.State}; wire: "
                + string.Join(" ", wire.Take(40)) + "; client events: "
                + string.Join(",", link.Client.Events.Select(e => $"{e.Kind}/{e.A:x}")) + "; server events: "
                + string.Join(",", s.Events.Select(e => $"{e.Kind}/{e.A:x}")));
            Assert.Equal(QuicApi.StateConnected, link.Client.State);
            Assert.Equal(QuicApi.StateConnected, s.State);
            Assert.Equal(QuicApi.V2, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        }
        finally
        {
            s.Dispose();
        }
    }

    /// <summary>
    /// (M4 step 9d) The other half of RFC 9369 4's rule: "If the client receives a CRYPTO frame from the server in the
    /// original version, it indicates that the negotiated version is equal to the original version". A server preferring
    /// version 1 answers the whole first flight in version 1, its ServerHello in a CRYPTO frame; an Initial in version 2
    /// after that - anyone can make Initial keys: this one, under version 2's keys from the client's first ID, carries a
    /// CONNECTION_CLOSE - is dropped unopened, and the handshake completes in version 1. The switch that
    /// <see cref="SwitchesVersionsWhenTheServerAnswersTheFirstDatagramAlone"/> makes after an acknowledgment alone is
    /// refused here: the CRYPTO frame settled the version (quic_recv.asm's QF_VERSION_SET, set by .crypto).
    /// </summary>
    [Fact]
    public void KeepsTheVersionTheServersCryptoSettled()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V1, QuicApi.V2]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server);
        ulong now = link.Now;
        List<byte[]> flight = link.Client.Send(now);
        byte[] original = QuicModel.ReadHeader(flight[0], 0)!.Dcid;
        QuicEndpoint s = QuicEndpoint.Accept(server, flight[0], now, QuicLink.ServerPath);
        Assert.NotEqual(-1, s.StartAnswer);
        try
        {
            // the whole ClientHello first, so the server's answer carries its ServerHello: a CRYPTO frame in version 1
            foreach (byte[] d in flight.Skip(1))
            {
                s.Receive(d, now, QuicLink.ServerPath);
            }

            List<byte[]> answer = s.Send(now);
            Assert.NotEmpty(answer);
            Assert.All(answer, d => Assert.Equal(QuicApi.V1, System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(d.AsSpan(1))));
            foreach (byte[] d in answer)
            {
                link.Client.Receive(d, now);
            }

            // The client holds its Initial keys still (it has sent no Handshake packet yet: RFC 9001 4.9.1), so an
            // Initial would be read - and this one, were the version still open, would switch it and close it. Its state
            // (the handshake, or connected already: the server's whole flight came) stays as it was.
            var before = link.Client.State;
            byte[] close = [0x1c, 0x0a, 0x00, 0x00, .. new byte[28]];
            byte[] forged = QuicWire.Long(0, QuicApi.V2, link.Client.Scid, s.Scid, [], 9, close, QuicProtectTests.Aes128,
                QuicWire.InitialSecrets(QuicApi.V2, original).Server);
            link.Client.Receive([.. forged, .. new byte[1200 - forged.Length]], now);
            Assert.Equal(before, link.Client.State);
            for (int round = 0; round < 32 && !(link.Client.State == QuicApi.StateConnected && s.State == QuicApi.StateConnected); round++)
            {
                now += 10_000;
                foreach (byte[] d in link.Client.Send(now))
                {
                    s.Receive(d, now, QuicLink.ServerPath);
                }

                foreach (byte[] d in s.Send(now))
                {
                    link.Client.Receive(d, now);
                }

                link.Client.Expire(now);
                s.Expire(now);
            }

            Assert.Equal(QuicApi.StateConnected, link.Client.State);
            Assert.Equal(QuicApi.StateConnected, s.State);
            Assert.Equal(QuicApi.V1, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
            Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventClosed);
        }
        finally
        {
            s.Dispose();
        }
    }

    /// <summary>A server that accepts version 2 but prefers version 1 keeps a version 1 client's version (RFC 9368 2.3:
    /// the server picks by its own preference among the client's).</summary>
    [Fact]
    public void KeepsTheFirstVersionWhenTheServerPrefersIt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V1, QuicApi.V2]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.V1, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        Assert.All(Judge(link).SelectMany(d => d.Packets).Where(p => p.Header.Type != 3), p => Assert.Equal(QuicApi.V1, p.Header.Version));
    }

    /// <summary>
    /// (M4 step 12a) A client's Original Version is version 1 unless its configuration names another (config.version 0),
    /// whatever its preference (RFC 9368 2.5): one that prefers 2 starts in 1, which every server parses and which is
    /// compatible with 2 (2.5-1#2's two conditions). A server of version 1 alone connects it with no Version Negotiation
    /// (2.5-1#1: no round trip lost), and one that prefers 2 switches it to 2 within the handshake, with none either.
    /// </summary>
    /// <param name="serverPrefersTwo">The server prefers version 2 (else it speaks version 1 alone).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9368-2.5-1#1", "RFC9368-2.5-1#2")]
    public void StartsInVersion1WhateverItPrefers(bool serverPrefersTwo)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: serverPrefersTwo ? [QuicApi.V2, QuicApi.V1] : [QuicApi.V1]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V2, QuicApi.V1]);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected, link.Describe());
        uint expected = serverPrefersTwo ? QuicApi.V2 : QuicApi.V1;
        Assert.Equal(expected, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        List<Seen> wire = Judge(link);
        Assert.Equal(QuicApi.V1, wire[0].Packets[0].Header.Version);
        Assert.DoesNotContain(wire, d => !d.FromClient && QuicModel.ReadHeader(d.Datagram, 8)!.Type == 5);
    }

    /// <summary>
    /// Incompatible version negotiation (RFC 9000 6, RFC 9368 4): a server that speaks version 2 alone answers a version 1
    /// Initial with Version Negotiation; the client, which offered 2 too, starts again in version 2 and connects, its
    /// check of the server's version_information passing (RFC 9368 4: the server's Available Versions lead to 2).
    /// (M4 step 12a) Whatever the Version Negotiation's seven unused bits hold (RFC 8999 6: ignored on receipt) - as the
    /// builder drew them, all 0 (the QUIC bit too), all 1 - the client acts on it the same: it looks for a version of its
    /// own in the list (RFC 9368 2.1-3#1) and sends a new first flight in it (2.1-3#3), the negotiation of version 2 by
    /// RFC 9368's own mechanism, version_information checked (8-1#2).
    /// (M4 step 12a) The unused bits ignored are RFC 9000 17.2.1-5#1's.
    /// </summary>
    /// <param name="first">The Version Negotiation's first octet as sent: 0 keeps the builder's.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(0x80)]
    [InlineData(0xff)]
    [Requirement("RFC9368-4-9#1", "RFC8999-6-4", "RFC9368-2.1-3#1", "RFC9368-2.1-3#3", "RFC9368-8-1#2")]
    [Requirement("RFC9000-17.2.1-5#1")]
    public void FollowsVersionNegotiation(int first)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server);
        link.Gate = d =>
        {
            byte[]? vn = VersionGate(d, QuicApi.V2);
            if (vn is not null && first != 0)
            {
                vn[0] = (byte)first;
            }

            return vn;
        };
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.V2, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        List<Seen> wire = Judge(link);
        Assert.Equal(5, QuicModel.ReadHeader(wire.First(d => !d.FromClient).Datagram, 8)!.Type);
    }

    /// <summary>A client that offers version 1 alone gives up on a Version Negotiation listing version 2 alone: CLOSED
    /// with REFUSED, nothing more sent (RFC 9000 6.2; (M4 step 12a) RFC 9368 2.1-3#2: no version of its own in the list,
    /// the attempt aborted).</summary>
    [Fact]
    [Requirement("RFC9000-6.2-2#1", "RFC9368-2.1-3#2")]
    public void GivesUpWithoutACommonVersion()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1]);
        using var link = new QuicLink(client, server);
        link.Gate = d => VersionGate(d, QuicApi.V2);
        link.Run();
        Assert.Null(link.Server);
        QuicSeen closed = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventClosed);
        Assert.NotEqual(0u, closed.Flags & QuicApi.EfRefused);
        Assert.True(link.Client.State >= QuicApi.StateDraining, link.Describe());
        Assert.Empty(link.Client.Send(link.Now));
    }

    /// <summary>
    /// A server that asks for address validation (RFC 9000 8.1.2) answers the client's first Initial with a Retry; the
    /// client sends its Initial again to the Retry's ID with the token - the same ClientHello, its packet numbers going
    /// on (17.2.5.3) - and the server, its address validated, completes the handshake; the client checks the server's
    /// retry_source_connection_id against the Retry's ID (RFC 9000 7.3).
    /// (M4 step 12a) A Retry is the other packet a client's Destination ID follows (RFC 9000 7.2-8#1); the server's
    /// parameters name its IDs (7.3-3#1); every packet after the Retry takes a new number (17.2.3-5#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1.2-1", "RFC9000-17.2.5.1-2#3", "RFC9000-17.2.5.3-2#1", "RFC9000-17.2.5.3-4#1", "RFC9000-17.2.5.2-4")]
    [Requirement("RFC9000-7.2-8#1", "RFC9000-7.3-3#1", "RFC9000-17.2.3-5#2")]
    public void TakesARetry()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Gate = d => RetryGate(link, d);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        List<Seen> wire = Judge(link, validated: true);
        int retry = wire.FindIndex(d => !d.FromClient && QuicModel.ReadHeader(d.Datagram, 8)!.Type == 4);
        Assert.True(retry > 0, link.Describe());
        QuicModel.Header r = QuicModel.ReadHeader(wire[retry].Datagram, 8)!;
        // the client's Initials before it took the Retry go to its first ID; after it, to the Retry's - then to the server's
        // own ID once the server's Initial came (7.2) - each with the token (a datagram the client sent before the Retry
        // came may cross after it: the wire's order is not the client's, the Destination ID tells)
        List<QuicWire.Packet> initials = wire.Where(d => d.FromClient).SelectMany(d => d.Packets).Where(p => p.Header.Type == 0).ToList();
        List<QuicWire.Packet> before = initials.Where(p => p.Header.Dcid.AsSpan().SequenceEqual(link.OriginalDcid)).ToList();
        List<QuicWire.Packet> after = initials.Except(before).ToList();
        Assert.NotEmpty(after);
        Assert.Equal(r.Scid, after[0].Header.Dcid);
        Assert.All(after, p =>
        {
            Assert.Equal(r.Token, p.Header.Token);                 // every Initial after the Retry carries its token
            Assert.Equal(before[0].Header.Scid, p.Header.Scid);    // from the same Source ID
        });
        Assert.True(after[0].Pn > before.Max(p => p.Pn));
        static byte[] Hello(IEnumerable<QuicWire.Packet> packets) => packets.SelectMany(p => p.Frames).Where(f => f.Type == 0x06)
            .OrderBy(f => f.V1).SelectMany(f => f.Data!).ToArray();
        Assert.Equal(Hello(before), Hello(after.Take(before.Count)));
    }

    /// <summary>
    /// (M4 step 12a) 0-RTT data goes again after a Retry (RFC 9000 17.2.3-5#1; 17.2.5.3-3's MAY, taken: 0-RTT goes on to the
    /// ID the Retry gave): a resuming client sends its ClientHello and 0-RTT data with it to a server that asks every client
    /// for a Retry - and keeps no state, so the 0-RTT packets reach no connection. After the Retry the client sends its
    /// Initial again with the token and, in 0-RTT packets to the Retry's ID numbered on past the first ones (17.2.3-5#2), its
    /// data again from the stream's start; the server takes the 0-RTT (RESUMED, EARLY) and the data arrives whole - and a
    /// stream after it carries its octets whole too, every one acknowledged. Its wire is judged: every packet, 0-RTT's
    /// too, carries its number in four octets (RFC 9001 9.5-2). (M4 step 12c) Before the Retry and after it, every 0-RTT
    /// packet comes after the ClientHello's last octet: the server derives the 0-RTT key from the whole ClientHello.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.2.3-5#1", "RFC9000-17.2.5.3-3", "RFC9001-9.5-2")]
    public void SendsItsZeroRttDataAgainAfterARetry()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        // (a client of flight 16: its frame records' ring holds 32, so one the Retry left behind would fill it within the
        // stream after - every record of the forgotten packets must go with them)
        using var client = new QuicSide(world, false, configure: c => c->Flight = 16);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            session = first.Client.SaveSession(0)!;
            world.Tickets.Server.Now += 1000;
            world.Tickets.Client.Now += 1000;
            later = first.Now + 1_000_000;
        }

        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        link.Gate = d => RetryGate(link, d);
        Assert.Equal(0, link.Client.OpenStream());
        byte[] data = "sent before the Retry, and again after it"u8.ToArray();
        Assert.Equal(0, link.Client.Write(0, data, fin: true));
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, Assert.Single(link.Server.Events, e => e.Kind == QuicApi.EventConnected).Flags);
        Assert.Equal(data, link.Server.Delivered(0).Data);
        List<Seen> wire = Judge(link, validated: true);
        int retry = wire.FindIndex(d => !d.FromClient && QuicModel.ReadHeader(d.Datagram, 8)!.Type == 4);
        Assert.True(retry > 0, link.Describe());
        QuicModel.Header r = QuicModel.ReadHeader(wire[retry].Datagram, 8)!;
        static bool Carries(QuicWire.Packet p) => p.Header.Type == 1 && p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0);
        // (M4 step 12c) Before and after the Retry by the Destination ID each packet carries, not by the wire's order: the
        // hybrid ClientHello (1,300 octets and more) ends in the first flight's second datagram, the 0-RTT packets behind it
        // there (quic_send.asm's rule of a flight before the packets that need it), and that datagram may cross after the
        // Retry. On each side of the Retry the client's packets come after the ClientHello's last octet.
        List<QuicWire.Packet> sent = [.. wire.Where(d => d.FromClient).SelectMany(d => d.Packets)];
        List<QuicWire.Packet> unretried = [.. sent.Where(p => p.Header.Type != 3 && p.Header.Dcid.AsSpan().SequenceEqual(link.OriginalDcid))];
        Assert.Null(QuicWire.FlightBeforeLaterPackets(unretried));
        Assert.Null(QuicWire.FlightBeforeLaterPackets([.. sent.Except(unretried)]));
        List<QuicWire.Packet> before = [.. unretried.Where(Carries)];
        List<QuicWire.Packet> again = [.. sent.Except(unretried).Where(Carries)];
        Assert.NotEmpty(before);
        Assert.NotEmpty(again);
        Assert.All(again, p => Assert.Equal(r.Scid, p.Header.Dcid));
        Assert.True(again.Min(p => p.Pn) > before.Max(p => p.Pn));
        Assert.Contains(again.SelectMany(p => p.Frames), f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0 && f.V2 == 0);

        // What came before the Retry left nothing behind: a stream after it carries 30,000 octets, every one acknowledged
        // (the frame records the forgotten 0-RTT packets held went with them: the ring of 32 is used many times over), and
        // recovery's counts agree with the records.
        long next = link.Client.OpenStream();
        Assert.True(next > 0, $"stream {next}");
        byte[] more = new byte[30_000];
        new Random(30).NextBytes(more);
        Assert.Equal(0, link.Client.Write((ulong)next, more, fin: true));
        link.Run(rounds: 200);
        Assert.Equal(more, link.Server.Delivered((ulong)next).Data);
        QuicSeen acked = link.Client.Events.Last(e => e.Kind == QuicApi.EventAcked && e.A == (ulong)next);
        Assert.Equal((30_000UL, true), (acked.B, (acked.Flags & QuicApi.EfFin) != 0));
        QuicLoss.AssertCounts(link.Client);
        Assert.Equal(0u, QuicLoss.ElicitingCount(link.Client, QuicLoss.Application));  // every packet acknowledged -
        Assert.Equal(0u, QuicLoss.FrameRecords(link.Client));                          // so no frame record held
    }

    /// <summary>
    /// (M4 step 12a) A Retry, then a compatible switch (RFC 9369 4.1): the server prefers version 2, the client starts in
    /// version 1 offering 2 too. The Retry comes in version 1, the client's Initial goes again in version 1 with its token,
    /// and the server switches to version 2 - and still names the Retry and the original IDs in its transport parameters
    /// (RFC 9000 7.3), which the client checks against the Retry it took: it connects, in version 2, the wire holding the
    /// Retry and version 2 packets after it.
    /// </summary>
    [Fact]
    [Requirement("RFC9369-4.1-3")]
    public void SwitchesVersionAfterARetry()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2, QuicApi.V1]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server);
        link.Gate = d => RetryGate(link, d);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.V2, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        List<Seen> wire = Judge(link, validated: true);
        int retry = wire.FindIndex(d => !d.FromClient && QuicModel.ReadHeader(d.Datagram, 8)!.Type == 4);
        Assert.True(retry > 0, link.Describe());
        Assert.Contains(wire.Skip(retry + 1), d => !d.FromClient && QuicModel.ReadHeader(d.Datagram, 8)!.Version == QuicApi.V2);
    }

    /// <summary>
    /// A NEW_TOKEN (RFC 9000 8.1.3) from one connection, given to the client's next connection to the same server
    /// (httpasm_quic_set_token), rides in its Initials and validates its address at once: the server's first flight,
    /// larger than three times the client's first datagrams (a long chain), goes out whole without waiting for the
    /// client.
    /// (M4 step 12a) RFC 9000 8.1.3-1's MAY, taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1.3-2#1", "RFC9000-8.1.3-6#1", "RFC9000-8.1.3-10#1", "RFC9000-8.1.3-10#3")]
    [Requirement("RFC9000-8.1.3-1")]
    public void ValidatesTheAddressWithATokenFromAnEarlierConnection()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, chain: LongChain());
        using var client = new QuicSide(world, false);
        byte[] token;
        ulong later;
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            token = Assert.Single(first.Client.Events, e => e.Kind == QuicApi.EventNewToken).Data!;
            later = first.Now + 60_000_000;     // a minute on, on the same clock (a token from our future is refused)
        }

        using var link = new QuicLink(client, server, now: later);
        Assert.Equal(0, link.Client.SetToken(token));
        // the client's first datagrams, then everything the server has: no limit once the token validated the address
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        int received = link.Wire.Where(w => w.FromClient).Sum(w => w.Datagram.Length);
        List<byte[]> flight = link.Server!.Send(link.Now);
        Assert.True(flight.Sum(d => d.Length) > 3 * received, link.Describe());
        foreach (byte[] d in flight)
        {
            link.Cross(false, d);
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.All(Judge(link, validated: true).Where(d => d.FromClient).SelectMany(d => d.Packets).Where(p => p.Header.Type == 0),
            p => Assert.Equal(token, p.Header.Token));
    }

    /// <summary>
    /// The amplification limit (RFC 9000 8.1): a server whose first flight is larger than three times the client's first
    /// datagrams (a long chain) sends exactly that much until the client's next datagrams arrive - the client's padded
    /// acknowledgments raising the limit - and the handshake completes; <see cref="Judge"/> checks the limit at every
    /// datagram.
    /// (M4 step 12a) RFC 9000 8-2's limit, at every datagram.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1-4#1", "RFC9000-8.1-4#2", "RFC9000-14.1-5")]
    [Requirement("RFC9000-8-2")]
    public void KeepsTheAmplificationLimit()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, chain: LongChain());
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        int received = link.Wire.Where(w => w.FromClient).Sum(w => w.Datagram.Length);
        List<byte[]> limited = link.Server!.Send(link.Now);
        Assert.Equal(3 * received, limited.Sum(d => d.Length));
        Assert.Empty(link.Server.Send(link.Now));              // nothing more until the client sends
        foreach (byte[] d in limited)
        {
            link.Cross(false, d);
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server.State == QuicApi.StateConnected, link.Describe());
        Judge(link);
    }

    /// <summary>
    /// Packets whose keys are not there yet are held (RFC 9001 4.1.4): with the server's first datagrams delivered in
    /// reverse order, the client gets the Handshake packets before the ServerHello's end, holds them, and takes them when
    /// the ServerHello completes - the handshake ends without any retransmission. (M4 step 12a) While they wait, the
    /// packets that can be opened are taken as they come (4.1.4-3#2): the ServerHello's Initial behind them, which
    /// brings their key.
    /// (M4 step 12a) Holding them is RFC 9000 5.2.1-2#2's MAY and 12.2-5#2's buffering, taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.1.4-3#1", "RFC9000-12.2-5#3", "RFC9001-4.1.4-3#2")]
    [Requirement("RFC9000-5.2.1-2#2", "RFC9000-12.2-5#2")]
    public void HoldsPacketsUntilTheirKeysCome()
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

        List<byte[]> flight = link.Server!.Send(link.Now);
        Assert.True(flight.Count >= 2, link.Describe());
        flight.Reverse();
        foreach (byte[] d in flight)
        {
            link.Cross(false, d);
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server.State == QuicApi.StateConnected, link.Describe());
    }

    /// <summary>
    /// An application's close after the handshake (RFC 9000 10.2): the client's CONNECTION_CLOSE 0x1d carries the error and
    /// the reason in a 1-RTT packet (10.2.3-1#1: confirmed); the server reports CLOSED with them (PEER, APPLICATION) and
    /// drains, sending nothing (10.2.2-1); the closing client answers what still comes at a falling rate - the 1st, 2nd and
    /// 4th datagram, not the 3rd (10.2.1-3) - and both end CLOSED at their deadlines, three PTOs on (10.2-5), their state
    /// over: every call refuses (10.2-7#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2.3-1#1", "RFC9000-10.2.2-1", "RFC9000-10.2-5", "RFC9000-10.2.1-3", "RFC9000-10.2.2-2#2",
        "RFC9000-10.2-7#1")]
    public void ClosesWithAnApplicationError()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        byte[] late = link.Wire.Last(w => !w.FromClient).Datagram;      // a server datagram to replay at the closing client
        int before = link.Wire.Count;
        Assert.Equal(0, link.Client.Close(0x1234, true, "going away"u8.ToArray()));
        Assert.Equal(-1, link.Client.Close(1, false));
        Assert.Equal(QuicApi.StateClosing, link.Client.State);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        List<Seen> wire = Judge(link);
        QuicModel.Frame close = Assert.Single(wire.Skip(before).Where(d => d.FromClient).SelectMany(d => d.Packets).SelectMany(p => p.Frames),
            f => f.Type is 0x1c or 0x1d);
        Assert.Equal((0x1dUL, 0x1234UL), (close.Type, close.V1));
        Assert.Equal("going away"u8.ToArray(), close.Data);
        QuicSeen closed = Assert.Single(link.Server!.Events, e => e.Kind == QuicApi.EventClosed);
        Assert.Equal((QuicApi.EfPeer | QuicApi.EfApplication, 0x1234UL), (closed.Flags, closed.A));
        Assert.Equal("going away"u8.ToArray(), closed.Data);
        Assert.Equal(QuicApi.StateDraining, link.Server.State);
        Assert.Empty(link.Server.Send(link.Now));
        Assert.Empty(link.Client.Send(link.Now));               // owed once, sent once
        List<int> answers = [];
        for (int i = 1; i <= 4; i++)
        {
            link.Client.Receive(late, link.Now);
            if (link.Client.Send(link.Now).Count > 0)
            {
                answers.Add(i);
            }
        }

        Assert.Equal([1, 2, 4], answers);
        ulong end = link.Client.Deadline();
        Assert.True(end != ulong.MaxValue && end > link.Now);
        link.Client.Expire(end);
        link.Server.Expire(Math.Max(end, link.Server.Deadline()));
        Assert.Equal(QuicApi.StateClosed, link.Client.State);
        Assert.Equal(QuicApi.StateClosed, link.Server.State);
        link.Client.Send(end);
        Assert.Equal(-1, link.Client.SendAnswer);
    }

    /// <summary>
    /// A close before the handshake is confirmed (RFC 9000 10.2.3): a client that closes with an application error right
    /// after it started sends CONNECTION_CLOSE in an Initial packet - turned into a transport close with
    /// APPLICATION_ERROR and no reason (10.2.3-3), in a datagram padded to 1,200 octets (14.1-1#1) - and the server that
    /// accepts the datagram starts already draining (accept's -2).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2.3-3#1", "RFC9000-10.2.3-3#2", "RFC9000-10.2.3-3#3", "RFC9000-14.1-1#1")]
    public void ClosesDuringTheHandshake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        Assert.Equal(0, link.Client.Close(0x99, true, "secret state"u8.ToArray()));
        link.Run(rounds: 1);
        List<Seen> wire = Judge(link);
        QuicWire.Packet initial = Assert.Single(wire[0].Packets);
        QuicModel.Frame close = Assert.Single(initial.Frames, f => f.Type is 0x1c or 0x1d);
        Assert.Equal((0x1cUL, 0x0cUL, 0UL), (close.Type, close.V1, close.V2));
        Assert.Empty(close.Data ?? []);
        Assert.Equal(QuicApi.MinDatagram, wire[0].Datagram.Length);
        QuicEndpoint accepted = Assert.Single(link.Accepted);
        Assert.Equal(-2, accepted.StartAnswer);
        Assert.Equal(QuicApi.StateDraining, accepted.State);
    }

    /// <summary>
    /// A stateless reset (RFC 9000 10.3): after the handshake the server forgets the connection and answers the client's
    /// next datagram with a reset ending in the token its parameters gave (httpasm_quic_reset_token of its ID under its
    /// key); the client, none of whose packets opened, matches the token, reports CLOSED with RESET and drains, sending
    /// nothing more (10.3.1-5).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.3.1-2#2", "RFC9000-10.3.1-5")]
    public void EndsOnAStatelessReset()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        byte[] cid = link.Server!.Scid;
        byte[] token = new byte[16];
        byte[] reset = new byte[64];
        long n;
        fixed (byte* k = server.ResetKeyOctets)
        fixed (byte* c = cid)
        fixed (byte* t = token)
        fixed (byte* r = reset)
        {
            Native.QuicResetToken(k, 32, c, (nuint)cid.Length, t);
            n = Native.QuicStatelessReset(t, 44, server.Config->Random, server.Config->RandomContext, r, 64);
        }

        Assert.Equal(43, n);
        List<QuicSeen> events = link.Client.Receive(reset[..43], link.Now);
        QuicSeen closed = Assert.Single(events);
        Assert.Equal((QuicApi.EventClosed, QuicApi.EfReset | QuicApi.EfPeer), (closed.Kind, closed.Flags));
        Assert.Equal(QuicApi.StateDraining, link.Client.State);
        Assert.Empty(link.Client.Send(link.Now));
    }

    /// <summary>
    /// The greased QUIC bit (RFC 9287): a side whose peer advertised grease_quic_bit carries, from the moment it knows the
    /// peer's parameters, the bit its own generator draws - xorshift64 from the eight octets its setup drew (scripted here,
    /// so the test knows them), one step a packet, bit 38: unpredictable to anyone else (3.1-1) - and every packet before
    /// that moment the bit 1 (3.1-6: not cleared before it knows; a server's packets, then, until it has processed the
    /// client's parameters, 3.1-5; a client's Initials, Handshake and 0-RTT packets, which no token of ours ever lets
    /// clear it, 3.1-3); the peer takes them all (3-2: it advertised taking them). A side whose peer did not advertise it
    /// keeps the bit 1 throughout, whatever it advertised itself. (M4 step 12a: greasing waited for the side's own
    /// advertisement too - CF_GREASE_BIT, off by default - before RFC 9287 3.1-1 was read row by row.)
    /// </summary>
    /// <param name="clientGreases">The client advertises grease_quic_bit.</param>
    /// <param name="serverGreases">The server does.</param>
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    [Requirement("RFC9287-3-2", "RFC9287-3.1-1", "RFC9287-3.1-6", "RFC9287-3.1-5#1", "RFC9287-3.1-3#2")]
    public void GreasesTheQuicBitWhenThePeerAdvertisesIt(bool clientGreases, bool serverGreases)
    {
        Platform.RequireLinuxX64();
        // a seed whose first draw clears the bit (found by walking seeds from 1: deterministic), each side's own
        static ulong Step(ref ulong x)
        {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            return (x >> 32) & 0x40;
        }

        ulong seed = 1;
        while (true)
        {
            ulong x = seed | 1;
            if (Step(ref x) == 0)
            {
                break;
            }

            seed++;
        }

        byte[] seedOctets = BitConverter.GetBytes(seed);
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, flags: serverGreases ? QuicApi.CfGreaseBit : 0,
            random: new RandomScript().Then(seedOctets));
        using var client = new QuicSide(world, false, flags: clientGreases ? QuicApi.CfGreaseBit : 0,
            random: new RandomScript().Then(seedOctets));
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(8, client.Random.Lengths[0]);              // the setup's draw came first: the seed
        Assert.Equal(8, server.Random.Lengths[0]);
        List<Seen> wire = Judge(link, greased: clientGreases || serverGreases);
        foreach (bool fromClient in new[] { true, false })
        {
            List<int> bits = wire.Where(d => d.FromClient == fromClient).SelectMany(d => d.Packets).Select(p => p.First & 0x40).ToList();
            bool peerAdvertised = fromClient ? serverGreases : clientGreases;
            if (!peerAdvertised)
            {
                Assert.All(bits, b => Assert.Equal(0x40, b));
                continue;
            }

            // some k: the bits before it all 1, from it the generator's sequence exactly
            bool Matches(int k)
            {
                ulong x = seed | 1;
                return bits.Take(k).All(b => b == 0x40) && bits.Skip(k).All(b => (ulong)b == Step(ref x));
            }

            int found = Enumerable.Range(0, bits.Count).FirstOrDefault(Matches, -1);
            Assert.True(found >= 0, $"{(fromClient ? "client" : "server")} bits {string.Join("", bits.Select(b => b == 0 ? '0' : '1'))}");
            Assert.Contains(0, bits);
        }
    }

    /// <summary>
    /// (M4 step 12a) A server greases a connection's QUIC bit by that connection's parameters alone (RFC 9287 3.1-5): after
    /// a connection whose client advertised grease_quic_bit - the server's bits drawn there, its first draw scripted to
    /// clear the bit -, the same server's next connection, from a client that does not advertise it, keeps every bit 1.
    /// </summary>
    [Fact]
    [Requirement("RFC9287-3.1-5#2")]
    public void GreasesByEachConnectionsOwnParameters()
    {
        Platform.RequireLinuxX64();
        // a seed whose first xorshift64 step clears bit 38 (the greasing test's search)
        ulong seed = 1;
        while (true)
        {
            ulong x = seed | 1;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if (((x >> 32) & 0x40) == 0)
            {
                break;
            }

            seed++;
        }

        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, random: new RandomScript().Then(BitConverter.GetBytes(seed)));
        using var greasing = new QuicSide(world, false, flags: QuicApi.CfGreaseBit);
        using (var first = new QuicLink(greasing, server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            Assert.Contains(Judge(first, greased: true).Where(d => !d.FromClient).SelectMany(d => d.Packets), p => (p.First & 0x40) == 0);
        }

        using var plain = new QuicSide(world, false);
        using var second = new QuicLink(plain, server);
        second.Run();
        Assert.True(second.Client.State == QuicApi.StateConnected, second.Describe());
        Assert.All(Judge(second).Where(d => !d.FromClient).SelectMany(d => d.Packets), p => Assert.Equal(0x40, p.First & 0x40));
    }
}
