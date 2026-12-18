using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// Paths and connection migration of M4 step 4c (RFC 9000 8.2, 9, 9.6, 9.7): a server that follows a NAT rebinding or a
/// client that moves - validating the new address within its amplification limit, poking the address left, going back when
/// the new one never answers or the old one speaks again - and a client that probes, migrates and follows the server's
/// preferred address; path validation's timers, data and datagram sizes; the rules that refuse a move; IPv6 flow labels.
/// Every datagram crosses a simulated network (<see cref="QuicLink"/> with a NAT, or arrivals placed by the test) and every
/// packet on the wire is opened and read back, so each assertion judges what really went.
/// </summary>
public sealed unsafe class QuicMigrationTests
{
    /// <summary>NO_VIABLE_PATH (RFC 9000 20.1).</summary>
    private const ulong NoViablePath = 0x10;

    /// <summary>Whether a NEW_TOKEN token opens under the server's token key when presented from an address - the address
    /// the server bound it to (its family and 16 octets, no port: quic_conn.asm's ha_quic_token_address).</summary>
    /// <param name="server">The server's configuration.</param>
    /// <param name="token">The token.</param>
    /// <param name="from">The address.</param>
    /// <returns>Whether it opens.</returns>
    private static bool OpensFrom(QuicSide server, byte[] token, HttpAsmAddress from)
    {
        byte[] address = new byte[18];
        BinaryPrimitives.WriteUInt16LittleEndian(address, from.Family);
        new ReadOnlySpan<byte>(from.Address, 16).CopyTo(address.AsSpan(2));
        byte[] copy = (byte[])token.Clone();
        fixed (byte* a = address, t = copy)
        {
            return Native.QuicTokenOpen(server.TokenKey, a, 18, t, (nuint)copy.Length) >= 0;
        }
    }

    /// <summary>
    /// A NAT rebinding before the client's first 1-RTT packet - its Finished taken on the handshake's path, the server's
    /// HANDSHAKE_DONE lost to the NAT, the client's stream data its first 1-RTT packet, from the new port - still finds the
    /// client kept the handshake's ID (RFC 9000 9.5-4#2: the handshake's packets addressed the server's sequence 0, as the
    /// stream's does): the new path shares the client's ID, so the server answers there at once - not waiting for an ID the
    /// client issues only once confirmed, by the HANDSHAKE_DONE that went to the old port.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.5-4#2")]
    public void SharesTheHandshakeIdOnAnEarlyRebinding()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        QuicEndpoint s = link.Server!;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))           // its Finished: Handshake packets alone
        {
            link.Cross(true, d, p);
        }

        Assert.Equal((QuicApi.StateConnected, QuicApi.StateConnected), (c.State, s.State));
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))           // HANDSHAKE_DONE: lost, the NAT rebinds
        {
            QuicPaths.Lose(link, false, d, p);
        }

        HttpAsmAddress home = QuicLink.ClientPath.Local, rebound = QuicPaths.V4(192, 0, 2, 1, 50001);
        link.Nat = a => QuicPaths.Same(a, home) ? rebound : a;
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "early"u8.ToArray(), fin: true));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.Equal("early"u8.ToArray(), s.Delivered((ulong)stream).Data);
        int moved = QuicPaths.SlotOf(s, QuicPaths.Path(QuicPaths.ServerAddress, rebound));
        Assert.Equal(moved, QuicPaths.ActiveSlot(s));
        Assert.NotEqual(0, QuicPaths.PeerIdOf(s, moved));
        Assert.Equal(QuicPaths.PeerIdOf(s, QuicPaths.SlotOf(s, QuicLink.ServerPath)), QuicPaths.PeerIdOf(s, moved));
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        link.Capture();                                                     // (the reader's keys: crossed by hand)
        Assert.Contains(QuicPaths.FramesOf(link, false, 0x1a, mark), f => QuicPaths.Same(f.Path.Remote, rebound));
    }

    /// <summary>
    /// A NAT rebinds the client's port (RFC 9000 9.3): the server follows its first non-probing packet from the new address at
    /// once (MIGRATED, EF_PEER), sending to the client's same ID - the client kept its Destination ID (9.5-4#2's MAY) - and
    /// keeping its RTT estimate, as only the port changed (9.4-2#2); it pokes the old address (9.3.3-4) and validates the new
    /// one (9-4, 9.3-2#1): within three times what came from it (8.1-4#1, 9.3-4#2) its first challenge goes in a smaller
    /// datagram (8.2.1-5's exception), so a second one with other data (8.2.1-4) goes in a full datagram to prove 1,200 octets
    /// (8.2.1-6, 8.2.3-2), and PATH_VALIDATED is told once that answers. The client answers each challenge once (8.2.2-4), in
    /// its next datagram (8.2.2-1#2), echoing it (8.2.2-1#1), expanded (8.2.2-3#1), with a PING (9.3.3-5); the validated
    /// address gets a new token (9.3-7). With disable_active_migration sent (the client cannot stop its NAT), the server
    /// validates and follows all the same (9-3#2).
    /// (M4 step 12a) The client answers the challenge that came in a datagram under 1,200 octets: it is not discarded
    /// (RFC 9000 8.2.1-7).
    /// </summary>
    /// <param name="disabled">The server sent disable_active_migration.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9000-9-4", "RFC9000-9.3-2#1", "RFC9000-9.3-2#2", "RFC9000-9.3-4#1", "RFC9000-9.3-4#2", "RFC9000-9.3.3-4",
        "RFC9000-9.3.3-5", "RFC9000-9.4-2#2", "RFC9000-9.5-4#2", "RFC9000-8.1-4#1", "RFC9000-8.2.1-5", "RFC9000-8.2.1-6",
        "RFC9000-8.2.3-2", "RFC9000-8.2.1-4", "RFC9000-8.2.2-1#1", "RFC9000-8.2.2-1#2", "RFC9000-8.2.2-3#1", "RFC9000-8.2.2-4",
        "RFC9000-9.3-7", "RFC9000-9-3#2")]
    [Requirement("RFC9000-8.2.1-7")]
    public void FollowsANatRebinding(bool disabled)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: c =>
        {
            if (disabled)
            {
                c->Params.Present |= 1UL << 0x0c;
            }
        });
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        uint generation = QuicPaths.PathGeneration(s);
        Assert.NotEqual(0UL, QuicPaths.RttFlags(s));
        byte[] clientId = QuicPaths.Packets(link).Last(p => !p.FromClient).Packet.Header.Dcid;
        HttpAsmAddress original = QuicLink.ClientPath.Local, rebound = QuicPaths.V4(192, 0, 2, 1, 50001);
        link.Nat = a => QuicPaths.Same(a, original) ? rebound : a;
        int mark = link.Wire.Count, serverTold = s.Events.Count, clientTold = link.Client.Events.Count;
        long stream = link.Client.OpenStream();
        Assert.Equal(0, link.Client.Write((ulong)stream, "rebound"u8.ToArray(), fin: true));
        QuicPaths.Drive(link);

        // the server followed at once and validated the new address once; the client, which never moved, was told nothing
        List<QuicSeen> news = QuicPaths.News(s, serverTold);
        Assert.Equal([QuicApi.EventMigrated, QuicApi.EventPathValidated], news.Select(v => v.Kind));
        Assert.Equal(QuicApi.EfPeer, news[0].Flags);
        Assert.Equal(0u, news[1].Flags);
        foreach (QuicSeen v in news)
        {
            QuicPath p = QuicPaths.PathOf(v);
            Assert.True(QuicPaths.Same(p.Remote, rebound) && QuicPaths.Same(p.Local, QuicPaths.ServerAddress), QuicPaths.Text(p.Remote));
        }

        Assert.Empty(QuicPaths.News(link.Client, clientTold));
        (byte[] data, bool fin) = s.Delivered((ulong)stream);
        Assert.Equal("rebound"u8.ToArray(), data);
        Assert.True(fin);
        Assert.Equal(generation, QuicPaths.PathGeneration(s));                // the port alone: the estimate kept

        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> sent = QuicPaths.SentBy(link, false, mark);
        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> answers = QuicPaths.SentBy(link, true, mark);

        // the old address poked, in a full datagram
        List<(byte[] Data, int Size, int Datagram)> poke = QuicPaths.Challenges(sent.Where(p => QuicPaths.Same(p.Path.Remote, original)));
        Assert.Single(poke);
        Assert.Equal(1200, poke[0].Size);

        // the new address: every packet to the client's same ID; the first challenge small, the second full and its own
        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> toNew = [.. sent.Where(p => QuicPaths.Same(p.Path.Remote, rebound))];
        Assert.All(toNew, p => Assert.Equal(clientId, p.Packet.Header.Dcid));
        List<(byte[] Data, int Size, int Datagram)> challenges = QuicPaths.Challenges(toNew);
        Assert.Equal(2, challenges.Count);
        Assert.True(challenges[0].Size < 1200, $"{challenges[0].Size}");
        Assert.Equal(1200, challenges[1].Size);
        Assert.NotEqual(challenges[0].Data, challenges[1].Data);

        // until its first answer came, the new address got no more than three times what came from it
        int answeredAt = answers.First(p => p.Packet.Frames.Any(f => f.Type == 0x1b && f.Data!.SequenceEqual(challenges[0].Data))).Datagram;
        long received = 0, given = 0;
        for (int i = mark; i < answeredAt; i++)
        {
            (bool fromClient, byte[] d) = link.Wire[i];
            if (fromClient)
            {
                received += d.Length;
            }
            else if (QuicPaths.Same(link.WirePaths[i].Remote, rebound))
            {
                given += d.Length;
                Assert.True(given <= 3 * received, $"{given} octets sent for {received} received");
            }
        }

        // each challenge answered once, in the client's next datagram, in full, with a PING
        foreach ((byte[] challenge, int _, int at) in poke.Concat(challenges))
        {
            var answer = Assert.Single(answers, p => p.Packet.Frames.Any(f => f.Type == 0x1b && f.Data!.SequenceEqual(challenge)));
            Assert.Equal(answers.First(p => p.Datagram > at).Datagram, answer.Datagram);
            Assert.Equal(1200, answer.Size);
            Assert.True(QuicPaths.Has(answer.Packet, 0x01));
        }

        Assert.Contains(link.Client.Events.Skip(clientTold), v => v.Kind == QuicApi.EventNewToken);
    }

    /// <summary>
    /// A move to another address starts the RTT estimate again (RFC 9000 9.4-2#1: the generation advances, no sample is
    /// held), and a packet sent before the move gives no sample after it (9.4-1): an acknowledgment of the server's data from
    /// before the move leaves the estimate empty; one of its first packet after the move samples it - 20 ms, exactly.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.4-2#1", "RFC9000-9.4-1")]
    public void StartsItsEstimateAgainWhenTheAddressChanges()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        uint generation = QuicPaths.PathGeneration(s);
        Assert.NotEqual(0UL, QuicPaths.RttFlags(s));

        // data the server sends on the old path and the client does not acknowledge before the move
        long stream = s.OpenStream();
        Assert.Equal(0, s.Write((ulong)stream, new byte[300], fin: true));
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        ulong before = QuicPaths.NextPn(s) - 1;
        link.Now += 50_000;
        QuicPath elsewhere = QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere);
        s.Receive(QuicPaths.ToServer(link, 400, [0x01]), link.Now, elsewhere);
        Assert.Contains(s.Events, v => v.Kind == QuicApi.EventMigrated && v.Flags == QuicApi.EfPeer);
        Assert.Equal(generation + 1, QuicPaths.PathGeneration(s));
        Assert.Equal(0UL, QuicPaths.RttFlags(s));
        Assert.Equal(0UL, QuicPaths.SmoothedRtt(s));

        s.Receive(QuicPaths.ToServer(link, 401, QuicPaths.Ack(before)), link.Now + 5_000, elsewhere);
        Assert.Equal(0UL, QuicPaths.RttFlags(s));

        Assert.NotEmpty(s.SendAll(link.Now + 5_000));
        ulong after = QuicPaths.NextPn(s) - 1;
        s.Receive(QuicPaths.ToServer(link, 402, QuicPaths.Ack(after)), link.Now + 25_000, elsewhere);
        Assert.NotEqual(0UL, QuicPaths.RttFlags(s));
        Assert.Equal(20_000UL, QuicPaths.SmoothedRtt(s));
    }

    /// <summary>
    /// (M4 step 12a) A path validation's round trip is no RTT sample (RFC 9002 6.2.2-2#2): a move to another address starts
    /// the server's estimate again, and its PATH_CHALLENGE to the new address is answered 30 ms on by a PATH_RESPONSE in a
    /// packet that acknowledges nothing - the path validated, the estimate still empty: the new path's PTO still counts from
    /// kInitialRtt (6.2.2-2#1's MAY, the challenge's delay as the initial RTT, is not taken). The first acknowledgment of a
    /// packet sent after the move then samples it.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.2-2#2")]
    public void TakesNoSampleFromAPathValidation()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        Assert.NotEqual(0UL, QuicPaths.RttFlags(s));
        link.Now += 50_000;
        QuicPath elsewhere = QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere);
        // a PING padded so the amplification limit lets the server's challenge go expanded to 1,200 octets at once (8.2.1-5):
        // one validation, of the address and the size together
        s.Receive(QuicPaths.ToServer(link, 400, [0x01, .. new byte[400]]), link.Now, elsewhere);
        Assert.Contains(s.Events, v => v.Kind == QuicApi.EventMigrated && v.Flags == QuicApi.EfPeer);
        Assert.Equal(0UL, QuicPaths.RttFlags(s));
        int mark = link.Wire.Count, told = s.Events.Count;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        // the packet that carried the challenge to the new address (ack-eliciting: its acknowledgment would sample)
        QuicWire.Packet probe = Assert.Single(QuicPaths.SentBy(link, false, mark),
            p => QuicPaths.Same(p.Path.Remote, QuicPaths.ClientElsewhere) && QuicPaths.Has(p.Packet, 0x1a)).Packet;
        byte[] challenge = probe.Frames.First(f => f.Type == 0x1a).Data!;
        s.Receive(QuicPaths.ToServer(link, 401, [0x1b, .. challenge, .. new byte[1200]]), link.Now + 30_000, elsewhere);
        Assert.Contains(QuicPaths.News(s, told), v => v.Kind == QuicApi.EventPathValidated && v.Flags == 0);
        Assert.Equal(0UL, QuicPaths.RttFlags(s));
        Assert.Equal(0UL, QuicPaths.SmoothedRtt(s));

        s.Receive(QuicPaths.ToServer(link, 402, QuicPaths.Ack(probe.Pn)), link.Now + 40_000, elsewhere);
        Assert.NotEqual(0UL, QuicPaths.RttFlags(s));
        Assert.Equal(40_000UL, QuicPaths.SmoothedRtt(s));
    }

    /// <summary>
    /// A client moves itself (httpasm_quic_migrate, RFC 9000 9.2): MIGRATED with no flag by the next call, its estimate
    /// started again (9.4-2#1), its packets from the new address to an ID of the server's never used before (9.5-3). The
    /// server follows (MIGRATED, EF_PEER; another host, so its estimate starts again too), validates the address (9-4,
    /// 9.3-2#1) - sending there with an ID of the client's never used before (9.5-4#1) - and pokes the address left
    /// (9.3.3-4), which the client answers from there, on the path the challenge came on (8.2.2-2#1, 8.2.2-1#1), probing
    /// frames alone, with that path's ID, though it already let the path go. Each side retires the ID the path it left used
    /// (5.1.2-3); the stream arrives; the server's new token is bound to the new address, not the old one (9.3-7).
    /// (M4 step 12a) A NEW_TOKEN token holds only from the client's address it was made for (RFC 9000 8.1.4-4#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.4-2#1", "RFC9000-9.5-3", "RFC9000-9.5-4#1", "RFC9000-9-4", "RFC9000-9.3-2#1", "RFC9000-5.1.2-3",
        "RFC9000-9.3.3-4", "RFC9000-8.2.2-1#1", "RFC9000-8.2.2-2#1", "RFC9000-9.3-7", "RFC9000-9.5-2")]
    [Requirement("RFC9000-8.1.4-4#1")]
    public void FollowsAClientThatMigrates()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        uint clientGeneration = QuicPaths.PathGeneration(c), serverGeneration = QuicPaths.PathGeneration(s);
        List<(bool FromClient, QuicPath Path, int Datagram, QuicWire.Packet Packet)> before = QuicPaths.Packets(link);
        byte[] serverId = before.Last(p => p.FromClient).Packet.Header.Dcid;
        byte[] clientId = before.Last(p => !p.FromClient).Packet.Header.Dcid;
        HttpAsmAddress home = QuicLink.ClientPath.Local, away = QuicPaths.ClientElsewhere;
        int mark = link.Wire.Count, clientTold = c.Events.Count, serverTold = s.Events.Count;

        Assert.Equal(0, c.Migrate(QuicPaths.Path(away, QuicPaths.ServerAddress), link.Now));
        Assert.Equal(0UL, c.Deadline());                                      // MIGRATED waits to be told
        QuicSeen moved = Assert.Single(c.Expire(link.Now), v => v.Kind == QuicApi.EventMigrated);
        Assert.Equal(0u, moved.Flags);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(moved).Local, away));
        Assert.Equal(clientGeneration + 1, QuicPaths.PathGeneration(c));
        Assert.Equal(0UL, QuicPaths.RttFlags(c));
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "moved"u8.ToArray(), fin: true));
        QuicPaths.Drive(link);

        // the server followed and validated; the client validated its own path
        List<QuicSeen> news = QuicPaths.News(s, serverTold);
        Assert.Equal([QuicApi.EventMigrated, QuicApi.EventPathValidated], news.Select(v => v.Kind));
        Assert.Equal(QuicApi.EfPeer, news[0].Flags);
        Assert.Equal(0u, news[1].Flags);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(news[0]).Remote, away));
        Assert.Equal(serverGeneration + 1, QuicPaths.PathGeneration(s));
        Assert.Equal([QuicApi.EventMigrated, QuicApi.EventPathValidated], QuicPaths.News(c, clientTold).Select(v => v.Kind));
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventPathValidated && (v.Flags & QuicApi.EfFailed) != 0);

        // from the new address: new IDs of the server's; from the address left: the poke's answer alone
        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> fromClient = QuicPaths.SentBy(link, true, mark);
        Assert.All(fromClient.Where(p => QuicPaths.Same(p.Path.Local, away)), p => Assert.NotEqual(serverId, p.Packet.Header.Dcid));
        var left = Assert.Single(fromClient, p => !QuicPaths.Same(p.Path.Local, away));
        Assert.True(QuicPaths.Same(left.Path.Local, home));
        Assert.Equal(serverId, left.Packet.Header.Dcid);
        Assert.Equal([0x1bUL, 0x00], left.Packet.Frames.Select(f => f.Type).Distinct());
        List<(byte[] Data, int Size, int Datagram)> poke = QuicPaths.Challenges(QuicPaths.SentBy(link, false, mark).Where(p => QuicPaths.Same(p.Path.Remote, home)));
        Assert.Equal(poke.Single().Data, left.Packet.Frames.First(f => f.Type == 0x1b).Data);

        // the server's packets to the new address carry an ID of the client's it never used
        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> toAway = [.. QuicPaths.SentBy(link, false, mark).Where(p => QuicPaths.Same(p.Path.Remote, away))];
        Assert.NotEmpty(toAway);
        Assert.All(toAway, p => Assert.NotEqual(clientId, p.Packet.Header.Dcid));

        // the IDs of the path left retired on both sides
        Assert.Contains(s.Events.Skip(serverTold), v => v.Kind == QuicApi.EventRetiredId && v.Data!.SequenceEqual(serverId));
        Assert.Contains(c.Events.Skip(clientTold), v => v.Kind == QuicApi.EventRetiredId && v.Data!.SequenceEqual(clientId));

        (byte[] data, bool fin) = s.Delivered((ulong)stream);
        Assert.Equal("moved"u8.ToArray(), data);
        Assert.True(fin);
        QuicSeen token = Assert.Single(c.Events.Skip(clientTold), v => v.Kind == QuicApi.EventNewToken);
        Assert.True(OpensFrom(server, token.Data!, away));
        Assert.False(OpensFrom(server, token.Data!, home));
    }

    /// <summary>
    /// An off-path attacker forwards a copy of the client's packet from its own address, ahead of the genuine one (RFC 9000
    /// 9.3.3): the server follows the apparent migration, the genuine copy after it is a duplicate that moves nothing; the
    /// server challenges the attacker's address (nobody answers) and the client's (9.3.3-4), and the client answers on its
    /// active path with a PING beside (9.3.3-5) - a non-probing packet with a new largest number from the old address, which
    /// moves the server back (MIGRATED, EF_PEER) and drops the attacker's path with its timers: nothing fails later.
    /// (M4 step 12a) The PING beside the answer is RFC 9000 8.2-6's MAY, taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.3.3-4", "RFC9000-9.3.3-5", "RFC9000-9.3-2#1")]
    [Requirement("RFC9000-8.2-6")]
    public void GoesBackWhenTheOldAddressSpeaksAgain()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        HttpAsmAddress attacker = QuicPaths.V4(203, 0, 113, 9, 40000), genuineAddress = QuicLink.ClientPath.Local;
        int mark = link.Wire.Count, serverTold = s.Events.Count;
        long stream = link.Client.OpenStream();
        Assert.Equal(0, link.Client.Write((ulong)stream, "genuine"u8.ToArray(), fin: true));
        List<(byte[] Datagram, QuicPath Path)> genuine = link.Client.SendAll(link.Now);
        foreach ((byte[] d, QuicPath p) in genuine)
        {
            QuicPaths.Lose(link, true, d, p);
            s.Receive(d, link.Now + 5_000, QuicPaths.Path(QuicPaths.ServerAddress, attacker));
        }

        foreach ((byte[] d, QuicPath _) in genuine)
        {
            s.Receive(d, link.Now + 10_000, QuicLink.ServerPath);          // from the genuine address, after the copy
        }

        QuicSeen away = Assert.Single(QuicPaths.News(s, serverTold));
        Assert.Equal(QuicApi.EventMigrated, away.Kind);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(away).Remote, attacker));

        link.Now += 20_000;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            if (QuicPaths.Same(p.Remote, attacker))
            {
                QuicPaths.Lose(link, false, d, p);
            }
            else
            {
                link.Cross(false, d, p);
            }
        }

        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> sent = QuicPaths.SentBy(link, false, mark);
        Assert.NotEmpty(QuicPaths.Challenges(sent.Where(p => QuicPaths.Same(p.Path.Remote, attacker))));
        Assert.Single(QuicPaths.Challenges(sent.Where(p => QuicPaths.Same(p.Path.Remote, genuineAddress))));
        link.Now += 10_000;
        int answeredAt = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        var answer = Assert.Single(QuicPaths.SentBy(link, true, answeredAt), p => QuicPaths.Has(p.Packet, 0x1b));
        Assert.True(QuicPaths.Has(answer.Packet, 0x01));
        List<QuicSeen> news = QuicPaths.News(s, serverTold);
        Assert.Equal(2, news.Count);
        Assert.Equal(QuicApi.EventMigrated, news[1].Kind);
        Assert.Equal(QuicApi.EfPeer, news[1].Flags);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(news[1]).Remote, genuineAddress));

        int back = link.Wire.Count;
        Assert.Equal(0, s.Write((ulong)stream, "back"u8.ToArray(), fin: true));
        QuicPaths.Drive(link);
        Assert.All(QuicPaths.SentBy(link, false, back), p => Assert.True(QuicPaths.Same(p.Path.Remote, genuineAddress)));
        Assert.Equal(2, QuicPaths.News(s, serverTold).Count);
        Assert.Equal(QuicApi.StateConnected, s.State);
        Assert.Equal("back"u8.ToArray(), link.Client.Delivered((ulong)stream).Data);
    }

    /// <summary>
    /// A spoofed packet moves the server to an address nobody answers at, and the client says nothing more (RFC 9000 9.3.2):
    /// the server challenges it at an Initial's pace at most - after an unknown path's PTO, then twice that (8.2.1-3) - each
    /// time with data of its own (8.2.1-4), abandons the validation three times the larger of the PTO and an unknown path's
    /// PTO after it began (8.2.4-2#1, #2: the estimate was reset by the move, so 3 x 1,024 ms), and goes back to the last
    /// validated address (9.3.2-2): MIGRATED with EF_REVERTED, the failed path's PATH_VALIDATED with EF_FAILED. The poke of
    /// the old path, unanswered too, changes nothing: what the server sends next goes to the client.
    /// (M4 step 12a) The challenge's timer is RFC 9002 6.2.1's PTO for a path whose round trip is unknown, never sooner
    /// (RFC 9000 9.4-5).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.3.2-2", "RFC9000-8.2.4-2#1", "RFC9000-8.2.4-2#2", "RFC9000-8.2.1-2#1", "RFC9000-8.2.1-3",
        "RFC9000-8.2.1-4")]
    [Requirement("RFC9000-9.4-5#1", "RFC9000-9.4-5#2")]
    public void GoesBackWhenTheNewAddressNeverAnswers()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        HttpAsmAddress spoofed = QuicPaths.V4(203, 0, 113, 9, 40000);
        int serverTold = s.Events.Count;
        uint generation = QuicPaths.PathGeneration(s);
        ulong moved = link.Now;
        s.Receive(QuicPaths.ToServer(link, 500, [0x01]), moved, QuicPaths.Path(QuicPaths.ServerAddress, spoofed));
        Assert.Equal(QuicApi.EventMigrated, Assert.Single(QuicPaths.News(s, serverTold)).Kind);

        List<(ulong At, byte[] Data)> challenges = [];
        var track = new QuicWire.Track();
        for (int i = 0; i < 64 && !s.Events.Any(v => (v.Flags & QuicApi.EfReverted) != 0); i++)
        {
            foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
            {
                QuicPaths.Lose(link, false, d, p);
                if (QuicPaths.Same(p.Remote, spoofed))
                {
                    challenges.AddRange(QuicWire.Read(d, false, link, link.InitialIds, 8, track)
                        .SelectMany(k => k.Frames.Where(f => f.Type == 0x1a)).Select(f => (link.Now, f.Data!)));
                }
            }

            ulong next = s.Deadline();
            Assert.NotEqual(ulong.MaxValue, next);
            link.Now = Math.Max(link.Now, next);
            s.Expire(link.Now);
        }

        List<QuicSeen> news = QuicPaths.News(s, serverTold);
        Assert.Equal([QuicApi.EventMigrated, QuicApi.EventMigrated, QuicApi.EventPathValidated], news.Select(v => v.Kind));
        Assert.Equal(QuicApi.EfReverted, news[1].Flags);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(news[1]).Remote, QuicLink.ClientPath.Local));
        Assert.Equal(QuicApi.EfFailed, news[2].Flags);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(news[2]).Remote, spoofed));
        Assert.Equal(moved + 3 * 1_024_000UL, link.Now);
        Assert.Equal(generation + 2, QuicPaths.PathGeneration(s));           // the move's reset and the return's

        Assert.Equal([moved, moved + 1_024_000UL], challenges.Select(c => c.At));
        Assert.NotEqual(challenges[0].Data, challenges[1].Data);

        int back = link.Wire.Count;
        long stream = s.OpenStream();
        Assert.Equal(0, s.Write((ulong)stream, "back"u8.ToArray(), fin: true));
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        Assert.NotEmpty(QuicPaths.SentBy(link, false, back));
        Assert.All(QuicPaths.SentBy(link, false, back), p => Assert.True(QuicPaths.Same(p.Path.Remote, QuicLink.ClientPath.Local)));
        Assert.Equal("back"u8.ToArray(), link.Client.Delivered((ulong)stream).Data);
    }

    /// <summary>
    /// With no way back kept when the active path's validation fails - a state the library's own moves never leave (the
    /// first move keeps the validated path it left, and nothing frees it while the active path validates), made here by
    /// clearing the way back's mark in the connection - the server ends the connection silently (RFC 9000 9.3.2-3#1): CLOSED
    /// with NO_VIABLE_PATH (8.2.4-5's code), draining, no CONNECTION_CLOSE sent.
    /// (M4 step 12a) RFC 9000 10-3's MAY, taken: no validated path left, the state goes.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.3.2-3#1", "RFC9000-8.2.4-5", "RFC9000-9-5#1")]
    [Requirement("RFC9000-10-3")]
    public void EndsSilentlyWithNoPathToGoBackTo()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        HttpAsmAddress spoofed = QuicPaths.V4(203, 0, 113, 9, 40000);
        s.Receive(QuicPaths.ToServer(link, 500, [0x01]), link.Now, QuicPaths.Path(QuicPaths.ServerAddress, spoofed));
        int old = QuicPaths.SlotOf(s, QuicLink.ServerPath);
        Assert.NotEqual(-1, old);
        Assert.True((QuicPaths.PathFlags(s, old) & QuicPaths.Old) != 0);
        QuicPaths.ClearPathFlags(s, old, QuicPaths.Old);

        for (int i = 0; i < 64 && s.State == QuicApi.StateConnected; i++)
        {
            foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
            {
                QuicPaths.Lose(link, false, d, p);
            }

            link.Now = Math.Max(link.Now, s.Deadline());
            s.Expire(link.Now);
        }

        Assert.Equal(QuicApi.StateDraining, s.State);
        QuicSeen closed = Assert.Single(s.Events, v => v.Kind == QuicApi.EventClosed);
        Assert.Equal(NoViablePath, closed.A);
        Assert.Empty(s.SendAll(link.Now));
    }

    /// <summary>
    /// A client probes a path before moving (httpasm_quic_probe, RFC 9000 9.1-1): only probing frames go on it - the client's
    /// challenge and answer, the server's answer and challenge (the server validates a client's new address on a probe:
    /// 9.6.3-4) - in datagrams of 1,200 octets (8.2.1-5, 8.2.2-3#1), each side with an ID of the other's never used before
    /// (9.5-3, 9.5-4#1), the server answering on the path the challenge came on (8.2.2-2#1); both tell PATH_VALIDATED,
    /// neither moves, and data keeps the first path. Moving there later is at once: MIGRATED, no challenge again (9-4: the
    /// address was validated); the server follows the first non-probing packet without validating again, keeping its
    /// estimate - the client's port alone changed (9.4-2#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.1-1", "RFC9000-9.6.3-4", "RFC9000-8.2.1-5", "RFC9000-8.2.2-3#1", "RFC9000-9.5-3", "RFC9000-9.5-4#1",
        "RFC9000-8.2.2-2#1", "RFC9000-9-4", "RFC9000-9.4-2#2", "RFC9000-8.2.1-2#2")]
    public void ProbesAPathWithoutMoving()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        HttpAsmAddress other = QuicPaths.ClientOtherPort;
        QuicPath probe = QuicPaths.Path(other, QuicPaths.ServerAddress);
        List<(bool FromClient, QuicPath Path, int Datagram, QuicWire.Packet Packet)> before = QuicPaths.Packets(link);
        byte[] serverId = before.Last(p => p.FromClient).Packet.Header.Dcid;
        byte[] clientId = before.Last(p => !p.FromClient).Packet.Header.Dcid;
        int mark = link.Wire.Count, clientTold = c.Events.Count, serverTold = s.Events.Count;
        Assert.Equal(0, c.Probe(probe, link.Now));
        Assert.Equal(0, c.Probe(probe, link.Now));                            // under way already: nothing more
        QuicPaths.Drive(link);

        QuicSeen clientNews = Assert.Single(QuicPaths.News(c, clientTold));
        Assert.Equal((QuicApi.EventPathValidated, 0u), (clientNews.Kind, clientNews.Flags));
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(clientNews).Local, other));
        QuicSeen serverNews = Assert.Single(QuicPaths.News(s, serverTold));
        Assert.Equal((QuicApi.EventPathValidated, 0u), (serverNews.Kind, serverNews.Flags));
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(serverNews).Remote, other));

        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> clientOn = [.. QuicPaths.SentBy(link, true, mark).Where(p => QuicPaths.Same(p.Path.Local, other))];
        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> serverOn = [.. QuicPaths.SentBy(link, false, mark).Where(p => QuicPaths.Same(p.Path.Remote, other))];
        Assert.NotEmpty(clientOn);
        Assert.NotEmpty(serverOn);
        foreach ((List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> on, byte[] id) in new[] { (clientOn, serverId), (serverOn, clientId) })
        {
            Assert.All(on, p =>
            {
                Assert.True(QuicPaths.IsProbing(p.Packet), string.Join(",", p.Packet.Frames.Select(f => f.Type)));
                Assert.Equal(1200, p.Size);
                Assert.NotEqual(id, p.Packet.Header.Dcid);
                Assert.True(p.Packet.Frames.Count(f => f.Type == 0x1a) <= 1);
            });
        }

        byte[] asked = QuicPaths.Challenges(clientOn).Single().Data;
        Assert.Contains(serverOn, p => p.Packet.Frames.Any(f => f.Type == 0x1b && f.Data!.SequenceEqual(asked)));

        int stay = link.Wire.Count;
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "stay"u8.ToArray(), fin: true));
        QuicPaths.Drive(link);
        Assert.All(QuicPaths.SentBy(link, true, stay), p => Assert.True(QuicPaths.Same(p.Path.Local, QuicLink.ClientPath.Local)));

        int moved = link.Wire.Count;
        clientTold = c.Events.Count;
        serverTold = s.Events.Count;
        uint serverGeneration = QuicPaths.PathGeneration(s);
        Assert.Equal(0, c.Migrate(probe, link.Now));
        long next = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)next, "moved"u8.ToArray(), fin: true));
        QuicPaths.Drive(link);
        QuicSeen migrated = Assert.Single(QuicPaths.News(c, clientTold));
        Assert.Equal((QuicApi.EventMigrated, 0u), (migrated.Kind, migrated.Flags));
        QuicSeen followed = Assert.Single(QuicPaths.News(s, serverTold));
        Assert.Equal((QuicApi.EventMigrated, QuicApi.EfPeer), (followed.Kind, followed.Flags));
        Assert.Empty(QuicPaths.Challenges(QuicPaths.Packets(link, moved).Select(p => (p.Path, p.Datagram, 0, p.Packet))));
        Assert.Equal(serverGeneration, QuicPaths.PathGeneration(s));
        Assert.Equal("moved"u8.ToArray(), s.Delivered((ulong)next).Data);
    }

    /// <summary>
    /// Only the highest-numbered non-probing packet moves the connection (RFC 9000 9.3): the client's later packet arrives
    /// first from a new address and moves the server there; its earlier one, from the old address after it, is taken - its
    /// data delivered - and moves nothing back. A probing packet (a PATH_CHALLENGE alone, numbered past both) from a third
    /// address moves nothing either: the server answers it there in a datagram its amplification limit holds below 1,200
    /// octets (8.2.2-3#2) and validates the address (9.6.3-4).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.2.2-3#2", "RFC9000-9.6.3-4", "RFC9000-9.3-2#1")]
    public void MovesOnlyOnTheHighestNonProbingPacket()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        long first = c.OpenStream(), second = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)first, "first"u8.ToArray(), fin: true));
        List<(byte[] Datagram, QuicPath Path)> earlier = c.SendAll(link.Now);
        Assert.Equal(0, c.Write((ulong)second, "second"u8.ToArray(), fin: true));
        List<(byte[] Datagram, QuicPath Path)> later = c.SendAll(link.Now);
        HttpAsmAddress newer = QuicPaths.V4(192, 0, 2, 50, 50000), third = QuicPaths.V4(192, 0, 2, 60, 50000);
        int serverTold = s.Events.Count;

        foreach ((byte[] d, QuicPath p) in later)
        {
            QuicPaths.Lose(link, true, d, p);
            s.Receive(d, link.Now + 10_000, QuicPaths.Path(QuicPaths.ServerAddress, newer));
        }

        foreach ((byte[] d, QuicPath p) in earlier)
        {
            QuicPaths.Lose(link, true, d, p);
            s.Receive(d, link.Now + 11_000, QuicLink.ServerPath);          // from the old address, after the newer one
        }

        QuicSeen moved = Assert.Single(QuicPaths.News(s, serverTold));
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(moved).Remote, newer));
        Assert.True(QuicPaths.Same(QuicPaths.SlotPath(s, QuicPaths.ActiveSlot(s)).Remote, newer));
        Assert.Equal("first"u8.ToArray(), s.Delivered((ulong)first).Data);
        Assert.Equal("second"u8.ToArray(), s.Delivered((ulong)second).Data);

        byte[] probe = [0x1a, 1, 2, 3, 4, 5, 6, 7, 8];
        byte[] forged = QuicPaths.ToServer(link, 600, probe);
        s.Receive(forged, link.Now + 12_000, QuicPaths.Path(QuicPaths.ServerAddress, third));
        Assert.Single(QuicPaths.News(s, serverTold));
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now + 12_000))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        var answer = Assert.Single(QuicPaths.SentBy(link, false, mark), p => QuicPaths.Same(p.Path.Remote, third));
        Assert.True(QuicPaths.IsProbing(answer.Packet));
        Assert.Contains(answer.Packet.Frames, f => f.Type == 0x1b && f.Data!.SequenceEqual(probe[1..]));
        Assert.True(QuicPaths.Has(answer.Packet, 0x1a));
        Assert.True(answer.Size < 1200 && answer.Size <= 3 * forged.Length, $"{answer.Size} for {forged.Length}");
        Assert.True(QuicPaths.Same(QuicPaths.SlotPath(s, QuicPaths.ActiveSlot(s)).Remote, newer));
    }

    /// <summary>
    /// The calls refuse what RFC 9000 forbids: a client moving or probing before its handshake is confirmed (9-2) - not
    /// connected yet, or connected without HANDSHAKE_DONE - a server calling them, a NULL path, the active path probed; with
    /// the server's disable_active_migration, a new local address (9-3#1) - the same local address toward another server
    /// address is not one, and the active path itself is nothing to do.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9-2", "RFC9000-9-3#1", "RFC9000-18.2-4.30.1")]
    public void RefusesMovesTheRulesForbid()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: c => c->Params.Present |= 1UL << 0x0c);
        using QuicSide client = QuicPaths.Side(world, false);
        QuicPath elsewhere = QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress);
        QuicPath otherServer = QuicPaths.Path(QuicLink.ClientPath.Local, QuicPaths.V4(198, 51, 100, 9, 443));

        // not confirmed: before the handshake, then connected without HANDSHAKE_DONE (every server datagram lost once the
        // client is connected)
        using (var early = new QuicLink(client, server))
        {
            Assert.Equal(-1, early.Client.Probe(otherServer, early.Now));
            Assert.Equal(-1, early.Client.Migrate(otherServer, early.Now));
            early.Tamper = (fromClient, d) => !fromClient && early.Client.State == QuicApi.StateConnected ? null : d;
            early.Run();
            Assert.Equal(QuicApi.StateConnected, early.Client.State);
            Assert.Equal(-1, early.Client.Probe(otherServer, early.Now));
            Assert.Equal(-1, early.Client.Migrate(otherServer, early.Now));
        }

        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        Assert.Equal(-1, s.Probe(QuicLink.ServerPath, link.Now));
        Assert.Equal(-1, s.Migrate(QuicLink.ServerPath, link.Now));
        Assert.Equal(-1, Native.QuicProbe(c.Connection, null, link.Now));
        Assert.Equal(-1, Native.QuicMigrate(c.Connection, null, link.Now));
        Assert.Equal(-1, c.Probe(QuicLink.ClientPath, link.Now));
        Assert.Equal(0, c.Migrate(QuicLink.ClientPath, link.Now));
        Assert.Equal(-1, c.Probe(elsewhere, link.Now));
        Assert.Equal(-1, c.Migrate(elsewhere, link.Now));
        Assert.Equal(-1, c.Probe(QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress), link.Now));
        Assert.Equal(0, c.Probe(otherServer, link.Now));
    }

    /// <summary>
    /// Moves the client cannot make for want of an ID: toward a server of zero-length IDs (RFC 9000 9.5-7) even the active
    /// path is refused - the check comes before any other - and with every ID of the server's in use a new path finds none
    /// (9.5-3: nothing goes there without one), until a NEW_CONNECTION_ID brings one.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.5-7", "RFC9000-9.5-3")]
    public void RefusesMovesWithoutAnUnusedId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using (var zeroSide = new QuicSide(world, false))
        using (var zero = QuicEndpoint.Connect(zeroSide, 1_000_000))
        {
            List<byte[]> flight = zero.Send(1_000_000);
            byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
            using var forged = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, []), (0x01, TlsQuic.Varint(30_000)),
                (0x04, TlsQuic.Varint(1 << 20))));
            zero.Receive(forged.Answer(flight, odcid, zero.Scid, scid: []), 1_030_000);
            Assert.Equal(QuicApi.StateConnected, zero.State);
            (byte[] secret, int suite) = forged.ApplicationSecret();
            zero.Receive(QuicWire.Short(QuicApi.V1, zero.Scid, 0, [0x1e, .. new byte[31]], suite, secret), 1_040_000);
            Assert.Equal(-1, zero.Migrate(QuicLink.ClientPath, 1_050_000));
            Assert.Equal(-1, zero.Probe(QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress), 1_050_000));
        }

        using QuicSide server = QuicPaths.Side(world, true, ids: 2);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.Probe(QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress), link.Now));
        Assert.Equal(-1, c.Probe(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
        c.Receive(QuicPaths.ToClient(link, 700, [0x18, 0x07, 0x00, 0x08, .. Enumerable.Repeat((byte)0x57, 8), .. new byte[16]]), link.Now);
        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.Equal(0, c.Probe(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
    }

    /// <summary>
    /// The server drops a datagram from a new address before the handshake is confirmed (RFC 9000 9-2: no migration before):
    /// the client's NAT rebinds after its first datagram, so the rest of its handshake comes from an address the server has
    /// no path for - dropped, never answered there - and the server never completes.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9-2")]
    public void DropsNewAddressesBeforeConfirmation()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        HttpAsmAddress rebound = QuicPaths.V4(192, 0, 2, 1, 50001);
        int seen = 0;
        link.Nat = a => seen++ == 0 ? a : rebound;
        link.Run();
        Assert.NotNull(link.Server);
        Assert.Equal(QuicApi.StateHandshake, link.Server!.State);
        Assert.True(seen > 1, "the client sent once only");
        Assert.All(link.Wire.Select((w, i) => (w.FromClient, Path: link.WirePaths[i])).Where(w => !w.FromClient),
            w => Assert.True(QuicPaths.Same(w.Path.Remote, QuicLink.ClientPath.Local)));
    }

    /// <summary>
    /// A 1-RTT packet from a new address before the server's handshake completes is dropped with its datagram (RFC 9000
    /// 9-2) - not held for the 1-RTT key as the handshake path's would be, then taken as that path's once the key comes:
    /// the client's Finished completes the handshake and its data never shows.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9-2")]
    public void DropsAOneRttPacketFromANewAddressBeforeTheKey()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        QuicEndpoint s = link.Server!;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Capture();
        s.Receive(QuicPaths.ToServer(link, 50, [0x0b, 0x08, 0x01, 0x78]), link.Now,
            QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere));
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.Equal(QuicApi.StateConnected, s.State);
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventStream && v.A == 8);
    }

    /// <summary>
    /// Only a non-probing packet raises the number a move must pass (RFC 9000 9.3-3: the highest-numbered non-probing
    /// packet moves the connection): a probing packet numbered far ahead on the active path, then a non-probing one
    /// numbered below it from a new address - which still passes every non-probing number before - and the server moves.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.3-2#1")]
    public void CountsOnlyNonProbingNumbersForAMove()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        int told = s.Events.Count;
        s.Receive(QuicPaths.ToServer(link, 600, [0x1a, .. RandomNumberGenerator.GetBytes(8)]), link.Now);
        HttpAsmAddress elsewhere = QuicPaths.V4(192, 0, 2, 1, 50001);
        s.Receive(QuicPaths.ToServer(link, 590, [0x01]), link.Now, QuicPaths.Path(QuicPaths.ServerAddress, elsewhere));
        QuicSeen moved = Assert.Single(QuicPaths.News(s, told), v => v.Kind == QuicApi.EventMigrated);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(moved).Remote, elsewhere));
    }

    /// <summary>
    /// A client drops what comes from a server address it never sent to (RFC 9000 9-6, 9.6-2): the server's stream data
    /// arriving from another address gives no event and owes no acknowledgment; the same datagram from the server's address
    /// is taken.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9-6", "RFC9000-9.6-2")]
    public void DropsDatagramsFromUnknownServerAddresses()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        long stream = s.OpenStream();
        Assert.Equal(0, s.Write((ulong)stream, "hello"u8.ToArray(), fin: true));
        List<(byte[] Datagram, QuicPath Path)> burst = s.SendAll(link.Now);
        Assert.NotEmpty(burst);
        foreach ((byte[] d, QuicPath _) in burst)
        {
            Assert.Empty(c.Receive(d, link.Now + 10_000, QuicPaths.Path(QuicLink.ClientPath.Local, QuicPaths.V4(198, 51, 100, 99, 443))));
        }

        Assert.Empty(c.SendAll(link.Now + 100_000));
        foreach ((byte[] d, QuicPath _) in burst)
        {
            c.Receive(d, link.Now + 110_000);
        }

        Assert.Equal("hello"u8.ToArray(), c.Delivered((ulong)stream).Data);
    }

    /// <summary>
    /// A client of HTTPASM_QUIC_CF_PREFERRED follows the server's preferred address once the handshake is confirmed (RFC 9000
    /// 9.6.1-3): it validates the address first (9.6.2-1) - sending it only probing frames before (21.5.3-2), to the ID the
    /// parameter gave - and moves when it answers (9.6.1-4#1: MIGRATED with EF_PREFERRED, PATH_VALIDATED), retiring the
    /// original address's ID (5.1.2-3). The server probes the client from its preferred address (9.6.2-3), keeps sending its
    /// non-probing packets from the original one until a non-probing packet comes to the preferred address on a validated path
    /// (9.6.2-2), then moves (MIGRATED, EF_PEER) - its packets from the preferred address to the client.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.6.1-3", "RFC9000-9.6.1-4#1", "RFC9000-9.6.2-1", "RFC9000-21.5.3-2", "RFC9000-9.6.2-2",
        "RFC9000-9.6.2-3", "RFC9000-5.1.2-3", "RFC9000-9.6.3-5")]
    public void FollowsTheServersPreferredAddress()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        HttpAsmAddress preferred = QuicPaths.ServerPreferred, original = QuicPaths.ServerAddress;
        byte[] preferredId = s.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1).Data!;

        List<QuicSeen> news = QuicPaths.News(c, 0);
        Assert.Equal([QuicApi.EventMigrated, QuicApi.EventPathValidated], news.Select(v => v.Kind));
        Assert.Equal(QuicApi.EfPreferred, news[0].Flags);
        QuicPath to = QuicPaths.PathOf(news[0]);
        Assert.True(QuicPaths.Same(to.Remote, preferred) && QuicPaths.Same(to.Local, QuicLink.ClientPath.Local));
        List<QuicSeen> serverNews = QuicPaths.News(s, 0);
        Assert.Equal([QuicApi.EventMigrated, QuicApi.EventPathValidated], serverNews.Select(v => v.Kind));
        Assert.Equal(QuicApi.EfPeer, serverNews[0].Flags);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(serverNews[0]).Local, preferred));

        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> fromClient = QuicPaths.SentBy(link, true, 0);
        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> toPreferred = [.. fromClient.Where(p => QuicPaths.Same(p.Path.Remote, preferred))];
        Assert.NotEmpty(toPreferred);
        Assert.All(toPreferred, p => Assert.Equal(preferredId, p.Packet.Header.Dcid));
        int answered = QuicPaths.SentBy(link, false, 0).First(p => QuicPaths.Same(p.Path.Local, preferred) && QuicPaths.Has(p.Packet, 0x1b)).Datagram;
        Assert.All(toPreferred.Where(p => p.Datagram < answered), p => Assert.True(QuicPaths.IsProbing(p.Packet)));
        int firstData = toPreferred.First(p => !QuicPaths.IsProbing(p.Packet)).Datagram;
        Assert.True(firstData > answered);

        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> fromServer = QuicPaths.SentBy(link, false, 0);
        Assert.Contains(fromServer, p => QuicPaths.Same(p.Path.Local, preferred) && QuicPaths.Has(p.Packet, 0x1a));
        Assert.All(fromServer.Where(p => QuicPaths.Same(p.Path.Local, preferred) && p.Datagram < firstData), p => Assert.True(QuicPaths.IsProbing(p.Packet)));
        Assert.Contains(fromServer, p => QuicPaths.Same(p.Path.Local, preferred) && !QuicPaths.IsProbing(p.Packet));
        Assert.All(fromServer.Where(p => p.Datagram > fromServer.First(q => QuicPaths.Same(q.Path.Local, preferred) && !QuicPaths.IsProbing(q.Packet)).Datagram),
            p => Assert.True(QuicPaths.Same(p.Path.Local, preferred)));

        Assert.Contains(s.Events, v => v.Kind == QuicApi.EventRetiredId && v.A == 0);
        int mark = link.Wire.Count;
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "preferred"u8.ToArray(), fin: true));
        QuicPaths.Drive(link);
        Assert.All(QuicPaths.SentBy(link, true, mark), p => Assert.True(QuicPaths.Same(p.Path.Remote, preferred)));
        Assert.All(QuicPaths.SentBy(link, false, mark), p => Assert.True(QuicPaths.Same(p.Path.Local, preferred)));
        Assert.Equal("preferred"u8.ToArray(), s.Delivered((ulong)stream).Data);
        Assert.Contains(fromServer, p => QuicPaths.Same(p.Path.Local, original) && !QuicPaths.IsProbing(p.Packet));
    }

    /// <summary>
    /// After moving to its preferred address the server drops what comes to the address it left numbered past the move
    /// (RFC 9000 9.6.2-4#1) and takes a late packet numbered before it (9.6.2-4#2): the client's data sent to the original
    /// address while it validated the preferred one, held back by the network until the server had moved, is delivered; a
    /// later packet there is not. A PATH_CHALLENGE in the late packet is not answered - nothing goes from the address left -
    /// nor queued: four challenges on the path in use, three before it and one after, all get their answers. And the
    /// client, having acted on the preferred address, is free of the server's disable_active_migration (18.2-4.30.1): a
    /// move from a new local address is allowed.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.6.2-4#1", "RFC9000-9.6.2-4#2", "RFC9000-18.2-4.30.1")]
    public void DropsNewerPacketsAtTheAddressLeft()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: c =>
        {
            c->Params.Present |= (1UL << 0x0d) | (1UL << 0x0c);
            HttpAsmAddress p = QuicPaths.ServerPreferred;
            for (int i = 0; i < 4; i++)
            {
                c->Params.PreferredIpv4[i] = p.Address[i];
            }

            c->Params.PreferredIpv4Port = p.Port;
        });
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        (byte[] Datagram, QuicPath Path)? held = null;
        long late = -1;
        ulong heldPn = 0;
        for (int r = 0; r < 64 && !(link.Server?.Events.Any(v => v.Kind == QuicApi.EventMigrated) ?? false); r++)
        {
            List<(byte[] Datagram, QuicPath Path)> sent = c.SendAll(link.Now);
            foreach ((byte[] d, QuicPath p) in sent)
            {
                link.Cross(true, d, p);
            }

            if (held is null && sent.Any(x => QuicPaths.Same(x.Path.Remote, QuicPaths.ServerPreferred)))
            {
                late = c.OpenStream();
                Assert.Equal(0, c.Write((ulong)late, "late"u8.ToArray(), fin: true));
                held = c.SendAll(link.Now).Single();
                heldPn = QuicPaths.NextPn(c) - 1;
                Assert.True(QuicPaths.Same(held.Value.Path.Remote, QuicPaths.ServerAddress));
            }

            link.Capture();
            link.Now += link.Delay;
            foreach ((byte[] d, QuicPath p) in link.Server?.SendAll(link.Now) ?? [])
            {
                link.Cross(false, d, p);
            }

            link.Capture();
            link.Now += link.Delay;
            if (link.Client.Deadline() <= link.Now)
            {
                link.Client.Expire(link.Now);
            }

            if (link.Server is { } x && x.Deadline() <= link.Now)
            {
                x.Expire(link.Now);
            }
        }

        QuicEndpoint s = link.Server!;
        Assert.Contains(s.Events, v => v.Kind == QuicApi.EventMigrated && v.Flags == QuicApi.EfPeer);
        Assert.NotNull(held);

        // the held datagram itself went to the original address's ID, which the client retired when it moved (5.1.2-3) - the
        // server no longer takes it whatever its number; its number, unseen and older than the move, on a packet to the ID in
        // use (the preferred address's) at the address left, is a late arrival the server takes
        link.Cross(true, held.Value.Datagram, held.Value.Path);
        Assert.Empty(s.Delivered((ulong)late).Data);
        byte[] inUse = s.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1).Data!;
        byte[] lateFrame = [0x0b, .. TlsQuic.Varint((ulong)late), 4, .. "late"u8, 0x1a, 1, 2, 3, 4, 5, 6, 7, 8];
        int sentBefore = link.Wire.Count;
        // (The client's own numbers moved past the forged ones below, white-box - numbers may be skipped (RFC 9000 12.3):
        // the server acknowledges what it takes, and an acknowledgment of a number the client never sent would close the
        // client (13.1-3). Its next packets carry their numbers in four octets (M4 step 12a), which the server decodes
        // whatever it took last, so their acknowledgments ride the server's packets from then on.)
        QuicPaths.SetNextPn(c, 4000);

        // three challenges on the path in use come first, the late packet then, a fourth challenge after it
        for (int i = 0; i < 3; i++)
        {
            s.Receive(QuicPaths.ToServer(link, 1000 + (ulong)i, [0x1a, .. Enumerable.Repeat((byte)(0xc0 + i), 8)], inUse), link.Now);
        }

        s.Receive(QuicPaths.ToServer(link, heldPn, lateFrame, inUse), link.Now, QuicLink.ServerPath);
        Assert.Equal("late"u8.ToArray(), s.Delivered((ulong)late).Data);
        s.Receive(QuicPaths.ToServer(link, 1003, [0x1a, .. Enumerable.Repeat((byte)0xc3, 8)], inUse), link.Now);
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        // the challenge it carried is not answered there: nothing goes from the address left - and nothing was owed for it,
        // or it would have pushed the oldest of the four answers owed on the path in use out of the queue, which holds four
        Assert.All(QuicPaths.SentBy(link, false, sentBefore), p => Assert.True(QuicPaths.Same(p.Path.Local, QuicPaths.ServerPreferred)));
        Assert.Equal([0xc0, 0xc1, 0xc2, 0xc3], QuicPaths.FramesOf(link, false, 0x1b, sentBefore).Select(f => f.Frame.Data![0]));

        // a packet numbered past the move there is dropped
        long newer = late + 4;
        byte[] frame = [0x0b, .. TlsQuic.Varint((ulong)newer), 3, (byte)'n', (byte)'e', (byte)'w'];
        s.Receive(QuicPaths.ToServer(link, 900, frame, inUse), link.Now, QuicLink.ServerPath);
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventStream && v.A == (ulong)newer);
        QuicPaths.Drive(link);

        // and the late packet validated nothing there: past every validation's end the address left is still kept,
        // receive-only, and no PATH_VALIDATED ever named it
        int left = QuicPaths.SlotOf(s, QuicLink.ServerPath);
        Assert.Equal(0x4001u, QuicPaths.PathFlags(s, left));
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventPathValidated
            && QuicPaths.Same(QuicPaths.PathOf(v).Local, QuicPaths.ServerAddress));
        Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerPreferred), link.Now));
    }

    /// <summary>
    /// (M4 step 12a) A client that moves while it still validates the server's preferred address validates it from where it
    /// moved, beside the original address (RFC 9000 9.6.3-1): the network carries nothing to the preferred address while
    /// the handshake runs and the client's first challenges go there; the client then migrates to another port - and its
    /// challenges to the preferred address go from that port, new ones. Answered (the network carries them now), the client
    /// moves to the preferred address from its new port and the original address's path is left (9.6.3-2#1: MIGRATED with
    /// EF_PREFERRED, its path the new port's); unanswered, it stays where it moved, toward the original address (9.6.3-2#2's
    /// MAY: the preferred validation fails, its PATH_VALIDATED with EF_FAILED). And when the draw for the fresh challenge
    /// fails (the migration to a path the client had probed draws nothing itself), the preferred address is given up:
    /// nothing goes there after the move, the ID its first challenges carried is retired (RFC 9000 9.5-3: no later path
    /// may carry it), and a later move makes no path to it. A move to the preferred address's own path - validated from
    /// where the client is already - changes nothing of its validation: the move draws no challenge of its own, and
    /// answered, the client is there.
    /// </summary>
    /// <param name="what">"answered", "unanswered", "draw fails", or "moves there itself".</param>
    [Theory]
    [InlineData("answered")]
    [InlineData("unanswered")]
    [InlineData("draw fails")]
    [InlineData("moves there itself")]
    [Requirement("RFC9000-9.6.3-1", "RFC9000-9.6.3-2#1", "RFC9000-9.6.3-2#2", "RFC9000-9.5-3")]
    public void ValidatesThePreferredAddressFromWhereItMoved(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using var link = new QuicLink(client, server);
        HttpAsmAddress preferred = QuicPaths.ServerPreferred, original = QuicPaths.ServerAddress;
        bool open = false;
        bool Deliver(bool fromClient, byte[] d, QuicPath p) => open || !(fromClient && QuicPaths.Same(p.Remote, preferred));
        QuicPaths.Drive(link, horizon: 200_000, deliver: Deliver);
        QuicEndpoint c = link.Client;
        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.Contains(QuicPaths.SentBy(link, true, 0), p => QuicPaths.Same(p.Path.Remote, preferred)
            && QuicPaths.Same(p.Path.Local, QuicLink.ClientPath.Local));
        Assert.DoesNotContain(QuicPaths.News(c, 0), v => v.Kind == QuicApi.EventMigrated);
        HttpAsmAddress from = what == "moves there itself" ? QuicLink.ClientPath.Local : QuicPaths.ClientOtherPort;
        QuicPath moved = QuicPaths.Path(from, what == "moves there itself" ? preferred : original);
        if (what == "draw fails")
        {
            Assert.Equal(0, c.Probe(moved, link.Now));
            QuicPaths.Drive(link, horizon: 200_000, deliver: Deliver);
            client.Random.Broken = true;
        }

        int mark = link.Wire.Count;
        Assert.Equal(0, c.Migrate(moved, link.Now));
        client.Random.Broken = false;
        open = what is "answered" or "moves there itself";
        if (what == "moves there itself")
        {
            // the validation under way goes on as it was: the move draws no challenge of its own - what goes at once
            // carries none (the next goes when the path's timer sends one again)
            QuicPaths.Drive(link, rounds: 1, horizon: 0, deliver: Deliver);
            Assert.DoesNotContain(QuicPaths.SentBy(link, true, mark), p => QuicPaths.Has(p.Packet, 0x1a));
        }

        QuicPaths.Drive(link, deliver: Deliver);
        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> challenged =
            [.. QuicPaths.SentBy(link, true, mark).Where(p => QuicPaths.Same(p.Path.Remote, preferred) && QuicPaths.Has(p.Packet, 0x1a))];
        List<QuicSeen> news = QuicPaths.News(c, 0);
        if (what == "draw fails")
        {
            Assert.Empty(challenged);
            Assert.DoesNotContain(news, v => v.Kind == QuicApi.EventMigrated && v.Flags == QuicApi.EfPreferred);
            // no slot keeps the preferred address: its path given back whole
            Assert.DoesNotContain(Enumerable.Range(0, QuicApi.Paths), i => QuicPaths.PathFlags(c, i) != 0
                && QuicPaths.Same(QuicPaths.SlotPath(c, i).Remote, preferred));
        }
        else
        {
            Assert.NotEmpty(challenged);
            Assert.All(challenged, p => Assert.True(QuicPaths.Same(p.Path.Local, from)));
        }

        if (what == "answered")
        {
            QuicSeen followed = Assert.Single(news, v => v.Kind == QuicApi.EventMigrated && v.Flags == QuicApi.EfPreferred);
            QuicPath to = QuicPaths.PathOf(followed);
            Assert.True(QuicPaths.Same(to.Local, QuicPaths.ClientOtherPort) && QuicPaths.Same(to.Remote, preferred));
        }
        else if (what == "moves there itself")
        {
            QuicSeen own = Assert.Single(news, v => v.Kind == QuicApi.EventMigrated);
            QuicPath to = QuicPaths.PathOf(own);
            Assert.True(QuicPaths.Same(to.Local, from) && QuicPaths.Same(to.Remote, preferred));
        }
        else if (what == "unanswered")
        {
            Assert.Contains(news, v => v.Kind == QuicApi.EventPathValidated && (v.Flags & QuicApi.EfFailed) != 0
                && QuicPaths.Same(QuicPaths.PathOf(v).Remote, preferred));
            Assert.DoesNotContain(news, v => v.Kind == QuicApi.EventMigrated && v.Flags == QuicApi.EfPreferred);
        }

        // Where the client sends from here on.
        int data = link.Wire.Count;
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "after the move"u8.ToArray(), fin: true));
        QuicPaths.Drive(link, deliver: Deliver);
        HttpAsmAddress server_ = what is "answered" or "moves there itself" ? preferred : original;
        Assert.All(QuicPaths.SentBy(link, true, data).Where(p => !QuicPaths.IsProbing(p.Packet)),
            p => Assert.True(QuicPaths.Same(p.Path.Local, from) && QuicPaths.Same(p.Path.Remote, server_)));
        Assert.Equal("after the move"u8.ToArray(), link.Server!.Delivered((ulong)stream).Data);
        if (what == "draw fails")
        {
            // Given up for good: the ID its first challenges carried retired (the server tells RETIRED_ID for sequence 1:
            // 9.5-3 - no later path may carry it), and a later move makes no path to the preferred address.
            Assert.Contains(link.Server.Events, v => v.Kind == QuicApi.EventRetiredId && v.A == 1);
            int later = link.Wire.Count;
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, original), link.Now));
            QuicPaths.Drive(link, deliver: Deliver);
            Assert.NotEmpty(QuicPaths.SentBy(link, true, later));
            Assert.DoesNotContain(QuicPaths.SentBy(link, true, later), p => QuicPaths.Same(p.Path.Remote, preferred));
        }
    }

    /// <summary>
    /// A preferred address that never answers leaves the client where it is (RFC 9000 9.6.1-4#2): its validation fails
    /// (PATH_VALIDATED with EF_FAILED, no MIGRATED), the client keeps sending to the original address, and the ID the
    /// parameter gave is retired (5.1.2-3) - the server tells RETIRED_ID for its sequence 1.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.6.1-4#2", "RFC9000-5.1.2-3")]
    public void StaysWhenThePreferredAddressNeverAnswers()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using var link = new QuicLink(client, server);
        QuicPaths.Drive(link, deliver: (fromClient, _, p) => !(fromClient && QuicPaths.Same(p.Remote, QuicPaths.ServerPreferred)));
        QuicEndpoint c = link.Client, s = link.Server!;
        Assert.Equal(QuicApi.StateConnected, c.State);
        QuicSeen failed = Assert.Single(QuicPaths.News(c, 0));
        Assert.Equal((QuicApi.EventPathValidated, QuicApi.EfFailed), (failed.Kind, failed.Flags));
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(failed).Remote, QuicPaths.ServerPreferred));
        Assert.Contains(s.Events, v => v.Kind == QuicApi.EventRetiredId && v.A == 1);
        int mark = link.Wire.Count;
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "stayed"u8.ToArray(), fin: true));
        QuicPaths.Drive(link);
        Assert.All(QuicPaths.SentBy(link, true, mark), p => Assert.True(QuicPaths.Same(p.Path.Remote, QuicPaths.ServerAddress)));
        Assert.Equal("stayed"u8.ToArray(), s.Delivered((ulong)stream).Data);
    }

    /// <summary>
    /// The client follows only a preferred address of its own path's family (RFC 9000 9.6.3-5; an all-zero address and port
    /// is none, 18.2's preferred_address) and only with HTTPASM_QUIC_CF_PREFERRED: an IPv4 client given an IPv6 one alone,
    /// or without the flag, makes no path and sends nothing anywhere but the server's address.
    /// </summary>
    /// <param name="what">The case.</param>
    [Theory]
    [InlineData("v6 only")]
    [InlineData("not asked")]
    [InlineData("none offered")]
    [Requirement("RFC9000-9.6.3-5")]
    public void IgnoresAPreferredAddressItCannotUse(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = what switch
        {
            "v6 only" => QuicPaths.PreferringServer(world, null, QuicPaths.ServerV6),
            "not asked" => QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred),
            _ => QuicPaths.Side(world, true),
        };
        using QuicSide client = QuicPaths.Side(world, false, flags: what == "not asked" ? 0 : QuicApi.CfPreferred);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicPaths.Drive(link);
        Assert.Empty(QuicPaths.News(link.Client, 0));
        Assert.Empty(QuicPaths.News(link.Server!, 0));
        Assert.All(QuicPaths.SentBy(link, true, 0), p => Assert.True(QuicPaths.Same(p.Path.Remote, QuicPaths.ServerAddress)));
    }

    /// <summary>
    /// A path that never answers (RFC 9000 8.2.4): the client's probe sends its challenge again after an unknown path's PTO
    /// and twice that (8.2.1-3), each with new data (8.2.1-4), then tells PATH_VALIDATED with EF_FAILED three times the larger
    /// of the PTO and an unknown path's PTO after it began (8.2.4-2#2), and retires the server ID it took for it (5.1.2-3):
    /// the server tells RETIRED_ID for it.
    /// (M4 step 12a) The challenge's timer is RFC 9002 6.2.1's PTO for a path whose round trip is unknown, never sooner
    /// (RFC 9000 9.4-5).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.2.4-2#1", "RFC9000-8.2.4-2#2", "RFC9000-8.2.1-3", "RFC9000-8.2.1-4", "RFC9000-5.1.2-3")]
    [Requirement("RFC9000-9.4-5#1", "RFC9000-9.4-5#2")]
    public void AbandonsAProbeNobodyAnswers()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        QuicPath probe = QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress);
        int clientTold = c.Events.Count;
        ulong began = link.Now;
        Assert.Equal(0, c.Probe(probe, link.Now));
        List<(ulong At, byte[] Data, byte[] Dcid)> challenges = [];
        var track = new QuicWire.Track();
        for (int i = 0; i < 16 && QuicPaths.News(c, clientTold).Count == 0; i++)
        {
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                QuicPaths.Lose(link, true, d, p);
                if (QuicPaths.Same(p.Local, QuicPaths.ClientOtherPort))
                {
                    foreach (QuicWire.Packet k in QuicWire.Read(d, true, link, link.InitialIds, 8, track))
                    {
                        challenges.AddRange(k.Frames.Where(f => f.Type == 0x1a).Select(f => (link.Now, f.Data!, k.Header.Dcid)));
                    }
                }
            }

            link.Now = Math.Max(link.Now, c.Deadline());
            c.Expire(link.Now);
        }

        QuicSeen failed = Assert.Single(QuicPaths.News(c, clientTold));
        Assert.Equal((QuicApi.EventPathValidated, QuicApi.EfFailed), (failed.Kind, failed.Flags));
        Assert.Equal(began + 3 * 1_024_000UL, link.Now);
        Assert.Equal([began, began + 1_024_000UL], challenges.Select(x => x.At));
        Assert.NotEqual(challenges[0].Data, challenges[1].Data);
        Assert.Equal(challenges[0].Dcid, challenges[1].Dcid);

        // the ID retired: its RETIRE_CONNECTION_ID reaches the server, which tells it
        int serverTold = s.Events.Count;
        QuicPaths.Drive(link);
        QuicSeen retired = Assert.Single(s.Events.Skip(serverTold), v => v.Kind == QuicApi.EventRetiredId);
        Assert.Equal(challenges[0].Dcid, retired.Data);
    }

    /// <summary>
    /// An answer to the challenge sent before the latest still validates (RFC 9000 8.2.1-4: each challenge's data is its
    /// own, and the one before stays answerable): the probe's first datagram is held by the network past the second
    /// challenge, which is lost; the server's answer to the first validates the path, its MTU with it (that datagram was
    /// full). The timers run twice at the second challenge's time before it goes (httpasm_quic_expire may be called any
    /// time): a challenge owed is not owed anew - else the first would be forgotten for one never sent.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.2.1-4", "RFC9000-8.2.1-2#1")]
    public void ValidatesOnALateAnswerToTheEarlierChallenge()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        QuicPath probe = QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress);
        int clientTold = c.Events.Count;
        Assert.Equal(0, c.Probe(probe, link.Now));
        (byte[] Datagram, QuicPath Path) first = c.SendAll(link.Now).Single();
        link.Now = c.Deadline();
        c.Expire(link.Now);
        c.Expire(link.Now);                                                  // again, before the challenge owed goes
        (byte[] Datagram, QuicPath Path) second = c.SendAll(link.Now).Single();
        QuicPaths.Lose(link, true, second.Datagram, second.Path);
        link.Cross(true, first.Datagram, first.Path);
        QuicPaths.Drive(link);
        QuicSeen validated = Assert.Single(QuicPaths.News(c, clientTold));
        Assert.Equal((QuicApi.EventPathValidated, 0u), (validated.Kind, validated.Flags));
        int slot = QuicPaths.SlotOf(c, probe);
        Assert.Equal(QuicPaths.Validated | QuicPaths.MtuOk, QuicPaths.PathFlags(c, slot) & (QuicPaths.Validated | QuicPaths.MtuOk));
    }

    /// <summary>
    /// IPv6 flow labels (RFC 9000 9.7, RFC 6437): each burst on an IPv6 path carries a 20-bit label that is HMAC-SHA-256 of
    /// the Destination ID under a key the connection drew (here scripted, so the test computes it) - the same for one ID, an
    /// unrelated one for the next (9.7-2: a new ID on a new path cannot be linked to the last); IPv4 bursts carry none.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.7-1", "RFC9000-9.7-2")]
    public void LabelsIpv6DatagramsByTheirId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] key = RandomNumberGenerator.GetBytes(16), dcid = RandomNumberGenerator.GetBytes(8);
        var script = new RandomScript().Then(RandomNumberGenerator.GetBytes(8), RandomNumberGenerator.GetBytes(8), dcid, key);
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false, random: script);
        QuicPath v6 = QuicPaths.Path(QuicPaths.ClientV6, QuicPaths.ServerV6);
        using var link = new QuicLink(client, server, at: v6);
        Assert.Equal([8, 8, 8, 16], script.Lengths.Take(4));

        static uint Label(byte[] key, byte[] id)
        {
            uint label = BinaryPrimitives.ReadUInt32LittleEndian(HMACSHA256.HashData(key, id)) & 0xFFFFF;
            return label == 0 ? 1 : label;
        }

        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d, link.Client.LastPath);
        }

        Assert.Equal(Label(key, dcid), link.Client.LastBurst.FlowLabel);
        link.Run();
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        QuicEndpoint c = link.Client, s = link.Server!;
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, [1], fin: true));
        Assert.NotEmpty(c.Send(link.Now));
        Assert.Equal(Label(key, s.Scid), c.LastBurst.FlowLabel);

        Assert.Equal(0, s.Write((ulong)s.OpenStream(), [2], fin: true));
        Assert.NotEmpty(s.Send(link.Now));
        uint serverLabel = s.LastBurst.FlowLabel;
        Assert.InRange(serverLabel, 1u, 0xFFFFFu);
        Assert.Equal(0, s.Write((ulong)s.OpenStream(), [3], fin: true));
        Assert.NotEmpty(s.Send(link.Now));
        Assert.Equal(serverLabel, s.LastBurst.FlowLabel);

        Assert.True(c.Migrate(QuicPaths.Path(QuicPaths.ClientV6Elsewhere, QuicPaths.ServerV6), link.Now) == 0, link.Describe());
        byte[] next = [.. c.Send(link.Now).Select(d => QuicWire.Read(d, true, link, link.InitialIds, 8, new QuicWire.Track()).First().Header.Dcid).First()];
        Assert.NotEqual(s.Scid, next);
        Assert.Equal(Label(key, next), c.LastBurst.FlowLabel);
        Assert.NotEqual(Label(key, s.Scid), c.LastBurst.FlowLabel);

        using QuicSide plainServer = QuicPaths.Side(world, true);
        using QuicSide plainClient = QuicPaths.Side(world, false);
        using var v4 = new QuicLink(plainClient, plainServer);
        Assert.NotEmpty(v4.Client.Send(v4.Now));
        Assert.Equal(0u, v4.Client.LastBurst.FlowLabel);

        // a MAC whose 20 bits are all zero (the key 00..0f and this ID, found by search) gives the label 1: 0 is "none"
        byte[] zeroKey = [.. Enumerable.Range(0, 16).Select(i => (byte)i)], zeroId = Convert.FromHexString("0000000000161875");
        Assert.Equal(0u, BinaryPrimitives.ReadUInt32LittleEndian(HMACSHA256.HashData(zeroKey, zeroId)) & 0xFFFFF);
        var zeroScript = new RandomScript().Then(RandomNumberGenerator.GetBytes(8), RandomNumberGenerator.GetBytes(8), zeroId, zeroKey);
        using QuicSide zeroClient = QuicPaths.Side(world, false, random: zeroScript);
        using var zero = new QuicLink(zeroClient, plainServer, at: v6);
        Assert.NotEmpty(zero.Client.Send(zero.Now));
        Assert.Equal(1u, zero.Client.LastBurst.FlowLabel);
    }
}
