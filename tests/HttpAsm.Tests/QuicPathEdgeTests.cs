using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The corners of M4 step 4c's paths that the main classes leave: a receive that names no local address or no path at
/// all, a closing server's new addresses, the slots reused when four paths are not enough, a path with no ID of the peer's
/// to send with, moves in a row, the random source failing at every draw a path makes, the answers' queue and stray
/// answers, which datagram's size an answer proves, path news waiting for room in the events array, the preferred address's
/// corners (IPv6, a repeated HANDSHAKE_DONE, its ID retired or forgotten before the move, the server's validation after the
/// client's first data), what a client never moves on, a 0-RTT packet from a new address, and the amplification limit's
/// counting. Each test names the rule or the branch it exists for; every datagram is opened and judged.
/// </summary>
public sealed unsafe class QuicPathEdgeTests
{
    /// <summary>INTERNAL_ERROR (RFC 9000 20.1).</summary>
    private const ulong InternalError = 0x01;

    /// <summary>A client's other path in these tests: another port of its host, to the server's address.</summary>
    private static QuicPath Probe => QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress);

    /// <summary>The CLOSED event's error a side reported, or null.</summary>
    /// <param name="e">The side.</param>
    /// <returns>Its error code.</returns>
    private static ulong? Closed(QuicEndpoint e) => e.Events.FirstOrDefault(v => v.Kind == QuicApi.EventClosed)?.A;

    /// <summary>The PATH_CHALLENGE data of a datagram the client sent, read with the link's secrets.</summary>
    /// <param name="link">The link.</param>
    /// <param name="d">The datagram.</param>
    /// <returns>Each challenge's data.</returns>
    private static List<byte[]> ChallengesIn(QuicLink link, byte[] d) =>
        [.. QuicWire.Read(d, true, link, link.InitialIds, 8, new QuicWire.Track()).SelectMany(p => p.Frames.Where(f => f.Type == 0x1a)).Select(f => f.Data!)];

    /// <summary>
    /// A datagram's path may name no local address (family 0: a socket that cannot tell where a datagram came in, as before
    /// 4c): it matches the path of the same remote address, on either side - the data is taken and no new path is made.
    /// </summary>
    [Fact]
    public void MatchesAnUnknownLocalAddress()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        HttpAsmAddress unknown = default;
        long down = s.OpenStream();
        Assert.Equal(0, s.Write((ulong)down, "down"u8.ToArray(), fin: true));
        foreach ((byte[] d, QuicPath _) in s.SendAll(link.Now))
        {
            c.Receive(d, link.Now + 10_000, QuicPaths.Path(unknown, QuicPaths.ServerAddress));
        }

        long up = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)up, "up"u8.ToArray(), fin: true));
        foreach ((byte[] d, QuicPath _) in c.SendAll(link.Now + 20_000))
        {
            s.Receive(d, link.Now + 30_000, QuicPaths.Path(unknown, QuicLink.ClientPath.Local));
        }

        Assert.Equal("down"u8.ToArray(), c.Delivered((ulong)down).Data);
        Assert.Equal("up"u8.ToArray(), s.Delivered((ulong)up).Data);
        Assert.Empty(QuicPaths.News(c, 0));
        Assert.Empty(QuicPaths.News(s, 0));
    }

    /// <summary>
    /// A client that started without knowing its own local address (family 0) takes datagrams that do name one: its path
    /// matches whatever local address comes with the server's.
    /// </summary>
    [Fact]
    public void MatchesWhenItsOwnLocalAddressIsUnknown()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        HttpAsmAddress unknown = default;
        using QuicLink link = QuicPaths.Connected(client, server, QuicPaths.Path(unknown, QuicPaths.ServerAddress));
        QuicEndpoint c = link.Client, s = link.Server!;
        long stream = s.OpenStream();
        Assert.Equal(0, s.Write((ulong)stream, "named"u8.ToArray(), fin: true));
        foreach ((byte[] d, QuicPath _) in s.SendAll(link.Now))
        {
            c.Receive(d, link.Now + 10_000, QuicPaths.Path(QuicLink.ClientPath.Local, QuicPaths.ServerAddress));
        }

        Assert.Equal("named"u8.ToArray(), c.Delivered((ulong)stream).Data);
        Assert.Empty(QuicPaths.News(c, 0));
    }

    /// <summary>
    /// A client that moved to the server's preferred address keeps the server's original one receive-only (no ID, nothing
    /// sent); probing that path again makes it anew - its challenge goes there with a new ID of the server's, neither the
    /// handshake's (retired by the move) nor the preferred address's (the active path's: 9.5-3) - and the server, which
    /// drops what comes to the address it left newer than the move (9.6.2-4#1), answers nothing there: the probe fails,
    /// and the connection stays on the preferred address.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.5-3")]
    public void ProbesAgainAPathLeftReceiveOnly()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        int left = QuicPaths.SlotOf(c, QuicLink.ClientPath);
        Assert.NotEqual(-1, left);
        Assert.Equal(0x4001u, QuicPaths.PathFlags(c, left));         // PF_USED | PF_ABANDONED

        // a probe or a move there whose draw fails leaves it receive-only, as it was: the server's datagrams from its
        // original address still come in
        client.Random.Broken = true;
        Assert.Equal(-1, c.Probe(QuicLink.ClientPath, link.Now));
        Assert.Equal(-1, c.Migrate(QuicLink.ClientPath, link.Now));
        client.Random.Broken = false;
        Assert.Equal(0x4001u, QuicPaths.PathFlags(c, left));
        Assert.Equal(0, QuicPaths.PeerIdOf(c, left));
        // (the forged packet's number one the server skipped, white-box - numbers may be skipped (RFC 9000 12.3) - below a
        // real packet it sends first: the client's acknowledgment of it then names nothing past what the server sent, which
        // would close the server (13.1-3) - a close the client would take, every number of the server's in four octets
        // decoded whatever it took last (M4 step 12a))
        ulong skipped = QuicPaths.NextPn(s) + 5;
        QuicPaths.SetNextPn(s, skipped + 5);
        Assert.Equal(0, s.Ping());
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        c.Receive(QuicPaths.ToClient(link, skipped, [0x0b, 0x01, 0x01, 0x2a], QuicPaths.LiveId(c)), link.Now, QuicLink.ClientPath);
        Assert.Equal([0x2a], c.Delivered(1).Data);

        QuicPath preferred = QuicPaths.Path(QuicLink.ClientPath.Local, QuicPaths.ServerPreferred);
        byte[] preferredId = s.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1).Data!;
        int told = c.Events.Count, mark = link.Wire.Count;
        Assert.Equal(0, c.Probe(QuicLink.ClientPath, link.Now));
        QuicPaths.Drive(link);

        var challenges = QuicPaths.FramesOf(link, true, 0x1a, mark);
        Assert.NotEmpty(challenges);
        Assert.All(challenges, f => Assert.True(QuicPaths.Same(f.Path.Remote, QuicPaths.ServerAddress)));
        byte[] fresh = challenges[0].Dcid;
        Assert.All(challenges, f => Assert.Equal(fresh, f.Dcid));
        Assert.NotEqual(s.Scid, fresh);
        Assert.NotEqual(preferredId, fresh);
        Assert.Contains(s.Events, v => v.Kind == QuicApi.EventNewId && v.A >= 2 && v.Data!.SequenceEqual(fresh));
        Assert.DoesNotContain(QuicPaths.SentBy(link, false, mark), p => QuicPaths.Same(p.Path.Local, QuicPaths.ServerAddress));

        QuicSeen failed = Assert.Single(QuicPaths.News(c, told), v => v.Kind == QuicApi.EventPathValidated);
        Assert.Equal(QuicApi.EfFailed, failed.Flags);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(failed).Remote, QuicPaths.ServerAddress));
        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.Equal(QuicPaths.SlotOf(c, preferred), QuicPaths.ActiveSlot(c));
    }

    /// <summary>httpasm_quic_receive given no path at all takes the datagram as the active path's.</summary>
    [Fact]
    public void TakesTheActivePathWhenNoneIsNamed()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        long stream = s.OpenStream();
        Assert.Equal(0, s.Write((ulong)stream, "none named"u8.ToArray(), fin: true));
        QuicEvent* events = stackalloc QuicEvent[QuicApi.EventsMin];
        List<QuicSeen> got = [];
        foreach ((byte[] d, QuicPath _) in s.SendAll(link.Now))
        {
            fixed (byte* p = d)
            {
                long n = Native.QuicReceive(c.Connection, p, (nuint)d.Length, null, 0, link.Now + 10_000, events, QuicApi.EventsMin);
                Assert.True(n >= 0);
                for (int i = 0; i < n; i++)
                {
                    got.Add(new QuicSeen(events[i].Kind, events[i].Flags, events[i].A, events[i].B,
                        events[i].Data is null ? null : new ReadOnlySpan<byte>(events[i].Data, (int)events[i].Length).ToArray()));
                }
            }
        }

        QuicSeen data = Assert.Single(got, v => v.Kind == QuicApi.EventStream);
        Assert.Equal("none named"u8.ToArray(), data.Data);
    }

    /// <summary>A closing server makes no path for a new address (RFC 9000 10.2: only the CONNECTION_CLOSE goes, on the
    /// path it has) - what comes from that unvalidated address is discarded, one of the two ways 10.2.1-7 allows (the
    /// other, the limit on a known unvalidated address: QuicCloseTests).</summary>
    [Fact]
    [Requirement("RFC9000-10.2.1-7")]
    public void TakesNoNewPathWhileClosing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        Assert.Equal(0, s.Close(0x100, application: true));
        QuicPath elsewhere = QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere);
        s.Receive(QuicPaths.ToServer(link, 400, [0x01]), link.Now, elsewhere);
        Assert.Equal(-1, QuicPaths.SlotOf(s, elsewhere));
        List<(byte[] Datagram, QuicPath Path)> sent = s.SendAll(link.Now);
        Assert.NotEmpty(sent);
        Assert.All(sent, x => Assert.True(QuicPaths.Same(x.Path.Remote, QuicLink.ClientPath.Local)));
    }

    /// <summary>
    /// Four paths are kept at once: a fourth new address takes the slot of the one used longest ago (not the active path,
    /// not a way back, not one waiting to be told) - and the answers still owed on that slot's former path go with it, so
    /// none is sent on the new one (8.2.2-2#1: an answer goes on the path its challenge came on); the three live paths get
    /// theirs. And the way back is never the slot taken: after a NAT rebinding (the old path kept as the way back, older
    /// than every other) a new address takes the oldest of the others.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.2.2-2#1")]
    public void ReusesTheSlotUsedLongestAgo()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        HttpAsmAddress[] from = [.. Enumerable.Range(101, 4).Select(i => QuicPaths.V4(192, 0, 2, (byte)i, 50000))];
        byte[][] asked = [.. Enumerable.Range(0, 4).Select(_ => RandomNumberGenerator.GetBytes(8))];
        for (int i = 0; i < 4; i++)
        {
            s.Receive(QuicPaths.ToServer(link, 500 + (ulong)i, [0x1a, .. asked[i]]), link.Now + (ulong)i * 1000,
                QuicPaths.Path(QuicPaths.ServerAddress, from[i]));
        }

        Assert.Equal(-1, QuicPaths.SlotOf(s, QuicPaths.Path(QuicPaths.ServerAddress, from[0])));
        Assert.All(from[1..], a => Assert.NotEqual(-1, QuicPaths.SlotOf(s, QuicPaths.Path(QuicPaths.ServerAddress, a))));
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now + 5000))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> sent = QuicPaths.SentBy(link, false, mark);
        for (int i = 1; i < 4; i++)
        {
            byte[] mine = asked[i];
            HttpAsmAddress at = from[i];
            Assert.Contains(sent, x => QuicPaths.Same(x.Path.Remote, at) && x.Packet.Frames.Any(f => f.Type == 0x1b && f.Data!.SequenceEqual(mine)));
        }

        Assert.DoesNotContain(sent, x => x.Packet.Frames.Any(f => f.Type == 0x1b && f.Data!.SequenceEqual(asked[0])));

        using QuicSide otherServer = QuicPaths.Side(world, true);
        using QuicSide otherClient = QuicPaths.Side(world, false);
        using QuicLink other = QuicPaths.Connected(otherClient, otherServer);
        QuicEndpoint o = other.Server!;
        HttpAsmAddress home = QuicLink.ClientPath.Local, rebound = QuicPaths.V4(192, 0, 2, 1, 50001);
        other.Nat = a => QuicPaths.Same(a, home) ? rebound : a;
        Assert.Equal(0, other.Client.Write((ulong)other.Client.OpenStream(), [1], fin: true));
        foreach ((byte[] d, QuicPath p) in other.Client.SendAll(other.Now))
        {
            other.Cross(true, d, p);
        }

        int kept = QuicPaths.SlotOf(o, QuicLink.ServerPath);
        Assert.True((QuicPaths.PathFlags(o, kept) & QuicPaths.Old) != 0);
        for (int i = 0; i < 3; i++)
        {
            o.Receive(QuicPaths.ToServer(other, 500 + (ulong)i, [0x1a, .. asked[i]]), other.Now + 1000 + (ulong)i * 1000,
                QuicPaths.Path(QuicPaths.ServerAddress, from[i]));
        }

        Assert.Equal(kept, QuicPaths.SlotOf(o, QuicLink.ServerPath));
        Assert.Equal(-1, QuicPaths.SlotOf(o, QuicPaths.Path(QuicPaths.ServerAddress, from[0])));
        Assert.NotEqual(-1, QuicPaths.SlotOf(o, QuicPaths.Path(QuicPaths.ServerAddress, from[2])));

        // paths with IDs of their own (each address addressing another ID of the server's): the slot taken retires its
        // path's ID of the client's (5.1.2-3) - a RETIRE_CONNECTION_ID goes
        using QuicSide ownServer = QuicPaths.Side(world, true, ids: 8, limit: 8);
        using QuicSide ownClient = QuicPaths.Side(world, false, ids: 8, limit: 8);
        using QuicLink own = QuicPaths.Connected(ownClient, ownServer);
        QuicEndpoint w = own.Server!;
        for (int i = 0; i < 4; i++)
        {
            byte[] dcid = w.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1 + (ulong)i).Data!;
            w.Receive(QuicPaths.ToServer(own, 500 + (ulong)i, [0x1a, .. asked[i]], dcid), own.Now + (ulong)i * 1000,
                QuicPaths.Path(QuicPaths.ServerAddress, from[i]));
        }

        int ownMark = own.Wire.Count;
        foreach ((byte[] d, QuicPath p) in w.SendAll(own.Now + 5000))
        {
            QuicPaths.Lose(own, false, d, p);
        }

        Assert.NotEmpty(QuicPaths.FramesOf(own, false, 0x19, ownMark));
    }

    /// <summary>
    /// A new path with no ID of the peer's to send with sends nothing (RFC 9000 9.3-2, 9.5-3): a client that issued one ID
    /// alone probes a path - the server makes the path but cannot answer there, and both validations fail - and then moves
    /// itself: the server follows (MIGRATED) yet sends nothing to the new address, only its poke of the old one; the
    /// client's validation failing, it goes back (EF_REVERTED), and the server with it.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.3-2#1")]
    public void SendsNothingOnAPathWithoutAnId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        int mark = link.Wire.Count, clientTold = c.Events.Count, serverTold = s.Events.Count;
        Assert.Equal(0, c.Probe(Probe, link.Now));
        QuicPaths.Drive(link);
        Assert.DoesNotContain(QuicPaths.SentBy(link, false, mark), p => QuicPaths.Same(p.Path.Remote, QuicPaths.ClientOtherPort));
        Assert.Contains(QuicPaths.News(c, clientTold), v => v.Kind == QuicApi.EventPathValidated && v.Flags == QuicApi.EfFailed);
        Assert.Contains(QuicPaths.News(s, serverTold), v => v.Kind == QuicApi.EventPathValidated && v.Flags == QuicApi.EfFailed
            && QuicPaths.Same(QuicPaths.PathOf(v).Remote, QuicPaths.ClientOtherPort));

        mark = link.Wire.Count;
        clientTold = c.Events.Count;
        serverTold = s.Events.Count;
        Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "moved"u8.ToArray(), fin: true));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.Equal(QuicApi.EventMigrated, Assert.Single(QuicPaths.News(s, serverTold)).Kind);
        int sentFrom = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        Assert.NotEmpty(QuicPaths.SentBy(link, false, sentFrom));
        Assert.All(QuicPaths.SentBy(link, false, sentFrom), p => Assert.True(QuicPaths.Same(p.Path.Remote, QuicLink.ClientPath.Local)));
        Assert.Equal("moved"u8.ToArray(), s.Delivered((ulong)stream).Data);

        QuicCc.SetWindow(c, 7_000);                                     // (5b: a window the new path's controller made)
        QuicPaths.Drive(link);
        Assert.Contains(QuicPaths.News(c, clientTold), v => v.Kind == QuicApi.EventMigrated && v.Flags == QuicApi.EfReverted);
        // (M4 step 5b) The way back's controller started again: the failed path's window was the failed path's.
        Assert.Equal(QuicCc.InitialWindow(1200), QuicCc.Window(c));
        long back = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)back, "back"u8.ToArray(), fin: true));
        QuicPaths.Drive(link);
        Assert.True(QuicPaths.Same(QuicPaths.SlotPath(s, QuicPaths.ActiveSlot(s)).Remote, QuicLink.ClientPath.Local));
        Assert.Equal("back"u8.ToArray(), s.Delivered((ulong)back).Data);
        Assert.Equal(QuicApi.StateConnected, s.State);
    }

    /// <summary>
    /// Moves in a row, each before the last was validated (RFC 9000 9.3): to a NAT's new port, back home - the old path,
    /// its poke still under way - to another port from home (no second poke while one is under way), then to a third port
    /// from that unvalidated one, which is let go while home stays the way back. Once the network settles the last path is
    /// validated and nothing fails; every stream arrives.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.3.3-4", "RFC9000-9.3.2-2")]
    public void FollowsMovesInARow()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        HttpAsmAddress home = QuicLink.ClientPath.Local;
        HttpAsmAddress[] ports = [.. Enumerable.Range(1, 3).Select(i => QuicPaths.V4(192, 0, 2, 1, (ushort)(50000 + i)))];
        int serverTold = s.Events.Count;
        List<long> streams = [];

        void Send(HttpAsmAddress via, string text)
        {
            link.Nat = a => QuicPaths.Same(a, home) ? via : a;
            long stream = c.OpenStream();
            streams.Add(stream);
            Assert.Equal(0, c.Write((ulong)stream, System.Text.Encoding.ASCII.GetBytes(text), fin: true));
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            link.Now += 1000;
        }

        Send(ports[0], "one");
        Send(home, "two");
        int at = QuicPaths.SlotOf(s, QuicPaths.Path(QuicPaths.ServerAddress, home));
        // home is active again, and its poke (9.3.3-4) is still under way: the third move must not start a second one
        Assert.Equal(QuicPaths.ActiveSlot(s), at);
        Assert.True((QuicPaths.PathFlags(s, at) & QuicPaths.Challenging) != 0, $"home's flags {QuicPaths.PathFlags(s, at):x}");
        Send(ports[1], "three");
        Send(ports[2], "four");
        List<QuicSeen> moves = QuicPaths.News(s, serverTold);
        Assert.Equal(4, moves.Count);
        Assert.All(moves, v => Assert.Equal((QuicApi.EventMigrated, QuicApi.EfPeer), (v.Kind, v.Flags)));
        Assert.Equal([ports[0], home, ports[1], ports[2]], moves.Select(v => QuicPaths.PathOf(v).Remote), new AddressComparer());
        Assert.Equal(-1, QuicPaths.SlotOf(s, QuicPaths.Path(QuicPaths.ServerAddress, ports[1])));
        int kept = QuicPaths.SlotOf(s, QuicPaths.Path(QuicPaths.ServerAddress, home));
        Assert.NotEqual(-1, kept);
        Assert.True((QuicPaths.PathFlags(s, kept) & QuicPaths.Old) != 0);

        QuicPaths.Drive(link);
        Assert.Contains(QuicPaths.News(s, serverTold), v => v.Kind == QuicApi.EventPathValidated && v.Flags == 0
            && QuicPaths.Same(QuicPaths.PathOf(v).Remote, ports[2]));
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventPathValidated && (v.Flags & QuicApi.EfFailed) != 0);
        Assert.Equal(["one", "two", "three", "four"], streams.Select(i => System.Text.Encoding.ASCII.GetString(s.Delivered((ulong)i).Data)));
    }

    /// <summary>
    /// The server's way back let go while the peer's challenge on it still waits for its answer (the client pokes the path
    /// it left, as the server pokes it: 9.3.3-4): the slot is kept, PF_LEAVING, with its ID - which the move retires at
    /// once, the leaving path counting as no user of it - and the answer goes on that path (8.2.2-1#1) before the
    /// RETIRE_CONNECTION_ID goes on the active one; or, when three new addresses need the slots first, its slot is the
    /// oldest and is taken, its ID's second retirement changing nothing, and the answer goes with the slot (8.2.2-2#1: never
    /// on the path that took it). The packet that moves also challenges its own path: that answer is left alone, and goes.
    /// Or the client comes back there before the server sent anything: no datagram finds the path let go - the address is a
    /// new path's, in a slot of its own, which the server moves to and validates - and the leaving one still sends its
    /// answer, then is freed, the new one staying active.
    /// </summary>
    /// <param name="what">"answers" (the server sends), "slot taken" (three new addresses first) or "comes back" (a
    /// non-probing packet from the address let go first).</param>
    [Theory]
    [InlineData("answers")]
    [InlineData("slot taken")]
    [InlineData("comes back")]
    [Requirement("RFC9000-8.2.2-1#1", "RFC9000-8.2.2-2#1", "RFC9000-5.1.2-3")]
    public void LetsGoOfAPathThatStillAnswers(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 8, limit: 8);
        using QuicSide client = QuicPaths.Side(world, false, ids: 8, limit: 8);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        byte[] IdOf(ulong seq) => s.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == seq).Data!;
        QuicPath At(HttpAsmAddress remote) => QuicPaths.Path(QuicPaths.ServerAddress, remote);
        HttpAsmAddress home = QuicLink.ClientPath.Local;
        QuicPath a = At(home), b = At(QuicPaths.V4(192, 0, 2, 1, 50001)), c = At(QuicPaths.ClientOtherPort);
        byte[] padding = new byte[400];                                     // a room of 1,200 octets: expanded challenges
        ulong pn = 500, t = link.Now;

        // C: the client probes it with another ID of the server's, and answers the server's challenge: validated in full
        int mark = link.Wire.Count;
        s.Receive(QuicPaths.ToServer(link, pn++, [0x1a, .. RandomNumberGenerator.GetBytes(8), .. padding], IdOf(1)), t, c);
        foreach ((byte[] d, QuicPath p) in s.SendAll(t))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        byte[] asked = QuicPaths.FramesOf(link, false, 0x1a, mark).Last(f => QuicPaths.Same(f.Path.Remote, c.Remote)).Frame.Data!;
        s.Receive(QuicPaths.ToServer(link, pn++, [0x1b, .. asked], IdOf(1)), t, c);
        int slotC = QuicPaths.SlotOf(s, c);
        Assert.Equal(QuicPaths.Validated | QuicPaths.MtuOk, QuicPaths.PathFlags(s, slotC) & (QuicPaths.Validated | QuicPaths.MtuOk));

        // B: a NAT rebinding, the client's ID kept - the server moves at once, A the way back (poked), the ID shared
        s.Receive(QuicPaths.ToServer(link, pn++, [0x01, .. padding], s.Scid), t, b);
        int slotA = QuicPaths.SlotOf(s, a), slotB = QuicPaths.SlotOf(s, b);
        Assert.Equal(slotB, QuicPaths.ActiveSlot(s));
        Assert.True((QuicPaths.PathFlags(s, slotA) & QuicPaths.Old) != 0);
        Assert.Equal(QuicPaths.PeerIdOf(s, slotA), QuicPaths.PeerIdOf(s, slotB));

        // the client pokes A: an answer owed there
        byte[] poke = RandomNumberGenerator.GetBytes(8);
        s.Receive(QuicPaths.ToServer(link, pn++, [0x1a, .. poke], s.Scid), t, a);

        // then moves to C, challenging it in the same packet: C validated in full becomes active, B goes, A is let go but
        // kept for its answer - the ID B and A shared retired, A no user of it
        byte[] onC = RandomNumberGenerator.GetBytes(8);
        s.Receive(QuicPaths.ToServer(link, pn++, [0x01, 0x1a, .. onC, .. padding], IdOf(1)), t, c);
        Assert.Equal(slotC, QuicPaths.ActiveSlot(s));
        Assert.Equal(-1, QuicPaths.SlotOf(s, b));
        Assert.Equal(QuicPaths.Leaving | 1u, QuicPaths.PathFlags(s, slotA));
        mark = link.Wire.Count;
        if (what == "comes back")
        {
            s.Receive(QuicPaths.ToServer(link, pn++, [0x01, .. padding], s.Scid), t, a);
            int back = QuicPaths.ActiveSlot(s);
            Assert.NotEqual(slotA, back);
            Assert.True(QuicPaths.Same(QuicPaths.SlotPath(s, back).Remote, home));
            Assert.Equal(QuicPaths.Leaving | 1u, QuicPaths.PathFlags(s, slotA));
            foreach ((byte[] d, QuicPath p) in s.SendAll(t))
            {
                QuicPaths.Lose(link, false, d, p);
            }

            Assert.Contains(QuicPaths.FramesOf(link, false, 0x1b, mark), f => f.Frame.Data!.SequenceEqual(poke));
            Assert.Equal(0u, QuicPaths.PathFlags(s, slotA));
            Assert.Equal(back, QuicPaths.ActiveSlot(s));
            Assert.Contains(QuicPaths.FramesOf(link, false, 0x1a, mark), f => QuicPaths.Same(f.Path.Remote, home));
            return;
        }

        if (what == "answers")
        {
            List<(byte[], QuicPath)> sent = s.SendAll(t);
            foreach ((byte[] d, QuicPath p) in sent)
            {
                QuicPaths.Lose(link, false, d, p);
            }

            Assert.True(QuicPaths.Same(sent[0].Item2.Remote, home));        // the leaving path's answer first
            var answers = QuicPaths.FramesOf(link, false, 0x1b, mark);
            Assert.Contains(answers, f => QuicPaths.Same(f.Path.Remote, home) && f.Frame.Data!.SequenceEqual(poke));
            Assert.Contains(answers, f => QuicPaths.Same(f.Path.Remote, c.Remote) && f.Frame.Data!.SequenceEqual(onC));
            Assert.Contains(QuicPaths.FramesOf(link, false, 0x19, mark), f => f.Frame.V1 == 0 && QuicPaths.Same(f.Path.Remote, c.Remote));
            Assert.Equal(0u, QuicPaths.PathFlags(s, slotA));                // its last answer went: the slot free
            return;
        }

        // three new addresses (the client's probes, after A's last datagram): two take the free slots, the third finds
        // every slot used and takes the oldest that may go - A - and A's answer goes with it
        HttpAsmAddress[] news = [.. Enumerable.Range(3, 3).Select(i => QuicPaths.V4(192, 0, 2, 1, (ushort)(50000 + i)))];
        for (int i = 0; i < news.Length; i++)
        {
            s.Receive(QuicPaths.ToServer(link, pn++, [0x1a, .. RandomNumberGenerator.GetBytes(8), .. padding], IdOf(2 + (ulong)i)),
                t + 1000 * (ulong)(i + 1), At(news[i]));
        }

        Assert.Equal(-1, QuicPaths.SlotOf(s, a));
        Assert.Equal(slotA, QuicPaths.SlotOf(s, At(news[^1])));
        foreach ((byte[] d, QuicPath p) in s.SendAll(t + 4000))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        var after = QuicPaths.FramesOf(link, false, 0x1b, mark);
        Assert.DoesNotContain(after, f => f.Frame.Data!.SequenceEqual(poke));
        Assert.DoesNotContain(QuicPaths.SentBy(link, false, mark), x => QuicPaths.Same(x.Path.Remote, home));
        Assert.Contains(after, f => QuicPaths.Same(f.Path.Remote, c.Remote) && f.Frame.Data!.SequenceEqual(onC));
        Assert.Single(QuicPaths.FramesOf(link, false, 0x19, mark), f => f.Frame.V1 == 0);         // retired once
    }

    /// <summary>
    /// A new address finds no slot while all four are held - the active path, the way back, and two paths whose
    /// PATH_VALIDATED waits for room in a full events array (a slot is not reused before its news is told): its packet is
    /// dropped, so nothing it carried is taken. The news goes at the end of that very call, and the same address's next
    /// packet is taken in a slot the told paths free.
    /// </summary>
    [Fact]
    public void DropsANewAddressWhileEverySlotIsHeld()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 8, limit: 8);
        using QuicSide client = QuicPaths.Side(world, false, ids: 8, limit: 8);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        byte[] IdOf(ulong seq) => s.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == seq).Data!;
        QuicPath At(ushort port) => QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.V4(192, 0, 2, 1, port));
        QuicPath b = At(50001), d1 = At(50003), d2 = At(50004), f = At(50005);
        byte[] padding = new byte[400];
        ulong pn = 500, t = link.Now;
        int mark = link.Wire.Count;
        s.Receive(QuicPaths.ToServer(link, pn++, [0x1a, .. RandomNumberGenerator.GetBytes(8), .. padding], IdOf(1)), t, d1);
        s.Receive(QuicPaths.ToServer(link, pn++, [0x1a, .. RandomNumberGenerator.GetBytes(8), .. padding], IdOf(2)), t, d2);
        foreach ((byte[] d, QuicPath p) in s.SendAll(t))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        var asked = QuicPaths.FramesOf(link, false, 0x1a, mark);
        byte[] ask1 = asked.Last(x => QuicPaths.Same(x.Path.Remote, d1.Remote)).Frame.Data!;
        byte[] ask2 = asked.Last(x => QuicPaths.Same(x.Path.Remote, d2.Remote)).Frame.Data!;
        s.Receive(QuicPaths.ToServer(link, pn++, [0x01, .. padding], s.Scid), t, b);              // a NAT rebinding
        Assert.Equal(QuicPaths.SlotOf(s, b), QuicPaths.ActiveSlot(s));

        // both answered in one packet whose four streams take the events array's room: their news waits
        byte[] streams = [.. new byte[] { 0, 4, 8, 12 }.SelectMany(id => new byte[] { 0x0b, id, 0x01, 0xaa })];
        List<QuicSeen> told = s.Receive(QuicPaths.ToServer(link, pn++, [0x1b, .. ask1, 0x1b, .. ask2, .. streams], s.Scid), t, b,
            QuicApi.EventsMin);
        Assert.Equal(4, told.Count(v => v.Kind == QuicApi.EventStream));
        Assert.DoesNotContain(told, v => v.Kind == QuicApi.EventPathValidated);

        // a fifth address: dropped, its stream not taken; the news told after
        byte[] fromF = [0x0b, 0x10, 0x01, 0xbb];
        told = s.Receive(QuicPaths.ToServer(link, pn++, fromF, IdOf(3)), t + 1000, f);
        Assert.Equal(-1, QuicPaths.SlotOf(s, f));
        Assert.DoesNotContain(told, v => v.Kind == QuicApi.EventStream);
        Assert.Equal(2, told.Count(v => v.Kind == QuicApi.EventPathValidated && v.Flags == 0));

        told = s.Receive(QuicPaths.ToServer(link, pn++, fromF, IdOf(3)), t + 2000, f);
        Assert.NotEqual(-1, QuicPaths.SlotOf(s, f));
        Assert.Contains(told, v => v.Kind == QuicApi.EventStream && v.A == 16);
    }

    /// <summary>
    /// A client's probe finds no slot while all four are held - the active path (a migration under way), the way back, and
    /// two probes whose PATH_VALIDATED waits for room in a full events array: httpasm_quic_probe answers -1 and makes
    /// nothing; once the news is told a probed slot may go, and the same probe is taken.
    /// </summary>
    [Fact]
    public void RefusesAProbeWhileEverySlotIsHeld()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 8, limit: 8);
        using QuicSide client = QuicPaths.Side(world, false, ids: 8, limit: 8);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        QuicPath To(HttpAsmAddress local) => QuicPaths.Path(local, QuicPaths.ServerAddress);
        QuicPath moved = To(QuicPaths.ClientElsewhere), p1 = To(QuicPaths.ClientOtherPort), p2 = To(QuicPaths.V4(192, 0, 2, 1, 50003)),
            p3 = To(QuicPaths.V4(192, 0, 2, 1, 50004));
        Assert.Equal(0, c.Migrate(moved, link.Now));
        Assert.Equal(0, c.Probe(p1, link.Now));
        Assert.Equal(0, c.Probe(p2, link.Now));
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        var asked = QuicPaths.FramesOf(link, true, 0x1a, mark);
        byte[] ask1 = asked.Last(x => QuicPaths.Same(x.Path.Local, p1.Local)).Frame.Data!;
        byte[] ask2 = asked.Last(x => QuicPaths.Same(x.Path.Local, p2.Local)).Frame.Data!;
        byte[] streams = [.. new byte[] { 1, 5, 9, 13 }.SelectMany(id => new byte[] { 0x0b, id, 0x01, 0xaa })];
        List<QuicSeen> told = c.Receive(QuicPaths.ToClient(link, 500, [0x1b, .. ask1, 0x1b, .. ask2, .. streams], QuicPaths.LiveId(c)),
            link.Now, moved, QuicApi.EventsMin);
        Assert.Equal(4, told.Count(v => v.Kind == QuicApi.EventStream));
        Assert.DoesNotContain(told, v => v.Kind == QuicApi.EventPathValidated);
        Assert.Equal(-1, c.Probe(p3, link.Now));
        Assert.Equal(-1, QuicPaths.SlotOf(c, p3));
        told = c.Expire(link.Now);
        Assert.Equal(2, told.Count(v => v.Kind == QuicApi.EventPathValidated && v.Flags == 0));
        Assert.Equal(0, c.Probe(p3, link.Now));
        Assert.NotEqual(-1, QuicPaths.SlotOf(c, p3));
    }

    /// <summary>
    /// The RTT estimate starts again when the peer moves to another address (RFC 9000 9.4-2#1) - another family at the same
    /// local address of ours, or the same IPv6 address under another scope (a link-local address names a host on one link
    /// only) - and is kept when only its port changed (9.4-2#2): each reset moves the path generation on, which tells a
    /// packet sent before it from one sent after (9.4-1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.4-2#1", "RFC9000-9.4-2#2")]
    public void StartsTheEstimateAgainForAnotherFamilyOrScope()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        HttpAsmAddress v6 = QuicPaths.ClientV6, scoped = v6, scopedPort = v6;
        scoped.ScopeId = 2;
        scopedPort.ScopeId = 2;
        scopedPort.Port = 50009;
        ulong pn = 500;
        uint Moved(HttpAsmAddress remote)
        {
            uint before = QuicPaths.PathGeneration(s);
            s.Receive(QuicPaths.ToServer(link, pn++, [0x01], s.Scid), link.Now, QuicPaths.Path(QuicPaths.ServerAddress, remote));
            Assert.True(QuicPaths.Same(QuicPaths.SlotPath(s, QuicPaths.ActiveSlot(s)).Remote, remote));
            return QuicPaths.PathGeneration(s) - before;
        }

        Assert.Equal(1u, Moved(v6));                                        // IPv4 to IPv6: another family
        Assert.Equal(1u, Moved(scoped));                                    // the same IPv6 address, another scope
        Assert.Equal(0u, Moved(scopedPort));                                // its port alone
    }

    /// <summary>
    /// A path whose validation failed is no path while its PATH_VALIDATED waits for room (the events array full with stream
    /// data): the server's datagram arriving there is a client's datagram from an unknown address - dropped (RFC 9000 9-6),
    /// its stream not taken - and the failure is told after.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9-6")]
    public void DropsAFailedPathsDatagramsWhileItsNewsWaits()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.Probe(Probe, link.Now));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        // eight streams' data: four told, four waiting for the next call's room
        byte[] streams = [.. new byte[] { 1, 5, 9, 13, 17, 21, 25, 29 }.SelectMany(id => new byte[] { 0x0b, id, 0x01, 0xaa })];
        c.Receive(QuicPaths.ToClient(link, 500, streams), link.Now, null, QuicApi.EventsMin);
        ulong end = link.Now + 10_000_000;
        List<QuicSeen> told = c.ExpireWith(end, QuicApi.EventsMin);        // the probe's validation ends: no room to tell
        Assert.DoesNotContain(told, v => v.Kind == QuicApi.EventPathValidated);
        c.Receive(QuicPaths.ToClient(link, 501, [0x0b, 0x21, 0x01, 0xbb]), end, Probe);
        Assert.DoesNotContain(c.Events, v => v.Kind == QuicApi.EventStream && v.A == 33);
        Assert.Contains(c.Events, v => v.Kind == QuicApi.EventPathValidated && v.Flags == QuicApi.EfFailed);
    }

    /// <summary>
    /// A path is validated once at a time (RFC 9000 8.2.1): a second packet from a new address while the server's challenge
    /// there waits for its answer starts no second validation, so the answer to the first challenge still validates it.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.2.2-2#2")]
    public void ValidatesAPathOnceWhileItsChallengeRuns()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        QuicPath there = QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere);
        byte[] padding = new byte[400];
        int mark = link.Wire.Count;
        s.Receive(QuicPaths.ToServer(link, 500, [0x1a, .. RandomNumberGenerator.GetBytes(8), .. padding]), link.Now, there);
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        byte[] asked = QuicPaths.FramesOf(link, false, 0x1a, mark).Single(f => QuicPaths.Same(f.Path.Remote, there.Remote)).Frame.Data!;
        s.Receive(QuicPaths.ToServer(link, 501, [0x1a, .. RandomNumberGenerator.GetBytes(8), .. padding]), link.Now, there);
        int told = s.Events.Count;
        s.Receive(QuicPaths.ToServer(link, 502, [0x1b, .. asked]), link.Now, there);
        QuicSeen validated = Assert.Single(QuicPaths.News(s, told), v => v.Kind == QuicApi.EventPathValidated);
        Assert.Equal(0u, validated.Flags);
    }

    /// <summary>
    /// A server whose client sends non-probing data to its preferred address before that path is validated moves there as
    /// the validation ends - on the answer itself, a probing packet (RFC 9000 9.6.2-2) - not waiting for more data.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.6.2-2")]
    public void MovesToItsPreferredAddressAsItsValidationEnds()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        byte[] preferredId = s.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1).Data!;
        QuicPath there = QuicPaths.Path(QuicPaths.ServerPreferred, QuicLink.ClientPath.Local);
        byte[] padding = new byte[400];
        int mark = link.Wire.Count;
        s.Receive(QuicPaths.ToServer(link, 500, [0x1a, .. RandomNumberGenerator.GetBytes(8), .. padding], preferredId), link.Now, there);
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        byte[] asked = QuicPaths.FramesOf(link, false, 0x1a, mark).Single(f => QuicPaths.Same(f.Path.Local, QuicPaths.ServerPreferred)).Frame.Data!;
        int told = s.Events.Count;
        s.Receive(QuicPaths.ToServer(link, 501, [0x01, .. padding], preferredId), link.Now, there);   // data: not moved yet
        Assert.DoesNotContain(QuicPaths.News(s, told), v => v.Kind == QuicApi.EventMigrated);
        s.Receive(QuicPaths.ToServer(link, 502, [0x1b, .. asked], preferredId), link.Now, there);     // the answer alone
        QuicSeen moved = Assert.Single(QuicPaths.News(s, told), v => v.Kind == QuicApi.EventMigrated);
        Assert.Equal(QuicApi.EfPeer, moved.Flags);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(moved).Local, QuicPaths.ServerPreferred));
    }

    /// <summary>
    /// A path left receive-only (the server's original address after the client moved to its preferred one) takes no ID
    /// when a NEW_CONNECTION_ID comes - it sends nothing - so the client, holding two of the server's IDs (its limit), has
    /// the new one unused, for a probe.
    /// </summary>
    [Fact]
    public void LeavesTheIdsOfAPathLeftReceiveOnlyFree()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false, limit: 2, flags: QuicApi.CfPreferred);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicPaths.Drive(link);
        QuicEndpoint c = link.Client;
        int left = QuicPaths.SlotOf(c, QuicLink.ClientPath);
        Assert.Equal(0x4001u, QuicPaths.PathFlags(c, left));
        Assert.Equal(0, QuicPaths.PeerIdOf(c, left));
        Assert.Equal(0, c.Probe(QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerPreferred), link.Now));
    }

    /// <summary>
    /// A closing connection sends its CONNECTION_CLOSE on the active path alone (RFC 9000 10.2.1): a probe's challenge
    /// owed on another path goes nowhere once the client closes, and an answer owed on the active path neither goes nor
    /// expands the close's datagram to 1,200 octets (path frames' padding: a close carries none).
    /// </summary>
    [Fact]
    public void SendsOnlyItsCloseOnceClosing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.Probe(Probe, link.Now));
        c.Receive(QuicPaths.ToClient(link, 900, [0x1a, .. RandomNumberGenerator.GetBytes(8)]), link.Now);   // an answer owed
        Assert.Equal(0, c.Close(0x100, application: true));
        int mark = link.Wire.Count;
        List<(byte[] Datagram, QuicPath Path)> sent = c.SendAll(link.Now);
        foreach ((byte[] d, QuicPath p) in sent)
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.NotEmpty(sent);
        Assert.All(sent, x => Assert.True(QuicPaths.Same(x.Path.Local, QuicLink.ClientPath.Local)));
        Assert.All(sent, x => Assert.True(x.Datagram.Length < 1200, $"{x.Datagram.Length}"));
        Assert.Empty(QuicPaths.FramesOf(link, true, 0x1a, mark));
        Assert.Empty(QuicPaths.FramesOf(link, true, 0x1b, mark));
    }

    /// <summary>
    /// A packet whose frames close the connection moves it nowhere: a non-probing packet from a new address retiring an ID
    /// never issued (a PROTOCOL_VIOLATION, 19.16-7) closes the server, whose CONNECTION_CLOSE goes on the path it was on;
    /// one carrying the client's own CONNECTION_CLOSE - its frames taken whole, no error among them - drains it (10.2.2-3),
    /// and it sends nothing. In neither is a validation drawn there or a move made to the address.
    /// </summary>
    /// <param name="peerClosed">The packet carries the client's CONNECTION_CLOSE, not a frame that breaks the rules.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9000-19.16-7")]
    public void ClosesOnThePathItWasOn(bool peerClosed)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        HttpAsmAddress elsewhere = QuicPaths.V4(192, 0, 2, 1, 50001);
        byte[] frames = peerClosed ? [0x1c, 0x00, 0x00, 0x00] : [0x19, 0x3f];
        s.Receive(QuicPaths.ToServer(link, 500, frames), link.Now, QuicPaths.Path(QuicPaths.ServerAddress, elsewhere));
        Assert.Equal(peerClosed ? QuicApi.StateDraining : QuicApi.StateClosing, s.State);
        List<(byte[] Datagram, QuicPath Path)> sent = s.SendAll(link.Now);
        if (peerClosed)
        {
            Assert.Empty(sent);
        }
        else
        {
            Assert.NotEmpty(sent);
        }

        Assert.All(sent, x => Assert.True(QuicPaths.Same(x.Path.Remote, QuicLink.ClientPath.Local)));
        Assert.Equal(QuicPaths.SlotOf(s, QuicLink.ServerPath), QuicPaths.ActiveSlot(s));
    }

    /// <summary>
    /// A path is probed once: httpasm_quic_probe of a path being validated answers 0 and sends no second challenge (the
    /// first goes again on its own timer), and of a path validated answers 0 and sends nothing at all.
    /// </summary>
    [Fact]
    public void ProbesAPathOnce()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.Probe(Probe, link.Now));
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Single(QuicPaths.FramesOf(link, true, 0x1a, mark));
        Assert.Equal(0, c.Probe(Probe, link.Now));                          // under way: nothing new
        mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Empty(QuicPaths.FramesOf(link, true, 0x1a, mark));
        QuicPaths.Drive(link);                                              // its timer sends it again; answered
        Assert.Contains(c.Events, v => v.Kind == QuicApi.EventPathValidated && v.Flags == 0);
        Assert.Equal(0, c.Probe(Probe, link.Now));                          // validated: nothing at all
        mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Empty(QuicPaths.FramesOf(link, true, 0x1a, mark));
    }

    /// <summary>
    /// A client neither probes nor moves before its handshake is confirmed (RFC 9000 9-2) - even holding an unused ID of
    /// the server's (the preferred address's, from its transport parameters): connected, its HANDSHAKE_DONE not come, both
    /// calls answer -1 and make no path.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9-2")]
    public void RefusesToMoveBeforeConfirmationThoughAnIdIsThere()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        foreach ((byte[] d, QuicPath p) in link.Server!.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        Assert.Equal(QuicApi.StateConnected, c.State);                     // complete; HANDSHAKE_DONE not sent yet
        Assert.Equal(-1, c.Probe(Probe, link.Now));
        Assert.Equal(-1, c.Migrate(Probe, link.Now));
        Assert.Equal(-1, QuicPaths.SlotOf(c, Probe));
    }

    /// <summary>
    /// A client owes no NEW_TOKEN after its own move, even given a token key (a server's setting: config.token_key): only a
    /// server sends one (RFC 9000 19.7) - the client sends none, and the server, which would close on one, stays open.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.3-7")]
    public void OwesNoTokenAfterItsOwnMove()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false, more: c => c->TokenKey = server.TokenKey);
        using QuicLink link = QuicPaths.Connected(client, server);
        int mark = link.Wire.Count;
        Assert.Equal(0, link.Client.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
        QuicPaths.Drive(link);
        Assert.Contains(link.Client.Events, v => v.Kind == QuicApi.EventPathValidated && v.Flags == 0);
        Assert.Empty(QuicPaths.FramesOf(link, true, 0x07, mark));
        Assert.Equal(QuicApi.StateConnected, link.Server!.State);
    }

    /// <summary>Compares addresses octet for octet (xUnit's sequence assertions).</summary>
    private sealed class AddressComparer : IEqualityComparer<HttpAsmAddress>
    {
        /// <summary>Whether two addresses are alike.</summary>
        /// <param name="x">One.</param>
        /// <param name="y">The other.</param>
        /// <returns>Whether they are.</returns>
        public bool Equals(HttpAsmAddress x, HttpAsmAddress y) => QuicPaths.Same(x, y);

        /// <summary>A hash of an address (its port: enough for a few).</summary>
        /// <param name="a">The address.</param>
        /// <returns>The hash.</returns>
        public int GetHashCode(HttpAsmAddress a) => a.Port;
    }

    /// <summary>
    /// The random source failing at a path's draw ends the connection with INTERNAL_ERROR, as anywhere it is needed: an ID
    /// issued at confirmation; a new path's challenge; the old path's poke when the peer moves to a path being validated;
    /// a challenge sent again (each with data of its own: RFC 9000 8.2.1-4); the challenge of the server's preferred
    /// address.
    /// </summary>
    /// <param name="what">The draw.</param>
    [Theory]
    [InlineData("an id")]
    [InlineData("a new path's challenge")]
    [InlineData("the old path's poke")]
    [InlineData("a challenge sent again")]
    [InlineData("the preferred address's challenge")]
    public void FailsWhenTheRandomSourceFails(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        bool preferred = what == "the preferred address's challenge";
        using QuicSide server = preferred ? QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred) : QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false, ids: preferred ? 1u : 4u, flags: preferred ? QuicApi.CfPreferred : 0);
        if (what is "an id" or "the preferred address's challenge")
        {
            // the server's datagrams held once the client is connected: they bring HANDSHAKE_DONE, confirmation's draws
            List<byte[]> held = [];
            using var link = new QuicLink(client, server);
            link.Tamper = (fromClient, d) =>
            {
                if (!fromClient && link.Client.State == QuicApi.StateConnected)
                {
                    held.Add(d);
                    return null;
                }

                return d;
            };
            link.Run();
            Assert.Equal(QuicApi.StateConnected, link.Client.State);
            Assert.NotEmpty(held);
            client.Random.Broken = true;
            foreach (byte[] d in held)
            {
                link.Client.Receive(d, link.Now);
            }

            Assert.Equal(InternalError, Closed(link.Client));
            return;
        }

        using QuicLink connected = QuicPaths.Connected(client, server);
        QuicEndpoint c = connected.Client, s = connected.Server!;
        switch (what)
        {
            case "a new path's challenge":
                server.Random.Broken = true;
                s.Receive(QuicPaths.ToServer(connected, 400, [0x01]), connected.Now, QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere));
                Assert.Equal(InternalError, Closed(s));
                break;
            case "the old path's poke":
                Assert.Equal(0, c.Probe(Probe, connected.Now));
                foreach ((byte[] d, QuicPath p) in c.SendAll(connected.Now))
                {
                    connected.Cross(true, d, p);
                }

                Assert.Equal(0, c.Migrate(Probe, connected.Now));
                server.Random.Broken = true;
                long stream = c.OpenStream();
                Assert.Equal(0, c.Write((ulong)stream, [1], fin: true));
                foreach ((byte[] d, QuicPath p) in c.SendAll(connected.Now))
                {
                    connected.Cross(true, d, p);
                }

                Assert.Equal(InternalError, Closed(s));
                break;
            default:
                Assert.Equal(0, c.Probe(Probe, connected.Now));
                Assert.NotEmpty(c.SendAll(connected.Now));
                client.Random.Broken = true;
                connected.Now = c.Deadline();
                c.Expire(connected.Now);
                Assert.Equal(InternalError, Closed(c));
                break;
        }
    }

    /// <summary>
    /// A probe or a move whose validation finds no randomness answers -1 and leaves the connection as it was: no slot left
    /// behind, the active path unchanged, the server ID it took free again - so once the source works the same calls do.
    /// </summary>
    [Fact]
    public void FailedCallsLeaveTheConnectionAsItWas()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 2);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        QuicPath away = QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress);
        int active = QuicPaths.ActiveSlot(c);
        client.Random.Broken = true;
        Assert.Equal(-1, c.Probe(Probe, link.Now));
        Assert.Equal(-1, QuicPaths.SlotOf(c, Probe));
        Assert.Equal(-1, c.Migrate(away, link.Now));
        Assert.Equal(-1, QuicPaths.SlotOf(c, away));
        Assert.Equal(active, QuicPaths.ActiveSlot(c));
        Assert.Equal(QuicApi.StateConnected, c.State);
        client.Random.Broken = false;
        Assert.Equal(0, c.Migrate(away, link.Now));                           // the one unused server ID taken again
        Assert.True(QuicPaths.Same(QuicPaths.SlotPath(c, QuicPaths.ActiveSlot(c)).Local, QuicPaths.ClientElsewhere));
    }

    /// <summary>
    /// An ID of ours is drawn until it differs from every one in use (RFC 9000 5.1-4#2): a server's random source giving the
    /// preferred address's ID the handshake ID's octets again is asked once more, and that ID is the second draw; a source
    /// that clashes four times in a row is not trusted with the connection - its accept refuses.
    /// </summary>
    /// <param name="clashes">The draws equal to the handshake ID.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [Requirement("RFC9000-5.1-4#2")]
    public void DrawsAnIdAgainWhenItClashes(int clashes)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] id = RandomNumberGenerator.GetBytes(8), next = RandomNumberGenerator.GetBytes(8);
        var script = new RandomScript().Then([RandomNumberGenerator.GetBytes(8), id, .. Enumerable.Repeat(id, clashes), next]);
        using QuicSide server = QuicPaths.Side(world, true, random: script, more: c =>
        {
            c->Params.Present |= 1UL << 0x0d;
            c->Params.PreferredIpv4[0] = 198;
            c->Params.PreferredIpv4Port = 443;
        });
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.Equal(Enumerable.Repeat(8, 2 + clashes), script.Lengths.Take(2 + clashes));
        if (clashes == 4)
        {
            Assert.Equal(-1, link.Accepted[0].StartAnswer);
            return;
        }

        Assert.Equal(QuicApi.StateConnected, link.Server!.State);
        Assert.Equal(id, link.Server.Scid);
        Assert.Equal(next, link.Server.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1).Data);
    }

    /// <summary>
    /// More challenges than the answers' queue holds (four) in one packet: the newest four are answered, each once (RFC
    /// 9000 8.2.2-4), the oldest gives way.
    /// (M4 step 12a) Each answer carries its challenge's data (RFC 9000 19.17-7); a flood of challenges costs four
    /// answers at most (21.9-4#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.2.2-4")]
    [Requirement("RFC9000-19.17-7", "RFC9000-21.9-4#1")]
    public void AnswersTheNewestFourChallenges()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        byte[][] asked = [.. Enumerable.Range(0, 5).Select(_ => RandomNumberGenerator.GetBytes(8))];
        s.Receive(QuicPaths.ToServer(link, 500, [.. asked.SelectMany(a => new byte[] { 0x1a }.Concat(a))]), link.Now);
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        List<string> answered = [.. QuicPaths.SentBy(link, false, mark)
            .SelectMany(p => p.Packet.Frames.Where(f => f.Type == 0x1b)).Select(f => Convert.ToHexString(f.Data!))];
        Assert.Equal(asked[1..].Select(Convert.ToHexString), answered);
    }

    /// <summary>
    /// A PATH_RESPONSE that answers no challenge of ours is ignored (RFC 9000 19.18-4's MAY not taken) - before a
    /// challenge was sent again and after - and the answer to the challenge sent before the latest still validates the path
    /// (8.2.1-4: each challenge's data its own, the one before kept).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.2.1-4")]
    public void IgnoresAnswersToNoChallengeOfItsOwn()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        int told = c.Events.Count;

        // the client's next PATH_CHALLENGE: its timers run (an ACK's deadline may come first) until one goes
        byte[] NextChallenge()
        {
            for (int i = 0; i < 8; i++)
            {
                foreach ((byte[] d, QuicPath _) in c.SendAll(link.Now))
                {
                    if (ChallengesIn(link, d) is [byte[] found])
                    {
                        return found;
                    }
                }

                link.Now = c.Deadline();
                c.Expire(link.Now);
            }

            throw new InvalidOperationException("no PATH_CHALLENGE went");
        }

        Assert.Equal(0, c.Probe(Probe, link.Now));
        byte[] first = NextChallenge();
        c.Receive(QuicPaths.ToClient(link, 600, [0x1b, .. RandomNumberGenerator.GetBytes(8)]), link.Now);
        Assert.Empty(QuicPaths.News(c, told));
        c.Receive(QuicPaths.ToClient(link, 599, [0x1b, 0, 0, 0, 0, 0, 0, 0, 0]), link.Now);   // no earlier challenge: its
        Assert.Empty(QuicPaths.News(c, told));                                                 // empty value answers none
        byte[] second = NextChallenge();
        Assert.NotEqual(first, second);
        c.Receive(QuicPaths.ToClient(link, 601, [0x1b, .. RandomNumberGenerator.GetBytes(8)]), link.Now);
        Assert.Empty(QuicPaths.News(c, told));
        c.Receive(QuicPaths.ToClient(link, 602, [0x1b, .. first]), link.Now);
        QuicSeen validated = Assert.Single(QuicPaths.News(c, told));
        Assert.Equal((QuicApi.EventPathValidated, 0u), (validated.Kind, validated.Flags));
        Assert.Equal(QuicApi.StateConnected, c.State);
    }

    /// <summary>
    /// An answer proves the size of the datagram its own challenge went in (RFC 9000 8.2.1-6): a server following a NAT
    /// rebinding challenges the new address in a small datagram (its amplification limit), the answer is held up, the
    /// challenge goes again - now in a full datagram, more having come - and then the late answer to the first arrives: the
    /// address is validated but not its MTU, so a third challenge, in a full datagram, follows, and PATH_VALIDATED is told
    /// only when that one is answered.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.2.1-6", "RFC9000-8.2.3-2", "RFC9000-8.2.1-4")]
    public void ProvesTheSizeOfTheChallengeAnswered()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        HttpAsmAddress home = QuicLink.ClientPath.Local, rebound = QuicPaths.V4(192, 0, 2, 1, 50001);
        link.Nat = a => QuicPaths.Same(a, home) ? rebound : a;
        int mark = link.Wire.Count, serverTold = s.Events.Count;
        List<(byte[] Datagram, QuicPath Path)> held = [];

        void ClientSends(bool deliver, int octets)
        {
            if (octets > 0)
            {
                Assert.Equal(0, c.Write((ulong)c.OpenStream(), new byte[octets], fin: true));
            }

            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                if (deliver)
                {
                    link.Cross(true, d, p);
                }
                else
                {
                    held.Add((d, p));
                }
            }
        }

        void ServerSends()
        {
            foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
            {
                link.Cross(false, d, p);
            }
        }

        ClientSends(true, 10);                                     // the move: a small datagram, a small allowance
        ulong first = link.Now;
        ServerSends();                                              // the poke, and the first challenge, small
        ClientSends(false, 0);                                      // the answers: held up
        ClientSends(true, 1500);                                    // more comes: the allowance grows
        link.Now = first + 1_024_000;                               // an unknown path's PTO: the challenges go again
        s.Expire(link.Now);
        ServerSends();
        foreach ((byte[] d, QuicPath p) in held)
        {
            link.Cross(true, d, p);                                // the late answer to the first
        }

        Assert.Equal([QuicApi.EventMigrated], QuicPaths.News(s, serverTold).Select(v => v.Kind));
        QuicPaths.Drive(link);
        List<(byte[] Data, int Size, int Datagram)> challenges = QuicPaths.Challenges(QuicPaths.SentBy(link, false, mark)
            .Where(p => QuicPaths.Same(p.Path.Remote, rebound)));
        Assert.Equal(3, challenges.Count);
        Assert.True(challenges[0].Size < 1200, $"{challenges[0].Size}");
        Assert.Equal([1200, 1200], challenges.Skip(1).Select(x => x.Size));
        Assert.Equal(3, challenges.Select(x => Convert.ToHexString(x.Data)).Distinct().Count());
        Assert.Equal([QuicApi.EventMigrated, QuicApi.EventPathValidated], QuicPaths.News(s, serverTold).Select(v => v.Kind));
    }

    /// <summary>
    /// Path news waits for room like every other event (httpasm.h's arrays): with the server's array at
    /// HTTPASM_QUIC_EVENTS_MIN, four streams' data fill the room of the call that moves it, so MIGRATED waits (the deadline
    /// is 0 meanwhile) and comes with the next call; likewise PATH_VALIDATED behind four more streams.
    /// </summary>
    [Fact]
    public void WaitsForRoomToTellPathNews()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        s.Capacity = QuicApi.EventsMin;
        HttpAsmAddress home = QuicLink.ClientPath.Local, rebound = QuicPaths.V4(192, 0, 2, 1, 50001);
        link.Nat = a => QuicPaths.Same(a, home) ? rebound : a;
        int serverTold = s.Events.Count;

        void FourStreams()
        {
            for (int i = 0; i < 4; i++)
            {
                Assert.Equal(0, c.Write((ulong)c.OpenStream(), new byte[120], fin: true));
            }

            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }
        }

        FourStreams();
        Assert.Empty(QuicPaths.News(s, serverTold));
        Assert.Equal(0UL, s.Deadline());
        s.Expire(link.Now);
        Assert.Equal([QuicApi.EventMigrated], QuicPaths.News(s, serverTold).Select(v => v.Kind));
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        FourStreams();                                              // the answers, with four streams more
        Assert.Equal([QuicApi.EventMigrated], QuicPaths.News(s, serverTold).Select(v => v.Kind));
        Assert.Equal(0UL, s.Deadline());
        s.Expire(link.Now);
        Assert.Equal([QuicApi.EventMigrated, QuicApi.EventPathValidated], QuicPaths.News(s, serverTold).Select(v => v.Kind));
    }

    /// <summary>A HANDSHAKE_DONE sent again after the client followed the preferred address (RFC 9000 13.3: it is resent
    /// until acknowledged) starts nothing again: no new path, no challenge.</summary>
    [Fact]
    public void FollowsThePreferredAddressOnce()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(QuicApi.EfPreferred, QuicPaths.News(c, 0)[0].Flags);
        int mark = link.Wire.Count, told = c.Events.Count;
        c.Receive(QuicPaths.ToClient(link, 700, [0x1e], QuicPaths.LiveId(c)), link.Now,
            QuicPaths.Path(QuicLink.ClientPath.Local, QuicPaths.ServerPreferred));
        Assert.Equal(QuicApi.StateConnected, c.State);
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Empty(QuicPaths.Challenges(QuicPaths.SentBy(link, true, mark)));
        Assert.Empty(QuicPaths.News(c, told));
    }

    /// <summary>An IPv6 client follows the server's IPv6 preferred address (RFC 9000 9.6.3-5: the family of its path),
    /// the IPv4 one beside it untouched.</summary>
    [Fact]
    [Requirement("RFC9000-9.6.3-5", "RFC9000-9.6.1-2")]
    public void FollowsTheIpv6PreferredAddress()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        HttpAsmAddress preferred = QuicPaths.V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08], 443);
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred, preferred);
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using QuicLink link = QuicPaths.Connected(client, server, QuicPaths.Path(QuicPaths.ClientV6, QuicPaths.ServerV6));
        QuicSeen moved = QuicPaths.News(link.Client, 0)[0];
        Assert.Equal((QuicApi.EventMigrated, QuicApi.EfPreferred), (moved.Kind, moved.Flags));
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(moved).Remote, preferred));
        Assert.DoesNotContain(QuicPaths.SentBy(link, true, 0), p => QuicPaths.Same(p.Path.Remote, QuicPaths.ServerPreferred));
    }

    /// <summary>
    /// (M4 step 12a) A loopback preferred address is never followed (RFC 9000 21.5.6-2: a server - or an attacker who forged
    /// its transport parameters - could aim the client at a service on its own host; #1's MAY, taken for the preferred
    /// address, which holds #2's SHOULD NOT): an IPv4 client given 127.0.0.1 or another address of 127.0.0.0/8, an IPv6
    /// client given ::1 or the IPv4-mapped ::ffff:127.0.0.1 - each a server reached at 198.51.100.7 or 2001:db8::7 -
    /// makes no path, tells nothing, and sends nothing anywhere but the server's address. The IPv6 client given another
    /// IPv4-mapped address follows it (the mapping alone is no loopback), and so it does 2001:db8::1 (::1's last octets
    /// behind other first ones: no loopback either).
    /// </summary>
    /// <param name="which">The preferred address's case.</param>
    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("127.8.9.10")]
    [InlineData("::1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::ffff:198.51.100.8")]
    [InlineData("2001:db8::1")]
    [Requirement("RFC9000-21.5.6-2#1", "RFC9000-21.5.6-2#2")]
    public void RefusesALoopbackPreferredAddress(string which)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        bool six = which.Contains(':');
        HttpAsmAddress preferred = which switch
        {
            "127.0.0.1" => QuicPaths.V4(127, 0, 0, 1, 443),
            "127.8.9.10" => QuicPaths.V4(127, 8, 9, 10, 443),
            "::1" => QuicPaths.V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 443),
            "::ffff:127.0.0.1" => QuicPaths.V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1], 443),
            "2001:db8::1" => QuicPaths.V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 443),
            _ => QuicPaths.V6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 8], 443),
        };
        using QuicSide server = six ? QuicPaths.PreferringServer(world, null, preferred) : QuicPaths.PreferringServer(world, preferred);
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using QuicLink link = six
            ? QuicPaths.Connected(client, server, QuicPaths.Path(QuicPaths.ClientV6, QuicPaths.ServerV6))
            : QuicPaths.Connected(client, server);
        HttpAsmAddress reached = six ? QuicPaths.ServerV6 : QuicPaths.ServerAddress;
        if (which is "::ffff:198.51.100.8" or "2001:db8::1")
        {
            // the control: not a loopback address, so the client validates a path to it (the network carries none there)
            Assert.Contains(QuicPaths.SentBy(link, true, 0), p => QuicPaths.Same(p.Path.Remote, preferred));
            return;
        }

        QuicPaths.Drive(link);
        Assert.Empty(QuicPaths.News(link.Client, 0));
        Assert.All(QuicPaths.SentBy(link, true, 0), p => Assert.True(QuicPaths.Same(p.Path.Remote, reached)));
    }

    /// <summary>
    /// The preferred address's ID (sequence 1) retired - by the server's Retire Prior To - or retired and forgotten before
    /// HANDSHAKE_DONE leaves the client no ID to move with: it stays, sending no challenge anywhere (RFC 9000 5.1.2-5: a
    /// retired ID is never used again).
    /// </summary>
    /// <param name="what">Retired, or retired and acknowledged.</param>
    [Theory]
    [InlineData("retired")]
    [InlineData("forgotten")]
    [Requirement("RFC9000-5.1.2-5")]
    public void StaysWhenThePreferredIdIsGone(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false, flags: QuicApi.CfPreferred);
        using var endpoint = QuicEndpoint.Connect(client, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        byte[] preferred = [198, 51, 100, 8, 0x01, 0xbb, .. new byte[16], 0, 0, 8, .. Enumerable.Repeat((byte)0x71, 8),
            .. Enumerable.Repeat((byte)0x44, 16)];
        using var server = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id),
            (0x02, Enumerable.Repeat((byte)0x33, 16).ToArray()), (0x01, TlsQuic.Varint(30_000)), (0x04, TlsQuic.Varint(1 << 20)),
            (0x0d, preferred)));
        endpoint.Receive(server.Answer(flight, odcid, endpoint.Scid), 1_030_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        (byte[] secret, int suite) = server.ApplicationSecret();
        byte[] Packet(ulong pn, byte[] frames) =>
            QuicWire.Short(QuicApi.V1, endpoint.Scid, pn, [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]], suite, secret);
        byte[] ncid = [0x18, 0x02, 0x02, 0x08, .. Enumerable.Repeat((byte)0x72, 8), .. Enumerable.Repeat((byte)0x55, 16)];
        if (what == "retired")
        {
            endpoint.Receive(Packet(0, [.. ncid, 0x1e]), 1_040_000);
        }
        else
        {
            endpoint.Receive(Packet(0, ncid), 1_040_000);
            Assert.NotEmpty(endpoint.SendAll(1_040_000));          // its RETIRE_CONNECTION_ID frames
            endpoint.Receive(Packet(1, [.. QuicPaths.Ack(QuicPaths.NextPn(endpoint) - 1), 0x1e]), 1_050_000);
        }

        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.All(endpoint.SendAll(1_060_000), x => Assert.False(QuicPaths.Same(x.Path.Remote, QuicPaths.ServerPreferred)));
        Assert.Empty(QuicPaths.News(endpoint, 0));

        // and no slot is left for it: the one made for the move is given back
        Assert.DoesNotContain(Enumerable.Range(0, 4), i => QuicPaths.PathFlags(endpoint, i) != 0
            && QuicPaths.Same(QuicPaths.SlotPath(endpoint, i).Remote, QuicPaths.ServerPreferred));
    }

    /// <summary>
    /// The server moves to its preferred address only once that path is validated (RFC 9000 9.6.2-2): the client's first
    /// datagram there after its own move - its answer to the server's challenge - is lost, so its later data arrives at the
    /// preferred address on a path not yet validated; the server waits, its challenge goes again, and on the answer it moves
    /// (MIGRATED, EF_PEER). Meanwhile the client still takes what the server sends from its original address.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.6.2-2")]
    public void MovesToItsPreferredAddressOnceValidated()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using var link = new QuicLink(client, server);
        int toPreferred = 0;
        QuicPaths.Drive(link, horizon: 500_000, deliver: (fromClient, _, p) =>
            !(fromClient && QuicPaths.Same(p.Remote, QuicPaths.ServerPreferred) && ++toPreferred == 2));
        Assert.Empty(QuicPaths.News(link.Server!, 0));             // not moved: its path is not validated
        QuicEndpoint c = link.Client, s = link.Server!;
        Assert.Equal(QuicApi.EfPreferred, QuicPaths.News(c, 0)[0].Flags);
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, "late"u8.ToArray(), fin: true));
        QuicPaths.Drive(link);
        QuicSeen moved = Assert.Single(QuicPaths.News(s, 0), v => v.Kind == QuicApi.EventMigrated);
        Assert.Equal(QuicApi.EfPeer, moved.Flags);
        Assert.True(QuicPaths.Same(QuicPaths.PathOf(moved).Local, QuicPaths.ServerPreferred));
        Assert.Equal("late"u8.ToArray(), s.Delivered((ulong)stream).Data);
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventPathValidated && (v.Flags & QuicApi.EfFailed) != 0);
    }

    /// <summary>A client moves only by its own choice: the server's non-probing packet arriving on a path the client
    /// probed (validated, not active) moves nothing.</summary>
    [Fact]
    public void NeverMovesOnTheServersPackets()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.Probe(Probe, link.Now));
        QuicPaths.Drive(link);
        int told = c.Events.Count;
        c.Receive(QuicPaths.ToClient(link, 800, [0x01]), link.Now, Probe);
        Assert.Empty(QuicPaths.News(c, told));
        Assert.True(QuicPaths.Same(QuicPaths.SlotPath(c, QuicPaths.ActiveSlot(c)).Local, QuicLink.ClientPath.Local));
    }

    /// <summary>
    /// A 0-RTT packet that still opens after the handshake (the server keeps the 0-RTT key a while) makes no path from a
    /// new address: a new path is a 1-RTT packet's (the handshake runs on the path it started on) - its data is not taken.
    /// </summary>
    [Fact]
    public void TakesNoNewPathFor0RttPackets()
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
            Assert.Equal(QuicApi.StateConnected, first.Client.State);
            // (7c) the session saved as its ticket came: the ticket's octets lie in the datagram that carried it
            session = first.Client.Sessions[0];
            world.Tickets.Server.Now += 1000;
            world.Tickets.Client.Now += 1000;
            later = first.Now + 1_000_000;
        }

        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        link.Run();
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, link.Client.Events.Single(e => e.Kind == QuicApi.EventConnected).Flags);
        (byte[] secret, int suite) = link.Secrets[(true, 1, true)];
        QuicEndpoint s = link.Server!;
        byte[] frame = [0x0b, 0x04, 5, .. "early"u8];
        byte[] packet = QuicWire.Long(1, QuicApi.V1, s.Scid, link.Client.Scid, [], 90, [.. frame, .. new byte[24]], suite, secret);
        QuicPath elsewhere = QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere);
        s.Receive(packet, link.Now, elsewhere);
        Assert.Equal(-1, QuicPaths.SlotOf(s, elsewhere));
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventStream && v.A == 4);
    }

    /// <summary>
    /// The amplification limit on a new path counts everything that came on it (RFC 9000 8.1-4#2, 9.3-4#2): a client whose
    /// NAT rebinds sends two datagrams before the server answers; the server, with plenty to send, sends that address no more
    /// than three times both - and nearly all of it, so the second datagram counted too.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1-4#1", "RFC9000-8.1-4#2", "RFC9000-9.3-4#2", "RFC9000-9.3-4#1")]
    public void CountsEverythingThatCameOnANewPath()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        HttpAsmAddress home = QuicLink.ClientPath.Local, rebound = QuicPaths.V4(192, 0, 2, 1, 50001);
        link.Nat = a => QuicPaths.Same(a, home) ? rebound : a;
        long received = 0;
        for (int i = 0; i < 2; i++)
        {
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), new byte[100], fin: true));
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                received += d.Length;
                link.Cross(true, d, p);
            }
        }

        Assert.Equal(0, s.Write((ulong)s.OpenStream(), new byte[20_000], fin: true));
        long sent = 0;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
            if (QuicPaths.Same(p.Remote, rebound))
            {
                sent += d.Length;
            }
        }

        Assert.True(sent <= 3 * received, $"{sent} octets sent for {received} received");
        Assert.True(sent > 3 * received - 100, $"{sent} octets sent for {received} received");
    }

    /// <summary>
    /// The amplification limit ends with the address's validation (RFC 9000 8.1-4#1 binds the server only "prior to
    /// validating"; 9.3.1): a server whose NAT-rebound client sent two small datagrams spends three times them on the new
    /// address, its first, small challenge among them; the answer comes in a small datagram of its own (as a peer whose own
    /// limit leaves no room to expand it sends one: 8.2.2-3), and from then on the server sends in datagrams of the path's
    /// 1,200 octets - its second challenge, expanded to prove them (8.2.1-6), and the rest of its data, far past three
    /// times all that came.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1-4#1")]
    public void LiftsTheLimitOnceTheAddressIsValidated()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        HttpAsmAddress home = QuicLink.ClientPath.Local, rebound = QuicPaths.V4(192, 0, 2, 1, 50001);
        link.Nat = a => QuicPaths.Same(a, home) ? rebound : a;
        long received = 0;
        for (int i = 0; i < 2; i++)
        {
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), new byte[100], fin: true));
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                received += d.Length;
                link.Cross(true, d, p);
            }
        }

        int mark = link.Wire.Count;
        Assert.Equal(0, s.Write((ulong)s.OpenStream(), new byte[20_000], fin: true));
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        byte[] asked = QuicPaths.FramesOf(link, false, 0x1a, mark).Single(f => QuicPaths.Same(f.Path.Remote, rebound)).Frame.Data!;
        byte[] answer = QuicPaths.ToServer(link, 500, [0x1b, .. asked]);
        Assert.True(answer.Length < 100, $"{answer.Length}");
        received += answer.Length;
        s.Receive(answer, link.Now, QuicPaths.Path(QuicPaths.ServerAddress, rebound));
        mark = link.Wire.Count;
        QuicCc.Unhold(s, link.Now);                                     // (5b: the limit is the subject, not the window)
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> toRebound =
            [.. QuicPaths.SentBy(link, false, mark).Where(p => QuicPaths.Same(p.Path.Remote, rebound))];
        Assert.Equal(1200, Assert.Single(QuicPaths.Challenges(toRebound)).Size);
        long sent = toRebound.Select(p => p.Datagram).Distinct().Sum(i => (long)link.Wire[i].Datagram.Length);
        Assert.True(sent > 3 * received + 10_000, $"{sent} octets sent for {received} received");
    }

    /// <summary>
    /// The way back's poke runs on through another move (RFC 9000 9.3.3-4; 8.2.1-3: a challenge goes again only at its own
    /// time): the client's NAT rebinds it to a second address - the server follows, poking the first - then back to the
    /// first, which the server, having validated it in full, takes again at once, its poke still under way; then to a
    /// third: leaving the first address as its way back again, the server keeps that poke as it was - no new
    /// PATH_CHALLENGE goes there, only the third address's own.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.3.3-4")]
    public void KeepsItsPokeOfTheWayBackThroughAnotherMove()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        HttpAsmAddress home = QuicLink.ClientPath.Local;
        HttpAsmAddress second = QuicPaths.V4(192, 0, 2, 1, 50001), third = QuicPaths.V4(192, 0, 2, 2, 50002);

        // A step: the client's data comes from the address given (its NAT's doing), the server follows it there, and what
        // the server sends is lost - so no challenge is answered, and every poke stays under way. Answers the wire's mark
        // before the step.
        int Step(HttpAsmAddress from)
        {
            link.Nat = a => QuicPaths.Same(a, home) ? from : a;
            int before = link.Wire.Count;
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), [1], fin: true));
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
            {
                QuicPaths.Lose(link, false, d, p);
            }

            Assert.True(QuicPaths.Same(QuicPaths.SlotPath(s, QuicPaths.ActiveSlot(s)).Remote, from), "the server stayed");
            return before;
        }

        int first = Step(second);
        Assert.Contains(QuicPaths.FramesOf(link, false, 0x1a, first), f => QuicPaths.Same(f.Path.Remote, home));
        Step(home);
        int last = Step(third);
        List<(QuicModel.Frame Frame, QuicPath Path, byte[] Dcid)> challenges = QuicPaths.FramesOf(link, false, 0x1a, last);
        Assert.Contains(challenges, f => QuicPaths.Same(f.Path.Remote, third));
        Assert.DoesNotContain(challenges, f => QuicPaths.Same(f.Path.Remote, home));
    }

    /// <summary>
    /// NEW_CONNECTION_ID is a probing frame (RFC 9000 9.1), as PATH_CHALLENGE and PADDING are: a packet from a new address
    /// carrying the three alone moves the server nowhere - the challenge is answered there, the active path kept, no
    /// MIGRATED told - and the connection takes the ID and goes on.
    /// </summary>
    [Fact]
    public void TakesANewConnectionIdAsProbing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, limit: 8);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        int active = QuicPaths.ActiveSlot(s), told = s.Events.Count, mark = link.Wire.Count;
        HttpAsmAddress elsewhere = QuicPaths.V4(192, 0, 2, 1, 50001);
        byte[] newId = [0x18, 0x10, 0x00, 8, .. Enumerable.Repeat((byte)0x61, 8), .. Enumerable.Repeat((byte)0xb1, 16)];
        byte[] challenge = [0x1a, 1, 2, 3, 4, 5, 6, 7, 8];
        s.Receive(QuicPaths.ToServer(link, 500, [.. newId, .. challenge]), link.Now, QuicPaths.Path(QuicPaths.ServerAddress, elsewhere));
        Assert.Equal(QuicApi.StateConnected, s.State);
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            QuicPaths.Lose(link, false, d, p);
        }

        Assert.Equal(active, QuicPaths.ActiveSlot(s));
        Assert.DoesNotContain(QuicPaths.News(s, told), v => v.Kind == QuicApi.EventMigrated);
        Assert.Contains(QuicPaths.FramesOf(link, false, 0x1b, mark),
            f => QuicPaths.Same(f.Path.Remote, elsewhere) && f.Frame.Data!.SequenceEqual(challenge[1..]));
    }

    /// <summary>A server with no address token key owes no NEW_TOKEN after a client's address is validated (RFC 9000 9.3-7
    /// is a SHOULD it cannot keep: it has no key to seal one).</summary>
    [Fact]
    public void SendsNoTokenWithoutAKey()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, tokenKey: false);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        HttpAsmAddress home = QuicLink.ClientPath.Local, rebound = QuicPaths.V4(192, 0, 2, 1, 50001);
        link.Nat = a => QuicPaths.Same(a, home) ? rebound : a;
        int mark = link.Wire.Count, serverTold = link.Server!.Events.Count;
        Assert.Equal(0, link.Client.Write((ulong)link.Client.OpenStream(), [1], fin: true));
        QuicPaths.Drive(link);
        Assert.Contains(QuicPaths.News(link.Server, serverTold), v => v.Kind == QuicApi.EventPathValidated && v.Flags == 0);
        Assert.Empty(QuicPaths.FramesOf(link, false, 0x07, mark));
    }
}
