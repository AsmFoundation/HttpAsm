namespace HttpAsm.Tests;

/// <summary>
/// DPLPMTUD of M4 step 4c (RFC 8899 as RFC 9000 14.3 adapts it): each side searches its active path from 1,200 octets
/// (BASE_PLPMTU) toward the link MTU less the IP and UDP headers (MAX_PLPMTU, capped by the peer's max_udp_payload_size),
/// trying MAX_PLPMTU first and then a binary search below each failure; a probe is a 1-RTT packet of PING and PADDING alone
/// in a datagram of its own, failed after its PROBE_TIMER (a second at least), and no probe goes while no data does. The
/// network here is <see cref="QuicLink"/> with a path MTU (<see cref="QuicLink.PathMtu"/>: a larger datagram is lost, as on a
/// real path), and every datagram on the wire is opened and judged.
/// </summary>
public sealed unsafe class QuicPmtuTests
{
    /// <summary>A DPLPMTUD state: SEARCH_COMPLETE (quic/conn.inc's MS_COMPLETE).</summary>
    private const int Complete = 2;

    /// <summary>A DPLPMTUD state: SEARCHING.</summary>
    private const int Searching = 1;

    /// <summary>A connected link of two sides of a link MTU (IPv4 unless <paramref name="at"/> says).</summary>
    /// <param name="world">The world.</param>
    /// <param name="mtu">config.mtu on both sides (when this makes them).</param>
    /// <param name="pathMtu">The network's path MTU (0: any datagram crosses), from the start.</param>
    /// <param name="server">The server's configuration, made by the caller (null: one of <paramref name="mtu"/>).</param>
    /// <param name="client">The client's (null: one of <paramref name="mtu"/>).</param>
    /// <param name="at">The client's first path (null: IPv4).</param>
    /// <param name="delay">The network's one-way delay, microseconds (0: the link's 10 ms).</param>
    /// <param name="idle">The sides this makes announce the harness's idle timeout (30 s); false: none - for a test that
    /// waits out DPLPMTUD's 600-second raise timer, or leaves the link quiet for longer than 30 seconds (M4 step 4d: the
    /// idle timeout would end the connection first).</param>
    /// <returns>The link, run until quiet, and the configurations to dispose after it.</returns>
    private static (QuicLink Link, QuicSide Client, QuicSide Server) Linked(QuicWorld world, uint mtu, int pathMtu = 0,
        QuicSide? server = null, QuicSide? client = null, QuicPath? at = null, ulong delay = 0, bool idle = true)
    {
        QuicSide s = server ?? QuicPaths.Side(world, true, mtu: mtu, more: idle ? null : NoIdle);
        QuicSide c = client ?? QuicPaths.Side(world, false, mtu: mtu, more: idle ? null : NoIdle);
        var link = new QuicLink(c, s, at: at) { PathMtu = pathMtu };
        if (delay != 0)
        {
            link.Delay = delay;
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server?.State == QuicApi.StateConnected, link.Describe());
        return (link, c, s);
    }

    /// <summary>A configuration that announces no max_idle_timeout (M4 step 4d: RFC 9000 10.1 - neither side then times
    /// out): what <see cref="Linked"/> makes for its tests that leave a link quiet past the harness's 30 seconds.</summary>
    /// <param name="c">The configuration.</param>
    private static void NoIdle(QuicConfig* c)
    {
        c->Params.MaxIdleTimeout = 0;
        c->Params.Present &= ~(1UL << 0x01);
    }

    /// <summary>A configuration that takes DATAGRAM frames (RFC 9221) of any size, of a link MTU.</summary>
    /// <param name="world">The world.</param>
    /// <param name="server">The server's role.</param>
    /// <param name="mtu">config.mtu.</param>
    /// <returns>The configuration.</returns>
    private static QuicSide WithDatagrams(QuicWorld world, bool server, uint mtu) =>
        QuicPaths.Side(world, server, mtu: mtu, more: c =>
        {
            c->Params.MaxDatagramFrameSize = 65535;
            c->Params.Present |= 1UL << 0x20;
        });

    /// <summary>
    /// The link run with data flowing both ways - each round both sides write a few octets on a stream of their own, so
    /// neither is idle (a DPLPMTUD sender probes only when data went since its last probe) - every burst crossing, the clock
    /// a round on, the timers due run; until <paramref name="done"/> holds or the rounds run out. Each datagram's send time
    /// is kept by its wire index.
    /// </summary>
    /// <param name="link">The link.</param>
    /// <param name="done">When to stop.</param>
    /// <param name="times">The send times, by wire index (added to).</param>
    /// <param name="rounds">The most rounds.</param>
    private static void Chatter(QuicLink link, Func<bool> done, Dictionary<int, ulong> times, int rounds = 2000)
    {
        QuicEndpoint c = link.Client, s = link.Server!;
        long mine = c.OpenStream(), theirs = s.OpenStream();
        for (int r = 0; r < rounds && !done(); r++)
        {
            Assert.Equal(0, c.Write((ulong)mine, new byte[16]));
            Assert.Equal(0, s.Write((ulong)theirs, new byte[16]));
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                times[link.Wire.Count] = link.Now;
                link.Cross(true, d, p);
            }

            link.Capture();
            link.Now += link.Delay;
            foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
            {
                times[link.Wire.Count] = link.Now;
                link.Cross(false, d, p);
            }

            link.Capture();
            link.Now += link.Delay;
            if (c.Deadline() <= link.Now)
            {
                c.Expire(link.Now);
            }

            if (s.Deadline() <= link.Now)
            {
                s.Expire(link.Now);
            }
        }
    }

    /// <summary>The DPLPMTUD probes a side sent from datagram <paramref name="from"/> on: datagrams of one 1-RTT packet holding
    /// PING and PADDING alone.</summary>
    /// <param name="link">The link.</param>
    /// <param name="fromClient">The client's (else the server's).</param>
    /// <param name="from">The first datagram's index.</param>
    /// <returns>Each probe's datagram index and octets.</returns>
    private static List<(int Datagram, int Size)> Probes(QuicLink link, bool fromClient, int from = 0) =>
        [.. QuicPaths.Packets(link, from)
            .GroupBy(p => p.Datagram)
            .Where(g => g.First().FromClient == fromClient && g.Count() == 1 && g.First().Packet.Header.Type == 3
                && g.First().Packet.Frames.Any(f => f.Type == 0x01) && g.First().Packet.Frames.All(f => f.Type is 0x00 or 0x01))
            .Select(g => (g.Key, link.Wire[g.Key].Datagram.Length))];

    /// <summary>The packet number of a datagram's one packet on the wire.</summary>
    /// <param name="link">The link.</param>
    /// <param name="datagram">The datagram's index.</param>
    /// <returns>Its packet's number.</returns>
    private static ulong PnOf(QuicLink link, int datagram) => QuicPaths.Packets(link, datagram).First(p => p.Datagram == datagram).Packet.Pn;

    /// <summary>An ACK frame acknowledging one packet number alone.</summary>
    /// <param name="pn">The number.</param>
    /// <returns>The frame.</returns>
    private static byte[] AckOne(ulong pn) => [0x02, .. TlsQuic.Varint(pn), 0x00, 0x00, 0x00];

    /// <summary>The active path's DPLPMTUD of a side.</summary>
    /// <param name="e">The side.</param>
    /// <returns>Its state, PLPMTU, MAX_PLPMTU and timer.</returns>
    private static (int State, uint Mtu, uint Max, ulong At) Pmtu(QuicEndpoint e) => QuicPaths.Pmtu(e, QuicPaths.ActiveSlot(e));

    /// <summary>
    /// On a path that carries the link's MTU, each side's first probe tries MAX_PLPMTU at once (the link MTU 1,500 less
    /// IPv4's and UDP's 28: 1,472) as soon as the handshake completes on a path BASE_PLPMTU holds (1,200: RFC 9000 14.3-2,
    /// RFC 8899 5.1.2-2.8): one probe each - a datagram of its own, PING and PADDING alone, no data to resend (8899
    /// 3-3.4#1) - whose acknowledgment (3-3.3, 4.2-2) raises the PLPMTU there and ends the search with no raise timer left,
    /// nothing being above. The MPS primitive (httpasm_quic_max_datagram: 8899 4.4-4, 3-5.2) says 1,472 then, and data goes
    /// in datagrams of that size (RFC 9000 14.2-3). (M4 step 12a) A probe is padded one way alone - PADDING frames (RFC 8899
    /// 4.1-6's MAY, taken).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-14.2-2#1", "RFC9000-14.3-2", "RFC9000-14.2-3", "RFC8899-5.1.2-2.8", "RFC8899-3-3.3", "RFC8899-3-3.4#1",
        "RFC8899-4.4-4", "RFC8899-3-5.2", "RFC8899-3-3.5#1", "RFC8899-4.2-2", "RFC8899-3-3.2#1", "RFC8899-4.1-7", "RFC8899-4.1-6")]
    public void FindsTheLinkMtu()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500);
        using (client)
        using (server)
        using (link)
        {
            foreach ((bool isClient, QuicEndpoint e) in new[] { (true, link.Client), (false, link.Server!) })
            {
                Assert.Equal(1472, e.MaxDatagram);
                Assert.Equal((Complete, 1472u, 1472u, ulong.MaxValue), Pmtu(e));
                Assert.Equal(1472, Assert.Single(Probes(link, isClient)).Size);
            }

            int mark = link.Wire.Count;
            long stream = link.Client.OpenStream();
            Assert.Equal(0, link.Client.Write((ulong)stream, new byte[10_000], fin: true));
            QuicPaths.Drive(link);
            List<int> sizes = [.. link.Wire.Skip(mark).Where(w => w.FromClient).Select(w => w.Datagram.Length)];
            Assert.All(sizes, n => Assert.True(n <= 1472, $"{n}"));
            Assert.True(sizes.Count(n => n == 1472) >= 6, string.Join(",", sizes));
            Assert.Equal(10_000, link.Server!.Delivered((ulong)stream).Data.Length);
        }
    }

    /// <summary>
    /// A path that carries less than the link's MTU: the probe of 1,472 is lost, and after its PROBE_TIMER - a second at
    /// least (RFC 8899 5.1.1-2.2.1#1) - a binary search below the failure follows. On a path of 1,350 octets: 1,336 (acked:
    /// the PLPMTU rises), 1,404, 1,370 and 1,353 (lost: three in a row, MAX_PROBES) end it at 1,336; of 1,385: 1,336, 1,404
    /// lost, 1,370, 1,387 lost - leaving under a step (20 octets) to try, the failure ends it at 1,370; of 1,460: 1,336,
    /// 1,404, 1,438 and 1,455 all acked - under a step left before the next probe, it ends at 1,455. Ending a step or more
    /// below MAX_PLPMTU keeps the PMTU_RAISE_TIMER (600 s) on, less than that none. A probe goes no sooner than its
    /// predecessor's acknowledgment or timer - at least an RTT apart (3-3.7#2, 8-2) - and no other datagram ever exceeds the
    /// PLPMTU (3-3.1): only probes are lost to the path's size. (M4 step 5b) And their losses start no recovery period: each
    /// side's congestion threshold is still infinite at the end (RFC 9000 14.4-2, RFC 8899 3-3.7#3, #4).
    /// </summary>
    /// <param name="pathMtu">The path's MTU.</param>
    /// <param name="sizes">The probes' sizes, in order.</param>
    /// <param name="found">The PLPMTU the search ends at.</param>
    /// <param name="lostEach">The probes each side loses.</param>
    [Theory]
    [InlineData(1350, new[] { 1472, 1336, 1404, 1370, 1353 }, 1336u, 4)]
    [InlineData(1385, new[] { 1472, 1336, 1404, 1370, 1387 }, 1370u, 3)]
    [InlineData(1460, new[] { 1472, 1336, 1404, 1438, 1455 }, 1455u, 1)]
    [InlineData(1200, new[] { 1472, 1336, 1268 }, 1200u, 3)]           // MAX_PROBES with 67 octets still untried
    [Requirement("RFC8899-5.1.1-2.2.1#1", "RFC8899-3-3.7#2", "RFC8899-8-2", "RFC8899-3-3.1", "RFC8899-5.3.2-1", "RFC8899-3-3.4#3",
        "RFC9000-14.2-3", "RFC9000-14.4-2", "RFC8899-3-3.7#3", "RFC8899-3-3.7#4")]
    public void SearchesBelowASmallerPathMtu(int pathMtu, int[] sizes, uint found, int lostEach)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: pathMtu);
        using (client)
        using (server)
        using (link)
        {
            var times = new Dictionary<int, ulong>();
            Chatter(link, () => Pmtu(link.Client).State == Complete && Pmtu(link.Server!).State == Complete, times);
            foreach ((bool isClient, QuicEndpoint e) in new[] { (true, link.Client), (false, link.Server!) })
            {
                (int state, uint mtu, uint max, ulong at) = Pmtu(e);
                Assert.Equal((Complete, found, 1472u), (state, mtu, max));
                if (1472 - found >= 20)
                {
                    Assert.InRange(at, link.Now + 570_000_000UL, link.Now + 600_000_000UL);
                }
                else
                {
                    Assert.Equal(ulong.MaxValue, at);
                }

                Assert.Equal((int)found, e.MaxDatagram);
                // (M4 step 5b) The probes the path's size lost started no recovery period (RFC 9000 14.4-2, RFC 8899
                // 3-3.7#3, #4: their loss says "too large", not "congested"): the chatter's own packets are never lost, so a
                // congestion event could only have come from them - the threshold is still infinite.
                Assert.Equal((ulong.MaxValue, 0UL), (QuicCc.Threshold(e), QuicCc.RecoveryStart(e)));
                List<(int Datagram, int Size)> probes = Probes(link, isClient);
                Assert.Equal(sizes, probes.Select(p => p.Size));
                for (int i = 1; i < probes.Count; i++)
                {
                    if (!times.TryGetValue(probes[i - 1].Datagram, out ulong before) || !times.TryGetValue(probes[i].Datagram, out ulong after))
                    {
                        continue;                                           // (the first went during the handshake's run)
                    }

                    ulong gap = after - before;
                    Assert.True(probes[i - 1].Size > pathMtu ? gap >= 1_000_000 : gap >= 2 * link.Delay, $"{probes[i - 1].Size}: {gap}");
                    // an acknowledged probe lets the next go at once - not at its own timer's end (a second at least)
                    Assert.True(probes[i - 1].Size > pathMtu || gap < 1_000_000, $"{probes[i - 1].Size}: {gap} after its answer");
                }
            }

            List<int> lost = [.. link.Wire.Select(w => w.Datagram.Length).Where(n => n > pathMtu)];
            Assert.Equal(2 * lostEach, lost.Count);
            Assert.All(lost, n => Assert.Contains(n, sizes));
        }
    }

    /// <summary>
    /// A range of exactly a step (20 octets) is still probed - under a step ends a search: a link MTU of 1,270 (MAX_PLPMTU
    /// 1,242) on a path of 1,200 loses 1,242, then 1,221 (20 octets left above 1,200), then 1,211 - three in a row, the
    /// search's end - and the PMTU_RAISE_TIMER, 600 s on, is the connection's one timer once the link is quiet (its sides
    /// announce no idle timeout, which would be another).
    /// </summary>
    [Fact]
    [Requirement("RFC8899-5.1.1-2.2.1#1")]
    public void ProbesARangeOfExactlyAStep()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1270, pathMtu: 1200, idle: false);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Chatter(link, () => Pmtu(c).State == Complete, new Dictionary<int, ulong>());
            Assert.Equal([1242, 1221, 1211], Probes(link, true).Select(p => p.Size));
            Assert.Equal((Complete, 1200u, 1242u), (Pmtu(c).State, Pmtu(c).Mtu, Pmtu(c).Max));
            QuicPaths.Drive(link);
            Assert.True(Pmtu(c).At > link.Now + 500_000_000UL, $"{Pmtu(c).At - link.Now}");
            Assert.Equal(Pmtu(c).At, c.Deadline());
        }
    }

    /// <summary>
    /// The peer's max_udp_payload_size caps MAX_PLPMTU (RFC 8899 3-3.5#2; RFC 9000 18.2): a server that takes 1,300 octets
    /// at most gets probes of 1,300 at most - the client's PLPMTU ends there - while the server, whose peer takes any, finds
    /// 1,472.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-3.5#2")]
    public void StopsAtThePeersLargestPayload()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicSide narrow = QuicPaths.Side(world, true, mtu: 1500, more: c =>
        {
            c->Params.MaxUdpPayloadSize = 1300;
            c->Params.Present |= 1UL << 0x03;
        });
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, server: narrow);
        using (client)
        using (server)
        using (link)
        {
            Assert.Equal((Complete, 1300u, 1300u, ulong.MaxValue), Pmtu(link.Client));
            Assert.Equal([1300], Probes(link, true).Select(p => p.Size));
            Assert.Equal(1472, link.Server!.MaxDatagram);
        }
    }

    /// <summary>
    /// An idle connection probes nothing (RFC 8899 4.3-6#1, 5.1.1-2.4.2): after the first probe is lost and its timer runs
    /// out, no data has gone since, so the search waits with no timer of its own (no deadline but the idle timeout's, and a
    /// send call sends nothing); data resuming lets the next probe go (4.3-6#2) - in the same call, after the data, a
    /// datagram of its own.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-4.3-6#1", "RFC8899-4.3-6#2", "RFC8899-5.1.1-2.4.2", "RFC8899-5.1.1-2.6.2")]
    public void ProbesNothingWhileIdle()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal([1472], Probes(link, true).Select(p => p.Size));
            Assert.Equal(Searching, Pmtu(c).State);
            Assert.Equal(ulong.MaxValue, c.TimerDeadline());            // (4d: the idle timeout's is no search's)
            c.Expire(link.Now + 5_000_000);                             // nothing due, nothing in flight: nothing moves
            Assert.Equal(Searching, Pmtu(c).State);
            Assert.Empty(c.SendAll(link.Now + 5_000_000));

            long stream = c.OpenStream();
            Assert.Equal(0, c.Write((ulong)stream, [1, 2, 3]));
            List<(byte[] Datagram, QuicPath Path)> sent = c.SendAll(link.Now + 5_000_000);
            Assert.Equal(2, sent.Count);
            Assert.True(sent[0].Datagram.Length < 1200, $"{sent[0].Datagram.Length}");
            Assert.Equal(1336, sent[1].Datagram.Length);
        }
    }

    /// <summary>
    /// A lost probe all that is in flight, and the window near its minimum (2026-12-23: an upload's last octets waited behind
    /// one until the idle timeout, CI run 51201372686). Recovery times no probe, and an idle connection sends nothing for it;
    /// but data written then is not held for good. It goes at once in a datagram of the window's room, 256 octets or more,
    /// though smaller than the 1,200 the window waits for while an acknowledgment may widen it - no larger, however much there
    /// is to send; with less room it goes past the window on a probe timeout, one period from the call that held it. Either way
    /// its acknowledgment finds the probe lost, and the window is the data's again.
    /// </summary>
    /// <param name="server">The server's data, else the client's.</param>
    /// <param name="room">What the window leaves beside the probe (below 0: the window was cut under it).</param>
    /// <param name="octets">The data written.</param>
    [Theory]
    [InlineData(false, 928, 30)]
    [InlineData(true, 928, 5_000)]
    [InlineData(false, 256, 30)]
    [InlineData(false, 256, 5_000)]
    [InlineData(false, 255, 30)]
    [InlineData(true, 255, 5_000)]
    [InlineData(false, 0, 30)]
    [InlineData(true, -500, 30)]
    [Requirement("RFC9002-7-7")]
    public void HoldsNoDataBehindALostProbe(bool server, int room, int octets)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide own) = Linked(world, 1500, pathMtu: 1400);
        using (client)
        using (own)
        using (link)
        {
            QuicEndpoint e = server ? link.Server! : link.Client;
            Assert.Equal((Searching, 1472UL, 0UL), (Pmtu(e).State, QuicLoss.BytesInFlight(e), QuicLoss.Timer(e)));  // the first probe
            long stream = e.OpenStream();
            QuicCc.SetWindow(e, (ulong)(1472 + room));
            Assert.Equal(0, e.Write((ulong)stream, new byte[octets]));
            List<(byte[] Datagram, QuicPath Path)> sent = [.. e.SendAll(link.Now)];
            ulong held = link.Now;
            if (room < 256)
            {
                Assert.Empty(sent);
                ulong period = QuicLoss.Timer(e) - held;
                Assert.Equal(QuicRecoveryTests.Period(e, QuicLoss.Application, (server ? client : own).Config->Params.MaxAckDelay), period);
                link.Now = held + (period / 2);
                Assert.Empty(e.SendAll(link.Now));
                Assert.Equal(held + period, QuicLoss.Timer(e));     // from the call that held it, whatever is called after
                link.Now = held + period;
                e.Expire(link.Now);
                sent = [.. e.SendAll(link.Now)];
            }

            (byte[] datagram, QuicPath path) = Assert.Single(sent);
            int most = room < 256 ? 1200 : room;
            Assert.InRange(datagram.Length, octets > most ? most - 4 : octets, most);   // (a frame's length field may cost a few)
            int at = link.Wire.Count;
            link.Cross(!server, datagram, path);
            link.Capture();
            Assert.Contains(QuicPaths.Packets(link, at)[0].Packet.Frames, f => f.Type is >= 0x08 and <= 0x0f && f.Data!.Length > 0);
            link.Run(rounds: 16, horizon: 200_000);
            Assert.Equal(octets, (server ? link.Client : link.Server!).Delivered((ulong)stream).Data.Length);
            Assert.InRange(QuicLoss.BytesInFlight(e), 0UL, 1471UL); // (the next probe's, at most: the first left flight)
        }
    }

    /// <summary>Held data's probe timeout that would lie past the clock's end (its backoff at 62 doublings: white-box) is none,
    /// never a wrapped one in the past.</summary>
    [Fact]
    public void SetsNoTimeoutPastTheClocksEndForHeldData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, mtu: 1500), client = QuicPaths.Side(world, false, mtu: 1500);
        using var link = new QuicLink(client, server, now: ulong.MaxValue - (1UL << 61)) { PathMtu = 1400 };
        link.Run();
        QuicEndpoint c = link.Client;
        Assert.Equal((1472UL, 0UL), (QuicLoss.BytesInFlight(c), QuicLoss.Timer(c)));
        QuicCc.SetWindow(c, 1472);
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, new byte[30]));
        QuicLoss.SetPtoCount(c, 62);
        Assert.Empty(c.SendAll(link.Now));
        Assert.Equal(0UL, QuicLoss.Timer(c));
        QuicLoss.SetPtoCount(c, 0);
        Assert.Empty(c.SendAll(link.Now));
        Assert.Equal(link.Now + QuicRecoveryTests.Period(c, QuicLoss.Application, server.Config->Params.MaxAckDelay), QuicLoss.Timer(c));
    }

    /// <summary>A small room waits while an acknowledgment is coming, the handshake's too: a client connected, its Finished in
    /// flight and the window 928 octets past it, holds 30 octets of data - which the acknowledgment then lets go.</summary>
    [Fact]
    public void WaitsForTheHandshakesAcknowledgmentWithASmallRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true), client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        for (int i = 0; i < 4 && c.State != QuicApi.StateConnected; i++)
        {
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            link.Now += link.Delay;
            foreach ((byte[] d, QuicPath p) in link.Server!.SendAll(link.Now))
            {
                link.Cross(false, d, p);
            }

            link.Now += link.Delay;
        }

        Assert.Equal(QuicApi.StateConnected, c.State);
        List<(byte[] Datagram, QuicPath Path)> finished = [.. c.SendAll(link.Now)];
        Assert.Equal((1u, 0u), (QuicLoss.ElicitingCount(c, QuicLoss.Handshake), QuicLoss.ElicitingCount(c, QuicLoss.Application)));
        QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c) + 928);
        long stream = c.OpenStream();
        Assert.Equal(0, c.Write((ulong)stream, new byte[30]));
        Assert.Empty(c.SendAll(link.Now));
        foreach ((byte[] d, QuicPath p) in finished)
        {
            link.Cross(true, d, p);
        }

        link.Run(rounds: 8, horizon: 200_000);
        Assert.Equal(30, link.Server!.Delivered((ulong)stream).Data.Length);
    }

    /// <summary>What the pacer holds waits for the pacer alone: no probe timeout is set for data behind an empty bucket with
    /// nothing in flight, its time the pacer's.</summary>
    [Fact]
    public void SetsNoProbeTimeoutForWhatThePacerHolds()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1228);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            long stream = c.OpenStream();
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));
            QuicCc.SetTokens(c, 0, link.Now);
            Assert.Equal(0, c.Write((ulong)stream, new byte[30]));
            Assert.Empty(c.SendAll(link.Now));
            Assert.Equal(0UL, QuicLoss.Timer(c));
            Assert.InRange(c.Deadline() - link.Now, 1UL, 20_000UL);
            link.Run(rounds: 8, horizon: 100_000);
            Assert.Equal(30, link.Server!.Delivered((ulong)stream).Data.Length);
        }
    }

    /// <summary>
    /// SEARCH_COMPLETE below MAX_PLPMTU keeps the PMTU_RAISE_TIMER (RFC 8899 5.1.1, 3-5.6: whether the path changed is
    /// measured again): when it runs out a new search starts from the PLPMTU held, trying MAX_PLPMTU first - and the path
    /// having grown meanwhile, the probe of 1,472 is acknowledged and the PLPMTU rises there, with no timer left after.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-5.6")]
    public void SearchesAgainWhenTheRaiseTimerRunsOut()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350, idle: false);
        using (client)
        using (server)
        using (link)
        {
            var times = new Dictionary<int, ulong>();
            Chatter(link, () => Pmtu(link.Client).State == Complete && Pmtu(link.Server!).State == Complete, times);
            QuicEndpoint c = link.Client;
            Assert.Equal(1336u, Pmtu(c).Mtu);
            ulong raise = Pmtu(c).At;
            link.PathMtu = 0;
            link.Now = raise - 1;
            c.Expire(link.Now);
            Assert.Equal(Complete, Pmtu(c).State);
            link.Now = raise;
            c.Expire(link.Now);
            Assert.Equal((Searching, 1336u), (Pmtu(c).State, Pmtu(c).Mtu));
            int mark = link.Wire.Count;
            Chatter(link, () => Pmtu(c).Mtu == 1472, times, 100);
            Assert.Equal((Complete, 1472u, 1472u, ulong.MaxValue), Pmtu(c));
            Assert.Equal([1472], Probes(link, true, mark).Select(p => p.Size));
        }
    }

    /// <summary>MAX_PLPMTU on an IPv6 path is the link MTU less IPv6's and UDP's 48 octets: 1,452 of 1,500.</summary>
    [Fact]
    [Requirement("RFC8899-3-3.5#1")]
    public void LeavesRoomForIpv6sHeader()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, at: QuicPaths.Path(QuicPaths.ClientV6, QuicPaths.ServerV6));
        using (client)
        using (server)
        using (link)
        {
            Assert.Equal((Complete, 1452u, 1452u, ulong.MaxValue), Pmtu(link.Client));
            Assert.Equal(1452, link.Server!.MaxDatagram);
            Assert.Equal([1452], Probes(link, true).Select(p => p.Size));
        }

        // a link MTU of 1,228 leaves IPv6 1,180: MAX_PLPMTU stays at 1,200, the smallest QUIC allows (RFC 9000 14-2)
        (QuicLink small, QuicSide smallClient, QuicSide smallServer) = Linked(world, 1228, at: QuicPaths.Path(QuicPaths.ClientV6, QuicPaths.ServerV6));
        using (smallClient)
        using (smallServer)
        using (small)
        {
            Assert.Equal((Complete, 1200u, 1200u, ulong.MaxValue), Pmtu(small.Client));
            Assert.Empty(Probes(small, true));
        }
    }

    /// <summary>
    /// A search runs only when MAX_PLPMTU lies a step (20 octets) or more above 1,200: a link MTU of 1,228 or 1,247 leaves
    /// SEARCH_COMPLETE at once - no probe, no timer - and 1,248 searches to 1,220.
    /// </summary>
    /// <param name="mtu">config.mtu.</param>
    /// <param name="max">MAX_PLPMTU it gives on IPv4.</param>
    /// <param name="searched">Whether a probe goes.</param>
    [Theory]
    [InlineData(1228u, 1200u, false)]
    [InlineData(1247u, 1219u, false)]
    [InlineData(1248u, 1220u, true)]
    public void SearchesOnlyAStepOrMore(uint mtu, uint max, bool searched)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, mtu);
        using (client)
        using (server)
        using (link)
        {
            Assert.Equal((Complete, searched ? max : 1200u, max, ulong.MaxValue), Pmtu(link.Client));
            Assert.Equal(searched ? 1 : 0, Probes(link, true).Count);
        }
    }

    /// <summary>
    /// A path's PLPMTU is its own (RFC 9000 14.2-5; RFC 8899 3-5.3): a client that found 1,472 and moves starts again at
    /// 1,200 on the new path - httpasm_quic_max_datagram says so at once, and DATAGRAM frames are capped by it (the frame,
    /// type and length with the payload, at its PLPMTU less 41: payloads of 1,428, then 1,156; RFC 8899 5-2#2, the PL's own
    /// overhead taken off) - and a DATAGRAM queued for the larger path that no longer fits is dropped unsent (RFC 9221 5).
    /// Once the new path is validated in a full datagram, both sides search it, back to 1,472.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-14.2-5", "RFC8899-3-5.3", "RFC8899-4.4-4", "RFC8899-5-2#2")]
    public void StartsAgainOnANewPath()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500,
            server: WithDatagrams(world, true, 1500), client: WithDatagrams(world, false, 1500));
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client, s = link.Server!;
            Assert.Equal(1472, c.MaxDatagram);
            Assert.Equal(-1, c.SendDatagram(new byte[1429]));
            Assert.True(c.SendDatagram(Enumerable.Repeat((byte)1, 1428).ToArray()) >= 0);
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
            Assert.Equal(1200, c.MaxDatagram);
            Assert.Equal(-1, c.SendDatagram(new byte[1157]));
            Assert.True(c.SendDatagram(Enumerable.Repeat((byte)2, 1156).ToArray()) >= 0);
            int serverTold = s.Events.Count;                                           // (before the first crossing,
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))                   // which may carry the DATAGRAM)
            {                                                                          // no probe before the new path is
                Assert.True(d.Length <= 1200, $"{d.Length}");                          // validated at 1,200 (14.3.1)
                link.Cross(true, d, p);
            }
            Chatter(link, () => c.MaxDatagram == 1472 && s.MaxDatagram == 1472, new Dictionary<int, ulong>(), 400);
            List<int> got = [.. s.Events.Skip(serverTold).Where(v => v.Kind == QuicApi.EventDatagram).Select(v => v.Data!.Length)];
            Assert.Equal([1156], got);
            Assert.Equal((1472, 1472), (c.MaxDatagram, s.MaxDatagram));
        }
    }

    /// <summary>
    /// A path the client probed - validated in full, so its BASE_PLPMTU holds - is searched as soon as the client moves
    /// there (RFC 9000 14.3.1, RFC 8899 5.2): no wait for another validation; with the link MTU of 1,500 it reaches 1,472.
    /// </summary>
    [Fact]
    public void SearchesAProbedPathOnceMovedThere()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client, s = link.Server!;
            QuicPath probe = QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress);
            Assert.Equal(0, c.Probe(probe, link.Now));
            QuicPaths.Drive(link);
            int slot = QuicPaths.SlotOf(c, probe);
            Assert.Equal(QuicPaths.Validated | QuicPaths.MtuOk, QuicPaths.PathFlags(c, slot) & (QuicPaths.Validated | QuicPaths.MtuOk));
            Assert.Equal(0, c.Migrate(probe, link.Now));
            Assert.Equal(slot, QuicPaths.ActiveSlot(c));
            Assert.Equal(Searching, Pmtu(c).State);
            Chatter(link, () => c.MaxDatagram == 1472, new Dictionary<int, ulong>(), 400);
            Assert.Equal(1472, c.MaxDatagram);
        }
    }

    /// <summary>
    /// A search that ended on a path stays ended there: the client found 1,336 on its path (a raise timer 600 s on), moved
    /// to a new one whose validation never answered (its datagrams lost), and went back (MIGRATED, EF_REVERTED) - the path
    /// back keeps its PLPMTU and its ended search, so 30 s later, data flowing, no probe goes (the next search is the raise
    /// timer's). (Its sides announce no idle timeout: 30 quiet seconds would end the connection first.)
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-5.6")]
    public void KeepsAnEndedSearchOnTheWayBack()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350, idle: false);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Chatter(link, () => Pmtu(c).State == Complete, new Dictionary<int, ulong>());
            Assert.Equal((Complete, 1336u), (Pmtu(c).State, Pmtu(c).Mtu));
            int home = QuicPaths.ActiveSlot(c), told = c.Events.Count;
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
            QuicPaths.Drive(link, horizon: 10_000_000,
                deliver: (fromClient, _, p) => !(fromClient && QuicPaths.Same(p.Local, QuicPaths.ClientElsewhere)));
            Assert.Contains(c.Events.Skip(told), v => v.Kind == QuicApi.EventMigrated && v.Flags == QuicApi.EfReverted);
            Assert.Equal(home, QuicPaths.ActiveSlot(c));
            Assert.Equal((Complete, 1336u), (Pmtu(c).State, Pmtu(c).Mtu));
            link.Now += 30_000_000;
            c.Expire(link.Now);
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), new byte[100], fin: true));
            Assert.All(c.SendAll(link.Now), x => Assert.True(x.Datagram.Length <= 1336, $"{x.Datagram.Length}"));
        }
    }

    /// <summary>
    /// A probe needs a record of its own - its acknowledgment is what raises the PLPMTU (RFC 8899 5.2) - so while the
    /// Application space's 256 records are taken (that many packets in flight, none acknowledged) the probe that is due
    /// does not go. The first probe, 1,472 octets, was lost and its PROBE_TIMER ran out as the link was made, so the next,
    /// 1,336, is due once data goes (an idle sender probes nothing): data fills every record in datagrams of the PLPMTU,
    /// 1,200 - no probe among them, each call having data to send - and the call that finds the records full, the probe
    /// its one candidate, sends nothing; two seconds on, still no probe (M4 step 5a: the PTO ran out meanwhile, so its own
    /// probes go - small, ack-eliciting, never held back by the full ring, RFC 9002 6.2.4 - but a DPLPMTUD probe needs a
    /// record). An acknowledgment of everything frees the records and the data goes again. (The lost first probe, the
    /// oldest record, holds the ring's head until loss detection declares it lost - which needs an acknowledgment of later
    /// packets, and none came - so only an acknowledgment that names it frees the ring here: the path is then taken to
    /// carry its 1,472 octets, as a late answer is.)
    /// </summary>
    [Fact]
    public void SendsNoProbeWhileItsRecordsAreFull()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong probe = PnOf(link, Probes(link, true).Single().Datagram);    // 1,472 octets: lost, its timer run out
            Assert.Equal(Searching, Pmtu(c).State);
            Assert.True(Pmtu(c).At <= link.Now, $"{Pmtu(c).At} {link.Now}");  // the next probe's time come
            long a = c.OpenStream(), b = c.OpenStream();
            Assert.Equal(0, c.Write((ulong)a, new byte[200_000], fin: true));
            Assert.Equal(0, c.Write((ulong)b, new byte[200_000], fin: true));
            // (M4 step 5b) The congestion window and the pacer out of the way: 256 packets at one instant are far past both,
            // which would hold the data - and the probe with it - long before the records fill; the ring is this test's subject.
            QuicCc.Unhold(c, link.Now);
            int calls = 0;
            List<byte[]> sent;
            while ((sent = c.Send(link.Now)).Count > 0)
            {
                Assert.True(++calls < 64, "the records never filled");
                Assert.All(sent, d => Assert.True(d.Length <= 1200, $"{d.Length} octets: a probe with no record of its own"));
            }

            link.Now += 2_000_000;
            c.Expire(link.Now);
            Assert.Equal(Searching, Pmtu(c).State);
            // the probe still due, no record for it: the PTO's probes alone go (5a), none larger than the PLPMTU
            Assert.All(c.Send(link.Now), d => Assert.True(d.Length <= 1200, $"{d.Length} octets: a probe with no record of its own"));

            Assert.True(probe < QuicPaths.NextPn(c) - 1);
            c.Receive(QuicPaths.ToClient(link, 900, QuicPaths.Ack(QuicPaths.NextPn(c) - 1)), link.Now);
            Assert.NotEmpty(c.SendAll(link.Now));
            Assert.Equal((Complete, 1472u), (Pmtu(c).State, Pmtu(c).Mtu));
        }
    }

    /// <summary>
    /// A DATAGRAM dropped for its size after a move (RFC 9221 5) may be the one that crosses the end of the queue (its
    /// default 4,096 octets): three of 1,000 octets sent first bring the queue's head near the end, the 1,428 queued next
    /// wraps around it; once the client moves to a path of 1,200 that one is dropped, the head moving past it around the
    /// end, and the datagram queued behind it goes whole.
    /// </summary>
    [Fact]
    public void DropsADatagramAcrossTheQueuesEnd()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500,
            server: WithDatagrams(world, true, 1500), client: WithDatagrams(world, false, 1500));
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client, s = link.Server!;
            int serverTold = s.Events.Count;
            for (int i = 0; i < 3; i++)
            {
                Assert.True(c.SendDatagram(Enumerable.Repeat((byte)(10 + i), 1000).ToArray()) >= 0);
                QuicPaths.Drive(link);
            }

            Assert.True(c.SendDatagram(Enumerable.Repeat((byte)1, 1428).ToArray()) >= 0);
            Assert.True(c.SendDatagram(Enumerable.Repeat((byte)2, 100).ToArray()) >= 0);
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
            QuicPaths.Drive(link);
            List<byte[]> got = [.. s.Events.Skip(serverTold).Where(v => v.Kind == QuicApi.EventDatagram).Select(v => v.Data!)];
            Assert.Equal([1000, 1000, 1000, 100], got.Select(d => d.Length));
            Assert.All(got[^1], o => Assert.Equal(2, o));
        }
    }

    /// <summary>
    /// The size past which a DATAGRAM queued for a larger PLPMTU is dropped after a move (RFC 9221 5) is exact, and holds in
    /// every packet of the path whatever its packet number's length: on a path of 1,200 with 8-octet IDs a frame of 1,171
    /// octets (a payload of 1,168 after its type and two-octet length) fits a 1-RTT packet at the longest number (1 + 8 + 4
    /// octets before it, the 16 of the tag after) and goes whole; one octet more is dropped, though a packet with a shorter
    /// number could hold it - kept, it would fit some packets and not others; the datagram queued behind both goes.
    /// </summary>
    [Fact]
    public void DropsOnlyTheDatagramsNoPacketOfTheNewPathHolds()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500,
            server: WithDatagrams(world, true, 1500), client: WithDatagrams(world, false, 1500));
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client, s = link.Server!;
            int serverTold = s.Events.Count;
            Assert.True(c.SendDatagram(Enumerable.Repeat((byte)1, 1168).ToArray()) >= 0);
            Assert.True(c.SendDatagram(Enumerable.Repeat((byte)2, 1169).ToArray()) >= 0);
            Assert.True(c.SendDatagram(Enumerable.Repeat((byte)3, 100).ToArray()) >= 0);
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            Assert.Equal(1200, c.MaxDatagram);                                  // (all of it sent before any search)
            QuicPaths.Drive(link);
            List<byte[]> got = [.. s.Events.Skip(serverTold).Where(v => v.Kind == QuicApi.EventDatagram).Select(v => v.Data!)];
            Assert.Equal([1168, 100], got.Select(d => d.Length));
            Assert.Equal([(byte)1, (byte)3], got.Select(d => d[0]));
        }
    }

    /// <summary>
    /// On a slow path PROBE_TIMER is three PTOs, not the one second floor (RFC 8899 5.1.1's PROBE_TIMER, RFC 9002 6.2.1's
    /// PTO): with a one-way delay of 200 ms a lost probe's successor goes no sooner than 3 x (400 ms + 25 ms) after it.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-5.1.1-2.2.1#1")]
    public void WaitsThreePtosOnASlowPath()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350, delay: 200_000);
        using (client)
        using (server)
        using (link)
        {
            var times = new Dictionary<int, ulong>();
            Chatter(link, () => Probes(link, true).Count >= 4, times, 400);
            List<(int Datagram, int Size)> probes = Probes(link, true);
            Assert.Equal([1472, 1336, 1404], probes.Take(3).Select(p => p.Size));
            ulong gap = times[probes[3].Datagram] - times[probes[2].Datagram];
            Assert.True(gap >= 3 * (400_000UL + 25_000), $"{gap}");
        }
    }

    /// <summary>
    /// A probe's PROBE_TIMER is three PTOs from its sending - the PTO the smoothed RTT, four RTT variations (1 ms at least)
    /// and the peer's max_ack_delay (25 ms) - when that passes the 1-second floor, as on a path of 200 ms each way (RFC 8899
    /// 5.1.1, RFC 9002 6.2.1): read the moment the second probe goes.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-5.1.1-2.2.1#1")]
    public void TimesAProbeAtThreePtos()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350, delay: 200_000);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client, s = link.Server!;
            long mine = c.OpenStream(), theirs = s.OpenStream();
            for (int r = 0; r < 400; r++)
            {
                Assert.Equal(0, c.Write((ulong)mine, new byte[16]));
                Assert.Equal(0, s.Write((ulong)theirs, new byte[16]));
                int before = Probes(link, true).Count;
                foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
                {
                    link.Cross(true, d, p);
                }

                if (before == 1 && Probes(link, true).Count == 2)
                {
                    ulong pto = QuicPaths.SmoothedRtt(c) + Math.Max(4 * QuicPaths.RttVar(c), 1000) + 25_000;
                    Assert.True(3 * pto > 1_000_000, $"{pto}");
                    Assert.Equal(link.Now + 3 * pto, Pmtu(c).At);
                    return;
                }

                link.Capture();
                link.Now += link.Delay;
                foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
                {
                    link.Cross(false, d, p);
                }

                link.Capture();
                link.Now += link.Delay;
                if (c.Deadline() <= link.Now)
                {
                    c.Expire(link.Now);
                }

                if (s.Deadline() <= link.Now)
                {
                    s.Expire(link.Now);
                }
            }

            Assert.Fail("no second probe went");
        }
    }

    /// <summary>
    /// A probe's acknowledgment after its timer ran out still raises the PLPMTU (RFC 8899 3-5.5: feedback may come late):
    /// with no probe in flight it ends the search at once; with the next probe in flight it raises the PLPMTU and the search
    /// waits for that probe, whose own answer, smaller now, changes the PLPMTU no more and ends it.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-5.5", "RFC8899-3-5.4")]
    public void TakesLateAnswersToProbes()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong first = PnOf(link, Probes(link, true).Single().Datagram);
            Assert.Equal((Searching, 1200u), (Pmtu(c).State, Pmtu(c).Mtu));
            c.Receive(QuicPaths.ToClient(link, 900, AckOne(first)), link.Now);
            Assert.Equal((Complete, 1472u, 1472u, ulong.MaxValue), Pmtu(c));
        }

        (QuicLink other, QuicSide otherClient, QuicSide otherServer) = Linked(world, 1500, pathMtu: 1350);
        using (otherClient)
        using (otherServer)
        using (other)
        {
            QuicEndpoint c = other.Client;
            ulong first = PnOf(other, Probes(other, true).Single().Datagram);
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), [1, 2, 3], fin: true));
            List<(byte[] Datagram, QuicPath Path)> sent = c.SendAll(other.Now);
            Assert.Equal(1336, sent[^1].Datagram.Length);
            ulong second = QuicPaths.NextPn(c) - 1;
            c.Receive(QuicPaths.ToClient(other, 900, AckOne(first)), other.Now);
            Assert.Equal((Searching, 1472u, 1472u), (Pmtu(c).State, Pmtu(c).Mtu, Pmtu(c).Max));
            c.Receive(QuicPaths.ToClient(other, 901, AckOne(second)), other.Now);
            Assert.Equal((Complete, 1472u, 1472u, ulong.MaxValue), Pmtu(c));
        }
    }

    /// <summary>
    /// An answer to a probe that came after the search ended (its last probe's timer ran out, MAX_PROBES) and after recovery
    /// declared the probe lost (M4 step 5a: the data that kept flowing was acknowledged past it - RFC 9002 6.1 - and its record
    /// left the ring) names a packet nothing holds any more: it raises nothing, and is taken for no other probe's (RFC8899-3-5.5:
    /// delayed feedback never misleads the search) - the PLPMTU stays the size the search proved. (Until 5a no record left
    /// the ring unacknowledged, and this answer raised the PLPMTU; an answer while the probe's record is still held raises
    /// it as before - TakesLateAnswersToProbes, and TakesAnAnswerAfterTheSearchEnded once the search ended.)
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-5.5")]
    public void IgnoresAnAnswerToAProbeDeclaredLost()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350);
        using (client)
        using (server)
        using (link)
        {
            Chatter(link, () => Pmtu(link.Client).State == Complete, new Dictionary<int, ulong>());
            QuicEndpoint c = link.Client;
            (int datagram, int size) = Probes(link, true)[^1];
            Assert.Equal(1353, size);
            c.Receive(QuicPaths.ToClient(link, 900, AckOne(PnOf(link, datagram))), link.Now);
            Assert.Equal((Complete, 1336u), (Pmtu(c).State, Pmtu(c).Mtu));
            Assert.Equal(1336, c.MaxDatagram);
        }
    }

    /// <summary>
    /// An answer to a probe that comes after the search ended (MAX_PROBES: its last probe's timer ran out) while recovery
    /// still holds the probe in flight raises the PLPMTU (RFC 8899 3-5.5: the path carried that size after all) and starts
    /// nothing: the search stays ended. The link chatters until the search's last probe went; from that round on nothing
    /// of the server's reaches the client - no acknowledgment past the probe, so recovery declares it lost by neither
    /// threshold (M4 step 5a: detection needs one) - and the client's timers run until the search ends. (M4 step 5e: a
    /// stretch with nothing acknowledged is a black hole to the client - at its second probe timeout in a row its PLPMTU
    /// fell from 1,336 to BASE_PLPMTU and its search ran again below 1,336, every probe lost, ending at 1,200; the late
    /// answer still raises the PLPMTU past both, to the probe's 1,353.)
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-5.5")]
    public void TakesAnAnswerAfterTheSearchEnded()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client, s = link.Server!;
            long mine = c.OpenStream(), theirs = s.OpenStream();
            bool last = false;
            for (int r = 0; r < 2000 && !last; r++)
            {
                // Chatter's round, but the server's datagrams lost from the round the search's last probe went on
                Assert.Equal(0, c.Write((ulong)mine, new byte[16]));
                Assert.Equal(0, s.Write((ulong)theirs, new byte[16]));
                foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
                {
                    link.Cross(true, d, p);
                }

                link.Capture();
                last = Probes(link, true).Any(x => x.Size == 1353);
                link.Now += link.Delay;
                foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
                {
                    if (last)
                    {
                        QuicPaths.Lose(link, false, d, p);
                    }
                    else
                    {
                        link.Cross(false, d, p);
                    }
                }

                link.Capture();
                link.Now += link.Delay;
                if (!last && c.Deadline() <= link.Now)
                {
                    c.Expire(link.Now);
                }

                if (!last && s.Deadline() <= link.Now)
                {
                    s.Expire(link.Now);
                }
            }

            Assert.True(last, link.Describe());
            ulong probe = PnOf(link, Probes(link, true).Single(x => x.Size == 1353).Datagram);
            for (int i = 0; i < 64 && Pmtu(c).State != Complete; i++)
            {
                link.Now = Math.Max(link.Now, c.Deadline());
                c.Expire(link.Now);
                foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
                {
                    QuicPaths.Lose(link, true, d, p);
                }
            }

            Assert.Equal((Complete, 1200u), (Pmtu(c).State, Pmtu(c).Mtu));                      // (5e: the black hole)
            Assert.Equal(0, QuicLoss.Record(c, QuicLoss.Application, probe)!.Value.Flags & QuicLoss.Released);   // (in flight)
            c.Receive(QuicPaths.ToClient(link, 900, AckOne(probe)), link.Now);
            Assert.Equal((Complete, 1353u), (Pmtu(c).State, Pmtu(c).Mtu));
            Assert.Equal(1353, c.MaxDatagram);
        }
    }

    /// <summary>
    /// A probe proves its own path's size alone: its answer after the client moved and let the path go raises nothing,
    /// and nor does an answer once the slot holds another path (its epoch moved on: a probe of the slot's former path is
    /// told apart). The search's next probe goes on the client's first path and is lost there; the client moves, its
    /// challenge answered by a PATH_RESPONSE forged from the server - the move confirmed, the path it left let go - with no
    /// acknowledgment of anything on the way: (M4 step 5a) one past the probe would have recovery declare it lost first,
    /// its record released, and its answer then reaches no probe check at all (IgnoresAnAnswerToAProbeDeclaredLost). The
    /// probe's answer comes with the slot free, or after a probe of another path took it.
    /// </summary>
    /// <param name="reused">The slot holds another path when the answer comes.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9000-14.2-5")]
    public void IgnoresAnswersForAPathItLeft(bool reused)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), [1, 2, 3], fin: true));
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                QuicPaths.Lose(link, true, d, p);
            }

            ulong second = QuicPaths.NextPn(c) - 1;
            Assert.Equal(second, PnOf(link, Probes(link, true).Last().Datagram));    // the search's next probe, lost too
            int left = QuicPaths.SlotOf(c, QuicLink.ClientPath);
            int epoch = QuicPaths.EpochOf(c, left);
            QuicPath moved = QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress);
            Assert.Equal(0, c.Migrate(moved, link.Now));
            int mark = link.Wire.Count;
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                QuicPaths.Lose(link, true, d, p);
            }

            byte[] asked = QuicPaths.FramesOf(link, true, 0x1a, mark).Last(x => QuicPaths.Same(x.Path.Local, moved.Local)).Frame.Data!;
            byte[] id = QuicPaths.LiveId(c);
            c.Receive(QuicPaths.ToClient(link, 900, [0x1b, .. asked], id), link.Now, moved);
            c.Expire(link.Now);
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                QuicPaths.Lose(link, true, d, p);
            }

            Assert.Equal(-1, QuicPaths.SlotOf(c, QuicLink.ClientPath));
            Assert.Equal(0u, QuicPaths.PathFlags(c, left));                         // the path left: its slot free
            Assert.Equal(0, QuicLoss.Record(c, QuicLoss.Application, second)!.Value.Flags & QuicLoss.Released);  // (in flight)
            int mtu = c.MaxDatagram;
            if (reused)
            {
                QuicPath probe = QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress);
                Assert.Equal(0, c.Probe(probe, link.Now));
                Assert.Equal(left, QuicPaths.SlotOf(c, probe));                     // the slot taken by another path,
                Assert.NotEqual(epoch, QuicPaths.EpochOf(c, left));                 // its epoch moved on
            }

            // (the answer comes on the active path: Receive's default once the client moved)
            c.Receive(QuicPaths.ToClient(link, 901, AckOne(second), id), link.Now);
            Assert.Equal(QuicLoss.Released, QuicLoss.Record(c, QuicLoss.Application, second)!.Value.Flags & QuicLoss.Released);
            Assert.Equal(mtu, c.MaxDatagram);
            if (reused)
            {
                Assert.Equal(1200u, QuicPaths.Pmtu(c, left).Mtu);
            }
        }
    }

    /// <summary>
    /// The caller's room bounds every datagram (httpasm_quic_send's capacity): with a PLPMTU of 1,472 and a room of 1,300 the
    /// datagrams are 1,300 octets; a probe due larger than the room does not go in that call - it goes in the next call that
    /// has the room.
    /// </summary>
    [Fact]
    public void SendsWithinTheCallersRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), new byte[5000], fin: true));
            Assert.Empty(c.Send(link.Now, 1199));                           // under 1,200 octets: no datagram at all
            List<byte[]> sent = c.Send(link.Now, 1300);
            Assert.NotEmpty(sent);
            Assert.All(sent, d => Assert.True(d.Length <= 1300, $"{d.Length}"));
            Assert.Equal(1300UL, c.LastBurst.Size);
        }

        (QuicLink other, QuicSide otherClient, QuicSide otherServer) = Linked(world, 1500, pathMtu: 1350);
        using (otherClient)
        using (otherServer)
        using (other)
        {
            QuicEndpoint c = other.Client;
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), [1, 2, 3], fin: true));
            Assert.NotEmpty(c.Send(other.Now, 1300));                   // the data
            Assert.Empty(c.Send(other.Now, 1300));                      // the probe of 1,336 does not fit
            Assert.Equal(1336, c.Send(other.Now).Single().Length);      // it goes with the room
        }
    }

    /// <summary>A closing connection sends its CONNECTION_CLOSE and no probe, though one was due (RFC 9000 10.2.1: only
    /// the close goes).</summary>
    [Fact]
    public void ProbesNothingWhileClosing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), [1, 2, 3], fin: true));
            Assert.Single(c.Send(link.Now));                            // the data: a probe is due after it
            Assert.Equal(0, c.Close(0x100, application: true));
            List<(byte[] Datagram, QuicPath Path)> sent = c.SendAll(link.Now);
            Assert.NotEmpty(sent);                                      // the CONNECTION_CLOSE
            Assert.All(sent, x => Assert.True(x.Datagram.Length < 1200, $"{x.Datagram.Length}"));
            Assert.Empty(c.Send(link.Now));
        }
    }

    /// <summary>Under ChaCha20-Poly1305 (no packet limit to check: RFC 9001 6.6) the search runs as under AES-GCM.</summary>
    [Fact]
    public void ProbesUnderChaCha20()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        var server = new QuicSide(world, true, serverTls: c =>
        {
            c->Suites[0] = (ushort)QuicProtectTests.ChaCha;
            c->SuiteCount = 1;
        }, configure: c => c->Mtu = 1500);
        (QuicLink link, QuicSide client, QuicSide _) = Linked(world, 1500, server: server);
        using (client)
        using (server)
        using (link)
        {
            Assert.Equal((Complete, 1472u, 1472u, ulong.MaxValue), Pmtu(link.Client));
            Assert.Equal((Complete, 1472u, 1472u, ulong.MaxValue), Pmtu(link.Server!));
        }
    }

    /// <summary>A key at AES-GCM's limit (RFC 9001 6.6: 2^23 packets) holds no probe back (M4 step 4d): before anything
    /// is sealed the connection updates its keys (6.6-4#3) - the key slot holds the next generation, which seals the probe
    /// due as its first packet - so nothing more goes under the key that reached the limit (6.6-4#2).</summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#1", "RFC9001-6.6-4#2", "RFC9001-6.6-4#3")]
    public void ProbesPastTheAesGcmLimitUnderTheNextKey()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500, pathMtu: 1350);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.Write((ulong)c.OpenStream(), [1, 2, 3], fin: true));
            Assert.Single(c.Send(link.Now));                            // the data: a probe is due after it
            QuicKey* key = *(QuicKey**)(c.Connection + 4720 + (3 * 8));
            Assert.Equal(0x1301u, key->Suite);                          // the layout's guard: AES-128-GCM
            key->Sealed = 1UL << 23;
            List<(byte[] Datagram, QuicPath Path)> sent = c.SendAll(link.Now);
            Assert.Equal([1336], sent.Select(x => x.Datagram.Length));  // the probe alone
            Assert.Equal(1UL, key->Sealed);                             // the next generation's first packet
            Assert.Equal(1, QuicKeys.WritePhase(c));
        }
    }

    /// <summary>
    /// A black hole (M4 step 5e; RFC 8899 4.3's third indicator, 3-5.3): a client that found 1,472 sends 20,000 octets into
    /// a path whose MTU has dropped to 1,280 - every datagram it sends vanishes. Its first probe timeout leaves the PLPMTU at
    /// 1,472 (a lost tail alone could bring one); the second in a row - nothing acknowledged for three periods - takes the
    /// path for a black hole: the PLPMTU returns to BASE_PLPMTU (8899 5.2; 4.6.2-6.6.1.1: "to avoid unnecessary packet loss
    /// when a black hole is encountered") before the probes owed are built, the search starts again with its top under the
    /// size that vanished (1,471), its first probe a PROBE_TIMER away. The probes then go in 1,200-octet datagrams, the
    /// server answers, and the 20,000 octets arrive; the search, run in the idle time after, ends under 1,280. (M4 step 12a)
    /// The black hole is found by loss alone - no PTB message is read at all (RFC 8899 4.3-4.1: never PTB's alone) - and
    /// the lost octets go again in datagrams of the new size (4.4-5's MAY, taken).
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-5.3", "RFC8899-4.6.2-6.6.1.1", "RFC8899-4.3-4.1", "RFC8899-4.4-5")]
    public void FallsToBaseInABlackHole()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, 1500);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            int slot = QuicPaths.ActiveSlot(c);
            Assert.Equal((Complete, 1472u), (Pmtu(c).State, Pmtu(c).Mtu));
            link.PathMtu = 1280;
            long stream = c.OpenStream();
            Assert.Equal(0, c.Write((ulong)stream, new byte[20_000], fin: true));
            for (int i = 0; i < 64 && QuicLoss.PtoCount(c) < 2; i++)
            {
                foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
                {
                    Assert.True(d.Length > 1280, $"{d.Length}");        // (sized to the old PLPMTU: all lost)
                    link.Cross(true, d, p);
                }

                link.Now = Math.Max(link.Now, c.Deadline());
                c.Expire(link.Now);
                if (QuicLoss.PtoCount(c) == 1)
                {
                    Assert.Equal((Complete, 1472u), (Pmtu(c).State, Pmtu(c).Mtu));
                }
            }

            Assert.Equal(2u, QuicLoss.PtoCount(c));
            Assert.Equal((Searching, 1200u, 1472u, link.Now + 1_000_000), Pmtu(c));
            Assert.Equal((1471u, 0u, 0), QuicPaths.PmtuSearch(c, slot));
            List<(byte[] Datagram, QuicPath Path)> probes = c.SendAll(link.Now);
            Assert.NotEmpty(probes);
            Assert.All(probes, x => Assert.True(x.Datagram.Length <= 1200, $"{x.Datagram.Length}"));
            foreach ((byte[] d, QuicPath p) in probes)
            {
                link.Cross(true, d, p);
            }

            link.Run(rounds: 512);
            Assert.Equal(20_000, link.Server!.Delivered((ulong)stream).Data.Length);
            Assert.InRange(Pmtu(c).Mtu, 1200u, 1280u);
        }
    }

    /// <summary>
    /// What a black hole leaves as it is, and what it takes (M4 step 5e): a path at BASE_PLPMTU already keeps its state
    /// through any number of probe timeouts - there is no smaller size (8899 5.2's ERROR state is a dead path to QUIC, which
    /// the idle timeout ends); a search caught with a probe in flight and two failures behind it starts over - the probe
    /// forgotten as this search's (PROBED_SIZE 0), PROBE_COUNT 0 - its top under the PLPMTU that vanished.
    /// </summary>
    /// <param name="at">The case: "base" or "probe in flight".</param>
    [Theory]
    [InlineData("base")]
    [InlineData("probe in flight")]
    [Requirement("RFC8899-3-5.3")]
    public void KeepsOrRestartsTheSearchInABlackHole(string at)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide client, QuicSide server) = Linked(world, at == "base" ? QuicApi.MtuMin : 1500u);
        using (client)
        using (server)
        using (link)
        {
            QuicEndpoint c = link.Client;
            int slot = QuicPaths.ActiveSlot(c);
            (int State, uint Mtu, uint Max, ulong At) before = Pmtu(c);
            if (at != "base")
            {
                QuicPaths.SetPmtuSearch(c, slot, 1472, 2);
                before = Pmtu(c);
            }

            Assert.Equal(0, c.Write((ulong)c.OpenStream(), new byte[5_000], fin: true));
            for (int i = 0; i < 64 && QuicLoss.PtoCount(c) < 3; i++)
            {
                foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
                {
                    QuicPaths.Lose(link, true, d, p);
                }

                link.Now = Math.Max(link.Now, c.Deadline());
                c.Expire(link.Now);
            }

            Assert.Equal(3u, QuicLoss.PtoCount(c));
            if (at == "base")
            {
                Assert.Equal(before, Pmtu(c));
                Assert.Equal((Complete, 1200u), (Pmtu(c).State, Pmtu(c).Mtu));
            }
            else
            {
                Assert.Equal((Searching, 1200u), (Pmtu(c).State, Pmtu(c).Mtu));
                Assert.Equal((1471u, 0u, 0), QuicPaths.PmtuSearch(c, slot));
            }
        }
    }
}
