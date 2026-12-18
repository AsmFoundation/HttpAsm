// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// The congestion controller and the paths (M4 step 5b; RFC 9000 9.4, RFC 8899 3-3.7): a move to another address starts
/// the controller again - its window, its threshold, its bytes in flight, its pacer and ECN's test - and a port-only move
/// keeps it; the old path's packets tell the new path's controller nothing; the PLPMTU DPLPMTUD finds never raises the
/// window; DPLPMTUD's probes go when the window and the pacer let them.
/// </summary>
public sealed unsafe partial class QuicCongestionTests
{
    /// <summary>
    /// The controller starts again when the peer moves to another address (RFC 9000 9.4-2#1: "reset the congestion controller
    /// and round-trip time estimator for the new path to initial values", B.3's) and is kept when only its port changed
    /// (9.4-2#2's MAY, taken: a NAT rebinding's usual mark): a server whose window was set to 7,000 white-box, its ECN found
    /// capable during the handshake, its pacer's bucket emptied - a packet from the client's own address under another port
    /// changes none of it; one from another address brings the window back to ten datagrams, the threshold to infinity, no
    /// recovery period, nothing in flight, no RTT sample for persistent congestion, the bucket full, and ECN's test from
    /// its start.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.4-2#1", "RFC9000-9.4-2#2")]
    public void StartsTheControllerAgainWhenThePeerMoves()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            Assert.Equal(QuicCc.Capable, QuicCc.EcnState(s));
            Assert.NotEqual(0UL, QuicCc.FirstSample(s));
            QuicCc.SetWindow(s, 7_000);
            QuicCc.SetTokens(s, 0, link.Now);
            ulong pn = 500;
            void Moved(HttpAsmAddress remote) =>
                s.Receive(QuicPaths.ToServer(link, pn++, [0x01], s.Scid), link.Now, QuicPaths.Path(QuicPaths.ServerAddress, remote));

            Moved(QuicPaths.ClientOtherPort);
            Assert.Equal((7_000UL, QuicCc.Capable, 0UL), (QuicCc.Window(s), QuicCc.EcnState(s), QuicCc.Tokens(s)));
            Assert.NotEqual(0UL, QuicCc.FirstSample(s));
            Moved(QuicPaths.ClientElsewhere);
            Assert.Equal((Initial, ulong.MaxValue, 0UL), State(s));
            Assert.Equal((QuicCc.Testing, (0u, 0u)), (QuicCc.EcnState(s), QuicCc.EcnTest(s)));
            Assert.Equal((0UL, 0UL, Initial), (QuicLoss.BytesInFlight(s), QuicCc.FirstSample(s), QuicCc.Tokens(s)));
            QuicLoss.AssertCounts(s);
        }
    }

    /// <summary>
    /// A client's own move starts its controller again whatever the last path left (RFC 9000 9.4-2#1; B.3's values, and
    /// ECN's test from its start, RFC 9000 13.4.2): after a first move, the new path's test marks a burst, the next goes
    /// unmarked, and an acknowledgment of its first packet declares all but the last two marked packets lost - a congestion
    /// event (the datagram past the window owed, the window halved) and the test still waiting, its losses counted. A second
    /// move, to a third address, leaves none of it: the window ten datagrams, the threshold infinite, nothing in flight, no
    /// flag (no datagram past the window owed, not application-limited, nothing paced), and the test at its start - nothing
    /// marked, nothing lost.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.4-2#1")]
    public void StartsItsControllerAgainWhenItMoves()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
            c.Expire(link.Now);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[14_000]));
            QuicCc.Unhold(c, link.Now);
            uint n = (uint)c.Send(link.Now).Count;
            Assert.Equal(0, c.Write(0, new byte[3600]));
            QuicCc.SetTokens(c, Plenty, link.Now);
            List<ulong> unmarked = [.. Opened(link, c.Send(link.Now)).Select(p => p.Pn)];
            link.Now += 10_000;
            Forge(link, Ack(unmarked[0]));
            Assert.Equal((QuicCc.Unknown, (n, n - 2)), (QuicCc.EcnState(c), QuicCc.EcnTest(c)));
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.OneMore);
            Assert.NotEqual(ulong.MaxValue, QuicCc.Threshold(c));

            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress), link.Now));
            c.Expire(link.Now);
            Assert.Equal((Initial, ulong.MaxValue, 0UL), State(c));
            Assert.Equal((0UL, 0), (QuicLoss.BytesInFlight(c), QuicCc.Flags(c)));
            Assert.Equal((QuicCc.Testing, (0u, 0u)), (QuicCc.EcnState(c), QuicCc.EcnTest(c)));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A DPLPMTUD probe the window cannot hold whole goes at the window's room only while that still probes a step past the
    /// PLPMTU (RFC 8899's 20-octet step; quic_send.asm's .probe), and pays the pacer its octets: on a link of a 1,500-octet MTU
    /// that carries 1,350, the client's first probe (1,472) lost as the link was made, the next (1,336) due once data goes.
    /// A little data goes; with the window's room then set to 1,210 octets - under 1,200 + 20 - nothing goes; set to 1,220,
    /// a probe of 1,220 goes, its octets out of the bucket.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-3.7#1")]
    public void ProbesAStepPastThePlpmtuAtLeast()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, mtu: 1500, more: x => x->Cc = QuicCc.NewReno),
            QuicPaths.Side(world, false, mtu: 1500, more: x => x->Cc = QuicCc.NewReno), pathMtu: 1350);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal((1, 1200u), (QuicPaths.Pmtu(c, QuicPaths.ActiveSlot(c)).State, QuicPaths.Pmtu(c, QuicPaths.ActiveSlot(c)).Mtu));
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[500]));
            QuicCc.SetTokens(c, Plenty, link.Now);
            Assert.True(Assert.Single(c.Send(link.Now)).Length < (int)Mds);    // the data: no probe in its call

            QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c) + 1210);
            QuicCc.SetTokens(c, 5000, link.Now);
            Assert.Empty(c.Send(link.Now));
            QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c) + 1220);
            Assert.Equal(1220, Assert.Single(c.Send(link.Now)).Length);
            Assert.Equal(5000UL - 1220, QuicCc.Tokens(c));
        }
    }

    /// <summary>
    /// The old path's packets tell the new path's controller nothing (RFC 9000 9.4-1): a client fills its window with ten
    /// packets the network never delivers, then moves itself to another address - the controller starts again with nothing
    /// in flight (B.3), so ten packets go on the new path at once. An acknowledgment of the old packets alone grows nothing
    /// and leaves the bytes in flight the new path's; one of the new packets alone declares the old ones lost and starts no
    /// recovery period, the new packets' 12,000 octets growing the window in slow start.
    /// </summary>
    /// <param name="acknowledged">Whether the old packets are acknowledged (else lost).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9000-9.4-1")]
    public void LeavesTheOldPathOutOfTheNewPathsController(bool acknowledged)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            List<ulong> old = Carrying(link, Unpaced(link), 0);
            Assert.Equal(10, old.Count);
            link.Now += 10_000;
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
            c.Expire(link.Now);
            Assert.Equal((Initial, ulong.MaxValue, 0UL), State(c));
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));
            QuicLoss.AssertCounts(c);
            List<QuicWire.Packet> fresh = Opened(link, Unpaced(link));
            Assert.Equal(10, fresh.Count);
            Assert.Equal(Initial, QuicLoss.BytesInFlight(c));
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.AppLimited);

            link.Now += 20_000;
            if (acknowledged)
            {
                Forge(link, Ack([.. old]));
                Assert.Equal((Initial, ulong.MaxValue, 0UL), State(c));
                Assert.Equal(Initial, QuicLoss.BytesInFlight(c));
            }
            else
            {
                Forge(link, Ack([.. fresh.Select(p => p.Pn)]));
                Assert.Equal((2 * Initial, ulong.MaxValue, 0UL), State(c));
                Assert.Equal(0UL, QuicLoss.BytesInFlight(c));
            }

            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A PLPMTU DPLPMTUD raised never raises the window (RFC 8899 3-3.7#5's MUST NOT, which outranks RFC 9002 7.2-2#1's
    /// SHOULD to recompute the initial window): on a link of a 1,500-octet MTU each side's search ends at 1,472 octets
    /// during the handshake's run, and both windows are still the 12,000 octets ten datagrams of 1,200 made - not the 14,720
    /// ten of 1,472 would. The PLPMTU is max_datagram_size from then on: a loss on a window of 4,000 octets (set white-box)
    /// leaves the minimum of two datagrams of 1,472, 2,944 octets. And a window whose room is less than a datagram of the
    /// PLPMTU but at least 1,200 octets takes a datagram of its room (RFC 9002 7-7 kept, no full datagram past it, and no
    /// wait for a room a grown PLPMTU may never see): 1,300 octets left go as one datagram of 1,300 - the lost octets first
    /// -, then the one datagram past the window the loss's period allows (the lost octets' tail, a frame of its own), and
    /// nothing more.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-3.7#5", "RFC9002-7-7")]
    public void NeverRaisesTheWindowWithThePlpmtu()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, mtu: 1500, more: x => x->Cc = QuicCc.NewReno),
            QuicPaths.Side(world, false, mtu: 1500, more: x => x->Cc = QuicCc.NewReno));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            foreach (QuicEndpoint e in new[] { c, link.Server! })
            {
                Assert.Equal(1472u, QuicPaths.Pmtu(e, QuicPaths.ActiveSlot(e)).Mtu);
                Assert.Equal((Initial, ulong.MaxValue, 0UL), State(e));
            }

            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            QuicCc.SetWindow(c, 4 * 1472);
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            Assert.Equal(4, sent.Count);
            QuicCc.SetWindow(c, 4000);
            link.Now += 10_000;
            Forge(link, Ack(sent[3]));
            Assert.Equal((2 * 1472UL, 2000UL, link.Now), State(c));
            ulong window = QuicLoss.BytesInFlight(c) + 1300;
            QuicCc.SetWindow(c, window);
            List<int> sizes = [.. Unpaced(link).Select(d => d.Length)];
            Assert.Equal(2, sizes.Count);
            Assert.Equal(1300, sizes[0]);                                       // the window's room, as one datagram
            Assert.InRange(sizes[1], 1, 1472);                                  // the one past it (the lost octets' tail)
            Assert.Equal(window + (ulong)sizes[1], QuicLoss.BytesInFlight(c));
        }
    }

    /// <summary>
    /// A DPLPMTUD probe due while the window is full waits for the window (RFC 8899 3-3.7#1's MAY, taken: the congestion
    /// controller decides when a probe goes): on a link of a 1,500-octet MTU that carries 1,350, the client's first probe
    /// (1,472) was lost and its PROBE_TIMER ran out as the link was made, so the next (1,336) is due once data goes. 12,000
    /// octets fill the client's window - datagrams of 1,200 beside the lost probe, still in flight until a later packet's
    /// acknowledgment declares it lost - and the call after them, nothing else to send, holds the
    /// probe back with the data; the data acknowledged, the rest of it goes, then - in the call that has nothing else -
    /// the probe, of 1,336 octets.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-3.7#1")]
    public void WaitsForTheWindowToProbe()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, mtu: 1500, more: x => x->Cc = QuicCc.NewReno),
            QuicPaths.Side(world, false, mtu: 1500, more: x => x->Cc = QuicCc.NewReno), pathMtu: 1350);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            (int state, uint mtu, uint _, ulong at) = QuicPaths.Pmtu(c, QuicPaths.ActiveSlot(c));
            Assert.Equal((1, 1200u), (state, mtu));                          // searching: the first probe lost
            Assert.True(at <= link.Now, $"{at} {link.Now}");                   // the next probe's time come
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[12_000]));
            List<byte[]> held = Unpaced(link);
            Assert.True(held.Count >= 5, $"{held.Count}");
            Assert.All(held, d => Assert.True(d.Length <= (int)Mds, $"{d.Length}"));
            Assert.True(QuicLoss.BytesInFlight(c) + Mds > QuicCc.Window(c));   // (the window full: the lost probe counts too)
            Assert.Equal(1, QuicPaths.Pmtu(c, QuicPaths.ActiveSlot(c)).State);
            link.Now += 20_000;
            Forge(link, Ack([.. Opened(link, held).Select(p => p.Pn)]));
            List<byte[]> rest = Unpaced(link);
            Assert.Equal(1336, rest[^1].Length);                             // the probe, after the data
            Assert.All(rest.Take(rest.Count - 1), d => Assert.True(d.Length <= (int)Mds, $"{d.Length}"));
        }
    }

    /// <summary>
    /// DPLPMTUD's probes go when the congestion controller lets them (RFC 8899 3-3.7#1's MAY, taken: they are in flight like
    /// data, RFC 9002 7-7 kept): on a link that carries any datagram, both sides configured for 65,535 octets, the search would
    /// probe 65,507 first - past any initial window. A probe the window cannot hold whole goes at the window's room instead,
    /// while that still probes a step past the PLPMTU: each side's first probe is no larger than its window (12,000 octets)
    /// and the search rises to it, nothing ever in flight past the window; the next probe waits for a window that holds a
    /// step more.
    /// </summary>
    [Fact]
    [Requirement("RFC8899-3-3.7#1")]
    public void ProbesWithinTheWindow()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, mtu: 65535, more: x => x->Cc = QuicCc.NewReno),
            QuicPaths.Side(world, false, mtu: 65535, more: x => x->Cc = QuicCc.NewReno));
        using (server)
        using (client)
        using (link)
        {
            foreach ((bool fromClient, QuicEndpoint e) in new[] { (true, link.Client), (false, link.Server!) })
            {
                (int state, uint mtu, uint max, ulong _) = QuicPaths.Pmtu(e, QuicPaths.ActiveSlot(e));
                Assert.Equal(65507u, max);
                Assert.InRange(mtu, 1200u + 20, (uint)Initial);
                Assert.Equal(1, state);                                         // (searching: the next probe waits)
                Assert.All(link.Wire.Where(w => w.FromClient == fromClient), w => Assert.True(w.Datagram.Length <= (int)Initial));
                Assert.Contains(link.Wire, w => w.FromClient == fromClient && w.Datagram.Length == (int)mtu);
            }
        }
    }
}
