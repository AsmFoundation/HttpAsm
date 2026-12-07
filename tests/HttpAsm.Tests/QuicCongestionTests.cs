// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's congestion control (M4 step 5b; RFC 9002 7 and its appendix B, quic/quic_cc.asm): NewReno's window
/// - ten datagrams at the start, never under two, slow start growing it by every octet acknowledged and congestion
/// avoidance by a datagram a window, a recovery period halving it once on a loss or an ECN-CE count grown, persistent
/// congestion taking it to its minimum - holding the bytes in flight (PTO probes, a close and the one datagram a recovery
/// period's start allows go past it), the pacer spreading what goes at 1.25 windows per smoothed RTT in bursts no larger
/// than the initial window (acknowledgments alone unpaced), the application-limited state, a new path starting the
/// controller again; and ECN (RFC 9000 13.4). This file holds the window; persistent congestion, the pacer, ECN and the
/// paths have files of their own. Each case reads the wire with the tests' own reader and the controller white-box
/// (<see cref="QuicCc"/>); forged acknowledgments from the server's side name exactly the packets a case needs. The link's
/// sides are QuicPaths.Side's on the IPv4 link MTU: no DPLPMTUD search, every full datagram 1,200 octets, so the windows
/// are round multiples of it.
/// </summary>
public sealed unsafe partial class QuicCongestionTests
{
    /// <summary>The first packet number a forged server packet uses: past any its real side sent.</summary>
    private const ulong FirstPn = 1000;

    /// <summary>The datagram size on the IPv4 link MTU: max_datagram_size.</summary>
    private const ulong Mds = 1200;

    /// <summary>The initial window for <see cref="Mds"/>: ten datagrams (RFC 9002 7.2-1).</summary>
    private const ulong Initial = 12_000;

    /// <summary>A bucket the pacer cannot empty in a test: what <see cref="Unpaced"/> fills it with.</summary>
    private const ulong Plenty = 1UL << 30;

    /// <summary>The forged packets the current test made (xunit runs one class's tests one at a time on a thread;
    /// <see cref="Connected"/> starts the count again).</summary>
    [ThreadStatic]
    private static ulong forged;

    /// <summary>A client and a server of the library on the IPv4 link MTU (no DPLPMTUD search), connected and quiet; both
    /// consume as data comes. The forged packets' count starts again.</summary>
    /// <param name="world">The world.</param>
    /// <param name="server">The server's side (null: <see cref="QuicPaths.Side"/>'s on NewReno - (M4 step 5e) the library's
    /// default became CUBIC, and the cases that take these sides are RFC 9002's NewReno, its window arithmetic; CUBIC's,
    /// HyStart++'s and Careful Resume's cases name their own), disposed by the caller.</param>
    /// <param name="client">The client's side, likewise.</param>
    /// <param name="ecn">What the network does to the ECN marks from the start (<see cref="QuicLink.EcnTamper"/>; null:
    /// they arrive as sent - an ECN-capable path both ways, so each side's test passes during the handshake).</param>
    /// <param name="delay">The network's one-way delay, microseconds (0: the link's 10 ms) - the RTT the estimate starts
    /// from, which the pacer's rate divides by.</param>
    /// <param name="pathMtu">The network's path MTU from the start (<see cref="QuicLink.PathMtu"/>: a larger datagram is
    /// lost; 0: any crosses) - with sides of a larger link MTU, DPLPMTUD's first probes are lost as the link is made.</param>
    /// <returns>The link and the two sides.</returns>
    private static (QuicLink Link, QuicSide Server, QuicSide Client) Connected(QuicWorld world, QuicSide? server = null,
        QuicSide? client = null, Func<bool, uint, uint>? ecn = null, ulong delay = 0, int pathMtu = 0)
    {
        forged = 0;
        QuicSide s = server ?? QuicPaths.Side(world, true, more: x => x->Cc = QuicCc.NewReno);
        QuicSide c = client ?? QuicPaths.Side(world, false, more: x => x->Cc = QuicCc.NewReno);
        var link = new QuicLink(c, s) { ServerConsumes = true, EcnTamper = ecn, PathMtu = pathMtu };
        if (delay != 0)
        {
            link.Delay = delay;
        }

        link.Client.AutoConsume = true;
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return (link, s, c);
    }

    /// <summary>Hands the client a 1-RTT packet forged from the server (under its real key), padded to 32 octets, at the
    /// link's clock, its datagram marked <paramref name="ecn"/>.</summary>
    /// <param name="link">The link.</param>
    /// <param name="payload">The frames.</param>
    /// <param name="ecn">The datagram's ECN mark (<see cref="QuicCc.NotEct"/> by default).</param>
    /// <returns>The events the client reported.</returns>
    private static List<QuicSeen> Forge(QuicLink link, byte[] payload, uint ecn = QuicCc.NotEct) =>
        link.Client.Receive(QuicPaths.ToClient(link, FirstPn + forged++, payload), link.Now, ecn: ecn);

    /// <summary>An ACK frame (RFC 9000 19.3) acknowledging packet numbers, as ranges highest first with an ACK Delay of 0 -
    /// with ECN counts (ECT(0), ECT(1), CE) an ACK_ECN frame (0x03, 19.3.2).</summary>
    /// <param name="pns">The packet numbers (any order; neighbours join one range).</param>
    /// <param name="ecn">The ECN counts, or null for a plain ACK.</param>
    /// <returns>The frame.</returns>
    private static byte[] Ack(ulong[] pns, (ulong Ect0, ulong Ect1, ulong Ce)? ecn = null)
    {
        List<(ulong Low, ulong High)> ranges = [];
        foreach (ulong pn in pns.Distinct().OrderDescending())
        {
            if (ranges.Count > 0 && ranges[^1].Low == pn + 1)
            {
                ranges[^1] = (pn, ranges[^1].High);
            }
            else
            {
                ranges.Add((pn, pn));
            }
        }

        List<byte> f = [(byte)(ecn is null ? 0x02 : 0x03)];
        QuicModel.PutVarint(f, ranges[0].High);
        QuicModel.PutVarint(f, 0);
        QuicModel.PutVarint(f, (ulong)(ranges.Count - 1));
        QuicModel.PutVarint(f, ranges[0].High - ranges[0].Low);
        for (int i = 1; i < ranges.Count; i++)
        {
            QuicModel.PutVarint(f, ranges[i - 1].Low - ranges[i].High - 2);
            QuicModel.PutVarint(f, ranges[i].High - ranges[i].Low);
        }

        if (ecn is { } counts)
        {
            QuicModel.PutVarint(f, counts.Ect0);
            QuicModel.PutVarint(f, counts.Ect1);
            QuicModel.PutVarint(f, counts.Ce);
        }

        return [.. f];
    }

    /// <summary>An ACK frame acknowledging packet numbers (no ECN counts).</summary>
    /// <param name="pns">The packet numbers.</param>
    /// <returns>The frame.</returns>
    private static byte[] Ack(params ulong[] pns) => Ack(pns, null);

    /// <summary>Every datagram the client has to send at the link's clock, burst after burst until a call sends nothing.</summary>
    /// <param name="link">The link.</param>
    /// <returns>The datagrams, in order.</returns>
    private static List<byte[]> Drain(QuicLink link) => [.. link.Client.SendAll(link.Now).Select(x => x.Datagram)];

    /// <summary>What <see cref="Drain"/> sends with the pacer out of the way: its bucket filled white-box for that instant
    /// (<see cref="QuicCc.SetTokens"/>), so the window alone holds what goes - a test of the window, not of the pacer.</summary>
    /// <param name="link">The link.</param>
    /// <returns>The datagrams, in order.</returns>
    private static List<byte[]> Unpaced(QuicLink link)
    {
        QuicCc.SetTokens(link.Client, Plenty, link.Now);
        return Drain(link);
    }

    /// <summary>The 1-RTT packets of datagrams the client sent, opened with the tests' reader.</summary>
    /// <param name="link">The link (for the keys).</param>
    /// <param name="datagrams">The datagrams.</param>
    /// <returns>The packets, in order.</returns>
    private static List<QuicWire.Packet> Opened(QuicLink link, IEnumerable<byte[]> datagrams)
    {
        var track = new QuicWire.Track();
        return [.. datagrams.SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))];
    }

    /// <summary>The packet numbers of the client's 1-RTT packets that carried STREAM frames of a stream.</summary>
    /// <param name="link">The link.</param>
    /// <param name="datagrams">The datagrams.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The numbers, in order.</returns>
    private static List<ulong> Carrying(QuicLink link, IEnumerable<byte[]> datagrams, ulong stream) =>
        [.. Opened(link, datagrams).Where(p => p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == stream)).Select(p => p.Pn)];

    /// <summary>What datagrams of the client's carry of a stream, packet by packet: each STREAM frame's packet number, offset
    /// and end.</summary>
    /// <param name="link">The link.</param>
    /// <param name="datagrams">The datagrams.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The frames, in order.</returns>
    private static List<(ulong Pn, ulong Offset, ulong End)> Carried(QuicLink link, IEnumerable<byte[]> datagrams, ulong stream) =>
        [.. Opened(link, datagrams).SelectMany(p => p.Frames.Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == stream)
            .Select(f => (p.Pn, f.V2, f.V2 + (ulong)(f.Data?.Length ?? 0))))];

    /// <summary>The controller's window, its threshold and its recovery period's start, as one value for an assertion.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The three.</returns>
    private static (ulong Window, ulong Threshold, ulong RecoveryStart) State(QuicEndpoint e) =>
        (QuicCc.Window(e), QuicCc.Threshold(e), QuicCc.RecoveryStart(e));

    /// <summary>
    /// The window starts at ten datagrams (RFC 9002 7.2-1: 10 x 1,200 = 12,000 octets, under the 14,720 cap) and the threshold
    /// infinite (B.3), both roles; the client's 40,000 octets then go only as far as the window holds them (7-7): the bytes in
    /// flight reach it and no full datagram more fits - with the pacer out of the way (its bucket filled white-box for that
    /// instant), the window alone holds the rest, and a second call at the same time sends nothing. An acknowledgment of the
    /// first two packets frees their octets and - slow start (7.3.1: the window grows by every octet acknowledged) - grows the
    /// window by as much: 2,400 octets, so four more datagrams go.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.2-1", "RFC9002-7-7")]
    public void HoldsTheBytesInFlightToTheWindowAndGrowsItInSlowStart()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(Initial, QuicCc.InitialWindow(Mds));
            Assert.Equal((Initial, ulong.MaxValue, 0UL), State(c));
            Assert.Equal((Initial, ulong.MaxValue, 0UL), State(link.Server!));
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            Assert.Equal(10, sent.Count);
            Assert.Equal(Initial, QuicLoss.BytesInFlight(c));
            Assert.Empty(Unpaced(link));
            Forge(link, Ack(sent[0], sent[1]));
            Assert.Equal((Initial + (2 * Mds), ulong.MaxValue, 0UL), State(c));
            Assert.Equal(Initial - (2 * Mds), QuicLoss.BytesInFlight(c));
            Assert.Equal(4, Carrying(link, Unpaced(link), 0).Count);
            Assert.Equal(Initial + (2 * Mds), QuicLoss.BytesInFlight(c));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A loss starts a recovery period (RFC 9002 7.3.1-3; RFC 9000 13.3-7: the congestion action a loss takes) that halves the
    /// window at once (7.3.2-3's MAY: no Proportional Rate Reduction) - the threshold half the window when the loss was found
    /// (7.3.2-2#1), the window that threshold before anything else happens (7.3.2-2#2) - and lets one datagram past it right
    /// away (B.6's MaybeSendOnePacket, 7-7's "when entering recovery"): ten packets in flight, the fourth acknowledged 10 ms
    /// on, so the first is lost (three numbers past). The send that follows sends exactly one datagram - the lost octets again
    /// - though the window (6,000) holds less than is in flight (9,600). A second loss, of a packet sent before the period
    /// began, reduces nothing (7.3.2-1: one reduction a period), and the packets sent before it that are acknowledged grow
    /// nothing (B.5); a loss of a packet sent after it began - the one datagram that went past the window - starts another,
    /// halving the window again. No loss of a 1-RTT packet sent after the earliest one acknowledged is ignored (7.4-1#2;
    /// 7.4-1#1's MAY, ignoring the loss of packets the peer may not have had keys for, is not taken at all).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.3.1-3", "RFC9002-7.3.2-2#1", "RFC9002-7.3.2-2#2", "RFC9002-7.3.2-3", "RFC9000-13.3-7", "RFC9002-7-7",
        "RFC9002-7.4-1#2")]
    public void HalvesTheWindowOnceARecoveryPeriod()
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
            List<(ulong Pn, ulong Offset, ulong End)> sent = Carried(link, Unpaced(link), 0);
            Assert.Equal(10, sent.Count);
            link.Now += 10_000;
            ulong start = link.Now;
            Forge(link, Ack(sent[3].Pn));
            Assert.Equal((Initial / 2, Initial / 2, start), State(c));
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.OneMore);
            Assert.Equal(Initial - (2 * Mds), QuicLoss.BytesInFlight(c));

            // one datagram past the window: the lost octets again, from their start (the packet's ACK frame may leave
            // room for less than all of them)
            link.Now += 1_000;
            List<(ulong Pn, ulong Offset, ulong End)> extra = Carried(link, Unpaced(link), 0);
            Assert.Equal(sent[0].Offset, Assert.Single(extra).Offset);
            Assert.InRange(extra[0].End, sent[0].Offset + 1, sent[0].End);
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.OneMore);
            Assert.Equal(Initial - Mds, QuicLoss.BytesInFlight(c));

            // a loss of a packet sent before the period began: no second reduction, and nothing more goes
            Forge(link, Ack(sent[3].Pn, sent[4].Pn));
            Assert.Equal((Initial / 2, Initial / 2, start), State(c));
            Assert.Empty(Unpaced(link));

            // the rest acknowledged (the third declared lost, reducing nothing; nothing grows): the window's room goes
            link.Now += 1_000;
            Forge(link, Ack([.. sent.Skip(3).Select(s => s.Pn)]));
            Assert.Equal((Initial / 2, Initial / 2, start), State(c));
            Assert.Equal(Mds, QuicLoss.BytesInFlight(c));
            List<ulong> next = Carrying(link, Unpaced(link), 0);
            Assert.Equal(4, next.Count);

            // the datagram past the window, sent after the period began, lost alone (the four after it acknowledged): another
            // period, the window halved again
            link.Now += 1_000;
            Forge(link, Ack([.. sent.Skip(3).Select(s => s.Pn), .. next]));
            Assert.Equal((Initial / 4, Initial / 4, link.Now), State(c));
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// Congestion avoidance grows the window by one datagram for each window acknowledged (RFC 9002 7.3.3-2; B.5's integer
    /// form, Appropriate Byte Counting): after a congestion event - the peer's CE count grown, so no lost octets go again in
    /// datagrams of their own shape and every datagram is full - the window and the threshold are 6,000 octets; the send
    /// that follows fills the window and the one datagram more the period's start allows; 6,000 octets of those
    /// acknowledged - a window - grow it to 7,200, nothing kept toward the next; 6,000 more leave it there, counted (under
    /// a window); the last 1,200 complete a window of 7,200: 8,400.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.3.3-2")]
    public void GrowsByADatagramAWindowInCongestionAvoidance()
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
            (ulong ect0, ulong _, ulong ce) = QuicCc.Validated(c, QuicLoss.Application);
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            Assert.Equal(10, sent.Count);
            link.Now += 10_000;
            ulong start = link.Now;
            List<ulong> acked = [.. sent];
            Forge(link, Ack([.. acked], (ect0 + 9, 0, ce + 1)));               // all ten, one marked CE: one event
            Assert.Equal((Initial / 2, Initial / 2, start), State(c));
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));

            link.Now += 1_000;
            List<ulong> a = Carrying(link, Unpaced(link), 0);
            Assert.Equal(6, a.Count);                                           // the window's five and the one more
            link.Now += 1_000;
            acked.AddRange(a.Take(5));
            Forge(link, Ack([.. acked]));
            Assert.Equal((Initial / 2 + Mds, 0UL), (QuicCc.Window(c), QuicCc.AvoidanceAcked(c)));

            List<ulong> b = Carrying(link, Unpaced(link), 0);
            Assert.Equal(5, b.Count);
            link.Now += 1_000;
            acked.AddRange([a[5], .. b.Take(4)]);
            Forge(link, Ack([.. acked]));
            Assert.Equal((Initial / 2 + Mds, 5 * Mds), (QuicCc.Window(c), QuicCc.AvoidanceAcked(c)));
            acked.Add(b[4]);
            Forge(link, Ack([.. acked]));
            Assert.Equal((Initial / 2 + (2 * Mds), 0UL), (QuicCc.Window(c), QuicCc.AvoidanceAcked(c)));
            Assert.Equal(Initial / 2, QuicCc.Threshold(c));

            // a congestion event starts the count toward the next datagram again (B.6: a new period, a new window to fill)
            List<ulong> d = Carrying(link, Unpaced(link), 0);
            Assert.Equal(7, d.Count);
            link.Now += 1_000;
            acked.Add(d[0]);
            Forge(link, Ack([.. acked]));
            Assert.Equal((Initial / 2 + (2 * Mds), Mds), (QuicCc.Window(c), QuicCc.AvoidanceAcked(c)));
            link.Now += 1_000;
            acked.Add(d[4]);
            Forge(link, Ack([.. acked]));                                       // the second lost: three numbers past
            Assert.Equal(((Initial / 2 + (2 * Mds)) / 2, 0UL), (QuicCc.Window(c), QuicCc.AvoidanceAcked(c)));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// One acknowledgment that carries the window through the threshold grows it in both regimes: slow start up to the
    /// threshold, then congestion avoidance with what is left (B.5 applied packet by packet would let the packet that crosses
    /// add all of its octets; here, as Linux's slow start hands its leftover on, exactly the octets past the threshold count
    /// toward avoidance), a datagram for each window those cover - two here. After a congestion event (the peer's CE count
    /// grown: threshold 6,000, and no lost octets to send again, so every datagram is full), fourteen datagrams go at once
    /// (the window set wide white-box, the pacer's bucket exactly fourteen datagrams deep, so the send ends held, not
    /// application-limited), the window is set to the two-datagram minimum white-box, and one acknowledgment of all fourteen
    /// (16,800 octets, sent after the period began) brings it to 6,000 (3,600 octets), then 7,200 and 8,400 (13,200 octets:
    /// a window of 6,000 and one of 7,200), nothing left over.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.3.3-2")]
    public void GrowsThroughTheThresholdInOneAcknowledgment()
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
            (ulong ect0, ulong _, ulong ce) = QuicCc.Validated(c, QuicLoss.Application);
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            link.Now += 10_000;
            Forge(link, Ack([.. sent], (ect0 + 9, 0, ce + 1)));
            Assert.Equal(Initial / 2, QuicCc.Threshold(c));

            link.Now += 1_000;
            QuicCc.SetWindow(c, Plenty);
            QuicCc.SetTokens(c, 14 * Mds, link.Now);
            List<ulong> burst = Carrying(link, Drain(link), 0);
            Assert.Equal(14, burst.Count);
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.AppLimited);
            QuicCc.SetWindow(c, 2 * Mds);
            link.Now += 1_000;
            Forge(link, Ack([.. sent, .. burst]));
            Assert.Equal((Initial / 2 + (2 * Mds), 0UL, Initial / 2), (QuicCc.Window(c), QuicCc.AvoidanceAcked(c), QuicCc.Threshold(c)));
        }
    }

    /// <summary>
    /// The window never falls below two datagrams (RFC 9002 7.2-4, B.6's kMinimumWindow): four packets in flight, the window
    /// then set to 3,600 white-box, the first lost - the threshold 1,800, the window 2,400, not 1,800. The send that follows
    /// sends the one datagram the period's start lets past the window; the window full, three pairs of PINGs from the server
    /// each draw an acknowledgment alone (ACK frames are not congestion controlled: RFC 9002 7), and an acknowledgment of
    /// the third declares that datagram lost - three numbers past it, a packet sent after the first period began: a second
    /// period halves the threshold again (1,200) and leaves the window at its minimum.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.2-4")]
    public void KeepsTheWindowAtTwoDatagramsAtLeast()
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
            QuicCc.SetWindow(c, 4 * Mds);
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            Assert.Equal(4, sent.Count);
            QuicCc.SetWindow(c, 3 * Mds);
            link.Now += 10_000;
            ulong start = link.Now;
            Forge(link, Ack(sent[3]));
            Assert.Equal((2 * Mds, 3 * Mds / 2, start), State(c));

            link.Now += 1_000;
            ulong extra = Assert.Single(Carrying(link, Unpaced(link), 0));
            List<ulong> acks = [];
            for (int i = 0; i < 3; i++)
            {
                Forge(link, [0x01]);
                Forge(link, [0x01]);                                            // a second ack-eliciting packet: an ACK now
                QuicWire.Packet only = Assert.Single(Opened(link, Unpaced(link)));
                Assert.All(only.Frames, f => Assert.True(f.Type is 0x00 or 0x02 or 0x03, $"{f}"));
                acks.Add(only.Pn);
            }

            Assert.Equal(extra + 3, acks[2]);
            link.Now += 1_000;
            Forge(link, Ack(sent[3], acks[2]));
            Assert.Equal((2 * Mds, Mds, link.Now), State(c));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// Acknowledgments grow nothing while the application leaves the window unused (RFC 9002 7.8-1): after the handshake the
    /// client is application-limited, and 3,000 octets - three datagrams, a window of 12,000 far from full - keep it so; their
    /// acknowledgment leaves the window at 12,000. A sender the pacer held back is not application-limited (7.8-2: it would
    /// have filled the window without the pacing delay): 40,000 octets with the pacer's bucket two datagrams deep - two go,
    /// the pacer holds the rest - and their acknowledgment grows the window by 2,400 though the bytes in flight never came near
    /// it.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.8-1", "RFC9002-7.8-2")]
    public void GrowsNothingWhileTheApplicationLeavesTheWindowUnused()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.AppLimited);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[3000]));
            List<ulong> few = Carrying(link, Unpaced(link), 0);
            Assert.Equal(3, few.Count);
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.AppLimited);
            link.Now += 20_000;
            Forge(link, Ack([.. few]));
            Assert.Equal((Initial, ulong.MaxValue, 0UL), State(c));

            Assert.Equal(0, c.Write(0, new byte[40_000]));
            QuicCc.SetTokens(c, 2 * Mds, link.Now);
            List<ulong> paced = Carrying(link, Drain(link), 0);
            Assert.Equal(2, paced.Count);
            Assert.Equal(QuicCc.Paced, QuicCc.Flags(c) & (QuicCc.Paced | QuicCc.AppLimited));
            Forge(link, Ack([.. few, .. paced]));
            Assert.Equal((Initial + (2 * Mds), ulong.MaxValue, 0UL), State(c));
        }
    }

    /// <summary>
    /// The probe timeout's probes are not held back by the congestion controller (RFC 9002 7.5-1#1) - neither the window nor
    /// the pacer - and count in flight all the same (7.5-1#2): a window full of data (12,000 octets in flight), the pacer's
    /// bucket emptied white-box at the PTO's deadline; the timeout owes two probes in the Application space, and the send
    /// sends exactly two datagrams, the bytes in flight past the window by their octets; the bucket stays empty (a probe owes
    /// it nothing), and with the probes sent the window holds everything again.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.5-1#1", "RFC9002-7.5-1#2")]
    public void SendsProbesPastTheWindowAndThePacer()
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
            Assert.Equal(10, Unpaced(link).Count);
            Assert.Equal(Initial, QuicLoss.BytesInFlight(c));
            link.Now = QuicLoss.Timer(c);
            QuicCc.SetTokens(c, 0, link.Now);
            c.Expire(link.Now);
            Assert.Equal(2, QuicLoss.Probes(c, QuicLoss.Application));
            List<byte[]> probes = Drain(link);
            Assert.Equal(2, probes.Count);
            Assert.Equal(Initial + (ulong)probes.Sum(d => d.Length), QuicLoss.BytesInFlight(c));
            Assert.True(QuicLoss.BytesInFlight(c) > QuicCc.Window(c));
            Assert.Equal(0UL, QuicCc.Tokens(c));
            Assert.Empty(Unpaced(link));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// The one datagram a recovery period's start lets past the window survives a burst that ends short (B.6's
    /// MaybeSendOnePacket; 7-7's "when entering recovery"): ten packets in flight, the first three lost; their octets go again
    /// first - in frames the packets' ACK frame shortens, so the last carries a few octets and its datagram is short, which
    /// ends the burst (a burst's datagrams share one size) with data still due. That first call leaves the controller as it
    /// was - not application-limited, the datagram past the window still owed - and the calls after it fill the window, then
    /// send that datagram: the bytes in flight end past the window by one datagram.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7-7")]
    public void KeepsTheOneMoreDatagramAcrossAShortOne()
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
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            link.Now += 10_000;
            Forge(link, Ack([.. sent.Skip(3)]));
            Assert.Equal((Initial / 2, Initial / 2, link.Now), State(c));
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));

            link.Now += 1_000;
            QuicCc.SetTokens(c, Plenty, link.Now);
            List<byte[]> burst = c.Send(link.Now);
            Assert.True(burst[^1].Length < (int)Mds, string.Join(",", burst.Select(d => d.Length)));
            Assert.True(burst.Count < 5, $"{burst.Count}");
            Assert.Equal(QuicCc.OneMore, QuicCc.Flags(c) & (QuicCc.OneMore | QuicCc.AppLimited));
            List<byte[]> rest = Drain(link);
            Assert.NotEmpty(rest);
            Assert.Equal(0, QuicCc.Flags(c) & (QuicCc.OneMore | QuicCc.AppLimited));
            ulong last = (ulong)rest[^1].Length;
            Assert.True(QuicLoss.BytesInFlight(c) > QuicCc.Window(c));
            Assert.True(QuicLoss.BytesInFlight(c) - last <= QuicCc.Window(c));
        }
    }

    /// <summary>
    /// The one datagram past the window is given up by a send that finds nothing due (B.6 sends it as the period starts, not
    /// whenever the application next fills the window): five datagrams of data acknowledged with the peer's CE count one
    /// higher - a congestion event, the window 6,000 - and nothing more to send: the call after it gives the datagram up.
    /// 40,000 octets later fill the window exactly - five datagrams - and nothing goes past it.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7-7")]
    public void GivesUpTheOneMoreDatagramWithNothingDue()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            (ulong ect0, ulong _, ulong ce) = QuicCc.Validated(c, QuicLoss.Application);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[5000]));
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            link.Now += 10_000;
            Forge(link, Ack([.. sent], (ect0 + (ulong)sent.Count - 1, 0, ce + 1)));
            Assert.Equal((Initial / 2, Initial / 2, link.Now), State(c));
            Assert.Equal(QuicCc.OneMore, QuicCc.Flags(c) & QuicCc.OneMore);
            Assert.Empty(Unpaced(link));
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.OneMore);
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            Assert.Equal(5, Carrying(link, Unpaced(link), 0).Count);
            Assert.Equal(QuicCc.Window(c), QuicLoss.BytesInFlight(c));
        }
    }

    /// <summary>
    /// The pacer holds the one datagram past the window like any other, and keeps it owed for the send its time allows
    /// (RFC 9002 7.7-1: every in-flight packet paced): ten marked packets in flight, the first acknowledged with the peer's CE
    /// count one higher - a congestion event, the window 6,000 under 10,800 in flight - and the pacer's bucket emptied
    /// white-box: nothing goes, the datagram still owed and the pacer's time the deadline; at that time it goes, the bytes in
    /// flight one datagram past the window, and nothing more.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-1")]
    public void HoldsTheOneMoreDatagramForThePacer()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            (ulong ect0, ulong _, ulong ce) = QuicCc.Validated(c, QuicLoss.Application);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            List<ulong> m = Carrying(link, Unpaced(link), 0);
            Assert.Equal(10, m.Count);
            link.Now += 10_000;
            Forge(link, Ack([m[0]], (ect0, 0, ce + 1)));
            Assert.Equal((Initial / 2, Initial / 2, link.Now), State(c));
            QuicCc.SetTokens(c, 0, link.Now);
            Assert.Empty(Drain(link));
            Assert.Equal(QuicCc.OneMore | QuicCc.Paced, QuicCc.Flags(c) & (QuicCc.OneMore | QuicCc.Paced));
            Assert.Equal(QuicCc.PaceNext(c), c.Deadline());
            link.Now = QuicCc.PaceNext(c);
            Assert.Single(Drain(link));
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.OneMore);
            Assert.Equal(Initial, QuicLoss.BytesInFlight(c));
            // the window, not the pacer, holds the rest now: the pacer's time no longer stands (each send judges it afresh)
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.Paced);
            Assert.Equal(QuicLoss.Timer(c), c.Deadline());
        }
    }

    /// <summary>
    /// Only packets in flight grow the window (B.5's OnPacketsAcked: "if (!acked_packet.in_flight) return"), and never another
    /// path's probing packets (the controller is the active path's): a window full of data (ten packets, the sender held
    /// back, not application-limited), then an acknowledgment alone (drawn by two PINGs: not in flight) and a challenge on
    /// another path (in flight, but that path's); one acknowledgment of all twelve grows the window by the ten data
    /// packets' 12,000 octets alone.
    /// </summary>
    [Fact]
    public void GrowsByPacketsInFlightOnThePathAlone()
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
            List<ulong> data = Carrying(link, Unpaced(link), 0);
            Assert.Equal(10, data.Count);
            Forge(link, [0x01]);
            Forge(link, [0x01]);
            QuicWire.Packet ackAlone = Assert.Single(Opened(link, Unpaced(link)));
            Assert.All(ackAlone.Frames, f => Assert.True(f.Type is 0x00 or 0x02 or 0x03, $"{f}"));
            QuicPath other = QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress);
            Assert.Equal(0, c.Probe(other, link.Now));
            Assert.Single(c.Send(link.Now));
            Assert.True(QuicPaths.Same(c.LastPath.Local, other.Local));
            ulong challenge = QuicPaths.NextPn(c) - 1;
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.AppLimited);
            link.Now += 20_000;
            Forge(link, Ack([.. data, ackAlone.Pn, challenge]));
            Assert.Equal((2 * Initial, ulong.MaxValue, 0UL), State(c));
        }
    }

    /// <summary>
    /// A close is not held back by the congestion controller (RFC 9002 7-7 holds what the window holds; a close is no
    /// packet in flight to wait for - 10.2's CONNECTION_CLOSE goes when it is owed): the window full of data and the
    /// pacer's bucket emptied, the application closes, and the send that follows sends the CONNECTION_CLOSE.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7-7")]
    public void ClosesPastTheWindowAndThePacer()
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
            Assert.Equal(10, Unpaced(link).Count);
            QuicCc.SetTokens(c, 0, link.Now);
            Assert.Equal(0, c.Close(0x77, true));
            List<QuicWire.Packet> close = Opened(link, Drain(link));
            Assert.Contains(close, p => p.Frames.Any(f => f.Type == 0x1d && f.V1 == 0x77));
        }
    }

    /// <summary>
    /// A window left with less than a datagram's room is a window used, not an application-limited sender (RFC 9002 7.8's
    /// "underutilizing" is a window left unfilled): 11,000 octets go in ten datagrams, the last short, leaving under 1,200
    /// octets of the window - the call that then finds nothing due leaves the sender not application-limited, so the
    /// acknowledgment of all ten grows the window by all their octets (slow start).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.8-1")]
    public void CountsAWindowWithoutADatagramsRoomAsUsed()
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
            Assert.Equal(0, c.Write(0, new byte[11_000]));
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            Assert.Equal(10, sent.Count);
            ulong flight = QuicLoss.BytesInFlight(c);
            Assert.True(flight + Mds > Initial && flight < Initial, $"{flight}");
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.AppLimited);
            link.Now += 20_000;
            Forge(link, Ack([.. sent]));
            Assert.Equal((Initial + flight, ulong.MaxValue, 0UL), State(c));
        }
    }

    /// <summary>
    /// The controller config.cc names: 0, the default, stands for CUBIC (httpasm.h's HTTPASM_QUIC_CC_CUBIC - since M4 step
    /// 5e, which measured it the best across the network simulator's grid; NewReno, RFC 9002 7's, until then) and
    /// config_init writes it back; NewReno named is kept, and so is (5c) CUBIC; a value past the controllers the library has
    /// is refused, as config_init refuses every unknown setting. A connection runs the controller its configuration named.
    /// </summary>
    /// <param name="cc">config.cc.</param>
    /// <param name="answer">config_init's answer.</param>
    /// <param name="named">config.cc after it.</param>
    [Theory]
    [InlineData(0u, 0, 2u)]
    [InlineData(1u, 0, 1u)]
    [InlineData(2u, 0, 2u)]
    [InlineData(3u, -1, 3u)]
    [InlineData(0xffffffffu, -1, 0xffffffffu)]
    public void ChoosesTheControllerItsConfigurationNames(uint cc, int answer, uint named)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide side = QuicPaths.Side(world, false, more: c => c->Cc = cc);
        Assert.Equal((answer, named), (side.Answer, side.Config->Cc));
        if (answer == 0)
        {
            using var endpoint = QuicEndpoint.Connect(side, 1_000_000);
            Assert.Equal((int)named, QuicCc.Algorithm(endpoint));
        }
    }
}
