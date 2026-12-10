// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// CUBIC (M4 step 5c; RFC 9438, quic/quic_cc.asm): config.cc's second controller - a congestion event keeps 0.7 of the
/// window (two datagrams at least for a loss, one for an ECN-CE count), the window before it W_max (lowered by fast
/// convergence when it had not regained the last one), and congestion avoidance climbs back along W_cubic(t) = C (t - K)^3
/// + W_max, never slower than Reno's estimate W_est; the curve's time leaves the application-limited stretches out; after
/// persistent congestion the next stage starts at the window, K 0; at one datagram, ECN-CE persisting holds new data back
/// for a doubling probe timeout. The cases drive a client configured for CUBIC (standard slow start unless a case says
/// otherwise) with acknowledgments forged from the server's side, read its state white-box (<see cref="QuicCc.CubicState"/>)
/// and hold each acknowledgment's outcome to <see cref="CubicModel"/>, the RFC's formulas in the library's integer
/// conventions, field for field - beside RFC properties checked directly (the cut's ratios, the plateau near t = K, Reno's
/// pace, C = 0.4). The ACK frames carry ECN counts throughout (the link proved ECN in the handshake: a frame without counts
/// acknowledging a marked packet would end marking), so a case can make an ECN-CE event whenever it needs one.
/// </summary>
public sealed unsafe partial class QuicCongestionTests
{
    /// <summary>A client configured for CUBIC on the IPv4 link MTU, with the slow start given.</summary>
    /// <param name="world">The world.</param>
    /// <param name="slowStart">config.slow_start (<see cref="QuicCc.StandardSlowStart"/> unless a case watches HyStart++).</param>
    /// <returns>The side, disposed by the caller.</returns>
    private static QuicSide CubicSide(QuicWorld world, uint slowStart = QuicCc.StandardSlowStart) =>
        QuicPaths.Side(world, false, more: c =>
        {
            c->Cc = QuicCc.Cubic;
            c->SlowStart = slowStart;
        });

    /// <summary>What the client sends a millisecond on - so every packet goes after a recovery period that began at the
    /// link's clock - with the pacer out of the way: the window alone holds it. The packets carrying stream 0.</summary>
    /// <param name="link">The link.</param>
    /// <returns>Their packet numbers.</returns>
    private static List<ulong> Fill(QuicLink link)
    {
        link.Now += 1_000;
        return Carrying(link, Unpaced(link), 0);
    }

    /// <summary>An ACK_ECN frame from the server acknowledging every packet in <paramref name="acked"/>, the
    /// <paramref name="fresh"/> newly acknowledged ones counted ECT(0) - or, with <paramref name="ce"/>, one of them CE (an
    /// ECN-CE count grown: a congestion event) - over the counts that last validated, so validation always passes.</summary>
    /// <param name="link">The link.</param>
    /// <param name="acked">Every packet acknowledged so far, the new ones among them.</param>
    /// <param name="fresh">How many of them are new (each marked ECT(0) when it went).</param>
    /// <param name="ce">One of the new ones arrived CE-marked.</param>
    private static void AckEcn(QuicLink link, List<ulong> acked, int fresh, bool ce = false)
    {
        (ulong ect0, ulong _, ulong ceCount) = QuicCc.Validated(link.Client, QuicLoss.Application);
        Forge(link, Ack([.. acked], (ect0 + (ulong)fresh - (ce ? 1UL : 0UL), 0, ceCount + (ce ? 1UL : 0UL))));
    }

    /// <summary>One CUBIC step: what the window allows goes (<see cref="Fill"/>), <paramref name="gap"/> later the server
    /// acknowledges all of it (ECN counts, no CE), and the state must be <see cref="CubicModel.Acked"/>'s from the state
    /// before, the octets that were in flight (every one acknowledged: none lost), the frame's time and the RTT its sample
    /// left.</summary>
    /// <param name="link">The link.</param>
    /// <param name="acked">Every packet acknowledged so far (the new ones join it).</param>
    /// <param name="gap">From the send to the acknowledgment, microseconds.</param>
    /// <returns>The state after.</returns>
    private static CubicModel.State CubicStep(QuicLink link, List<ulong> acked, ulong gap)
    {
        QuicEndpoint c = link.Client;
        List<ulong> sent = Fill(link);
        Assert.NotEmpty(sent);
        Assert.Equal(0, QuicCc.Flags(c) & QuicCc.AppLimited);
        ulong inFlight = QuicLoss.BytesInFlight(c);
        link.Now += gap;
        acked.AddRange(sent);
        CubicModel.State before = QuicCc.CubicState(c);
        AckEcn(link, acked, sent.Count);
        Assert.Equal(0UL, QuicLoss.BytesInFlight(c));
        CubicModel.State after = QuicCc.CubicState(c);
        Assert.Equal(CubicModel.Acked(before, inFlight, link.Now, CubicModel.Srtt(c), Mds), after);
        return after;
    }

    /// <summary>
    /// The cut and the climb back (RFC 9438 4.6, 4.2, 4.4, 4.5): ten datagrams of a CUBIC client acknowledged with one CE mark
    /// - a congestion event at 12,000 octets: W_max and cwnd_prior 12,000, the threshold and the window 0.7 of it, 8,400
    /// (beta_cubic, 4.6-1#2), no stage yet. The stage begins with the first acknowledgment that may grow the window: K =
    /// cbrt((12,000 - 8,400) / (C x 1,200)) = cbrt(7.5) s, 1.957 s - C 0.4 (5.1-10#2; 0.04, which 5.1-10#1 rules out,
    /// would make it cbrt(75) s, 4.2 s). Then the client sends what the window allows and the server acknowledges it all,
    /// half a second later at first - W_est, Reno's estimate, stays far below the curve at that pace -, so the window follows
    /// the curve's concave side toward W_max (4.4-1: below it while t is short of K), meets it near t = K, and passes it on
    /// the convex side (4.5-3) - each acknowledgment's outcome, field for field, <see cref="CubicModel"/>'s.
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.4-1", "RFC9438-4.5-3", "RFC9438-4.6-1#2", "RFC9438-5.1-10#1", "RFC9438-5.1-10#2")]
    public void ClimbsBackAlongTheCubicCurve()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal((int)QuicCc.Cubic, QuicCc.Algorithm(c));
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[4_000_000]));
            List<ulong> acked = [];
            List<ulong> sent = Fill(link);
            Assert.Equal(10, sent.Count);
            acked.AddRange(sent);
            link.Now += 20_000;
            AckEcn(link, acked, sent.Count, ce: true);
            CubicModel.State cut = QuicCc.CubicState(c);
            Assert.Equal((8_400UL, 8_400UL, Initial, Initial, 0), (cut.Window, cut.Threshold, cut.Wmax, cut.Prior, cut.Flags));

            // The stage's first acknowledgment: K, by C = 0.4.
            CubicModel.State s = CubicStep(link, acked, 500_000);
            double k = Math.Cbrt((12_000 - 8_400) / (0.4 * Mds)) * 1e6;
            Assert.InRange(s.K, (long)k - 1, (long)k + 1);
            Assert.InRange(s.K, 1_957_000, 1_958_000);
            ulong epoch = s.Epoch;

            // Concave: below W_max while t is short of K.
            while (link.Now - epoch < 1_500_000)
            {
                s = CubicStep(link, acked, 500_000);
                Assert.True(s.Window < Initial, $"{s}");
                Assert.True(CubicModel.W(link.Now - epoch, s, Mds) >= s.West, $"{s}");      // (not Reno's region)
            }

            // Near t = K: the plateau.
            while (link.Now - epoch < (ulong)s.K)
            {
                s = CubicStep(link, acked, 200_000);
            }

            Assert.InRange(s.Window, Initial - (Initial / 50), Initial + (Initial / 50));

            // Convex: past W_max, faster the further t is past K.
            ulong plateau = s.Window;
            s = CubicStep(link, acked, 500_000);
            Assert.True(s.Window > plateau, $"{s}");
            ulong first = s.Window - plateau;
            ulong before = s.Window;
            s = CubicStep(link, acked, 500_000);
            Assert.True(s.Window > Initial && s.Window - before > first, $"{s} {first}");
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A loss cuts the window and the threshold at once (RFC 9438 4.6-1#1: "immediately upon entering loss recovery"): ten
    /// datagrams in flight, the fourth acknowledged 10 ms on - the first declared lost (three numbers past) - and the frame
    /// leaves the window and the threshold 0.7 of 12,000 (4.6-1#2), W_max and cwnd_prior 12,000 (Figure 5: the window before
    /// the cut; no earlier W_max, so no fast convergence), the recovery period begun at the frame, the one datagram past the
    /// window its start allows owed (RFC 9002 B.6's MaybeSendOnePacket, CUBIC's as NewReno's), no stage - the next
    /// acknowledgment that may grow the window begins it (one sent after the period began). The 0.7 is CUBIC's own: the same
    /// loss under NewReno halves the window (RFC 9002 7.3.2). (M4 step 12a) CUBIC is the controller other than RFC 9002's
    /// that RFC 9002 7-3 holds to RFC 8085 3.1's guidelines - a window-based, TCP-like congestion control that backs off
    /// when the network signals congestion (this cut) and grows at least at the pace of Reno's AIMD where that is the faster
    /// (<see cref="TakesRenosPaceInTheRenoFriendlyRegion"/>).
    /// </summary>
    /// <param name="cubic">The client runs CUBIC (else NewReno).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9438-4.6-1#1", "RFC9438-4.6-1#2", "RFC9002-7-3")]
    public void CutsTheWindowAtOnceOnALoss(bool cubic)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) =
            Connected(world, client: cubic ? CubicSide(world) : QuicPaths.Side(world, false, more: x => x->Cc = QuicCc.NewReno));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            List<ulong> sent = Fill(link);
            Assert.Equal(10, sent.Count);
            link.Now += 10_000;
            Forge(link, Ack(sent[3]));
            ulong cut = cubic ? Initial * 7 / 10 : Initial / 2;
            Assert.Equal((cut, cut, link.Now), State(c));
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.OneMore);
            if (cubic)
            {
                CubicModel.State s = QuicCc.CubicState(c);
                Assert.Equal((Initial, Initial, 0), (s.Wmax, s.Prior, s.Flags));
            }

            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// Fast convergence (RFC 9438 4.7-1, kept on - a connection cannot know it is the only flow, which is when 4.7-5 would
    /// turn it off): an event at a window below the last W_max lowers W_max to (1 + beta_cubic) / 2 of the window, 0.85 -
    /// 10,000 octets against a W_max of 12,000 leave 8,500, the window 7,000 -; one at or above it makes it the window -
    /// 13,000 octets, then 9,100. Each event an ECN-CE count grown, the state before it set white-box (a stage running - or,
    /// in the last case, a restart pending as persistent congestion leaves it: the event ends that too, the stage after it
    /// following this event's W_max).
    /// </summary>
    /// <param name="window">The window at the event.</param>
    /// <param name="wmax">W_max before it.</param>
    /// <param name="newWmax">W_max after it.</param>
    /// <param name="flags">CUBIC's flags before it (CB_*).</param>
    [Theory]
    [InlineData(10_000UL, 12_000UL, 8_500UL, QuicCc.CubicStage)]
    [InlineData(13_000UL, 8_500UL, 13_000UL, QuicCc.CubicStage)]
    [InlineData(12_000UL, 12_000UL, 12_000UL, QuicCc.CubicStage)]
    [InlineData(10_000UL, 12_000UL, 8_500UL, QuicCc.CubicRestart)]
    [Requirement("RFC9438-4.7-1")]
    public void ConvergesFasterBelowTheLastPeak(ulong window, ulong wmax, ulong newWmax, int flags)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[100_000]));
            List<ulong> acked = [];
            List<ulong> sent = Fill(link);
            acked.AddRange(sent);
            var before = new CubicModel.State(window, 8_400, wmax, wmax, 1_000_000, link.Now - 1_000_000, 9_000, 0, 0, flags);
            QuicCc.SetCubicState(c, before);
            link.Now += 20_000;
            AckEcn(link, acked, sent.Count, ce: true);
            CubicModel.State after = QuicCc.CubicState(c);
            Assert.Equal(CubicModel.Event(before, Mds, ecn: true), after);
            Assert.Equal((newWmax, window * 7 / 10, window, 0), (after.Wmax, after.Window, after.Prior, after.Flags));
        }
    }

    /// <summary>
    /// The floors of the cut (RFC 9438 4.6, Figure 5): a loss leaves two datagrams at least, an ECN-CE count one (4.6-7#1:
    /// the reductions for ECN-Echo go on down to one datagram), the threshold two at least either way, and no cut raises the
    /// window. The client sends four datagrams with the window out of the way, then the window is set white-box to the case's
    /// and the server either acknowledges the fourth (the first lost) or all four with one CE mark: 2,600 octets - 1,820 for
    /// ECN-CE, 2,400 for the loss -; 1,500 - 1,200 for ECN-CE, and 1,500 kept for the loss (two datagrams would raise it);
    /// 1,200 stays 1,200 either way - for ECN-CE the window could go no lower, so new data is held back (4.6-7#2: the hold's
    /// first doubling counted), for a loss nothing more happens (the hold is ECN-CE's alone). NewReno keeps RFC 9002's two
    /// datagrams for both (7.2-4): 1,500 kept either way.
    /// </summary>
    /// <param name="cubic">The client runs CUBIC (else NewReno).</param>
    /// <param name="window">The window at the event.</param>
    /// <param name="ecn">The event is an ECN-CE count grown (else a loss).</param>
    /// <param name="after">The window after it.</param>
    [Theory]
    [InlineData(true, 2_600UL, true, 1_820UL)]
    [InlineData(true, 2_600UL, false, 2_400UL)]
    [InlineData(true, 1_500UL, true, 1_200UL)]
    [InlineData(true, 1_500UL, false, 1_500UL)]
    [InlineData(true, 1_200UL, true, 1_200UL)]
    [InlineData(true, 1_200UL, false, 1_200UL)]
    [InlineData(false, 1_500UL, true, 1_500UL)]
    [InlineData(false, 2_600UL, true, 2_400UL)]
    [Requirement("RFC9438-4.6-7#1", "RFC9438-4.6-1#1")]
    public void CutsToOneDatagramForEcnAndTwoForALoss(bool cubic, ulong window, bool ecn, ulong after)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) =
            Connected(world, client: cubic ? CubicSide(world) : QuicPaths.Side(world, false, more: x => x->Cc = QuicCc.NewReno));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            QuicCc.SetWindow(c, 4 * Mds);
            List<ulong> sent = Fill(link);
            Assert.Equal(4, sent.Count);
            QuicCc.SetWindow(c, window);
            link.Now += 10_000;
            if (ecn)
            {
                AckEcn(link, sent, sent.Count, ce: true);
            }
            else
            {
                AckEcn(link, [sent[3]], 1);
            }

            ulong threshold = cubic ? Math.Max(window * 7 / 10, 2 * Mds) : window / 2;
            Assert.Equal((after, threshold, link.Now), State(c));
            Assert.Equal(cubic && ecn && window <= Mds ? 1 : 0, QuicCc.EcnHold(c).Backoff);
        }
    }

    /// <summary>
    /// ECN-CE persisting at one datagram lowers the rate further (RFC 9438 4.6-7#2, by RFC 3168 6.1.2's retransmission timer
    /// with exponential backoff): the window one datagram (white-box, the threshold two), one datagram goes, and its
    /// acknowledgment counts CE - the window can go no lower, so nothing new goes for a probe timeout's period (smoothed RTT
    /// + max(4 rttvar, 1 ms) + the peer's max_ack_delay, as the frame's own sample left them): the sends that follow carry no
    /// data and the deadline names the hold's end; a microsecond before it still nothing, at it the data goes again. A
    /// second CE event in a row at one datagram holds for twice the period; then an acknowledgment without CE grows the
    /// window in slow start, and the next CE event, above one datagram, cuts it and ends the run (no hold, the doubling count
    /// back at 0).
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.6-7#2")]
    public void HoldsBackWhileEcnCePersistsAtOneDatagram()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            QuicCc.SetWindow(c, Mds);
            QuicCc.SetThreshold(c, 2 * Mds);
            List<ulong> acked = [];

            ulong Period() => QuicPaths.SmoothedRtt(c) + Math.Max(4 * QuicPaths.RttVar(c), 1000) + PeerMaxAckDelay;
            List<ulong> Held(ulong until)
            {
                Assert.Empty(Carrying(link, Unpaced(link), 0));
                Assert.Equal(until, c.Deadline());
                link.Now = until - 1;
                Assert.Empty(Carrying(link, Unpaced(link), 0));
                link.Now = until;
                return Carrying(link, Unpaced(link), 0);                        // (at its end exactly: data again)
            }

            List<ulong> sent = Fill(link);
            for (int run = 1; run <= 2; run++)
            {
                Assert.NotEmpty(sent);
                acked.AddRange(sent);
                link.Now += 20_000;
                AckEcn(link, acked, sent.Count, ce: true);
                Assert.Equal(Mds, QuicCc.Window(c));
                ulong until = link.Now + (Period() << (run - 1));
                Assert.Equal((until, run), QuicCc.EcnHold(c));
                sent = Held(until);
            }

            // Data again; acknowledged without CE: slow start up from one datagram. The next CE event cuts from there - no hold.
            List<ulong> more = sent;
            Assert.NotEmpty(more);
            acked.AddRange(more);
            link.Now += 20_000;
            AckEcn(link, acked, more.Count);
            Assert.True(QuicCc.Window(c) > Mds, $"{QuicCc.Window(c)}");
            ulong hold = QuicCc.EcnHold(c).Until;
            List<ulong> last = Fill(link);
            acked.AddRange(last);
            link.Now += 20_000;
            AckEcn(link, acked, last.Count, ce: true);
            Assert.Equal((hold, 0), QuicCc.EcnHold(c));
            Assert.NotEmpty(Fill(link));
        }
    }

    /// <summary>
    /// The curve's time leaves out the stretches the window went unused (RFC 9438 4.2-12: t "MUST NOT include periods during
    /// which cwnd has not been updated due to application-limited behavior"), and nothing grows the window then (4.6-3,
    /// 4.6-4: a QUIC sender that cuts from the window keeps it from growing while less is in flight - RFC 9002 7.8). A stage
    /// begins (a CE event, then the window filled and acknowledged); the client sends the little data it has left and runs
    /// out with the window's room to spare - application-limited from that instant -, and the acknowledgment of that data
    /// changes nothing; five seconds later the application writes again and the window holds the burst back - the state
    /// ends then, and t_epoch moves five seconds and a fraction later (exactly the stretch); the acknowledgment that follows
    /// grows the window by the curve at the time without the stretch (<see cref="CubicModel"/>'s, field for field).
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.2-12", "RFC9438-4.6-3", "RFC9438-4.6-4")]
    public void LeavesTheApplicationLimitedTimeOutOfTheCurve()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[24_000]));
            List<ulong> acked = [];
            List<ulong> sent = Fill(link);
            acked.AddRange(sent);
            link.Now += 20_000;
            AckEcn(link, acked, sent.Count, ce: true);
            Assert.Equal(8_400UL, QuicCc.Window(c));
            CubicModel.State staged = CubicStep(link, acked, 20_000);
            Assert.Equal(QuicCc.CubicStage, staged.Flags & QuicCc.CubicStage);

            // The rest of the data: the window's room to spare - application-limited.
            List<ulong> tail = Fill(link);
            Assert.NotEmpty(tail);
            ulong limitedAt = link.Now;
            Assert.Equal(QuicCc.AppLimited, QuicCc.Flags(c) & QuicCc.AppLimited);
            Assert.Equal(limitedAt, QuicCc.LimitedAt(c));
            acked.AddRange(tail);
            link.Now += 20_000;
            CubicModel.State unused = QuicCc.CubicState(c);
            AckEcn(link, acked, tail.Count);
            Assert.Equal(unused, QuicCc.CubicState(c));

            // Five seconds on, data again: the window holds it - the stretch ends, t_epoch moves by it.
            link.Now += 5_000_000;
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            List<ulong> again = Carrying(link, Unpaced(link), 0);
            Assert.NotEmpty(again);
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.AppLimited);
            Assert.Equal(unused.Epoch + (link.Now - limitedAt), QuicCc.CubicState(c).Epoch);
            ulong inFlight = QuicLoss.BytesInFlight(c);
            link.Now += 20_000;
            acked.AddRange(again);
            CubicModel.State before = QuicCc.CubicState(c);
            AckEcn(link, acked, again.Count);
            Assert.Equal(CubicModel.Acked(before, inFlight, link.Now, CubicModel.Srtt(c), Mds), QuicCc.CubicState(c));
        }
    }

    /// <summary>
    /// After persistent congestion - RFC 9438 4.8's timeout, for QUIC (RFC 9002 7.6.2: the window to its minimum, "similar to a
    /// TCP sender's response on an RTO") - the first stage starts with K 0 and W_max the window it starts at, and W_est that
    /// window too (4.8-2). Packet A, then B and C1-C3 more than the period later, C3 acknowledged alone 30 ms after them: A
    /// and B lost - the losses' event first (the threshold 0.7 of 12,000: 8,400; W_max 12,000), then persistent congestion:
    /// two datagrams and C3's octets in slow start, no stage, a restart pending. Slow start then climbs to the threshold -
    /// every octet acknowledged while the window is below it (4.10-1#1: CUBIC MUST use a slow start there) -, and the
    /// acknowledgment that crosses it begins the stage on its leftover octets: W_max the threshold's window, K 0, W_est the
    /// same - <see cref="CubicModel"/>'s, field for field.
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.8-2", "RFC9438-4.10-1#1")]
    public void StartsAtTheWindowAfterPersistentCongestion()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            const ulong latest = 30_000;
            List<ulong> Send(int datagrams)
            {
                Assert.Equal(0, c.Write(0, new byte[datagrams * 1200]));
                QuicCc.SetTokens(c, (ulong)datagrams * Mds, link.Now);
                List<ulong> pns = [.. Opened(link, Drain(link)).Select(p => p.Pn)];
                Assert.Equal(datagrams, pns.Count);
                return pns;
            }

            link.Now += 20_000;
            ulong t1 = link.Now;
            Send(1);
            link.Now = t1 + PeriodAfter(c, latest) + 1;
            List<ulong> later = Send(4);
            link.Now += latest;
            List<ulong> acked = [later[3]];
            AckEcn(link, acked, 1);
            CubicModel.State s = QuicCc.CubicState(c);
            Assert.Equal((3 * Mds, 8_400UL, Initial, QuicCc.CubicRestart), (s.Window, s.Threshold, s.Wmax, s.Flags));
            acked.AddRange([later[1], later[2]]);                              // (C1 and C2 with the next frame: none lost)

            // Slow start to the threshold; the crossing begins the stage, restarted.
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            while (true)
            {
                List<ulong> sent = Fill(link);
                ulong inFlight = QuicLoss.BytesInFlight(c);
                acked.AddRange(sent);
                link.Now += 20_000;
                CubicModel.State before = QuicCc.CubicState(c);
                AckEcn(link, acked, sent.Count);
                if (before.Window + inFlight <= before.Threshold)
                {
                    Assert.Equal(before with { Window = before.Window + inFlight }, QuicCc.CubicState(c));
                    continue;
                }

                CubicModel.State at = before with { Window = before.Threshold };
                CubicModel.State after = QuicCc.CubicState(c);
                Assert.Equal(CubicModel.Acked(at, inFlight - (before.Threshold - before.Window), link.Now, CubicModel.Srtt(c), Mds),
                    after);
                Assert.Equal((before.Threshold, 0L, before.Threshold, QuicCc.CubicStage), (after.Wmax, after.K, after.West,
                    after.Flags));
                break;
            }
        }
    }

    /// <summary>
    /// The Reno-friendly region (RFC 9438 4.3): when the curve lies below W_est - Reno's window as AIMD(alpha_cubic, beta_cubic)
    /// would have it - the window is W_est at each acknowledgment (4.3-8), and alpha_cubic is 9/17 until W_est reaches
    /// cwnd_prior, then 1 (4.3-11: Reno's own pace). A stage set white-box just past its start - the curve near its 8,400
    /// low for most of two seconds (K 1.957 s), W_est 11,500 against a cwnd_prior of 12,000 - and acknowledgments of the whole
    /// window a millisecond apart: W_est passes the curve at once and the window follows it, a datagram's 9/17 a window
    /// until 12,000, then a whole datagram a window - <see cref="CubicModel"/>'s, field for field. (M4 step 12a) With the
    /// cut on a loss (<see cref="CutsTheWindowAtOnceOnALoss"/>), what holds CUBIC to RFC 8085 3.1's guidelines, as RFC 9002
    /// 7-3 requires of a controller other than its own: alpha_cubic 9/17 with beta_cubic 0.7 is the AIMD whose average
    /// window is Reno's (RFC 9438 4.3) - a TCP-friendly pace.
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.3-8", "RFC9438-4.3-11", "RFC9002-7-3")]
    public void TakesRenosPaceInTheRenoFriendlyRegion()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[4_000_000]));
            long k = (long)CubicModel.KMagnitude(3_600, Mds);
            QuicCc.SetCubicState(c, new CubicModel.State(8_400, 8_400, Initial, Initial, k, link.Now, 11_500, 0, 0,
                QuicCc.CubicStage));
            List<ulong> acked = [];
            bool alphaOne = false;
            for (int i = 0; i < 12; i++)
            {
                CubicModel.State before = QuicCc.CubicState(c);
                CubicModel.State s = CubicStep(link, acked, 1_000);
                Assert.True(CubicModel.W(link.Now - s.Epoch, s, Mds) < s.West, $"{s}");
                Assert.Equal(Math.Max(before.Window, s.West), s.Window);
                if (before.West >= Initial)
                {
                    alphaOne = true;
                }
            }

            Assert.True(alphaOne);
        }
    }

    /// <summary>
    /// A stage that begins above W_max - one datagram's threshold floor or a restart away from the cut, or a PLPMTU that grew
    /// - takes Figure 2 literally: K = cbrt((W_max - cwnd_epoch) / C), the cube root of a negative number negative, so the
    /// curve starts on its convex side and t = 0 lies past its inflection: the window grows from the first acknowledgment.
    /// White-box: no stage, the window and the threshold 8,400, W_max 6,000 - K is minus cbrt(2,400 / (0.4 x 1,200)) s,
    /// -1.71 s - and acknowledgments half a second apart, <see cref="CubicModel"/>'s, field for field. The fields an earlier
    /// stage left (a K, W_est's count, the growth's remainder) are stale, set white-box, and the start sets them afresh; with
    /// a restart pending (after persistent congestion) the same start takes K 0 and W_max the window instead.
    /// </summary>
    /// <param name="restart">A restart is pending (CB_RESTART).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9438-4.5-3")]
    public void StartsOnTheConvexSideAboveWmax(bool restart)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[4_000_000]));
            QuicCc.SetCubicState(c, new CubicModel.State(8_400, 8_400, 6_000, 8_000, 777_777, 5, 1, 50_000, 3_000,
                restart ? QuicCc.CubicRestart : 0));
            List<ulong> acked = [];
            CubicModel.State s = CubicStep(link, acked, 500_000);
            Assert.Equal(restart ? 8_400UL : 6_000UL, s.Wmax);
            if (restart)
            {
                Assert.Equal(0L, s.K);
                return;
            }

            Assert.InRange(s.K, -1_710_000, -1_709_000);
            ulong window = s.Window;
            s = CubicStep(link, acked, 500_000);
            Assert.True(s.Window > window, $"{s}");
        }
    }

    /// <summary>
    /// config.slow_start names the slow start (M4 step 5c): 0, the controller's own, stands for HyStart++ under CUBIC (RFC
    /// 9438 4.10-1#2: it SHOULD use it) - so for the default controller too, CUBIC since step 5e - and for RFC 9002 7.3.1's
    /// under NewReno, and config_init writes it back; either may be
    /// named for either controller (4.10-1#3: CUBIC MAY use Reno's slow start); a value past the two is refused, as
    /// config_init refuses every unknown setting. A connection runs the slow start its configuration named.
    /// </summary>
    /// <param name="cc">config.cc.</param>
    /// <param name="slowStart">config.slow_start.</param>
    /// <param name="answer">config_init's answer.</param>
    /// <param name="named">config.slow_start after it.</param>
    [Theory]
    [InlineData(0u, 0u, 0, 2u)]
    [InlineData(1u, 0u, 0, 1u)]
    [InlineData(2u, 0u, 0, 2u)]
    [InlineData(1u, 2u, 0, 2u)]
    [InlineData(2u, 1u, 0, 1u)]
    [InlineData(2u, 2u, 0, 2u)]
    [InlineData(0u, 3u, -1, 3u)]
    [InlineData(2u, 0xffffffffu, -1, 0xffffffffu)]
    [Requirement("RFC9438-4.10-1#2", "RFC9438-4.10-1#3")]
    public void ChoosesTheSlowStartItsConfigurationNames(uint cc, uint slowStart, int answer, uint named)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide side = QuicPaths.Side(world, false, more: c =>
        {
            c->Cc = cc;
            c->SlowStart = slowStart;
        });
        Assert.Equal((answer, named), (side.Answer, side.Config->SlowStart));
        if (answer == 0)
        {
            using var endpoint = QuicEndpoint.Connect(side, 1_000_000);
            Assert.Equal((int)named, QuicCc.SlowStart(endpoint));
        }
    }

    /// <summary>
    /// No controller grows the window past its ceiling, 2^48 octets (QC_WINDOW_MAX: no path's bandwidth-delay product comes
    /// near; below it CUBIC's products fit their registers), however it grows: slow start - NewReno's and HyStart++'s, in
    /// slow start and in CSS -, NewReno's congestion avoidance (a window's worth acknowledged white-box: one datagram more),
    /// CUBIC's Reno-friendly region (W_est held to the ceiling) and its curve (the target held to it: W_max at the ceiling
    /// and K at -(2^32 - 1) us put the curve's term, ~3.8 x 10^13 octets, past it - one datagram's step toward the unheld
    /// target would be 162 octets), and a white-box window already past 2^64 - 1,200 under HyStart++ (the sum's carry: standard
    /// slow start meets the infinite threshold first and takes such a window there - one no connection can reach). The window
    /// set white-box 600 octets short of the ceiling - 100 where the growth is a quarter datagram (CSS) or would be half one
    /// (the curve's target without its hold) -, one datagram acknowledged.
    /// </summary>
    /// <param name="mode">How the window grows.</param>
    [Theory]
    [InlineData("newreno-slow-start")]
    [InlineData("hystart-slow-start")]
    [InlineData("hystart-css")]
    [InlineData("newreno-avoidance")]
    [InlineData("cubic-friendly")]
    [InlineData("cubic-curve")]
    [InlineData("hystart-carry")]
    public void HoldsTheWindowToItsCeiling(string mode)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        bool cubic = mode.StartsWith("cubic", StringComparison.Ordinal);
        QuicSide side = mode.StartsWith("hystart", StringComparison.Ordinal)
            ? QuicPaths.Side(world, false, more: c =>
            {
                c->Cc = QuicCc.NewReno;                             // (NewReno's: the default became CUBIC in step 5e)
                c->SlowStart = QuicCc.HyStart;
            })
            : cubic ? CubicSide(world) : QuicPaths.Side(world, false, more: x => x->Cc = QuicCc.NewReno);
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: side);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            QuicCc.SetWindow(c, 4 * Mds);
            List<ulong> sent = Fill(link);
            Assert.NotEmpty(sent);
            ulong near = QuicCc.WindowMax - (mode is "hystart-css" or "cubic-curve" ? 100UL : 600UL);
            QuicCc.SetWindow(c, mode == "hystart-carry" ? ulong.MaxValue - 600 : near);
            switch (mode)
            {
                case "hystart-css":
                    QuicCc.SetHyStartState(c, 1UL << 62, ulong.MaxValue, ulong.MaxValue, 0, QuicCc.CssState);
                    break;
                case "newreno-avoidance":
                    QuicCc.SetThreshold(c, Mds);
                    QuicCc.SetAvoidanceAcked(c, near - 1);
                    break;
                case "cubic-friendly":
                    QuicCc.SetCubicState(c, new CubicModel.State(near, Mds, near, near, 0, link.Now, QuicCc.WindowMax - 100,
                        (17 * near) - 1, 0, QuicCc.CubicStage));
                    break;
                case "cubic-curve":
                    QuicCc.SetCubicState(c, new CubicModel.State(near, Mds, QuicCc.WindowMax, near, -0xFFFF_FFFFL, link.Now,
                        0, 0, 0, QuicCc.CubicStage));
                    break;
            }

            link.Now += 20_000;
            AckEcn(link, [sent[0]], 1);
            Assert.True(QuicCc.Window(c) <= QuicCc.WindowMax, $"{QuicCc.Window(c)}");
            if (mode != "cubic-curve")
            {
                Assert.Equal(QuicCc.WindowMax, QuicCc.Window(c));
            }
        }
    }

    /// <summary>One CUBIC acknowledgment from a state set white-box: the client sends what its window allows, the state is
    /// set (its window among it - the send's size is the window's of before), and 20 ms later the server acknowledges the
    /// first packet alone (1,200 octets; none lost: the first is the oldest) - the state after must be
    /// <see cref="CubicModel.Acked"/>'s from the state set.</summary>
    /// <param name="link">The link (data written, the stream open).</param>
    /// <param name="state">The state to start from.</param>
    /// <returns>The state after.</returns>
    private static CubicModel.State CubicOne(QuicLink link, CubicModel.State state)
    {
        QuicEndpoint c = link.Client;
        List<ulong> sent = Fill(link);
        Assert.NotEmpty(sent);
        QuicCc.SetCubicState(c, state);
        link.Now += 20_000;
        AckEcn(link, [sent[0]], 1);
        CubicModel.State after = QuicCc.CubicState(c);
        Assert.Equal(CubicModel.Acked(state, Mds, link.Now, CubicModel.Srtt(c), Mds), after);
        return after;
    }

    /// <summary>
    /// The window is never lowered by an acknowledgment, nor aimed below itself (RFC 9438 4.2: the increase is never below
    /// none; 4.3's "set to W_est" read as growth). White-box, a stage just begun (the curve near its 8,400 low, K 1.957 s):
    /// "friendly" - W_est 9,000 lies above the curve but below the window, 10,000: Reno's region, and the window stays 10,000;
    /// "curve" - W_est none, the window 11,000 above the curve's target (about 8,400): the target is the window itself,
    /// nothing grows, the remainder stays as it was. <see cref="CubicModel"/>'s, field for field.
    /// </summary>
    /// <param name="mode">"friendly" or "curve".</param>
    [Theory]
    [InlineData("friendly")]
    [InlineData("curve")]
    [Requirement("RFC9438-4.3-8")]
    public void NeverLowersTheWindowNorAimsBelowIt(string mode)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            long k = (long)CubicModel.KMagnitude(3_600, Mds);
            ulong window = mode == "friendly" ? 10_000UL : 11_000UL;
            CubicModel.State after = CubicOne(link, new CubicModel.State(window, 8_400, Initial, Initial, k, link.Now + 1_000,
                mode == "friendly" ? 9_000UL : 0, 0, 77, QuicCc.CubicStage));
            Assert.Equal((window, 77UL), (after.Window, mode == "curve" ? after.Rem : 77UL));
        }
    }

    /// <summary>
    /// The target is W_cubic(t + RTT) held to 1.5 windows at most (RFC 9438 4.2: the increase never faster than slow start's
    /// half-again): white-box, a stage ten seconds old past K 0 (the curve far above everything: its term alone is ~4.8 MB),
    /// the window 10,000 - the target 15,000, and one datagram's acknowledgment moves the window 1,200 x 5,000 / 10,000 =
    /// 600 octets toward it.
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.5-3")]
    public void HoldsTheTargetToOneAndAHalfWindows()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            CubicModel.State after = CubicOne(link, new CubicModel.State(10_000, 8_400, 10_000, 10_000, 0, link.Now - 10_000_000, 0,
                0, 0, QuicCc.CubicStage));
            Assert.Equal(10_600UL, after.Window);
        }
    }

    /// <summary>
    /// A clock that went back gives the curve no time (t 0, not the difference's wrap past 2^63): white-box, a stage whose
    /// t_epoch lies five seconds after the acknowledgment's time - <see cref="CubicModel"/>'s, field for field (its t 0).
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.2-12")]
    public void TakesNoTimeFromAClockThatWentBack()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            long k = (long)CubicModel.KMagnitude(3_600, Mds);
            CubicOne(link, new CubicModel.State(8_400, 8_400, Initial, Initial, k, link.Now + 5_000_000, 8_400, 0, 0,
                QuicCc.CubicStage));
        }
    }

    /// <summary>
    /// The curve's terms at their ranges' ends: "k-ceiling" - a stage that begins 2^47 octets below W_max (white-box) holds K
    /// below 2^32 us, 71 minutes (the cube root of the difference is longer: its cube would not fit); "k-exact" - a stage
    /// that begins 60 octets below W_max finds K exactly 500,000 us (cbrt(60 / (0.4 x 1,200)) = 0.5 s: 2 x 1,200 x K^3 equals
    /// 5 x 10^18 x 60, kept - the search keeps a bit while the cube does not pass the difference); "d-ceiling" - K at
    /// -(2^32 - 1) us (white-box) holds |t - K| to 2^32 - 1 in the cube (the term, ~3.8 x 10^13 octets, past the 4 GB
    /// window's 1.5 times - the target that, 600 octets' step; an unheld distance's square would wrap and make the term
    /// ~7 x 10^8, the step ~220); "floor" - a W_max of 100 octets with K two seconds away (white-box: the curve's term ~3,840
    /// octets) gives W_cubic 0, not a wrap below it - the target the window, nothing grown. <see cref="CubicModel"/>'s,
    /// field for field.
    /// </summary>
    /// <param name="mode">Which end.</param>
    [Theory]
    [InlineData("k-ceiling")]
    [InlineData("k-exact")]
    [InlineData("d-ceiling")]
    [InlineData("floor")]
    [Requirement("RFC9438-4.4-1")]
    public void HoldsTheCurvesTermsToTheirRanges(string mode)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            ulong now = link.Now + 1_000;
            CubicModel.State state = mode switch
            {
                "k-ceiling" => new CubicModel.State(1_200_000, 1_200_000, 1UL << 47, 1UL << 47, 0, 0, 0, 0, 0, 0),
                "k-exact" => new CubicModel.State(8_400, 8_400, 8_460, 12_000, 0, 0, 0, 0, 0, 0),
                "d-ceiling" => new CubicModel.State(4_000_000_000, 8_400, 4_000_000_000, 4_000_000_000, -0xFFFF_FFFFL, now, 0, 0, 0,
                    QuicCc.CubicStage),
                _ => new CubicModel.State(10_000, 8_400, 100, 10_000, 2_000_000, now, 0, 0, 0, QuicCc.CubicStage),
            };
            CubicModel.State after = CubicOne(link, state);
            switch (mode)
            {
                case "k-ceiling":
                    Assert.Equal(0xFFFF_FFFFL, after.K);
                    break;
                case "k-exact":
                    Assert.Equal(500_000L, after.K);
                    break;
                case "d-ceiling":
                    Assert.Equal(4_000_000_600UL, after.Window);
                    break;
                default:
                    Assert.Equal(10_000UL, after.Window);
                    break;
            }
        }
    }

    /// <summary>
    /// The ECN hold's doublings stop at 30 (a probe timeout's period of 1 ms at least makes 2^30 of them 12 days; the shift
    /// stays within 64 bits): the window one datagram, the run of holds 29 or 30 long (white-box), and a CE event at one
    /// datagram - the hold the period doubled 29 or 30 times, the count 30 after either.
    /// </summary>
    /// <param name="before">The doublings counted before the event.</param>
    [Theory]
    [InlineData(29)]
    [InlineData(30)]
    [Requirement("RFC9438-4.6-7#2")]
    public void HoldsTheEcnBackoffToThirtyDoublings(int before)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            QuicCc.SetWindow(c, Mds);
            QuicCc.SetThreshold(c, 2 * Mds);
            QuicCc.SetEcnHold(c, 0, before);
            List<ulong> sent = Fill(link);
            link.Now += 20_000;
            AckEcn(link, sent, sent.Count, ce: true);
            ulong period = QuicPaths.SmoothedRtt(c) + Math.Max(4 * QuicPaths.RttVar(c), 1000) + PeerMaxAckDelay;
            Assert.Equal((link.Now + (period << before), 30), QuicCc.EcnHold(c));
        }
    }

    /// <summary>
    /// A new path starts CUBIC and HyStart++ again with the controller (RFC 9000 9.4-2#1: "reset the congestion controller ...
    /// to initial values"; the new path's slow start is an initial one - RFC 9406 4.3-11#1 - so HyStart++ runs it): a server
    /// on CUBIC and HyStart++ whose state is set white-box far from its start - a stage running with a restart pending, W_max
    /// 20,000, an ECN hold a second long three doublings deep, HyStart++ in CSS with five samples and both rounds' least RTTs
    /// - follows the client to another address: no stage and no flag, W_max none (a W_max of the old path's would read as a
    /// saturation point to converge from), no hold and its count none, HyStart++'s round from the Application packet number
    /// sent next, both least RTTs infinite, no sample, slow start.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.4-2#1", "RFC9406-4.3-11#1")]
    public void StartsCubicAndHyStartAgainOnANewPath()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicSide side = QuicPaths.Side(world, true, more: c =>
        {
            c->Cc = QuicCc.Cubic;
            c->SlowStart = QuicCc.HyStart;
        });
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, server: side);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            QuicCc.SetCubicState(s, new CubicModel.State(7_000, 5_000, 20_000, 9_000, 123, link.Now, 789, 10, 11,
                QuicCc.CubicStage | QuicCc.CubicRestart));
            QuicCc.SetEcnHold(s, link.Now + 1_000_000, 3);
            QuicCc.SetHyStartState(s, 7, 10_000, 9_000, 5, QuicCc.CssState, 8_000, 2);
            s.Receive(QuicPaths.ToServer(link, 500, [0x01], s.Scid), link.Now,
                QuicPaths.Path(QuicPaths.ServerAddress, QuicPaths.ClientElsewhere));
            CubicModel.State after = QuicCc.CubicState(s);
            Assert.Equal((Initial, ulong.MaxValue, 0UL, 0), (after.Window, after.Threshold, after.Wmax, after.Flags));
            Assert.Equal((0UL, 0), QuicCc.EcnHold(s));
            var r = QuicCc.HyStartState(s);
            Assert.Equal((QuicPaths.NextPn(s), ulong.MaxValue, ulong.MaxValue, 0u, QuicCc.SlowStartState),
                (r.WindowEnd, r.LastMin, r.CurMin, r.Samples, r.State));
        }
    }

    /// <summary>
    /// An application-limited stretch measured on a clock that went back moves t_epoch nowhere (RFC 9438 4.2-12 leaves out
    /// time that passed; none did): a stage set white-box, the client application-limited (since its handshake: its little
    /// data sent keeps it so), then - the clock 500 us before the state began - more data the window holds back, which ends
    /// the state: t_epoch as it was.
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.2-12")]
    public void MovesTheCurveNowhereForAClockThatWentBack()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            QuicCc.SetCubicState(c, new CubicModel.State(Initial, 8_400, Initial, Initial, 0, link.Now - 1_000_000, Initial, 0, 0,
                QuicCc.CubicStage));
            Assert.Equal(0, c.Write(0, new byte[2_000]));
            Assert.NotEmpty(Fill(link));
            Assert.Equal(QuicCc.AppLimited, QuicCc.Flags(c) & QuicCc.AppLimited);
            ulong epoch = QuicCc.CubicState(c).Epoch;
            link.Now = QuicCc.LimitedAt(c) - 500;
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            Assert.NotEmpty(Carrying(link, Unpaced(link), 0));
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.AppLimited);
            Assert.Equal(epoch, QuicCc.CubicState(c).Epoch);
        }
    }

    /// <summary>
    /// A restarted stage (after persistent congestion or HyStart++'s loss-free exit: K 0, W_max and W_est the window) starts
    /// on the curve, not in Reno's region: at t = 0 the curve and W_est both stand at the window - equal, and the curve is
    /// taken unless it lies below W_est (RFC 9438 4.3: "checks whether W_cubic(t) is less than W_est") - so the first
    /// acknowledgment already steps toward W_cubic(RTT). White-box: a restart pending, the window and the threshold 8,400;
    /// the first datagram acknowledged two seconds after it went (the smoothed RTT then ~270 ms: the curve 9 octets above the
    /// window that far ahead) - one octet's growth, the remainder kept. <see cref="CubicModel"/>'s, field for field.
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.4-1")]
    public void StartsARestartedStageOnTheCurve()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            List<ulong> sent = Fill(link);
            var state = new CubicModel.State(8_400, 8_400, 0, Initial, 0, 0, 0, 0, 0, QuicCc.CubicRestart);
            QuicCc.SetCubicState(c, state);
            link.Now += 2_000_000;
            AckEcn(link, [sent[0]], 1);
            CubicModel.State after = QuicCc.CubicState(c);
            Assert.Equal(CubicModel.Acked(state, Mds, link.Now, CubicModel.Srtt(c), Mds), after);
            Assert.True(after.Window > 8_400 || after.Rem > 0, $"{after}");
            Assert.Equal((8_400UL, 0L, QuicCc.CubicStage), (after.Wmax, after.K, after.Flags));
        }
    }

    /// <summary>
    /// The ECN hold's period is held to 2^32 us, 71 minutes, before its doubling (so 30 doublings stay below 2^62): the window
    /// one datagram, the datagram acknowledged with a CE mark two hours after it went - the frame's sample leaves the
    /// variance so large that a probe timeout's period passes 2^32 us - and the hold ends 2^32 us on.
    /// </summary>
    [Fact]
    [Requirement("RFC9438-4.6-7#2")]
    public void HoldsTheEcnHoldsPeriodToSeventyOneMinutes()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: CubicSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            QuicCc.SetWindow(c, Mds);
            QuicCc.SetThreshold(c, 2 * Mds);
            List<ulong> sent = Fill(link);
            link.Now += 7_200_000_000;
            AckEcn(link, sent, sent.Count, ce: true);
            ulong period = QuicPaths.SmoothedRtt(c) + Math.Max(4 * QuicPaths.RttVar(c), 1000) + PeerMaxAckDelay;
            Assert.True(period > 1UL << 32, $"{period}");
            Assert.Equal((link.Now + (1UL << 32), 1), QuicCc.EcnHold(c));
        }
    }
}
