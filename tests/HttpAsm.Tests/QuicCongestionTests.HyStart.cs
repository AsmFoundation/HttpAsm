// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// HyStart++ (M4 step 5c; RFC 9406, quic/quic_cc.asm's qc_hystart): config.slow_start's second slow start, for the
/// connection's initial slow start alone. Rounds of the Application space's packet numbers - one ends when the packet
/// number sent next at its start is acknowledged -, the least RTT of each kept; eight samples or more in a round whose
/// least RTT rose 4-16 ms (an eighth of the last round's, held there) over the last round's begin Conservative Slow Start,
/// which grows the window a quarter as fast; a least RTT that falls below CSS's baseline goes back to slow start; five CSS
/// rounds end slow start (the threshold the window). The cases drive a client with HyStart++ (NewReno unless a case says
/// otherwise) by forged acknowledgments, one packet newly acknowledged a frame so that each frame gives one sample of an RTT
/// the case chose, and read the round white-box (<see cref="QuicCc.HyStartState"/>), set white-box where a case starts
/// from a chosen point.
/// </summary>
public sealed unsafe partial class QuicCongestionTests
{
    /// <summary>A windowEnd no acknowledgment reaches: a white-box round that never ends by itself.</summary>
    private const ulong NoRoundEnd = 1UL << 62;

    /// <summary>A client with HyStart++ on the IPv4 link MTU.</summary>
    /// <param name="world">The world.</param>
    /// <param name="cc">config.cc (NewReno unless a case pairs HyStart++ with CUBIC).</param>
    /// <returns>The side, disposed by the caller.</returns>
    private static QuicSide HyStartSide(QuicWorld world, uint cc = QuicCc.NewReno) =>
        QuicPaths.Side(world, false, more: c =>
        {
            c->Cc = cc;
            c->SlowStart = QuicCc.HyStart;
        });

    /// <summary>Acknowledges the packets of <paramref name="sent"/> one more a frame, all at <paramref name="at"/> - every frame
    /// newly acknowledges one ack-eliciting packet, its largest, so each gives one RTT sample: <paramref name="at"/> less the
    /// packets' send time. After each frame <paramref name="check"/> sees how many it was.</summary>
    /// <param name="link">The link.</param>
    /// <param name="acked">Every packet acknowledged so far (the new ones join it).</param>
    /// <param name="sent">The packets, sent together.</param>
    /// <param name="count">How many of them to acknowledge.</param>
    /// <param name="at">The frames' time.</param>
    /// <param name="check">Called after each frame with the frames so far (1-based); null: none.</param>
    private static void OneByOne(QuicLink link, List<ulong> acked, List<ulong> sent, int count, ulong at, Action<int>? check = null)
    {
        link.Now = at;
        for (int i = 0; i < count; i++)
        {
            acked.Add(sent[i]);
            AckEcn(link, acked, 1);
            check?.Invoke(i + 1);
        }
    }

    /// <summary>
    /// Slow start leaves for CSS when a round's least RTT rises (RFC 9406 4.2), rounds and samples as the connection makes
    /// them: on the link's 20 ms round trip a burst goes and is acknowledged one packet a frame 20 ms later - the first frame
    /// ends the round the handshake left (its windowEnd an older packet number), the other nine samples open the next. A
    /// second burst, the window grown, is acknowledged 25 ms after it went: its first frame ends that round (the least RTT
    /// 20 ms, no rise), and its next frames are the new round's - seven samples of 25 ms leave slow start as it is (8 are
    /// needed: 4.3-6#2), the eighth begins CSS: 25 ms reached 20 ms + RttThresh, held to 4 ms (an eighth of 20 ms is 2.5 -
    /// MIN_RTT_THRESH, 4.3-1), and CSS's baseline is 25 ms. Throughout, the bytes in flight never pass the window
    /// (3-2.8: nothing sent past min(cwnd, rwnd) - the gate's, whatever the slow start).
    /// </summary>
    /// <param name="cc">config.cc: HyStart++ under either controller.</param>
    [Theory]
    [InlineData(QuicCc.NewReno)]
    [InlineData(QuicCc.Cubic)]
    [Requirement("RFC9406-4.3-1", "RFC9406-4.3-6#1", "RFC9406-4.3-6#2", "RFC9406-3-2.8", "RFC9438-4.10-1#2")]
    public void LeavesSlowStartForCssWhenTheRoundsLeastRttRises(uint cc)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: HyStartSide(world, cc));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal((int)QuicCc.HyStart, QuicCc.SlowStart(c));
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[4_000_000]));
            List<ulong> acked = [];
            List<ulong> a = Fill(link);
            Assert.Equal(10, a.Count);
            Assert.True(QuicLoss.BytesInFlight(c) <= QuicCc.Window(c));
            ulong t0 = link.Now;
            OneByOne(link, acked, a, a.Count, t0 + 20_000);
            var round = QuicCc.HyStartState(c);
            Assert.Equal((QuicPaths.NextPn(c), 9u, 20_000UL, QuicCc.SlowStartState), (round.WindowEnd, round.Samples, round.CurMin,
                round.State));

            List<ulong> b = Fill(link);
            Assert.Equal(20, b.Count);                                          // (the window doubled)
            Assert.True(QuicLoss.BytesInFlight(c) <= QuicCc.Window(c));
            OneByOne(link, acked, b, 9, link.Now + 25_000, n =>
            {
                var r = QuicCc.HyStartState(c);
                if (n == 1)
                {
                    Assert.Equal((20_000UL, 0u, ulong.MaxValue), (r.LastMin, r.Samples, r.CurMin));     // the round ended
                }
                else
                {
                    Assert.Equal(((uint)n - 1, 25_000UL), (r.Samples, r.CurMin));
                    Assert.Equal(n == 9 ? QuicCc.CssState : QuicCc.SlowStartState, r.State);
                }
            });
            Assert.Equal(25_000UL, QuicCc.HyStartState(c).Baseline);
            Assert.Equal(ulong.MaxValue, QuicCc.Threshold(c));
        }
    }

    /// <summary>
    /// The delay increase's threshold (RFC 9406 4.2, 4.3-1): RttThresh is an eighth of the last round's least RTT
    /// (MIN_RTT_DIVISOR 8) held to 4-16 ms (MIN_RTT_THRESH, MAX_RTT_THRESH) - so 4 ms after a 20 ms round, 8 ms after 64 ms,
    /// 16 ms after 200 ms - and slow start leaves for CSS when the round's least RTT reaches the last round's plus it, not a
    /// microsecond short. The round set white-box (the last round's least RTT the case's, the current one fresh, its
    /// windowEnd the eighth packet's number), eight frames each acknowledging one more packet of a burst: the seventh leaves
    /// the state as it was (eight samples first: N_RTT_SAMPLE, 4.3-6#2), the eighth judges - and ends the round too, its
    /// windowEnd acknowledged: CSS begun in a round counts that round among its five (4.2: "that partial round counts" - a
    /// count an earlier CSS left, three here, white-box, starts again at none), the next round started (the least RTT moved
    /// to the last round's, the samples none, windowEnd the packet number sent next). In the first round the last round's
    /// least RTT is infinite (4.2: only "lastRoundMinRTT != infinity" is judged): 40 ms samples begin nothing.
    /// </summary>
    /// <param name="last">The last round's least RTT, microseconds.</param>
    /// <param name="rtt">The current round's samples, microseconds.</param>
    /// <param name="css">The eighth sample begins CSS.</param>
    [Theory]
    [InlineData(20_000UL, 23_999UL, false)]
    [InlineData(20_000UL, 24_000UL, true)]
    [InlineData(64_000UL, 71_999UL, false)]
    [InlineData(64_000UL, 72_000UL, true)]
    [InlineData(200_000UL, 215_999UL, false)]
    [InlineData(200_000UL, 216_000UL, true)]
    [InlineData(ulong.MaxValue, 40_000UL, false)]
    [Requirement("RFC9406-4.3-1", "RFC9406-4.3-6#2")]
    public void HoldsTheDelayThresholdBetweenFourAndSixteenMilliseconds(ulong last, ulong rtt, bool css)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: HyStartSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            List<ulong> acked = [];
            List<ulong> sent = Fill(link);
            QuicCc.SetHyStartState(c, sent[7], last, ulong.MaxValue, 0, QuicCc.SlowStartState, cssRounds: 3);
            OneByOne(link, acked, sent, 8, link.Now + rtt, n =>
            {
                var r = QuicCc.HyStartState(c);
                if (n == 7)
                {
                    Assert.Equal((last, rtt, 7u, QuicCc.SlowStartState), (r.LastMin, r.CurMin, r.Samples, r.State));
                }
            });
            var after = QuicCc.HyStartState(c);
            Assert.Equal((QuicPaths.NextPn(c), rtt, ulong.MaxValue, 0u), (after.WindowEnd, after.LastMin, after.CurMin, after.Samples));
            Assert.Equal(css ? (QuicCc.CssState, rtt, 1) : (QuicCc.SlowStartState, ulong.MaxValue, 3),
                (after.State, after.Baseline, after.CssRounds));
        }
    }

    /// <summary>
    /// Only frames that take an RTT sample count toward a round's samples (RFC 9406 4.3-6: "take at least N_RTT_SAMPLE RTT
    /// samples"): a frame acknowledging the third packet of a burst gives one (its largest newly acknowledged, ack-eliciting:
    /// RFC 9002 5.1), the round's least RTT its 20 ms; a frame right after it that adds the first packet below it - the
    /// largest acknowledged again, so no sample - grows the window but leaves the round's samples and least RTT as they were.
    /// </summary>
    [Fact]
    [Requirement("RFC9406-4.3-6#1")]
    public void CountsOnlyFramesThatTakeASample()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: HyStartSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            List<ulong> sent = Fill(link);
            QuicCc.SetHyStartState(c, NoRoundEnd, 20_000, ulong.MaxValue, 0, QuicCc.SlowStartState);
            link.Now += 20_000;
            AckEcn(link, [sent[2]], 1);
            var r = QuicCc.HyStartState(c);
            Assert.Equal((1u, 20_000UL), (r.Samples, r.CurMin));
            ulong window = QuicCc.Window(c);
            AckEcn(link, [sent[0], sent[2]], 1);                              // (at once: the second packet not lost by time)
            r = QuicCc.HyStartState(c);
            Assert.Equal((1u, 20_000UL), (r.Samples, r.CurMin));
            Assert.Equal(window + Mds, QuicCc.Window(c));
        }
    }

    /// <summary>
    /// The round's least RTT is the least of its samples (RFC 9406 4.2: currentRoundMinRTT = min(currentRoundMinRTT,
    /// currRTT)): three packets sent 0, 10 and 12 ms into the case - the application's little data each time - and
    /// acknowledged at 30, 35 and 40 ms, one more a frame: samples of 30, 25 and 28 ms, the least 25 ms.
    /// </summary>
    [Fact]
    [Requirement("RFC9406-4.3-6#1")]
    public void KeepsTheRoundsLeastRtt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: HyStartSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            ulong t0 = link.Now + 1_000;
            List<ulong> sent = [];
            foreach (ulong at in new ulong[] { 0, 10_000, 12_000 })
            {
                link.Now = t0 + at - 1_000;
                Assert.Equal(0, c.Write(0, new byte[1_000]));
                sent.Add(Assert.Single(Fill(link)));
            }

            QuicCc.SetHyStartState(c, NoRoundEnd, 20_000, ulong.MaxValue, 0, QuicCc.SlowStartState);
            List<ulong> acked = [];
            foreach ((ulong pn, ulong at) in sent.Zip(new ulong[] { 30_000, 35_000, 40_000 }))
            {
                link.Now = t0 + at;
                acked.Add(pn);
                AckEcn(link, acked, 1);
            }

            var r = QuicCc.HyStartState(c);
            Assert.Equal((3u, 25_000UL), (r.Samples, r.CurMin));
        }
    }

    /// <summary>
    /// CSS goes back to slow start when a round's least RTT falls below the baseline it began at (RFC 9406 4.2: the exit was
    /// spurious - "resume slow start including HyStart++"), judged once the round has eight samples: CSS set white-box (its
    /// baseline 25 ms, one round counted), samples of 22 ms - the seventh leaves CSS as it is, the eighth ends it (the
    /// baseline infinite again); samples of 25 ms - the baseline, not below it - leave CSS as it is.
    /// </summary>
    /// <param name="rtt">The round's samples, microseconds.</param>
    /// <param name="back">The eighth sample takes the connection back to slow start.</param>
    [Theory]
    [InlineData(22_000UL, true)]
    [InlineData(25_000UL, false)]
    [Requirement("RFC9406-4.3-6#2")]
    public void GoesBackToSlowStartWhenTheRttFalls(ulong rtt, bool back)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: HyStartSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            List<ulong> acked = [];
            List<ulong> sent = Fill(link);
            QuicCc.SetHyStartState(c, NoRoundEnd, 20_000, ulong.MaxValue, 0, QuicCc.CssState, 25_000, 1);
            OneByOne(link, acked, sent, 8, link.Now + rtt, n =>
            {
                var r = QuicCc.HyStartState(c);
                bool now = back && n == 8;
                Assert.Equal(now ? (QuicCc.SlowStartState, ulong.MaxValue) : (QuicCc.CssState, 25_000UL), (r.State, r.Baseline));
            });
        }
    }

    /// <summary>
    /// The growth by state (RFC 9406 4.2): in slow start the window grows by every octet acknowledged - min(N, L x SMSS) with
    /// L infinite, as a paced sender SHOULD have it (4.3-9: ten datagrams acknowledged in one frame grow it by all 12,000
    /// octets, where L = 8 would allow 9,600) -; in CSS by a quarter of that (CSS_GROWTH_DIVISOR 4, at least 2: 4.3-7).
    /// </summary>
    /// <param name="css">The connection is in CSS (white-box).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9406-4.3-9", "RFC9406-4.3-7", "RFC9406-4.3-1")]
    public void GrowsByEveryOctetInSlowStartAndAQuarterInCss(bool css)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: HyStartSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            List<ulong> sent = Fill(link);
            Assert.Equal(10, sent.Count);
            QuicCc.SetHyStartState(c, NoRoundEnd, 20_000, ulong.MaxValue, 0, css ? QuicCc.CssState : QuicCc.SlowStartState, 25_000);
            link.Now += 20_000;
            AckEcn(link, sent, sent.Count);
            Assert.Equal(Initial + (css ? Initial / 4 : Initial), QuicCc.Window(c));
        }
    }

    /// <summary>
    /// Five CSS rounds end slow start (RFC 9406 4.2: CSS_ROUNDS, then "enter congestion avoidance by setting the ssthresh to
    /// the current cwnd"): CSS set white-box with four rounds counted, the round's windowEnd a packet of the burst; the frame
    /// that acknowledges it ends the fifth - the threshold the window, HyStart++ over. Under CUBIC (RFC 9438 4.10-3: the
    /// first slow start left without a loss, W_max undefined) cwnd_prior is the window and the stage the next acknowledgment
    /// begins has K 0 and W_max the window it starts at (<see cref="CubicModel"/>'s, field for field); under NewReno the next
    /// acknowledgment counts toward a datagram a window (RFC 9002 7.3.3).
    /// </summary>
    /// <param name="cc">config.cc.</param>
    [Theory]
    [InlineData(QuicCc.NewReno)]
    [InlineData(QuicCc.Cubic)]
    [Requirement("RFC9406-4.3-1")]
    public void EndsSlowStartAfterFiveCssRounds(uint cc)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: HyStartSide(world, cc));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            List<ulong> acked = [];
            List<ulong> sent = Fill(link);
            QuicCc.SetHyStartState(c, sent[1], 20_000, ulong.MaxValue, 0, QuicCc.CssState, 25_000, 4);
            OneByOne(link, acked, sent, 1, link.Now + 25_000);
            Assert.Equal(ulong.MaxValue, QuicCc.Threshold(c));
            Assert.Equal(4, QuicCc.HyStartState(c).CssRounds);
            ulong window = QuicCc.Window(c);
            OneByOne(link, acked, sent.Skip(1).ToList(), 1, link.Now);
            ulong at = QuicCc.Window(c);
            Assert.Equal(window + (Mds / 4), at);
            Assert.Equal(at, QuicCc.Threshold(c));
            Assert.Equal(5, QuicCc.HyStartState(c).CssRounds);

            // The next acknowledgment: congestion avoidance.
            CubicModel.State before = QuicCc.CubicState(c);
            OneByOne(link, acked, sent.Skip(2).ToList(), 1, link.Now);
            CubicModel.State after = QuicCc.CubicState(c);
            if (cc == QuicCc.Cubic)
            {
                Assert.Equal((at, QuicCc.CubicRestart), (before.Prior, before.Flags));
                Assert.Equal(CubicModel.Acked(before, Mds, link.Now, CubicModel.Srtt(c), Mds), after);
                Assert.Equal((at, 0L, QuicCc.CubicStage), (after.Wmax, after.K, after.Flags));
            }
            else
            {
                Assert.Equal((at, Mds), (QuicCc.Window(c), QuicCc.AvoidanceAcked(c)));
            }
        }
    }

    /// <summary>
    /// HyStart++ runs for the initial slow start alone (RFC 9406 4.3-11#1: while the threshold is still infinite; later slow
    /// starts use the threshold the losses found): with the threshold finite (white-box, as a congestion event leaves it) and
    /// the window below it, slow start grows the window by every octet acknowledged and the round is left as it was - eight
    /// samples of a raised RTT count nothing and begin no CSS. A congestion event in CSS ends HyStart++ the same way (4.2:
    /// "If loss or ECN marking is observed at any time during standard slow start or CSS, enter congestion avoidance"): an
    /// ECN-CE count grown cuts the window by the controller's rule and leaves the threshold finite, so the frames after it
    /// leave the round alone too.
    /// </summary>
    /// <param name="mode">"later": a later slow start; "ecn": an ECN-CE count grown during CSS.</param>
    [Theory]
    [InlineData("later")]
    [InlineData("ecn")]
    [Requirement("RFC9406-4.3-11#1")]
    public void RunsForTheInitialSlowStartAlone(string mode)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: HyStartSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            List<ulong> acked = [];
            List<ulong> sent = Fill(link);
            QuicCc.SetHyStartState(c, NoRoundEnd, 20_000, ulong.MaxValue, 0, mode == "ecn" ? QuicCc.CssState : QuicCc.SlowStartState,
                25_000, 1);
            if (mode == "later")
            {
                QuicCc.SetThreshold(c, 100_000);
            }
            else
            {
                acked.Add(sent[0]);
                link.Now += 25_000;
                AckEcn(link, acked, 1, ce: true);
                Assert.Equal((Initial / 2, Initial / 2), (QuicCc.Window(c), QuicCc.Threshold(c)));
            }

            var round = QuicCc.HyStartState(c);
            ulong window = QuicCc.Window(c);
            OneByOne(link, acked, sent.Skip(acked.Count).ToList(), 8, link.Now + 40_000);
            Assert.Equal(round, QuicCc.HyStartState(c));
            if (mode == "later")
            {
                Assert.Equal(window + (8 * Mds), QuicCc.Window(c));
            }
        }
    }

    /// <summary>
    /// The round is watched while the application leaves the window unused (RFC 9406 4.3's last paragraph: such a sender may
    /// wander between CSS and slow start), though nothing grows then (RFC 9002 7.8): 3,000 octets, three datagrams, the
    /// window far from full - the client application-limited -, acknowledged one a frame 20 ms on: three samples counted, the
    /// round's least RTT 20 ms, the window as it was.
    /// </summary>
    [Fact]
    [Requirement("RFC9406-4.3-6#1")]
    public void WatchesTheRoundWhileTheApplicationLeavesTheWindowUnused()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: HyStartSide(world));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[3000]));
            List<ulong> acked = [];
            List<ulong> sent = Fill(link);
            Assert.Equal(3, sent.Count);
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.AppLimited);
            QuicCc.SetHyStartState(c, NoRoundEnd, 20_000, ulong.MaxValue, 0, QuicCc.SlowStartState);
            OneByOne(link, acked, sent, 3, link.Now + 20_000);
            var r = QuicCc.HyStartState(c);
            Assert.Equal((3u, 20_000UL), (r.Samples, r.CurMin));
            Assert.Equal(Initial, QuicCc.Window(c));
        }
    }

    /// <summary>
    /// HyStart++'s rounds are the Application space's (its packet numbers count them; its acknowledgments give their
    /// samples): a client one round into its handshake - its Initial acknowledged by the server's, an RTT sample taken -
    /// has counted no sample and found no least RTT, and its first round still ends at Application packet number 0, the one
    /// it will send first.
    /// </summary>
    [Fact]
    [Requirement("RFC9406-4.3-6#1")]
    public void CountsTheApplicationSpacesRoundsAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide s = QuicPaths.Side(world, true);
        using QuicSide cside = HyStartSide(world);
        using var link = new QuicLink(cside, s);
        link.Run(rounds: 1);
        QuicEndpoint c = link.Client;
        Assert.NotEqual(0UL, QuicPaths.RttFlags(c));
        var r = QuicCc.HyStartState(c);
        Assert.Equal((0UL, 0u, ulong.MaxValue, ulong.MaxValue), (r.WindowEnd, r.Samples, r.CurMin, r.LastMin));
    }
}
