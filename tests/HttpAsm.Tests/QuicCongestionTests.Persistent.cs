// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// Persistent congestion (M4 step 5b; RFC 9002 7.6, B.8): two ack-eliciting packets declared lost whose send times lie more
/// than the persistent congestion period apart - (smoothed_rtt + max(4 rttvar, kGranularity) + max_ack_delay) x 3 - with
/// nothing sent between them acknowledged in any space, both sent after the first RTT sample, take the window to its
/// minimum and slow start begins again.
/// </summary>
public sealed unsafe partial class QuicCongestionTests
{
    /// <summary>The peer's max_ack_delay the tests' sides announce: none, so its default (RFC 9000 18.2: 25 ms).</summary>
    private const ulong PeerMaxAckDelay = 25_000;

    /// <summary>
    /// The persistent congestion period (RFC 9002 7.6.1) as the connection will judge it once an ACK frame's sample of
    /// <paramref name="latest"/> (ACK Delay 0) is taken - RFC 9002 5.3's blend, in quic_ack.asm's integer form (rttvar = (3
    /// rttvar + |smoothed - latest|) / 4, smoothed = (7 smoothed + latest) / 8), from the estimate as it stands - and the
    /// period's three PTO-like spans: smoothed + max(4 rttvar, 1 ms) + the peer's max_ack_delay, times 3 (7.6.1-6). The
    /// caller makes sure the estimate has a sample already and that the frame's largest acknowledged gives the sample.
    /// </summary>
    /// <param name="e">The connection.</param>
    /// <param name="latest">The sample the judging frame gives, microseconds.</param>
    /// <returns>The period, microseconds.</returns>
    private static ulong PeriodAfter(QuicEndpoint e, ulong latest)
    {
        ulong smoothed = QuicPaths.SmoothedRtt(e), rttvar = QuicPaths.RttVar(e);
        ulong diff = smoothed > latest ? smoothed - latest : latest - smoothed;
        rttvar = ((3 * rttvar) + diff) >> 2;
        smoothed = ((7 * smoothed) + latest) >> 3;
        return 3 * (smoothed + Math.Max(4 * rttvar, 1000) + PeerMaxAckDelay);
    }

    /// <summary>
    /// Persistent congestion as RFC 9002 7.6.2 defines it, and each of its conditions alone kept from it. Packet A goes at t1,
    /// then packets B, C1, C2 and C3 at once later, and an acknowledgment of C3 alone 30 ms after them declares A and B lost
    /// (three numbers past; C1 and C2 short of the time threshold). "past": B more than the period after A (its exact value
    /// computed from the estimate the frame's own sample leaves) - persistent congestion: the window at its minimum, two
    /// datagrams (7.6.2-6, 7.2-4), no recovery period (slow start again, up to the threshold the losses' congestion event
    /// set), and min_rtt the newest sample, 30 ms, though a smaller one came before (5.2-5). "at": B exactly the period
    /// after A - it must be exceeded (7.6.2-1): the losses' congestion event alone. "between": a packet M sent between A and
    /// B acknowledged in the same frame (7.6.2's "none of the packets sent between ... are acknowledged"): the event alone.
    /// "ack-only": A an acknowledgment alone (drawn by two PINGs from the server), which elicits nothing and is not in flight
    /// - the two packets must be ack-eliciting (7.6.2-3): the event alone, of B. With a PLPMTU set to 9,000 white-box before
    /// the frame (a jumbo path: two datagrams, 18,000 octets, past the window), neither the event nor persistent congestion
    /// raises the window to that minimum (RFC 8899 3-3.7#5: a PLPMTU's update never raises it; a reduction never does).
    /// Every send of the case ends held by the pacer (its bucket white-box exactly as deep as the datagrams that go), so the
    /// client is never application-limited and acknowledged octets may grow the window - C3's, after persistent congestion,
    /// do in slow start (B.8 resets the recovery period before B.5 runs).
    /// </summary>
    /// <param name="mode">Which condition the case holds or breaks.</param>
    /// <param name="plpmtu">A PLPMTU set before the frame (0: none, 1,200 stays).</param>
    [Theory]
    [InlineData("past", 0u)]
    [InlineData("at", 0u)]
    [InlineData("between", 0u)]
    [InlineData("ack-only", 0u)]
    [InlineData("past", 9000u)]
    [InlineData("at", 9000u)]
    [Requirement("RFC9002-7.6.1-6", "RFC9002-7.6.2-6", "RFC9002-7.6.2-3", "RFC9002-5.2-5", "RFC9002-7.2-4", "RFC8899-3-3.7#5")]
    public void DeclaresPersistentCongestionPastThePeriod(string mode, uint plpmtu)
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
            const ulong latest = 30_000;
            List<ulong> Send(int octets, int datagrams)
            {
                Assert.Equal(0, c.Write(0, new byte[octets]));
                QuicCc.SetTokens(c, (ulong)datagrams * Mds, link.Now);
                List<ulong> pns = [.. Opened(link, Drain(link)).Select(p => p.Pn)];
                Assert.Equal(datagrams, pns.Count);
                Assert.Equal(0, QuicCc.Flags(c) & QuicCc.AppLimited);
                return pns;
            }

            link.Now += 20_000;
            ulong t1 = link.Now;
            ulong a;
            if (mode == "ack-only")
            {
                Forge(link, [0x01]);
                Forge(link, [0x01]);
                QuicWire.Packet only = Assert.Single(Opened(link, Drain(link)));
                Assert.All(only.Frames, f => Assert.True(f.Type is 0x00 or 0x02 or 0x03, $"{f}"));
                a = only.Pn;
                Assert.Equal(0, c.Write(0, new byte[5000]));                    // (data then, so every send below ends held)
            }
            else
            {
                a = Assert.Single(Send(1200, 1));
            }

            List<ulong> acked = [];
            if (mode == "between")
            {
                link.Now += 1_000;
                acked.Add(Assert.Single(Send(1200, 1)));
            }

            ulong period = PeriodAfter(c, latest);
            ulong minBefore = QuicCc.MinRtt(c);
            Assert.True(minBefore < latest, $"{minBefore}");
            link.Now = t1 + period + (mode == "at" ? 0UL : 1);
            List<ulong> later = Send(4 * 1200, 4);
            if (plpmtu != 0)
            {
                QuicPaths.SetPlpmtu(c, QuicPaths.ActiveSlot(c), plpmtu);
            }

            link.Now += latest;
            Forge(link, Ack([.. acked, later[3]]));
            Assert.Equal(latest, QuicLoss.LatestRtt(c));
            Assert.True(later[0] == a + 1 + (ulong)acked.Count, $"{a} {later[0]}");
            bool persistent = mode == "past";
            ulong floor = plpmtu == 0 ? 2 * Mds : Initial;                      // (a jumbo minimum never raises the window)
            ulong window = persistent ? floor : Math.Max(Initial / 2, plpmtu == 0 ? 0 : Initial);
            if (persistent && plpmtu == 0)
            {
                window += Mds;                                                  // C3's octets: slow start again
            }

            Assert.Equal((window, Initial / 2, persistent ? 0UL : link.Now), State(c));
            Assert.Equal(persistent ? latest : Math.Min(minBefore, latest), QuicCc.MinRtt(c));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// The persistent congestion period takes a millisecond at least for the RTT's variance (RFC 9002 7.6.1: max(4 rttvar,
    /// kGranularity)): on a link of a 100-microsecond one-way delay four times the variance stays under a millisecond, and
    /// the frame that judges the run gives a sample equal to the smoothed RTT, which keeps it so. A, then B, C1, C2 and C3
    /// exactly the period after A as kGranularity makes it - not past it: the losses' congestion event alone. (With four
    /// times the variance in place of the millisecond the period would be shorter, and the same span past it.)
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.6.1-6")]
    public void TakesAMillisecondAtLeastForTheVariance()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, delay: 100);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            List<ulong> Send(int octets, int datagrams)
            {
                Assert.Equal(0, c.Write(0, new byte[octets]));
                QuicCc.SetTokens(c, (ulong)datagrams * Mds, link.Now);
                List<ulong> pns = [.. Opened(link, Drain(link)).Select(p => p.Pn)];
                Assert.Equal(datagrams, pns.Count);
                return pns;
            }

            link.Now += 1_000;
            ulong t1 = link.Now;
            ulong a = Assert.Single(Send(1200, 1));
            ulong smoothed = QuicPaths.SmoothedRtt(c);
            Assert.True(4 * QuicPaths.RttVar(c) * 3 / 4 < 1000, $"{QuicPaths.RttVar(c)}");
            ulong period = PeriodAfter(c, smoothed);
            Assert.True(period == 3 * (smoothed + 1000 + PeerMaxAckDelay), $"{period}");
            link.Now = t1 + period;
            List<ulong> later = Send(4 * 1200, 4);
            Assert.Equal(a + 1, later[0]);
            link.Now += smoothed;
            Forge(link, Ack(later[3]));
            Assert.Equal((Initial / 2, Initial / 2, link.Now), State(c));
        }
    }

    /// <summary>
    /// Losses before the first RTT sample start no persistent congestion (RFC 9002 7.6.2-4; B.8 counts only packets sent
    /// after first_rtt_sample, which A.7 takes before it looks for losses): every datagram the client sends in its first two
    /// seconds is lost - its first flight, and the probes its first PTO sends a second later - so the server first hears the
    /// probes of the second PTO, three seconds in, and its acknowledgment brings the client's first sample and declares the
    /// earlier packets lost: a second apart, far more than the period the new estimate gives, every one sent before that
    /// sample. One congestion event halves the window (6,000 octets), and it stays so: no persistent congestion took it to
    /// two datagrams, and the handshake that follows grows nothing (the client is application-limited throughout).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.6.2-4")]
    public void StartsNoPersistentCongestionBeforeTheFirstSample()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: x => x->Cc = QuicCc.NewReno);      // (5e: the default is CUBIC)
        using QuicSide client = QuicPaths.Side(world, false, more: x => x->Cc = QuicCc.NewReno);
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        ulong start = link.Now;
        int lost = 0;
        ulong firstHeard = 0;
        link.Tamper = (fromClient, d) =>
        {
            if (fromClient && link.Now < start + 2_000_000)
            {
                lost++;
                return null;
            }

            if (!fromClient && firstHeard == 0)
            {
                firstHeard = link.Now + link.Delay;                             // (its arrival at the client)
            }

            return d;
        };
        link.Run();
        QuicEndpoint c = link.Client;
        Assert.True(c.State == QuicApi.StateConnected, link.Describe());
        Assert.True(lost >= 3, $"{lost}");
        Assert.Equal(firstHeard, QuicCc.FirstSample(c));
        Assert.Equal((Initial / 2, Initial / 2), (QuicCc.Window(c), QuicCc.Threshold(c)));
        Assert.True(QuicCc.RecoveryStart(c) >= firstHeard);
    }

    /// <summary>
    /// Persistent congestion considers every packet number space (RFC 9002 7.6.2-5#1: "none of the packets sent between the
    /// send times of these two packets are acknowledged" across all spaces). A client of a forged server that never confirms
    /// the handshake keeps its Handshake space: its Finished stays unacknowledged there (so the ring keeps every later
    /// record - at an RTT of 200 ms it is not yet late enough to be declared lost when a later Handshake packet is
    /// acknowledged), a 1-RTT PING acknowledged 200 ms on gives the first sample, then 1-RTT PINGs: A, and - more than the
    /// period later - B, C1, C2 and C3; an acknowledgment of C3 alone declares A and B lost. Between A and B the server sent a
    /// Handshake PING, which the client acknowledged at once in a Handshake packet of its own; when the server acknowledges
    /// that packet - a packet sent between A and B, acknowledged - persistent congestion is not established (the losses'
    /// congestion event alone: 6,000 octets: "between"); when it does not, it is: two datagrams ("unacknowledged"). A
    /// Handshake packet that went in A's own datagram - sent at A's time, not between A and B - acknowledged leaves it
    /// established too ("with A").
    /// </summary>
    /// <param name="mode">Where the client's Handshake packet went, and whether it was acknowledged.</param>
    [Theory]
    [InlineData("between")]
    [InlineData("unacknowledged")]
    [InlineData("with A")]
    [Requirement("RFC9002-7.6.2-5#1")]
    public void LooksAcrossSpacesForAnAcknowledgedPacket(string mode)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var side = new QuicSide(world, false, configure: x => x->Cc = QuicCc.NewReno);    // (5e: the default is CUBIC)
        using var endpoint = QuicEndpoint.Connect(side, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var forgedServer = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id),
            (0x01, TlsQuic.Varint(30_000)), (0x04, TlsQuic.Varint(1 << 20))));
        endpoint.Receive(forgedServer.Answer(flight, odcid, endpoint.Scid), 1_030_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        var (_, _, write, _, suite) = forgedServer.Last;
        (byte[] app, int appSuite) = forgedServer.ApplicationSecret();
        ulong serverPn = 0;
        byte[] Short(params byte[] frames) => QuicWire.Short(QuicApi.V1, endpoint.Scid, serverPn++,
            [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]], appSuite, app);
        ulong Ping(ulong at)
        {
            Assert.Equal(0, endpoint.Ping());
            Assert.NotEmpty(endpoint.Send(at));
            return QuicPaths.NextPn(endpoint) - 1;
        }

        // the Finished (unacknowledged for good) and a first PING, whose acknowledgment gives the first sample
        ulong first = Ping(1_031_000);
        Assert.NotEmpty(QuicLoss.Records(endpoint, QuicLoss.Handshake));
        endpoint.Receive(Short([0x02, .. TlsQuic.Varint(first), 0x00, 0x00, 0x00]), 1_231_000);
        Assert.Equal(1_231_000UL, QuicCc.FirstSample(endpoint));
        bool withA = mode == "with A";
        ulong pingAt = withA ? 1_240_000UL : 1_241_000;
        ulong a = withA ? 0 : Ping(1_240_000);

        // a Handshake PING the client acknowledges at once, in a Handshake packet that elicits nothing - in A's datagram, or
        // in one of its own after it
        endpoint.Receive(QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 1, [0x01, .. new byte[20]], suite, write),
            pingAt);
        if (withA)
        {
            a = Ping(pingAt);
        }
        else
        {
            Assert.NotEmpty(endpoint.Send(pingAt));
        }

        (ulong ackPn, int flags, int _, ulong ackTime) = QuicLoss.Records(endpoint, QuicLoss.Handshake)[^1];
        Assert.Equal((0, pingAt), (flags & QuicLoss.AckEliciting, ackTime));
        bool acknowledged = mode != "unacknowledged";
        bool established = mode != "between";
        if (acknowledged)
        {
            endpoint.Receive(QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 2,
                [0x02, .. TlsQuic.Varint(ackPn), 0x00, 0x00, 0x00, .. new byte[16]], suite, write), 1_242_000);
            List<(ulong Pn, int Flags, int Size, ulong Time)> records = QuicLoss.Records(endpoint, QuicLoss.Handshake);
            Assert.Equal(2, records.Count);                                     // the Finished still in flight, before it
            Assert.Equal(0, records[0].Flags & QuicLoss.Released);
            Assert.NotEqual(0, records[1].Flags & QuicLoss.Released);
        }

        const ulong latest = 200_000;
        ulong t = 1_240_000 + PeriodAfter(endpoint, latest) + 1;
        ulong b = Ping(t);
        Ping(t);
        Ping(t);
        ulong c3 = Ping(t);
        Assert.Equal(b + 3, c3);
        Assert.Equal(a + 1, b);
        endpoint.Receive(Short([0x02, .. TlsQuic.Varint(c3), 0x00, 0x00, 0x00]), t + latest);
        Assert.Equal(established ? (2 * Mds, Initial / 2, 0UL) : (Initial / 2, Initial / 2, t + latest), State(endpoint));
    }

    /// <summary>
    /// After persistent congestion every packet an acknowledgment newly acknowledges may grow the window - B.8 resets the
    /// recovery period's start to none before B.5 runs, so packets sent before an earlier period began count too: a loss
    /// first starts a recovery period (6,000 octets) while two packets sent before it stay in flight; then A and, more than
    /// the period later, B, C1, C2 and C3 go - those four past the window, which is set wide white-box for that send and
    /// back to its 6,000 octets after it; every send held by the pacer, so the client is never application-limited. An
    /// acknowledgment of the two early packets and C3 declares A and B lost: the frame's congestion event (threshold 3,000),
    /// then persistent congestion (two datagrams, no recovery period), then all three packets' 3,600 octets grow the window -
    /// 600 in slow start to the threshold, 3,000 in congestion avoidance: a whole window, one datagram more - to 4,200 octets,
    /// nothing kept toward the next. Counting only what was sent after the earlier period began (C3 alone) would leave 3,000
    /// and 600 kept.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.6.2-6")]
    public void GrowsByEveryPacketAcknowledgedAfterPersistentCongestion()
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
            List<ulong> Paced(int datagrams)
            {
                QuicCc.SetTokens(c, (ulong)datagrams * Mds, link.Now);
                List<ulong> pns = Carrying(link, Drain(link), 0);
                Assert.Equal(datagrams, pns.Count);
                Assert.Equal(0, QuicCc.Flags(c) & QuicCc.AppLimited);
                return pns;
            }

            // a loss: the first of four, three numbers before the fourth; the second and third stay in flight
            List<ulong> early = Paced(4);
            link.Now += 20_000;
            ulong earlier = link.Now;
            Forge(link, Ack(early[3]));
            Assert.Equal((Initial / 2, Initial / 2, earlier), State(c));

            const ulong latest = 30_000;
            link.Now += 1_000;
            ulong t1 = link.Now;
            ulong a = Assert.Single(Paced(1));
            link.Now = t1 + PeriodAfter(c, latest) + 1;
            QuicCc.SetWindow(c, Plenty);
            List<ulong> later = Paced(4);
            QuicCc.SetWindow(c, Initial / 2);
            Assert.Equal(a + 1, later[0]);
            Assert.Equal((Initial / 2, Initial / 2, earlier), State(c));
            link.Now += latest;
            Forge(link, Ack(early[1], early[2], early[3], later[3]));
            Assert.Equal((Initial / 4 + Mds, Initial / 4, 0UL), State(c));
            Assert.Equal(0UL, QuicCc.AvoidanceAcked(c));
        }
    }
}
