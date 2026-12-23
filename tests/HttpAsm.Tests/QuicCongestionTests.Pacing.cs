// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// The pacer (M4 step 5b; RFC 9002 7.7, quic/quic_cc.asm's qc_fill and qc_wait): a bucket of octets filled at 1.25
/// congestion windows per smoothed RTT up to the initial window, which every datagram that puts a packet in flight spends;
/// what the bucket cannot pay for waits, and httpasm_quic_deadline names when the bucket will hold the datagram - or 1 ms
/// of the rate, when that is more (the quantum). Acknowledgments alone are never paced.
/// </summary>
public sealed unsafe partial class QuicCongestionTests
{
    /// <summary>The octets the pacer's bucket gains over <paramref name="elapsed"/> microseconds (qc_fill: elapsed x 5
    /// windows / 4 RTTs, rounded down - 1.25 windows a round trip - and never past the initial window).</summary>
    /// <param name="elapsed">The time, microseconds.</param>
    /// <param name="window">The congestion window.</param>
    /// <param name="rtt">The smoothed RTT.</param>
    /// <returns>The octets.</returns>
    private static ulong Filled(ulong elapsed, ulong window, ulong rtt) =>
        Math.Min(Initial, (ulong)((UInt128)elapsed * (5 * window) / (4 * (UInt128)rtt)));

    /// <summary>
    /// The pacer spreads what the window allows (RFC 9002 7.7-1: all in-flight packets paced; 7.7-2#1): the bucket emptied
    /// white-box at t, 40,000 octets due and the window open - nothing goes; the pacer names when its bucket will hold a
    /// datagram, or 1 ms of its rate (1.25 x 12,000 octets per smoothed RTT) if that is more, rounded up (qc_wait), and that
    /// time is the connection's deadline. On a 20 ms round trip 1 ms of the rate is 750 octets, under a datagram: a
    /// microsecond before the time nothing goes (the bucket, which counts whole octets, then names its time again - up to two
    /// microseconds later: the fraction of an octet the early look's fill dropped), and at that time one datagram goes. On a
    /// 2 ms round trip 1 ms of the rate is 7,500 octets, so the pacer wakes once a millisecond (not once a datagram) and the
    /// datagrams it then holds go - six at exactly 2 ms. Either way the pacer then names its next time. After a quiet second the bucket is full: the initial
    /// window, so even with the congestion window opened wide white-box, what goes at once is ten datagrams (7.7-2#2: bursts
    /// no larger than the initial window), and the pacer holds the rest.
    /// </summary>
    /// <param name="delay">The network's one-way delay, microseconds.</param>
    [Theory]
    [InlineData(10_000UL)]
    [InlineData(1_000UL)]
    [Requirement("RFC9002-7.7-1", "RFC9002-7.7-2#1", "RFC9002-7.7-2#2")]
    public void PacesAQuarterMoreThanAWindowARoundTrip(ulong delay)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, delay: delay);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.NotEqual(0UL, QuicPaths.RttFlags(c));
            ulong rtt = QuicPaths.SmoothedRtt(c);
            Assert.True(delay == 1_000 ? rtt < 12_500 : rtt >= 12_500, $"{rtt}"); // (1 ms of the rate past a datagram, or not)
            ulong t = link.Now;
            QuicCc.SetTokens(c, 0, t);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            Assert.Empty(Drain(link));
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.Paced);
            ulong quantum = Math.Min(Initial, (ulong)((UInt128)1_250 * Initial / rtt));
            ulong target = Math.Max(Mds, quantum);
            ulong wait = (ulong)(((UInt128)target * 4 * rtt + (5 * Initial) - 1) / (5 * Initial));
            Assert.Equal(t + wait, QuicCc.PaceNext(c));
            Assert.Equal(t + wait, c.Deadline());

            if (target == Mds)
            {
                link.Now = t + wait - 1;
                Assert.Empty(Drain(link));
                Assert.Equal(Filled(wait - 1, Initial, rtt), QuicCc.Tokens(c));
                ulong next = QuicCc.PaceNext(c);
                Assert.InRange(next, t + wait, t + wait + 2);
                link.Now = next;
                Assert.Single(Drain(link));
            }
            else
            {
                link.Now = t + wait;
                Assert.Equal((int)(Filled(wait, Initial, rtt) / Mds), Drain(link).Count);
                Assert.True(Filled(wait, Initial, rtt) / Mds >= 5);              // (six at exactly 2 ms: 7,500 octets)
            }

            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.Paced);
            Assert.True(QuicCc.PaceNext(c) > link.Now);
            Assert.Equal(QuicCc.PaceNext(c), c.Deadline());

            link.Now += 1_000_000;
            QuicCc.SetWindow(c, Plenty);
            Assert.Equal(10, Drain(link).Count);
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.Paced);
            Assert.Equal(0UL, QuicCc.Tokens(c));
        }
    }

    /// <summary>
    /// Acknowledgments alone are not paced (RFC 9002 7.7-4) nor congestion controlled (RFC 9002 7): the bucket holding half a
    /// datagram, data waiting, and two PINGs from the server owing an ACK at once - the send sends one datagram, its packet
    /// ACK frames alone (the data stays held), out of no bucket (it keeps its 600 octets) and not in flight; the deadline is
    /// the pacer's time for the data.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-4")]
    public void SendsAcknowledgmentsUnpaced()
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
            QuicCc.SetTokens(c, Mds / 2, link.Now);
            Forge(link, [0x01]);
            Forge(link, [0x01]);
            QuicWire.Packet only = Assert.Single(Opened(link, Drain(link)));
            Assert.Contains(only.Frames, f => f.Type is 0x02 or 0x03);
            Assert.All(only.Frames, f => Assert.True(f.Type is 0x00 or 0x02 or 0x03, $"{f}"));
            Assert.Equal(Mds / 2, QuicCc.Tokens(c));
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.Paced);
            Assert.Equal(QuicCc.PaceNext(c), c.Deadline());
        }
    }

    /// <summary>
    /// An acknowledgment the pacer holds nothing of goes alone in every space - but a client's Initial, which must reach
    /// 1,200 octets (RFC 9000 14.1) and so would be in flight, waits for the pacer like data: a server whose bucket is
    /// emptied as the client's first flight arrives sends one datagram, an Initial packet of an ACK frame alone (the
    /// ServerHello held back), unpadded and not in flight; given its bucket, its flight. The client, its bucket emptied as
    /// that flight arrives, sends a Handshake packet of an ACK frame alone and no Initial packet - neither its Initial
    /// acknowledgment nor its Finished goes until the pacer lets it.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-4")]
    public void SendsTheHandshakesAcknowledgmentsUnpaced()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        foreach (byte[] d in c.Send(link.Now))
        {
            link.Cross(true, d, c.LastPath, c.LastBurst.Ecn);
        }

        QuicEndpoint s = link.Server!;
        link.Now += link.Delay;
        QuicCc.SetTokens(s, 0, link.Now);
        byte[] alone = Assert.Single(s.Send(link.Now));
        Assert.True(alone.Length < (int)Mds, $"{alone.Length}");
        var track = new QuicWire.Track();
        QuicWire.Packet initial = Assert.Single(QuicWire.Read(alone, false, link, link.InitialIds, 8, track));
        Assert.Equal(0, initial.Header.Type);
        Assert.All(initial.Frames, f => Assert.True(f.Type is 0x02 or 0x03, $"{f}"));
        Assert.Equal(0UL, QuicLoss.BytesInFlight(s));
        link.Cross(false, alone, s.LastPath, s.LastBurst.Ecn);

        QuicCc.SetTokens(s, Plenty, link.Now);
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p, s.LastBurst.Ecn);
        }

        link.Capture();
        link.Now += link.Delay;
        QuicCc.SetTokens(c, 0, link.Now);
        List<byte[]> answer = c.Send(link.Now);
        link.Capture();
        List<QuicWire.Packet> packets = [.. answer.SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))];
        Assert.DoesNotContain(packets, p => p.Header.Type == 0);
        QuicWire.Packet handshake = Assert.Single(packets);
        Assert.Equal(2, handshake.Header.Type);
        Assert.All(handshake.Frames, f => Assert.True(f.Type is 0x02 or 0x03, $"{f}"));
        Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.Paced);
    }

    /// <summary>
    /// The bucket holds the initial window of the datagram size in use (RFC 9002 7.7-2#2 with 7.2-1's cap: ten datagrams,
    /// held to max(14,720, two)): with the PLPMTU set to 9,000 white-box - a jumbo path - and the window wide, a send after
    /// a quiet second sends two datagrams of 9,000 (18,000 octets: two datagrams, not ten), then the pacer holds the rest.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-2#2")]
    public void HoldsBurstsToTheInitialWindowOfTheDatagramSize()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            QuicPaths.SetPlpmtu(c, QuicPaths.ActiveSlot(c), 9000);
            Assert.Equal(18_000UL, QuicCc.InitialWindow(9000));
            QuicCc.SetWindow(c, Plenty);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[100_000]));
            link.Now += 1_000_000;
            Assert.Equal([9000, 9000], Drain(link).Select(d => d.Length));
            Assert.Equal(QuicCc.Paced, QuicCc.Flags(c) & QuicCc.Paced);
        }
    }

    /// <summary>
    /// (M4 step 10, the owner's pick of 2026-12-09) The bucket passes the initial window only on a path under 1 ms
    /// (qc_bucket: RFC 9002 7.7-2#3's MAY, the measured RTT standing for the knowledge it asks), and there it
    /// holds a GSO train at most (65,535 octets): with the window opened wide white-box, after a quiet second the bucket
    /// is full - over a one-way delay of 400 us (an 800 us round trip) what goes at once is 54 datagrams of 1,200 octets
    /// (64,800 octets: a 55th would pass the train), over 600 us (1.2 ms) ten, the initial window (7.7-2#2) - and the
    /// pacer holds the rest either way. (Under 1 ms, 1 ms of the rate is 1.25 windows or more, so it never binds there:
    /// the train or the window's room does.)
    /// </summary>
    /// <param name="delay">The network's one-way delay, microseconds.</param>
    /// <param name="burst">The datagrams that go at once.</param>
    [Theory]
    [InlineData(400UL, 54)]
    [InlineData(600UL, 10)]
    [Requirement("RFC9002-7.7-2#2", "RFC9002-7.7-2#3")]
    public void BurstsATrainOnlyOnAPathUnderAMillisecond(ulong delay, int burst)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, delay: delay);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong rtt = QuicPaths.SmoothedRtt(c);
            Assert.True(delay < 500 ? rtt < 1_000 : rtt >= 1_000, $"{rtt}");  // (the gate's two sides)
            QuicCc.SetWindow(c, Plenty);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[200_000]));
            link.Now += 1_000_000;
            Assert.Equal(burst, Drain(link).Count);
            Assert.NotEqual(0, QuicCc.Flags(c) & QuicCc.Paced);
        }
    }

    /// <summary>
    /// (M4 step 10) Under 1 ms the bucket is never less than the initial window: at a window of two
    /// datagrams and a 900 us round trip, 1 ms of the rate is 1.25 x 2,400 x 1,000 / 900 = 3,333 octets - under the
    /// initial window - and the bucket filled through a quiet second holds the initial window all the same (qc_bucket's
    /// floor), so once the window opens wide (white-box, within the same microsecond: no fill between) ten datagrams go at
    /// once, not the two 3,333 octets would hold. (Mutation testing's B5: the floor removed, two went.)
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-2#2", "RFC9002-7.7-2#3")]
    public void KeepsTheInitialWindowAsTheBucketsLeastOnAFastPath()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, delay: 400);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[100_000]));
            QuicPaths.SetSmoothedRtt(c, 900);
            QuicCc.SetWindow(c, 2 * Mds);
            QuicCc.SetTokens(c, 0, link.Now);
            link.Now += 1_000_000;
            Assert.Equal(2, Drain(link).Count);                                 // (the window's two: the bucket filled)
            Assert.Equal(Initial - (2 * Mds), QuicCc.Tokens(c));                // the initial window, less what went
            QuicCc.SetWindow(c, Plenty);
            Assert.Equal(8, Drain(link).Count);                                 // the rest of the initial window, at once
        }
    }

    /// <summary>
    /// (M4 step 10) Every 1-RTT packet a send call writes gets its header protection, however many there are: the call
    /// lists each one sealed but for it (ha_quic_seal_aead) and masks the list when it is full - 64 packets - and at its
    /// end (ha_quic_hp_flush). With the bucket and the window opened wide white-box, one call into a 160,000-octet room
    /// (past the endpoint's 64 KB) writes the stream's 100,000 octets in more than 64 datagrams - the list fills mid-call
    /// and is masked twice - and the server opens every one: the stream arrives whole, in order.
    /// </summary>
    [Fact]
    public void MasksEveryPacketOfACallPastItsListsLength()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            QuicCc.SetWindow(c, Plenty);
            Assert.Equal(0, c.OpenStream());
            byte[] data = new byte[100_000];
            new Random(1010).NextBytes(data);
            Assert.Equal(0, c.Write(0, data));
            QuicCc.SetTokens(c, Plenty, link.Now);                              // (this call only: the next fill caps it)
            List<byte[]> datagrams = c.SendWide(link.Now, 160_000);
            Assert.True(datagrams.Count > 64, $"{datagrams.Count}");
            foreach (byte[] d in datagrams)
            {
                link.Server!.Receive(d, link.Now);
            }

            Assert.Equal(Convert.ToHexString(data), Convert.ToHexString(link.Server!.Delivered(0).Data));
        }
    }

    /// <summary>
    /// (M4 step 10; M5's client, C4g) The gate is the least RTT's, to the microsecond, on one connection whose estimates are set white-box: 999 us
    /// lets the train go though the smoothed RTT is milliseconds, a queue at the receiver; 1,000 us holds the burst to the initial
    /// window; and from 20 ms of smoothed RTT on the path is no longer near, whatever its least once was - each after a quiet second
    /// with the window opened wide (so the bucket, not the window, decides).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-2#3")]
    public void GatesTheTrainByThePathsLeastRtt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, delay: 400);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            QuicCc.SetWindow(c, Plenty);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[400_000]));
            foreach ((ulong least, ulong srtt, int burst) in new[]
            {
                (999UL, 999UL, 54), (1_000UL, 1_000UL, 10), (999UL, 19_999UL, 54), (999UL, 20_000UL, 10), (0UL, 5_000UL, 54),
            })
            {
                QuicCc.SetMinRtt(c, least);
                QuicPaths.SetSmoothedRtt(c, srtt);
                link.Now += 1_000_000;
                Assert.Equal(burst, Drain(link).Count);
            }
        }
    }

    /// <summary>
    /// Before any RTT sample the pacer's rate uses kInitialRtt (RFC 9002 7.7's rate over the RTT the PTO's 6.2.2 assumes):
    /// a client's first flight, its bucket emptied white-box before it goes - nothing goes (its Initial, padded to 1,200
    /// octets, is in flight like data), and the pacer's time is when 1.25 windows per 333 ms bring a datagram: 1,200 x 4 x
    /// 333 ms / (5 x 12,000) = 26,640 us; at that time the flight goes.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-1")]
    public void PacesAtTheInitialRttBeforeASample()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide side = QuicPaths.Side(world, false);
        const ulong t = 1_000_000;
        using var endpoint = QuicEndpoint.Connect(side, t);
        Assert.Equal(0UL, QuicPaths.RttFlags(endpoint));
        QuicCc.SetTokens(endpoint, 0, t);
        Assert.Empty(endpoint.Send(t));
        Assert.Equal(t + 26_640, QuicCc.PaceNext(endpoint));
        Assert.Equal(t + 26_640, endpoint.Deadline());
        Assert.NotEmpty(endpoint.Send(t + 26_640));
    }

    /// <summary>
    /// A smoothed RTT of 0 - a first sample taken in the microsecond its packet left - paces as one of a microsecond
    /// (qc_srtt: never a division by 0): after the client moves (the estimate started again), its packet acknowledged in
    /// the same microsecond, the bucket emptied - the pacer names the time its quantum, the whole bucket, takes to fill.
    /// (M4 step 10) Such a path is under 1 ms, so the bucket is qc_bucket's GSO train (65,535 octets: 1 ms of a rate of
    /// 1.25 windows a microsecond is far past it): 65,535 x 4 RTTs / (5 windows), rounded up - 5 us at the window here,
    /// where the initial window's bucket took 1 us. What then goes is the window's room (about ten datagrams), not the
    /// bucket's: the window, not the pacer, holds a window this small.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-1")]
    public void PacesOnARoundTripOfNoTime()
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
            Assert.Equal(0, c.Write(0, new byte[1000]));
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            Forge(link, Ack([.. sent]));
            Assert.Equal((0UL, 1UL), (QuicPaths.SmoothedRtt(c), QuicPaths.RttFlags(c)));
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            QuicCc.SetTokens(c, 0, link.Now);
            Assert.Empty(Drain(link));
            ulong window = QuicCc.Window(c);
            ulong wait = ((65_535UL * 4) + (5 * window) - 1) / (5 * window);    // the bucket's fill, rounded up
            Assert.Equal(5UL, wait);                                            // (the window as the exchange left it)
            Assert.Equal(link.Now + wait, QuicCc.PaceNext(c));
            link.Now += wait;
            Assert.InRange(Drain(link).Count, 9, 11);                           // (the window's room, not the bucket's)
        }
    }

    /// <summary>
    /// The RTT the pacer divides by is held to 2^40 microseconds (qc_srtt: a hostile clock must not overflow the pacer's
    /// products): on a link whose sides announce no idle timeout, a packet acknowledged 2^44 microseconds (203 days) after
    /// it left takes the smoothed RTT past 2^40; with the bucket emptied, the pacer's time for a datagram is the one 2^40
    /// gives - 1,200 x 4 x 2^40 / (5 x 12,000), rounded up - not the smoothed RTT's.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-1")]
    public void HoldsThePacersRttToTwelveDays()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        static void NoIdle(QuicConfig* c)
        {
            c->Params.MaxIdleTimeout = 0;
            c->Params.Present &= ~(1UL << 0x01);
        }

        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, more: NoIdle),
            QuicPaths.Side(world, false, more: NoIdle));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[1000]));
            List<ulong> sent = Carrying(link, Unpaced(link), 0);
            link.Now += 1UL << 44;
            Forge(link, Ack([.. sent]));
            Assert.True(QuicPaths.SmoothedRtt(c) > 1UL << 40, $"{QuicPaths.SmoothedRtt(c)}");
            Assert.Equal(Initial, QuicCc.Window(c));
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            QuicCc.SetTokens(c, 0, link.Now);
            Assert.Empty(Drain(link));
            ulong wait = (ulong)(((UInt128)Mds * 4 * (1UL << 40) + (5 * Initial) - 1) / (5 * Initial));
            Assert.Equal(link.Now + wait, QuicCc.PaceNext(c));
        }
    }

    /// <summary>
    /// An acknowledgment alone that the pacer did not hold pays nothing either (CC_FLIGHT: only a datagram that put a packet
    /// in flight pays its octets): the bucket at 2,000 octets, nothing to send but the ACK two PINGs owe - the ACK goes, and
    /// the bucket keeps its 2,000.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-4")]
    public void PaysNothingForAnAcknowledgmentAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            QuicCc.SetTokens(c, 2000, link.Now);
            Forge(link, [0x01]);
            Forge(link, [0x01]);
            QuicWire.Packet only = Assert.Single(Opened(link, Drain(link)));
            Assert.All(only.Frames, f => Assert.True(f.Type is 0x00 or 0x02 or 0x03, $"{f}"));
            Assert.Equal(2000UL, QuicCc.Tokens(c));
        }
    }

    /// <summary>
    /// A clock that went back gives the pacer nothing (qc_fill: only the stamp moves): the bucket emptied at t, data due, and
    /// a send 5 ms before t - nothing goes, the bucket still empty, its stamp moved back; at t the bucket holds what 5 ms
    /// bring at 1.25 windows a round trip, and as many datagrams as that pays for go.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-1")]
    public void TakesNothingFromAClockThatWentBack()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong rtt = QuicPaths.SmoothedRtt(c);
            ulong t = link.Now;
            QuicCc.SetTokens(c, 0, t);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            link.Now = t - 5_000;
            Assert.Empty(Drain(link));
            Assert.Equal((0UL, t - 5_000), (QuicCc.Tokens(c), QuicCc.PaceTime(c)));
            link.Now = t;
            int expected = (int)(Filled(5_000, Initial, rtt) / Mds);
            Assert.True(expected >= 1, $"{expected}");
            Assert.Equal(expected, Drain(link).Count);
        }
    }

    /// <summary>
    /// The pacer's time stands only while it holds something (httpasm_quic_deadline names it under CC_PACED alone): 1,000
    /// octets due and the bucket emptied - held, the deadline the pacer's; at that time the datagram goes, nothing more
    /// waits, and the deadline is the probe timeout's again, not the pacer's.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.7-1")]
    public void NamesThePacersTimeOnlyWhileItHoldsSomething()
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
            Assert.Equal(0, c.Write(0, new byte[1000]));
            QuicCc.SetTokens(c, 0, link.Now);
            Assert.Empty(Drain(link));
            Assert.Equal(QuicCc.PaceNext(c), c.Deadline());
            link.Now = QuicCc.PaceNext(c);
            Assert.Single(Drain(link));
            Assert.Equal(0, QuicCc.Flags(c) & QuicCc.Paced);
            Assert.Equal(QuicLoss.Timer(c), c.Deadline());
            Assert.True(c.Deadline() > link.Now + 1_000);
        }
    }
}
