// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's loss recovery (M4 step 5a; RFC 9002 5-6 and its appendix A, quic/quic_loss.asm): a packet is lost
/// three numbers past the largest acknowledged or 9/8 of an RTT after it was sent (never under a millisecond), the loss
/// timer set for the rest; the probe timeout over what is ack-eliciting in flight - its period doubling at each expiry,
/// reset by an acknowledgment, the Application space's only once the handshake is confirmed -, its probes two in the space
/// whose PTO ran out and one in each other with packets in flight, carrying what was sent before or a PING; a client's
/// anti-deadlock PTO; a server its amplification limit holds arming none; the spaces whose keys go forgotten. Each case
/// reads the wire with the tests' own reader and the recovery state white-box (<see cref="QuicLoss"/>), and checks the
/// counts recovery keeps against the records whenever a call returns.
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>The first packet number a forged server packet uses: past any its real side sent.</summary>
    private const ulong FirstPn = 1000;

    /// <summary>The forged packets the current test made (xunit runs one class's tests one at a time on a thread;
    /// <see cref="Connected"/> starts the count again).</summary>
    [ThreadStatic]
    private static ulong forged;

    /// <summary>A client and a server of the library on the IPv4 link MTU (no DPLPMTUD search: its timers stay out of the
    /// deadlines these tests read), connected and quiet; both consume as data comes. The forged packets' count starts again.</summary>
    /// <param name="world">The world.</param>
    /// <param name="server">The server's side (null: <see cref="QuicPaths.Side"/>'s), disposed by the caller.</param>
    /// <param name="client">The client's side, likewise.</param>
    /// <returns>The link and the two sides.</returns>
    private static (QuicLink Link, QuicSide Server, QuicSide Client) Connected(QuicWorld world, QuicSide? server = null,
        QuicSide? client = null)
    {
        forged = 0;
        QuicSide s = server ?? QuicPaths.Side(world, true);
        QuicSide c = client ?? QuicPaths.Side(world, false);
        var link = new QuicLink(c, s) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return (link, s, c);
    }

    /// <summary>Hands the client a 1-RTT packet forged from the server (under its real key), padded to 32 octets, at the
    /// link's clock.</summary>
    /// <param name="link">The link.</param>
    /// <param name="payload">The frames.</param>
    /// <returns>The events the client reported.</returns>
    private static List<QuicSeen> Forge(QuicLink link, byte[] payload) =>
        link.Client.Receive(QuicPaths.ToClient(link, FirstPn + forged++, payload), link.Now);

    /// <summary>An ACK frame (RFC 9000 19.3) acknowledging packet numbers, as ranges highest first with an ACK Delay of 0.</summary>
    /// <param name="pns">The packet numbers (any order; neighbours join one range).</param>
    /// <returns>The frame.</returns>
    private static byte[] Ack(params ulong[] pns)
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

        List<byte> f = [0x02];
        QuicModel.PutVarint(f, ranges[0].High);
        QuicModel.PutVarint(f, 0);
        QuicModel.PutVarint(f, (ulong)(ranges.Count - 1));
        QuicModel.PutVarint(f, ranges[0].High - ranges[0].Low);
        for (int i = 1; i < ranges.Count; i++)
        {
            QuicModel.PutVarint(f, ranges[i - 1].Low - ranges[i].High - 2);
            QuicModel.PutVarint(f, ranges[i].High - ranges[i].Low);
        }

        return [.. f];
    }

    /// <summary>Every datagram the client has to send at the link's clock, burst after burst until a call sends nothing (a
    /// burst ends at its first datagram shorter than the rest).</summary>
    /// <param name="link">The link.</param>
    /// <returns>The datagrams, in order.</returns>
    private static List<byte[]> Drain(QuicLink link) => [.. link.Client.SendAll(link.Now).Select(x => x.Datagram)];

    /// <summary>The 1-RTT packets of datagrams the client sent, opened with the tests' reader.</summary>
    /// <param name="link">The link (for the keys).</param>
    /// <param name="datagrams">The datagrams.</param>
    /// <returns>The packets, in order.</returns>
    private static List<QuicWire.Packet> Opened(QuicLink link, IEnumerable<byte[]> datagrams)
    {
        var track = new QuicWire.Track();
        return [.. datagrams.SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))];
    }

    /// <summary>What a burst of the client's carries of a stream, packet by packet: each STREAM frame's packet number, offset,
    /// end and whether it carried the FIN.</summary>
    /// <param name="link">The link.</param>
    /// <param name="datagrams">The datagrams.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The frames, in order.</returns>
    private static List<(ulong Pn, ulong Offset, ulong End, bool Fin)> Carried(QuicLink link, IEnumerable<byte[]> datagrams, ulong stream) =>
        [.. Opened(link, datagrams).SelectMany(p => p.Frames.Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == stream)
            .Select(f => (p.Pn, f.V2, f.V2 + (ulong)(f.Data?.Length ?? 0), (f.Type & 1) != 0)))];

    /// <summary>STREAM frames' ranges as spans, adjacent ones joined (a lost frame's octets may go again in more than one
    /// frame: a packet that carries an ACK too has less room than the first time).</summary>
    /// <param name="frames">The frames.</param>
    /// <returns>The spans, ascending.</returns>
    private static List<(ulong Offset, ulong End)> Spans(IEnumerable<(ulong Pn, ulong Offset, ulong End, bool Fin)> frames)
    {
        List<(ulong Offset, ulong End)> spans = [];
        foreach ((ulong _, ulong offset, ulong end, bool _) in frames.OrderBy(f => f.Offset))
        {
            if (spans.Count > 0 && spans[^1].End == offset)
            {
                spans[^1] = (spans[^1].Offset, end);
            }
            else
            {
                spans.Add((offset, end));
            }
        }

        return spans;
    }

    /// <summary>The PTO's period without backoff for a space, as RFC 9002 6.2.1 gives it from the connection's estimate:
    /// smoothed_rtt + max(4 rttvar, kGranularity), plus the peer's max_ack_delay in the Application space alone.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <param name="peerMaxAckDelayMs">The peer's max_ack_delay, milliseconds.</param>
    /// <returns>Microseconds.</returns>
    internal static ulong Period(QuicEndpoint e, int space, ulong peerMaxAckDelayMs)
    {
        ulong smoothed = QuicPaths.RttFlags(e) != 0 ? QuicPaths.SmoothedRtt(e) : 333_000;
        ulong variance = QuicPaths.RttFlags(e) != 0 ? QuicPaths.RttVar(e) : 166_500;
        ulong period = smoothed + Math.Max(4 * variance, 1000);
        return space == QuicLoss.Application ? period + (peerMaxAckDelayMs * 1000) : period;
    }

    /// <summary>
    /// A packet is lost once a packet three numbers past it is acknowledged (RFC 9002 6.1.1: kPacketThreshold, never under 3):
    /// six packets of a stream; the forged server acknowledging the third, two numbers past the first, declares nothing lost
    /// (nothing is sent again, the first still in flight); acknowledging the fourth too, three past the first, declares the
    /// first lost - exactly its octets go again - and not the second (two short); the fifth, then the second. The counts
    /// recovery keeps agree with the records throughout.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.1.1-1#1", "RFC9002-6.1.1-1#2")]
    public void DeclaresALossAtThreeNumbersPast()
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
            Assert.Equal(0, c.Write(0, new byte[6000], fin: true));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 0);
            Assert.True(sent.Count >= 5, string.Join(";", sent));
            link.Now += 10_000;
            Forge(link, Ack(sent[2].Pn));
            Assert.Equal(0, QuicLoss.Record(c, QuicLoss.Application, sent[0].Pn)!.Value.Flags & QuicLoss.Released);
            Assert.Empty(Drain(link));
            QuicLoss.AssertCounts(c);
            Forge(link, Ack(sent[2].Pn, sent[3].Pn));
            Assert.Equal([(sent[0].Offset, sent[0].End)], Spans(Carried(link, Drain(link), 0)));
            Assert.Equal(0, QuicLoss.Record(c, QuicLoss.Application, sent[1].Pn)!.Value.Flags & QuicLoss.Released);
            QuicLoss.AssertCounts(c);
            Forge(link, Ack(sent[2].Pn, sent[3].Pn, sent[4].Pn));
            Assert.Equal([(sent[1].Offset, sent[1].End)], Spans(Carried(link, Drain(link), 0)));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A packet is lost 9/8 of an RTT after it was sent once a later one is acknowledged (RFC 9002 6.1.2: kTimeThreshold
    /// over the larger of the latest and the smoothed RTT), the timer set for the earliest such packet meanwhile (6.1.2-3) -
    /// the connection's one timer then, no PTO beside it (6.2.1-12): three packets of a stream sent 2 ms apart, the forged
    /// server acknowledging the third 40 ms on - a latest RTT above the smoothed one, which the delay is taken from. The
    /// first two, short of the packet threshold, wait: the loss time is the first's send time plus the loss delay, the
    /// deadline exactly that. A microsecond before, nothing goes; at it the first packet is declared lost - released and
    /// marked so, its octets sent again - and the loss time becomes the second's; at that, the second's octets go.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.1.2-1#1", "RFC9002-6.1.2-3", "RFC9002-6.1.2-6#1", "RFC9002-6.2.1-12")]
    public void DeclaresALossNineEighthsOfAnRttOn()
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
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = [];
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal(0, c.Write(0, new byte[500], fin: i == 2));
                sent.AddRange(Carried(link, Drain(link), 0));
                link.Now += 2_000;
            }

            Assert.Equal(3, sent.Count);
            link.Now += 38_000;
            Forge(link, Ack(sent[2].Pn));
            Assert.True(QuicLoss.LatestRtt(c) > QuicPaths.SmoothedRtt(c), $"{QuicLoss.LatestRtt(c)} {QuicPaths.SmoothedRtt(c)}");
            ulong rtt = QuicLoss.LatestRtt(c);
            ulong delay = Math.Max(rtt + (rtt / 8), 1000);
            Assert.True(rtt + (rtt / 8) > 1000, $"{rtt}");
            ulong first = QuicLoss.Record(c, QuicLoss.Application, sent[0].Pn)!.Value.Time + delay;
            ulong second = QuicLoss.Record(c, QuicLoss.Application, sent[1].Pn)!.Value.Time + delay;
            Assert.True(first > link.Now && second > first, $"{first} {second} {link.Now}");
            Assert.Equal(first, QuicLoss.LossTime(c, QuicLoss.Application));
            Assert.Equal(first, QuicLoss.Timer(c));
            Assert.Equal(first, c.Deadline());
            link.Now = first - 1;
            c.Expire(link.Now);
            Assert.Empty(Drain(link));
            link.Now = first;
            c.Expire(link.Now);
            Assert.Equal(QuicLoss.Lost | QuicLoss.Released, QuicLoss.Record(c, QuicLoss.Application, sent[0].Pn)!.Value.Flags
                & (QuicLoss.Lost | QuicLoss.Released));
            Assert.Equal([(sent[0].Offset, sent[0].End)], Spans(Carried(link, Drain(link), 0)));
            Assert.Equal(second, QuicLoss.LossTime(c, QuicLoss.Application));
            Assert.Equal(second, QuicLoss.Timer(c));
            link.Now = second;
            c.Expire(link.Now);
            Assert.Equal([(sent[1].Offset, sent[1].End)], Spans(Carried(link, Drain(link), 0)));
            Assert.Equal(0UL, QuicLoss.LossTime(c, QuicLoss.Application));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// Neither threshold is under the timer's granularity (RFC 9002 6.1.2-1#2, 6.1.2-6#2, 6.2.1-5: kGranularity, 1 ms): on a
    /// link of 100-microsecond delays the RTT and its variance are far under a millisecond. The PTO's period takes a
    /// millisecond for its four variances (6.2.1), and a packet one number short of the threshold is lost a millisecond
    /// after it was sent, not 9/8 of the RTT.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.1.2-1#2", "RFC9002-6.1.2-6#2", "RFC9002-6.2.1-5")]
    public void WaitsAtLeastTheTimersGranularity()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        forged = 0;
        using var link = new QuicLink(client, server) { ServerConsumes = true, Delay = 100 };
        link.Client.AutoConsume = true;
        link.Run();
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[2000], fin: true));
        ulong at = link.Now;
        List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 0);
        Assert.True(4 * QuicPaths.RttVar(c) < 1000, $"{QuicPaths.RttVar(c)}");
        Assert.Equal(at + QuicPaths.SmoothedRtt(c) + 1000 + (server.Config->Params.MaxAckDelay * 1000), QuicLoss.Timer(c));
        link.Now += 200;
        Forge(link, Ack(sent[1].Pn));
        ulong rtt = Math.Max(QuicLoss.LatestRtt(c), QuicPaths.SmoothedRtt(c));
        Assert.True(rtt + (rtt / 8) < 1000, $"{rtt}");
        Assert.Equal(QuicLoss.Record(c, QuicLoss.Application, sent[0].Pn)!.Value.Time + 1000, QuicLoss.LossTime(c, QuicLoss.Application));
    }

    /// <summary>
    /// The probe timeout (RFC 9002 6.2.1): an ack-eliciting packet in flight arms it at its send time plus smoothed_rtt +
    /// max(4 rttvar, kGranularity) + the peer's max_ack_delay (the Application space's: 6.2.1's period), never less than
    /// kGranularity (6.2.1-5); a later ack-eliciting packet moves it (6.2.1-8); once everything is acknowledged it is
    /// disarmed, and a packet that elicits nothing - an ACK alone, in flight by its padding - arms none (nothing to detect
    /// lost, the server's address long validated: A.8).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.1-5", "RFC9002-6.2.1-8")]
    public void ArmsTheProbeTimeoutForWhatIsInFlight()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0UL, QuicLoss.Timer(c));
            ulong mad = server.Config->Params.MaxAckDelay;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[100]));
            ulong first = link.Now;
            List<(byte[] Datagram, QuicPath Path)> sent = c.SendAll(link.Now);
            Assert.NotEmpty(sent);
            ulong period = Period(c, QuicLoss.Application, mad);
            Assert.True(period >= 1000);
            Assert.Equal(first + period, QuicLoss.Timer(c));
            link.Now += 5_000;
            Assert.Equal(0, c.Write(0, new byte[100]));
            List<(byte[] Datagram, QuicPath Path)> more = c.SendAll(link.Now);
            Assert.NotEmpty(more);
            Assert.Equal(link.Now + period, QuicLoss.Timer(c));

            // (the server's own acknowledgments: a forged server packet's number would leave its later ones unreadable)
            foreach ((byte[] d, QuicPath p) in sent.Concat(more))
            {
                link.Cross(true, d, p);
            }

            link.Run();
            Assert.Equal(0UL, QuicLoss.Timer(c));
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));

            // the server's data asks the client for an ACK alone: in flight (padded), eliciting nothing - no timer
            long s = link.Server!.OpenStream();
            Assert.Equal(0, link.Server.Write((ulong)s, new byte[100]));
            Assert.Equal(0, link.Server.Write((ulong)s, new byte[100]));
            foreach ((byte[] d, QuicPath p) in link.Server.SendAll(link.Now))
            {
                link.Cross(false, d, p);
            }

            link.Now += link.Delay + (mad * 1000);              // (it came a delay on: its ACK is due max_ack_delay after)
            c.Expire(link.Now);
            List<QuicWire.Packet> answer = Opened(link, Drain(link));
            Assert.Contains(answer, p => p.Frames.Any(f => f.Type is 0x02 or 0x03));
            Assert.All(answer, p => Assert.DoesNotContain(p.Frames, f => f.Type is not (0x00 or 0x02 or 0x03)));
            Assert.Equal(0UL, QuicLoss.Timer(c));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// The PTO's expiry (RFC 9002 6.2, 6.2.4): one packet of a stream lost on the way; at its PTO the backoff goes to 1 and
    /// two probes go in the Application space (6.2.4-1#2), both ack-eliciting (6.2.4-1#3): the first carries the lost
    /// packet's octets again - what was sent before, reclaimed from the oldest packet in flight (6.2.4-4#2) -, the second,
    /// with nothing more to carry, a PING. The lost packet is not declared lost by it (6.2-3): its record stays in flight,
    /// marked reclaimed. The next PTO is twice the period from the probes (6.2.1-9), and then four times: each expiry
    /// probes again with the content of the oldest packets not yet reclaimed. An acknowledgment of everything resets the
    /// backoff (A.7) and disarms the timer, nothing left in flight.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2-3", "RFC9002-6.2.1-9", "RFC9002-6.2.4-1#1", "RFC9002-6.2.4-1#2", "RFC9002-6.2.4-1#3", "RFC9002-6.2.4-4#2")]
    public void DoublesTheProbeTimeoutAtEachExpiry()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong mad = server.Config->Params.MaxAckDelay;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[100]));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> lost = Carried(link, Drain(link), 0);
            ulong period = Period(c, QuicLoss.Application, mad);
            for (uint backoff = 1; backoff <= 3; backoff++)
            {
                link.Now = QuicLoss.Timer(c);
                c.Expire(link.Now);
                Assert.Equal(backoff, QuicLoss.PtoCount(c));
                Assert.Equal(2, QuicLoss.Probes(c, QuicLoss.Application));
                List<QuicWire.Packet> probes = Opened(link, Drain(link));
                Assert.Equal(2, probes.Count);
                Assert.Contains(probes[0].Frames, f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0 && f.V2 == 0 && f.Data!.Length == 100);
                Assert.Contains(probes[1].Frames, f => f.Type == 0x01);
                Assert.Equal(0, QuicLoss.Probes(c, QuicLoss.Application));
                (int flags, int _, ulong _) = QuicLoss.Record(c, QuicLoss.Application, lost[0].Pn)!.Value;
                Assert.Equal(QuicLoss.Reclaimed, flags & (QuicLoss.Reclaimed | QuicLoss.Released));
                Assert.Equal(link.Now + (period << (int)backoff), QuicLoss.Timer(c));
                QuicLoss.AssertCounts(c);
                if (backoff == 1)
                {
                    // an ACK that newly acknowledges nothing - packet 0, acknowledged long ago - changes nothing (A.7:
                    // no loss detection, the backoff and the timer as they were)
                    ulong armed = QuicLoss.Timer(c);
                    Forge(link, Ack(0));
                    Assert.Equal((1u, armed), (QuicLoss.PtoCount(c), QuicLoss.Timer(c)));
                }
            }

            Forge(link, Ack([.. QuicLoss.Records(c, QuicLoss.Application).Select(r => r.Pn)]));
            Assert.Equal(0u, QuicLoss.PtoCount(c));
            Assert.Equal(0UL, QuicLoss.Timer(c));
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));
            Assert.Empty(Drain(link));
        }
    }

    /// <summary>
    /// A probe with nothing to carry is a PING (RFC 9002 6.2.4-5): a PING the caller asked for (httpasm_quic_ping), lost -
    /// a PING is never sent again as such (RFC 9000 13.3: it carries nothing to resend) -, so at the PTO both probes are
    /// packets of a PING alone.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.4-5")]
    public void ProbesWithAPingWhenNothingIsLeftToSend()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.Ping());
            Assert.NotEmpty(Drain(link));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<QuicWire.Packet> probes = Opened(link, Drain(link));
            Assert.Equal(2, probes.Count);
            Assert.All(probes, p => Assert.Equal([0x01UL], p.Frames.Where(f => f.Type != 0x00).Select(f => f.Type)));
        }
    }
}
