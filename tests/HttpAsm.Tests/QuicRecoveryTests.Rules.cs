// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// Recovery's bookkeeping at its edges (M4 step 5a): which packets a probe timeout reclaims and how what it reclaimed counts
/// in flight, a reclaimed packet's later loss, a lost FIN, data sent again with no credit left or in packets larger than a
/// frame's Length can say, STOP_SENDING, MAX_STREAMS and RETIRE_CONNECTION_ID sent again, recovery started over by a Retry,
/// a Version Negotiation, or a refused 0-RTT, and probe timeouts past the clock's end.
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>PINGs the client sends one at a time (httpasm_quic_ping), each its own packet, unacknowledged: later packet
    /// numbers whose acknowledgment declares earlier packets lost (RFC 9002 6.1.1).</summary>
    /// <param name="link">The link.</param>
    /// <param name="count">How many.</param>
    /// <returns>Their packet numbers.</returns>
    private static List<ulong> Pings(QuicLink link, int count)
    {
        List<ulong> pns = [];
        for (int i = 0; i < count; i++)
        {
            Assert.Equal(0, link.Client.Ping());
            pns.AddRange(Opened(link, Drain(link)).Select(p => p.Pn));
        }

        return pns;
    }

    /// <summary>The client's last ACKED event for a stream: its count and whether it carried the FIN (0, false: none came).</summary>
    /// <param name="link">The link.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The count and the FIN.</returns>
    private static (ulong Count, bool Fin) Acked(QuicLink link, ulong stream)
    {
        QuicSeen? e = link.Client.Events.LastOrDefault(e => e.Kind == QuicApi.EventAcked && e.A == stream);
        return e is null ? (0, false) : (e.B, (e.Flags & QuicApi.EfFin) != 0);
    }

    /// <summary>A NEW_CONNECTION_ID frame (RFC 9000 19.15) of an 8-octet ID of one octet repeated, its token of another.</summary>
    /// <param name="seq">Its Sequence Number.</param>
    /// <param name="rpt">Its Retire Prior To.</param>
    /// <param name="octet">The ID's octet.</param>
    /// <returns>The frame.</returns>
    private static byte[] NewId(ulong seq, ulong rpt, byte octet) =>
        [0x18, .. TlsQuic.Varint(seq), .. TlsQuic.Varint(rpt), 8, .. Enumerable.Repeat(octet, 8), .. Enumerable.Repeat((byte)(0xa0 + seq), 16)];

    /// <summary>
    /// A probe timeout reclaims the oldest packets not reclaimed before (RFC 9002 6.2.4-4#2; quic_loss.asm's QR_RECLAIMED):
    /// three packets of a stream, each its own range, all lost. The first PTO's probes carry the first two packets' octets
    /// again; the second PTO's carry the third's - never sent again yet - with the oldest probe's, not the first two
    /// packets' once more.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.4-4#2")]
    public void ReclaimsTheOldestPacketsNotReclaimedYet()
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
                Assert.Equal(0, c.Write(0, new byte[500]));
                sent.AddRange(Carried(link, Drain(link), 0));
            }

            Assert.Equal(3, sent.Count);
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            Assert.Equal([(sent[0].Offset, sent[1].End)], Spans(Carried(link, Drain(link), 0)));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<(ulong Offset, ulong End)> second = Spans(Carried(link, Drain(link), 0));
            Assert.Contains(second, s => s.Offset <= sent[2].Offset && s.End >= sent[2].End);
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// (M4 step 12a) Probes carry what they reclaimed first, new data only after it - RFC 9002 6.2.4-4#3's alternative to
    /// 6.2.4-4#1's new data first: the oldest packet's content, whose acknowledgment the probes are for, goes ahead. A
    /// stream's 100 octets are lost on the way, then 3,000 more are written that a full congestion window holds back (set
    /// white-box to the octets in flight). At the PTO the two probes pass the window (7.5-1#1): the first carries the 100
    /// octets again - alone, a datagram of 130 octets: a stream writes one frame a pass of a packet (quic_flow.asm's round of
    /// each urgency's list), and its recovery window's was it -, the second the new octets from 100 on, a full datagram, and
    /// no PING (a probe gets one only when nothing waits: <see cref="DoublesTheProbeTimeoutAtEachExpiry"/>).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.4-4#3")]
    public void ProbesWithNewDataOnceWhatTheyReclaimedIsSent()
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
            Assert.Equal(0, c.Write(0, new byte[100]));
            Assert.Equal([(0UL, 100UL)], Spans(Carried(link, Drain(link), 0)));        // lost
            QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c));
            Assert.Equal(0, c.Write(0, new byte[3000]));
            Assert.Empty(Drain(link));                                              // the window holds it back
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<byte[]> probes = Drain(link);
            Assert.Equal(2, probes.Count);
            Assert.Equal([(0UL, 100UL)], Spans(Carried(link, [probes[0]], 0)));    // the reclaimed octets alone
            Assert.Equal(133, probes[0].Length);                                   // (1 + an 8-octet ID + the 4-octet
                                                                                    // number, 104 of STREAM, 16 of tag)
            List<(ulong Offset, ulong End)> fresh = Spans(Carried(link, [probes[1]], 0));
            Assert.Single(fresh);
            Assert.Equal(100UL, fresh[0].Offset);                                   // then new octets
            Assert.True(fresh[0].End > 1000, $"{fresh[0].End}");
            Assert.Equal((int)QuicPaths.Pmtu(c, QuicPaths.ActiveSlot(c)).Mtu, probes[1].Length);
            Assert.DoesNotContain(Opened(link, [probes[1]]).SelectMany(p => p.Frames), f => f.Type == 0x01);
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// (M4 step 9d, the HTTP/3 upload stall: CI runs 48148525124, 48320160478) From the second probe timeout in a row, the
    /// probes carry each stream's head of line too (quic_flow.asm's ha_quic_flow_heads): a stream's first packet is lost
    /// and the three after it acknowledged, so the first is lost by the packet threshold and its octets go again - and
    /// that copy is lost too; the rest is never answered, as a receiver whose reassembly pool is full drops every packet
    /// past its gap, unacknowledged. The first PTO's probes carry the oldest packets in flight - originals past the gap,
    /// none of the head -; the second's carry the head of line, the stream's first unacknowledged octets, which such a
    /// receiver takes (they need none of its pool). Before the fix every probe carried the next oldest packets past the
    /// gap, no acknowledgment ever came, and the stream stalled for good (reproduced against the tests' scripted HTTP/3
    /// server: its pool full, its delivered offset the client's acknowledged prefix, the client's window empty).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.4-4#3")]
    public void ProbesTheHeadOfLineFromTheSecondTimeout()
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
            Assert.Equal(0, c.Write(0, new byte[20_000]));
            QuicCc.Unhold(c, link.Now);                                 // (the whole stream at once: no window, no pacer)
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 0);
            Assert.True(sent.Count >= 8 && sent[0].Offset == 0, string.Join(";", sent));

            // The first packet lost, the next three acknowledged: the first lost by the packet threshold, its octets sent
            // again (the window the loss halved held open again) - the copy this test then loses as well.
            link.Now += 1_000;
            Forge(link, Ack(sent[1].Pn, sent[2].Pn, sent[3].Pn));
            QuicCc.Unhold(c, link.Now);
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> again = Carried(link, Drain(link), 0);
            Assert.Contains(again, f => f.Offset == 0);

            // The first PTO: the oldest packets in flight, originals past the gap.
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> first = Carried(link, Drain(link), 0);
            Assert.True(first.Count > 0 && first.All(f => f.Offset >= sent[1].Offset), string.Join(";", first));

            // The second PTO in a row: the head of line too - from the acknowledged prefix, offset 0.
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> second = Carried(link, Drain(link), 0);
            Assert.True(second.Any(f => f.Offset == 0), string.Join(";", second));
            QuicLoss.AssertCounts(c);

            // Its acknowledgment runs the clock again: what was sent before it is lost by the packet threshold, sent again,
            // and with every packet acknowledged as it goes the stream's 20,000 octets all are.
            for (int round = 0; round < 64; round++)
            {
                List<QuicWire.Packet> going = Opened(link, Drain(link));
                ulong[] pns = [.. second.Select(f => f.Pn), .. going.Select(p => p.Pn)];
                second = [];
                if (pns.Length == 0)
                {
                    break;
                }

                link.Now += 1_000;
                Forge(link, Ack(pns));
                QuicCc.Unhold(c, link.Now);
            }

            Assert.Equal(20_000UL, c.Events.Where(e => e.Kind == QuicApi.EventAcked && e.A == 0).Max(e => e.B));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// (M4 step 9d) The head of line is a live stream's alone: a slot freed keeps its counters (ha_quic_stream_free zeroes
    /// its state alone), so one whose octets went unacknowledged before our reset ended it would look like a stream with a
    /// head to send - and, its state 0 passing every test, go into a send list as no stream (the first build of the fix
    /// did, and the whole suite crashed). Stream 0's octets go first and stay unanswered (its slot taken first: our
    /// streams share one pool of slots, so the freed one must not be the next one opened); our unidirectional stream's
    /// octets go, then our RESET_STREAM, which is acknowledged - its slot freed, its octets never acknowledged. Stream
    /// 0's octets keep the probe timeouts coming, and at the second the probes carry its head: nothing of the freed
    /// stream, and the counts hold.
    /// </summary>
    [Fact]
    public void LeavesAFreedStreamOutOfTheHeadsOfLine()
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
            Assert.Equal(0, c.Write(0, new byte[3000]));
            QuicCc.Unhold(c, link.Now);
            Assert.NotEmpty(Carried(link, Drain(link), 0));
            long uni = c.OpenStream(unidirectional: true);
            Assert.True(uni >= 0, $"{uni}");
            Assert.Equal(0, c.Write((ulong)uni, new byte[3000]));
            QuicCc.Unhold(c, link.Now);
            Assert.NotEmpty(Carried(link, Drain(link), (ulong)uni));    // its octets, never acknowledged
            Assert.Equal(0, c.ResetStream((ulong)uni, 7));
            List<QuicWire.Packet> reset = Opened(link, Drain(link));
            Assert.Contains(reset, p => p.Frames.Any(f => f.Type == 0x04 && f.V1 == (ulong)uni));
            link.Now += 1_000;
            Forge(link, Ack([.. reset.Select(p => p.Pn)]));            // the reset acknowledged: the slot freed
            QuicCc.Unhold(c, link.Now);
            Drain(link);                                                // (what the acknowledgment's losses owe again)
            // The expiries until the second PTO in a row (a loss time due first declares losses, no PTO): each one's
            // sends checked, the last one's the heads of line's.
            List<QuicWire.Packet> probes = [];
            for (int expiry = 0; expiry < 8 && QuicLoss.PtoCount(c) < 2; expiry++)
            {
                link.Now = QuicLoss.Timer(c);
                c.Expire(link.Now);
                probes = Opened(link, Drain(link));
                Assert.DoesNotContain(probes, p => p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == (ulong)uni));
                QuicLoss.AssertCounts(c);
            }

            Assert.Equal(2u, QuicLoss.PtoCount(c));
            // the second PTO's probes: the live stream's head, from its offset 0
            Assert.Contains(probes, p => p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0 && f.V2 == 0));
        }
    }

    /// <summary>
    /// A probe's frames count in flight beside the packet they were reclaimed from (quic_flow.asm's FL_COUNT: a reclaim moves
    /// no stream's count - the reclaimed packet is still in flight): a stream's two packets of 2,000 octets with the FIN are
    /// lost; the PTO's probes carry them again. The original first packet and the probe that carried its octets are then
    /// acknowledged - the second packet and its copy are still in flight -, so ACKED tells the first packet's octets alone,
    /// not all 2,000 and not the FIN (were the reclaim counted off, nothing would be left in flight and the stream would
    /// settle as all acknowledged).
    /// </summary>
    [Fact]
    public void CountsAProbesFramesBesideTheirOriginals()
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
            Assert.Equal(0, c.Write(0, new byte[2000], fin: true));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 0);
            Assert.Equal(2, sent.Count);
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> probes = Carried(link, Drain(link), 0);
            Assert.Equal(0UL, probes[0].Offset);
            Forge(link, Ack(sent[0].Pn, probes[0].Pn));
            (ulong count, bool fin) = Acked(link, 0);
            Assert.True(count >= sent[0].End && count < 2000 && !fin, $"{count} {fin}");
            Forge(link, Ack([sent[0].Pn, sent[1].Pn, .. probes.Select(p => p.Pn)]));
            Assert.Equal((2000UL, true), Acked(link, 0));
        }
    }

    /// <summary>
    /// A reclaimed packet's content goes once more, not twice (quic_loss.asm: its later loss counts its frames off and queues
    /// nothing - the probe that carried them holds them now): a packet of a stream, then two PINGs; at the PTO the stream
    /// packet and the first PING are reclaimed and the probes carry the stream's octets again. The forged server acknowledges
    /// the PINGs and the second probe: the stream packet is declared lost (four numbers short), the probe carrying its octets
    /// is not (one short) - and nothing goes again. Acknowledging that probe completes the stream.
    /// </summary>
    [Fact]
    public void SendsAReclaimedPacketsContentOnce()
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
            Assert.Equal(0, c.Write(0, new byte[1000], fin: true));
            (ulong Pn, ulong Offset, ulong End, bool Fin) data = Assert.Single(Carried(link, Drain(link), 0));
            List<ulong> pings = Pings(link, 2);
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<QuicWire.Packet> probes = Opened(link, Drain(link));
            Assert.Equal(2, probes.Count);
            QuicWire.Packet carrier = Assert.Single(probes, p => p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f));
            QuicWire.Packet other = Assert.Single(probes, p => p != carrier);
            Assert.True(other.Pn >= data.Pn + 3 && carrier.Pn + 3 > other.Pn, $"{data.Pn} {carrier.Pn} {other.Pn}");
            Forge(link, Ack([.. pings, other.Pn]));
            Assert.Null(QuicLoss.Record(c, QuicLoss.Application, data.Pn));   // declared lost, released, gone from the ring
            Assert.Empty(Carried(link, Drain(link), 0));
            Forge(link, Ack([.. pings, other.Pn, carrier.Pn]));
            Assert.Equal((1000UL, true), Acked(link, 0));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A lost FIN goes again (RFC 9000 13.3: the stream's data and its end): with its stream's last octets - the packet
    /// carrying the last 850 of 2,000 octets and the FIN is declared lost by three later PINGs' acknowledgment, and its
    /// octets go again with the FIN -, or alone - a FIN written after the data was acknowledged goes in a frame of no data,
    /// is lost the same way, and goes again as such. Either way the stream ends acknowledged with the FIN.
    /// </summary>
    /// <param name="alone">The FIN written apart from the data.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SendsALostFinAgain(bool alone)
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
            (ulong Pn, ulong Offset, ulong End, bool Fin) lost;
            List<ulong> acked = [];
            if (alone)
            {
                Assert.Equal(0, c.Write(0, new byte[1000]));
                (ulong Pn, ulong Offset, ulong End, bool Fin) data = Assert.Single(Carried(link, Drain(link), 0));
                Forge(link, Ack(data.Pn));
                acked.Add(data.Pn);
                Assert.Equal(0, c.Write(0, [], fin: true));
                lost = Assert.Single(Carried(link, Drain(link), 0));
                Assert.Equal((1000UL, 1000UL, true), (lost.Offset, lost.End, lost.Fin));
            }
            else
            {
                Assert.Equal(0, c.Write(0, new byte[2000], fin: true));
                List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 0);
                Assert.Equal(2, sent.Count);
                acked.Add(sent[0].Pn);
                lost = sent[1];
                Assert.True(lost.Fin);
            }

            acked.AddRange(Pings(link, 3));
            Forge(link, Ack([.. acked]));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> again = Carried(link, Drain(link), 0);
            Assert.Equal([(lost.Offset, lost.End)], Spans(again));
            Assert.True(again[^1].Fin);
            Forge(link, Ack([.. acked, .. again.Select(a => a.Pn)]));
            Assert.Equal((alone ? 1000UL : 2000UL, true), Acked(link, 0));
        }
    }

    /// <summary>
    /// Data sent again asks no credit (RFC 9000 4.1: only new data counts toward flow control; quic_flow.asm's window): the
    /// server allows the connection 3,000 octets, so of the client's 5,000 only 3,000 go and DATA_BLOCKED is told once. The
    /// first of those packets is declared lost (a later PING's acknowledgment): its octets go again at once, though the
    /// connection has no credit left - a stream that waits on credit still sends what it sent before.
    /// </summary>
    [Fact]
    public void SendsDataAgainWithoutCredit()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, more: c => c->Params.InitialMaxData = 3000));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[5000], fin: true));
            List<QuicWire.Packet> first = Opened(link, Drain(link));
            Assert.Contains(first, p => p.Frames.Any(f => f.Type == 0x14 && f.V1 == 3000));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = [.. first.SelectMany(p => p.Frames
                .Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0)
                .Select(f => (p.Pn, f.V2, f.V2 + (ulong)(f.Data?.Length ?? 0), (f.Type & 1) != 0)))];
            Assert.Equal(3000UL, sent[^1].End);
            List<ulong> acked = [.. sent.Skip(1).Select(s => s.Pn), .. Pings(link, 3)];
            Forge(link, Ack([.. acked]));
            Assert.Equal([(sent[0].Offset, sent[0].End)], Spans(Carried(link, Drain(link), 0)));
        }
    }

    /// <summary>
    /// A STOP_SENDING goes again while it matters (RFC 9000 13.3: "sent until the receiving part of the stream enters either a
    /// 'Data Recvd' or 'Reset Recvd' state"): the client stops a stream the server sends on, and the packet with its
    /// STOP_SENDING is lost; the frame goes again with the same stream and error, the server answers with RESET_STREAM (3.5),
    /// and once that came no STOP_SENDING goes again.
    /// </summary>
    [Fact]
    public void SendsAStopSendingAgain()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            long s = link.Server!.OpenStream();
            Assert.Equal(0, link.Server.Write((ulong)s, new byte[100]));
            QuicPaths.Drive(link);
            int mark = link.Wire.Count;
            Assert.Equal(0, link.Client.StopStream((ulong)s, 88));
            Assert.True(LoseFirst(link, true, 0x05));
            List<QuicModel.Frame> stops = [.. QuicPaths.FramesOf(link, true, 0x05, mark).Select(f => f.Frame)];
            Assert.True(stops.Count >= 2, link.Describe());
            Assert.All(stops, f => Assert.Equal(((ulong)s, 88UL), (f.V1, f.V2)));
            Assert.Contains(QuicPaths.FramesOf(link, false, 0x04, mark), f => f.Frame.V1 == (ulong)s);
            int settled = link.Wire.Count;
            link.Now += 10_000_000;
            QuicPaths.Drive(link);
            Assert.Empty(QuicPaths.FramesOf(link, true, 0x05, settled));
            QuicLoss.AssertCounts(link.Client);
        }
    }

    /// <summary>
    /// A MAX_STREAMS goes again when lost (RFC 9000 13.3: the newest limit, as for MAX_DATA): the client lets the server open
    /// two unidirectional streams; the server opens both, each a FIN-ended octet, and can open no third. The client's
    /// MAX_STREAMS once they ended is lost; it goes again, and the server opens its third stream, which the client gets.
    /// </summary>
    [Fact]
    public void SendsMaxStreamsAgain()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: QuicPaths.Side(world, false, more: c =>
        {
            c->Params.InitialMaxStreamsUni = 2;
            c->Params.Present |= 1UL << 0x09;
        }));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint s = link.Server!;
            for (int i = 0; i < 2; i++)
            {
                long u = s.OpenStream(unidirectional: true);
                Assert.True(u >= 0);
                Assert.Equal(0, s.Write((ulong)u, [(byte)i], fin: true));
            }

            Assert.Equal(-1, s.OpenStream(unidirectional: true));
            int mark = link.Wire.Count;
            Assert.True(LoseFirst(link, true, 0x13));
            List<ulong> raised = [.. QuicPaths.FramesOf(link, true, 0x13, mark).Select(f => f.Frame.V1)];
            Assert.True(raised.Count >= 2 && raised.All(v => v > 2), string.Join(",", raised));
            long third = s.OpenStream(unidirectional: true);
            Assert.True(third >= 0);
            Assert.Equal(0, s.Write((ulong)third, [9], fin: true));
            QuicPaths.Drive(link);
            (byte[] got, bool fin) = link.Client.Delivered((ulong)third);
            Assert.True(fin && got.Length == 1 && got[0] == 9, $"{got.Length} {fin}");
        }
    }

    /// <summary>
    /// A RETIRE_CONNECTION_ID goes again when lost (RFC 9000 13.3: "retransmitted if the packet containing them is lost"): a
    /// NEW_CONNECTION_ID forged from the server retires every ID below sequence 1 (Retire Prior To), so the client retires
    /// sequence 0; that packet is lost, and the retirement goes again for the same sequence number.
    /// </summary>
    [Fact]
    public void SendsARetirementAgain()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 1, limit: 4);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        link.Client.Receive(QuicPaths.ToClient(link, 300, NewId(1, 1, 0x51)), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        int mark = link.Wire.Count;
        Assert.True(LoseFirst(link, true, 0x19));
        List<ulong> retired = [.. QuicPaths.FramesOf(link, true, 0x19, mark).Select(f => f.Frame.V1)];
        Assert.True(retired.Count(n => n == 0) >= 2, string.Join(",", retired));
        Assert.All(retired, n => Assert.Equal(0UL, n));
    }

    /// <summary>
    /// A Retry or a Version Negotiation starts recovery over (RFC 9002 6.3: "reset congestion control and loss recovery state,
    /// including resetting any pending timers"): the client's first flight is lost once, so its PTO runs out (backoff 1) and
    /// its probes bring the ClientHello again; the server answers those with a Retry or a Version Negotiation. The client's
    /// Initial packets until then are forgotten - none of them will ever be acknowledged -: its Initial space holds no record,
    /// nothing in flight, the backoff 0. Its new first flight completes the handshake.
    /// </summary>
    /// <param name="answer">"Retry" or "Version Negotiation".</param>
    [Theory]
    [InlineData("Retry")]
    [InlineData("Version Negotiation")]
    public void StartsRecoveryOver(string answer)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        bool negotiation = answer == "Version Negotiation";
        using var server = negotiation ? new QuicSide(world, true, versions: [QuicApi.V2]) : new QuicSide(world, true);
        using var client = negotiation ? new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1)
            : new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Gate = negotiation ? d => QuicConnTests.VersionGate(d, QuicApi.V2) : d => QuicConnTests.RetryGate(link, d);
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        link.Now = QuicLoss.Timer(c);
        c.Expire(link.Now);
        Assert.Equal(1u, QuicLoss.PtoCount(c));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                 // the gate answers the probes
        }

        Assert.Empty(QuicLoss.Records(c, QuicLoss.Initial));
        Assert.Equal((0u, 0UL, 0u), (QuicLoss.ElicitingCount(c, QuicLoss.Initial), QuicLoss.BytesInFlight(c), QuicLoss.PtoCount(c)));
        link.Run();
        Assert.True(c.State == QuicApi.StateConnected && link.Server?.State == QuicApi.StateConnected, link.Describe());
        QuicLoss.AssertCounts(c);
    }

    /// <summary>
    /// A refused 0-RTT's packets leave the bytes in flight (RFC 9002 6.4-1#2: the server processed none, so none will be
    /// acknowledged): a resuming client sends 0-RTT data to a server of other parameters, which refuses it; once connected
    /// (EF_REJECTED) the client's bytes in flight and counts agree with the records it kept - the 0-RTT packets gone from
    /// both.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.4-1#2")]
    public void ForgetsRefusedEarlyDataInFlight()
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
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            session = first.Client.SaveSession(0)!;
            world.Tickets.Server.Now += 1000;
            world.Tickets.Client.Now += 1000;
            later = first.Now + 1_000_000;
        }

        QuicParams changed = QuicSide.DefaultParams();
        changed.InitialMaxData = 2 << 20;
        using var other = new QuicSide(world, true, maxEarlyData: 16384, parameters: changed);
        using var link = new QuicLink(client, other, now: later, session: session, early: true);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[3000], fin: true));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.True(QuicLoss.ElicitingCount(c, QuicLoss.Application) > 0);
        link.Run();
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfRejected, c.Events.Single(e => e.Kind == QuicApi.EventConnected).Flags);
        QuicLoss.AssertCounts(c);
    }

    /// <summary>
    /// Data sent again in frames the Length field can say (quic_flow.asm's .resend: 16,383 octets a frame at most, the
    /// 2-octet Length's reach, whatever the packet's room): on a link of 65,507-octet datagrams (config.mtu 65,535 both
    /// sides, a network that carries any datagram - M4 step 5b: the client's PLPMTU set there white-box, DPLPMTUD's probes
    /// now staying within the congestion window), a stream's 40,000 octets go in frames of 16,383 octets at most - one a
    /// packet: a stream's turn in a packet is one frame - and are lost. The PTO reclaims the two oldest
    /// packets, a recovery window of 32,766 octets, more than a frame can say: the probes carry it again in frames of
    /// 16,383, exactly that range.
    /// </summary>
    [Fact]
    public void SendsDataAgainInFramesTheLengthCanSay()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, mtu: 65535),
            QuicPaths.Side(world, false, mtu: 65535));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            int active = QuicPaths.ActiveSlot(c);
            Assert.Equal(65507u, QuicPaths.Pmtu(c, active).Max);
            QuicPaths.SetPlpmtu(c, active, 65507);
            Assert.Equal(65507, c.MaxDatagram);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            // (5b: the window began at 12,000 octets for 1,200-octet datagrams and a PLPMTU that grew never raises it - RFC
            // 8899 3-3.7#5 -, so three 65,507-octet datagrams go only past it: the frames' length is this test's subject)
            QuicCc.Unhold(c, link.Now);
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 0);
            Assert.True(sent.Count == 3 && sent.All(f => f.End - f.Offset <= 16383), string.Join(";", sent));
            Assert.Equal([(0UL, 40_000UL)], Spans(sent));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> again = Carried(link, Drain(link), 0);
            Assert.True(again.Count == 2 && again.All(f => f.End - f.Offset == 16383), string.Join(";", again));
            Assert.Equal([(sent[0].Offset, sent[1].End)], Spans(again));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A probe timeout past the clock's end arms nothing (quic_loss.asm's ha_quic_pto_time: a time that would pass 2^64
    /// microseconds is none, never a wrapped one in the past): a client connected with its clock 2^61 microseconds short
    /// of its end, its backoff set to 62 doublings (the period held at 2^62: white-box, the dozens of timeouts in a row it
    /// takes otherwise spanning millennia), arms no timer for the ack-eliciting packet it sends; at a backoff of 0 the next
    /// packet arms one again, a period on.
    /// </summary>
    [Fact]
    public void ArmsNoProbeTimeoutPastTheClocksEnd()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        forged = 0;
        using var link = new QuicLink(client, server, now: ulong.MaxValue - (1UL << 61)) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0u, QuicLoss.PtoCount(c));
        QuicLoss.SetPtoCount(c, 62);
        Assert.Equal(0, c.Write(0, new byte[10]));
        Assert.NotEmpty(Drain(link));
        Assert.Equal(1u, QuicLoss.ElicitingCount(c, QuicLoss.Application));
        Assert.Equal(0UL, QuicLoss.Timer(c));
        QuicLoss.SetPtoCount(c, 0);
        link.Now += 1000;
        Assert.Equal(0, c.Write(0, new byte[10]));
        Assert.NotEmpty(Drain(link));
        Assert.Equal(link.Now + Period(c, QuicLoss.Application, server.Config->Params.MaxAckDelay), QuicLoss.Timer(c));
    }

    /// <summary>
    /// A client's anti-deadlock timeout past the clock's end arms nothing either (RFC 9002 6.2.2.1; quic_loss.asm's
    /// ha_quic_pto_time, now + the period): a client whose clock is 2^61 microseconds short of its end, its backoff set
    /// to 62 doublings, receives the server's first datagram alone - an acknowledgment of its ClientHello, the first part
    /// of a ServerHello its ML-KEM share spreads over two packets: nothing ack-eliciting in flight then, no Handshake key,
    /// its address not known validated, and the backoff kept (an Initial's acknowledgment alone keeps it: A.7) - so the
    /// timer would be due past the clock's end, and none is armed. With the backoff at 0, the server's second datagram -
    /// the rest of the ServerHello and the start of a long chain's Handshake flight, too little to finish on - arms it
    /// again, a period on from the client's answer.
    /// </summary>
    [Fact]
    public void ArmsNoAntiDeadlockTimeoutPastTheClocksEnd()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, chain: LongChain());
        using var client = new QuicSide(world, false, configure: c => c->CryptoRoom = 1 << 14);
        using var link = new QuicLink(client, server, now: ulong.MaxValue - (1UL << 61));
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                 // the ClientHello
        }

        QuicEndpoint s = link.Server!;
        List<(byte[] Datagram, QuicPath Path)> flight = s.SendAll(link.Now);
        Assert.True(flight.Count > 1, link.Describe());
        QuicLoss.SetPtoCount(c, 62);
        link.Cross(false, flight[0].Datagram, flight[0].Path);      // the ServerHello's first packet alone
        link.Now += 2 * link.Delay;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);                       // its acknowledgment
        }

        Assert.Equal((0u, 0u, 0u), (QuicLoss.ElicitingCount(c, QuicLoss.Initial), QuicLoss.ElicitingCount(c, QuicLoss.Handshake),
            QuicLoss.ElicitingCount(c, QuicLoss.Application)));
        Assert.Null(c.Secret(2, true));                             // no Handshake key yet
        Assert.Equal(62u, QuicLoss.PtoCount(c));
        Assert.Equal(0UL, QuicLoss.Timer(c));
        QuicLoss.SetPtoCount(c, 0);
        link.Cross(false, flight[1].Datagram, flight[1].Path);      // the rest of the ServerHello
        link.Now += 2 * link.Delay;
        ulong answered = link.Now;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Equal(0u, QuicLoss.ElicitingCount(c, QuicLoss.Initial) + QuicLoss.ElicitingCount(c, QuicLoss.Handshake));
        Assert.Equal(answered + Period(c, QuicLoss.Handshake, 0), QuicLoss.Timer(c));
    }
}
