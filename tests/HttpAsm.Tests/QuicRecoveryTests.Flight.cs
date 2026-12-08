// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// Recovery when a whole flight is lost (M4 step 7c's fix in quic_ack.asm; RFC 9002 6.1, 6.2, A.7): the Application
/// space's records - config.flight of them - all packets the peer never got, the ring full, so a probe timeout's probes go
/// unrecorded. Found by CI run 48102622921, whose OpenSSL 3.5.9 client in tests/interop/hqossl.c dropped one PTO of the
/// server's packets - exactly the server's 256 records - under keys it was not yet taking (its second key update soon after
/// its first), and the server then sent PINGs at a doubling interval for ten minutes while OpenSSL acknowledged each one.
/// The rule is the Application space's alone: an Initial or Handshake acknowledgment of nothing new still changes nothing.
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>
    /// A flight lost whole, then a probe acknowledged: a client of flight 16 fills its Application ring with packets of a
    /// stream the peer never gets, so nothing more that needs a record may go. At each of <paramref name="expiries"/> PTOs
    /// the backoff doubles and the probes go - PINGs alone, unrecorded (their frames could never be released), the ring's
    /// sixteen records still in flight, none declared lost by the expiry (6.2-3). The peer then acknowledges the last
    /// expiry's probes alone: a packet newly acknowledged though it has no record moves the largest acknowledged past the
    /// whole ring, which A.7's loss detection declares lost (6.1: three numbers past it, or 9/8 of an RTT before), every
    /// record released and nothing left in flight; the backoff resets (A.7) and the doubled PTO's timer goes with it
    /// (6.2.1-8: an acknowledgment restarts it - here to none, nothing ack-eliciting in flight, the probes never counted
    /// in flight without records). The stream's octets go again from the first one the peer never
    /// acknowledged, and every octet is acknowledged in the end with the FIN. Before the fix such an acknowledgment counted
    /// for nothing - the ring stayed full and in flight, and the PINGs went on forever.
    /// </summary>
    /// <param name="expiries">PTOs that expire before the peer acknowledges a probe (1: the first probes get through).</param>
    [Theory]
    [Requirement("RFC9002-6.2-3", "RFC9002-6.2.1-8")]
    [InlineData(1)]
    [InlineData(3)]
    public void ResumesOnceAnUnrecordedProbeIsAcknowledged(int expiries)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: QuicPaths.Side(world, false, more: s => s->Flight = 16));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            var track = new QuicWire.Track();                           // one tracker for the whole test's numbers

            // The 1-RTT packets of what the client has to send at the link's clock.
            List<QuicWire.Packet> Sent() =>
                [.. Drain(link).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track)).Where(p => p.Header.Type == 3)];

            Assert.Equal(0, c.OpenStream());
            // One octet sent and acknowledged first: the handshake's acknowledgment-only records leave the ring (a later
            // packet acknowledged), so the ring filled below holds the stream's packets alone.
            Assert.Equal(0, c.Write(0, new byte[1]));
            Forge(link, Ack([.. Sent().Select(p => p.Pn)]));
            Assert.Empty(QuicLoss.Records(c, QuicLoss.Application));
            Assert.Equal(0, c.Write(0, new byte[100_000], fin: true));
            QuicCc.Unhold(c, link.Now);                                 // (the ring's 16, past the initial window)
            List<QuicWire.Packet> flight = Sent();
            Assert.Equal(16, flight.Count);
            Assert.Equal(16, QuicLoss.Records(c, QuicLoss.Application).Count);
            Assert.Empty(Sent());                                       // full: nothing more that needs a record

            List<QuicWire.Packet> probes = [];
            for (int i = 1; i <= expiries; i++)
            {
                link.Now = QuicLoss.Timer(c);
                c.Expire(link.Now);
                Assert.Equal((uint)i, QuicLoss.PtoCount(c));
                probes = Sent();
                Assert.NotEmpty(probes);
                Assert.All(probes, p => Assert.Equal([0x01UL], p.Frames.Where(f => f.Type != 0x00).Select(f => f.Type)));
                List<(ulong Pn, int Flags, int Size, ulong Time)> records = QuicLoss.Records(c, QuicLoss.Application);
                Assert.Equal(flight.Select(p => p.Pn), records.Select(r => r.Pn));         // the probes unrecorded
                Assert.All(records, r => Assert.Equal(0, r.Flags & QuicLoss.Released));  // in flight still (6.2-3)
                QuicLoss.AssertCounts(c);
            }

            link.Now += 1_000;
            Forge(link, Ack([.. probes.Select(p => p.Pn)]));
            Assert.Equal(0u, QuicLoss.PtoCount(c));
            Assert.Empty(QuicLoss.Records(c, QuicLoss.Application));    // lost, released, out of the ring
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));
            Assert.Equal(0UL, QuicLoss.Timer(c));                       // (nothing in flight: no PTO left to run)
            QuicLoss.AssertCounts(c);

            // The stream's octets again, from offset 1 (the first octet was acknowledged), then every packet acknowledged as
            // it goes until nothing more is sent.
            QuicCc.Unhold(c, link.Now);
            List<QuicWire.Packet> again = Sent();
            List<QuicModel.Frame> stream = [.. again.SelectMany(p => p.Frames).Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0)];
            Assert.NotEmpty(stream);
            Assert.Equal(1UL, stream.Min(f => f.V2));
            for (int round = 0; round < 64 && again.Count > 0; round++)
            {
                link.Now += 1_000;
                Forge(link, Ack([.. again.Select(p => p.Pn)]));
                QuicCc.Unhold(c, link.Now);
                again = Sent();
            }

            QuicSeen? last = c.Events.LastOrDefault(e => e.Kind == QuicApi.EventAcked && e.A == 0);
            Assert.NotNull(last);
            Assert.Equal((100_001UL, true), (last.B, (last.Flags & QuicApi.EfFin) != 0));
            Assert.Empty(QuicLoss.Records(c, QuicLoss.Application));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// The rule's other side: outside the Application space an acknowledgment that newly acknowledges nothing returns
    /// early, as A.7's OnAckReceived does - the Initial and Handshake rings record every packet they send (dropping
    /// their oldest when full, as lost), so there a frame naming no record newly acknowledges nothing. A client of a
    /// forged server that never confirms the handshake keeps its Handshake space: the server's Handshake packet that
    /// acknowledges the client's Finished releases it; a second packet with the same ACK frame - a new packet, so the
    /// frame is read - changes nothing: the records, the bytes in flight, the backoff and the timer as they were.
    /// </summary>
    [Fact]
    public void TakesAHandshakeAcknowledgmentOfNothingNewForNothing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var side = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(side, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var forgedServer = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id),
            (0x01, TlsQuic.Varint(30_000)), (0x04, TlsQuic.Varint(1 << 20))));
        endpoint.Receive(forgedServer.Answer(flight, odcid, endpoint.Scid), 1_030_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        var (_, _, write, _, suite) = forgedServer.Last;
        Assert.NotEmpty(endpoint.Send(1_031_000));                      // the Finished
        ulong finished = QuicLoss.Records(endpoint, QuicLoss.Handshake).Last(r => (r.Flags & QuicLoss.AckEliciting) != 0).Pn;

        // A Handshake packet of the forged server numbered pn: an ACK frame of the Finished alone, padded.
        byte[] AckOfFinished(ulong pn) => QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], pn,
            [0x02, .. TlsQuic.Varint(finished), 0x00, 0x00, 0x00, .. new byte[16]], suite, write);

        endpoint.Receive(AckOfFinished(1), 1_032_000);
        Assert.DoesNotContain(QuicLoss.Records(endpoint, QuicLoss.Handshake), r => r.Pn == finished && (r.Flags & QuicLoss.Released) == 0);
        var before = (QuicLoss.PtoCount(endpoint), QuicLoss.Timer(endpoint), QuicLoss.BytesInFlight(endpoint),
            QuicLoss.Records(endpoint, QuicLoss.Handshake).Count);
        endpoint.Receive(AckOfFinished(2), 1_033_000);
        Assert.Equal(before, (QuicLoss.PtoCount(endpoint), QuicLoss.Timer(endpoint), QuicLoss.BytesInFlight(endpoint),
            QuicLoss.Records(endpoint, QuicLoss.Handshake).Count));
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        QuicLoss.AssertCounts(endpoint);
    }
}
