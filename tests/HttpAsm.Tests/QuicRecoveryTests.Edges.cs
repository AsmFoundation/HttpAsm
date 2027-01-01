// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// Recovery at the edges its first mutation run found untested (M4 step 5a; quic_loss.asm, quic_ack.asm, quic_send.asm,
/// quic_flow.asm, quic_cid.asm, quic_recv.asm, quic_conn.asm): a reclaimed packet's loss owing nothing again,
/// HANDSHAKE_DONE acknowledged before its probe, the anti-deadlock timer stopped by an acknowledgment of a Handshake packet
/// numbered 0, the probe timeout's base the last ack-eliciting packet's send time, a discarded space's loss time
/// forgotten, a packet of an ACK alone counted out of flight as the ring drops it, another path's challenge taking none of
/// a timeout's probes, a server's timer armed as a datagram lifts its limit, an acknowledgment made due beside the loss
/// timer, a lost copy of an acknowledged retirement owing no other, lost octets kept owed when the rest is acknowledged,
/// the only MAX_DATA sent again, the earlier of two spaces' loss times arming the timer, a Retry forgetting the probes a
/// timeout left owed, and CRYPTO's recovery window widened down to a range below it. Each case reads the wire with the
/// tests' reader, forges the peer's packets under its real keys where the peer must say exactly what a case needs, and
/// checks the counts recovery keeps against the records.
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>A link's handshake run by hand, round by round, until the server's first HANDSHAKE_DONE goes: that datagram
    /// and the rest of its burst are lost, and nothing crosses after it - what the server-side confirmation cases start
    /// from (the server confirmed and its Handshake keys gone, the client never told).</summary>
    /// <param name="link">The link: its client started, nothing sent yet.</param>
    /// <returns>The number of the server's packet that carried the first HANDSHAKE_DONE.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">No HANDSHAKE_DONE went within twenty rounds.</exception>
    private static ulong LoseTheConfirmation(QuicLink link)
    {
        ulong? copy = null;
        for (int r = 0; r < 20 && copy is null; r++)
        {
            foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            link.Now += link.Delay;
            if (link.Server is { } srv)
            {
                foreach ((byte[] d, QuicPath p) in srv.SendAll(link.Now))
                {
                    QuicWire.Packet? done = Read(link, false, [d]).FirstOrDefault(x => x.Frames.Any(f => f.Type == 0x1e));
                    if (done is not null || copy is not null)
                    {
                        copy ??= done!.Pn;                          // the first copy, and all after it in its burst: lost
                        QuicPaths.Lose(link, false, d, p);
                    }
                    else
                    {
                        link.Cross(false, d, p);
                    }
                }
            }

            link.Now += link.Delay;
        }

        Assert.NotNull(copy);
        return copy.Value;
    }

    /// <summary>A Handshake packet from the client forged under the client's Handshake write secret as the server reads it
    /// (the link's capture of the server's read secret: the real client may never have made its own), to the server's ID
    /// from the client's.</summary>
    /// <param name="link">The link.</param>
    /// <param name="pn">The packet number.</param>
    /// <param name="frames">The frames (padded to 20 octets: the header protection's sample has its room).</param>
    /// <returns>The datagram.</returns>
    /// <exception cref="InvalidOperationException">The link saw no Handshake secret for the client's packets.</exception>
    private static byte[] HandshakeToServer(QuicLink link, ulong pn, byte[] frames)
    {
        link.Capture();
        (byte[] secret, int suite) = link.SealedUnder(true, 2) ?? throw new InvalidOperationException("no Handshake secret of the client's");
        return QuicWire.Long(2, QuicApi.V1, link.Server!.Scid, link.Client.Scid, [], pn,
            [.. frames, .. new byte[Math.Max(0, 20 - frames.Length)]], suite, secret);
    }

    /// <summary>
    /// A reclaimed packet's later loss owes none of its content again (quic_loss.asm's ql_requeue: FL_COUNT alone - the
    /// probe that carried it holds it): the server's first HANDSHAKE_DONE goes in a burst that is lost; at the server's PTO
    /// the probes reclaim the burst's oldest packets - the HANDSHAKE_DONE's first - and carry their content again. The
    /// forged client acknowledges the probe without the HANDSHAKE_DONE alone: the reclaimed packet is declared lost (sent
    /// a PTO before, by the time threshold), while the probe carrying the HANDSHAKE_DONE stays in flight, one number short
    /// and just sent - and no HANDSHAKE_DONE goes again.
    /// </summary>
    [Fact]
    public void OwesNothingAgainForAReclaimedConfirmation()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        ulong first = LoseTheConfirmation(link);
        QuicEndpoint s = link.Server!;
        link.Now = QuicLoss.Timer(s);
        s.Expire(link.Now);
        Assert.Equal(QuicLoss.Reclaimed, QuicLoss.Record(s, QuicLoss.Application, first)!.Value.Flags & (QuicLoss.Reclaimed | QuicLoss.Released));
        List<QuicWire.Packet> probes = Read(link, false, s.SendAll(link.Now).Select(x => x.Datagram));
        QuicWire.Packet carrier = Assert.Single(probes, p => p.Frames.Any(f => f.Type == 0x1e));
        QuicWire.Packet other = Assert.Single(probes, p => p != carrier);
        s.Receive(QuicPaths.ToServer(link, 300, Ack(other.Pn)), link.Now + 1000);
        Assert.True(QuicLoss.Record(s, QuicLoss.Application, first) is not { } lost || (lost.Flags & QuicLoss.Lost) != 0);
        Assert.Equal(0, QuicLoss.Record(s, QuicLoss.Application, carrier.Pn)!.Value.Flags & QuicLoss.Released);
        Assert.Empty(Carrying(Read(link, false, s.SendAll(link.Now + 1000).Select(x => x.Datagram)), 0x1e));
        QuicLoss.AssertCounts(s);
    }

    /// <summary>
    /// A HANDSHAKE_DONE acknowledged before its probe goes is owed no more (RFC 9000 13.3-6; quic_ack.asm: the acknowledgment
    /// of a HANDSHAKE_DONE clears it owed): the server's first HANDSHAKE_DONE lost with its burst; at the server's PTO it is
    /// owed again for the probes - and before they are sent, the forged client's acknowledgment of the first copy's packet
    /// comes. The probes go, with no HANDSHAKE_DONE among them.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.3-6")]
    public void SendsNoHandshakeDoneAcknowledgedBeforeItsProbe()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        ulong first = LoseTheConfirmation(link);
        QuicEndpoint s = link.Server!;
        link.Now = QuicLoss.Timer(s);
        s.Expire(link.Now);
        Assert.Equal(2, QuicLoss.Probes(s, QuicLoss.Application));
        s.Receive(QuicPaths.ToServer(link, 300, Ack(first)), link.Now);
        List<QuicWire.Packet> probes = Read(link, false, s.SendAll(link.Now).Select(x => x.Datagram));
        Assert.NotEmpty(probes);
        Assert.Empty(Carrying(probes, 0x1e));
        QuicLoss.AssertCounts(s);
    }

    /// <summary>
    /// A client's anti-deadlock timer stops once a Handshake packet of its is acknowledged (RFC 9002 6.2.2.1-3#1: only while
    /// it "has not received an acknowledgment for any of its Handshake packets"; A.8's PeerCompletedAddressValidation) -
    /// number 0, the first a space ever acknowledges, as well as any: against a forged server, the client's first flight
    /// answered and its Finished sent - its Handshake packet 0, in flight, a timer armed for it - then the server's
    /// Handshake ACK naming exactly 0, the handshake not confirmed (no HANDSHAKE_DONE). Nothing ack-eliciting is left in
    /// flight, and no timer is armed: the server opened a Handshake packet, so it validated the client's address.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.2.1-3#1")]
    public void StopsTheAntiDeadlockOnceAHandshakePacketIsAcknowledged()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        ulong t0 = 1_000_000;
        using var endpoint = QuicEndpoint.Connect(client, t0);
        List<byte[]> flight = endpoint.Send(t0);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var fake = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id)));
        byte[] answer = fake.Answer(flight, odcid, endpoint.Scid);
        endpoint.Receive(answer, t0 + 30_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.NotEmpty(endpoint.Send(t0 + 30_000));                // the Finished: Handshake packet 0
        Assert.Equal(1u, QuicLoss.ElicitingCount(endpoint, QuicLoss.Handshake));
        Assert.NotEqual(0UL, QuicLoss.Timer(endpoint));
        (_, _, byte[] write, _, int suite) = fake.Last;
        endpoint.Receive(QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 1,
            [0x02, 0x00, 0x00, 0x00, 0x00, .. new byte[16]], suite, write), t0 + 60_000);
        Assert.Equal((0u, 0u, 0u), (QuicLoss.ElicitingCount(endpoint, QuicLoss.Initial),
            QuicLoss.ElicitingCount(endpoint, QuicLoss.Handshake), QuicLoss.ElicitingCount(endpoint, QuicLoss.Application)));
        Assert.Equal(0UL, QuicLoss.Timer(endpoint));
        QuicLoss.AssertCounts(endpoint);
    }

    /// <summary>
    /// The probe timeout counts from the last ack-eliciting packet's send time, whenever it is armed again (RFC 9002 6.2.1,
    /// A.8: time_of_last_ack_eliciting_packet + the period): two packets of a stream sent together; 5 ms on the forged
    /// server acknowledges the first - a sample, the timer armed again - and the timer is the packets' send time plus the
    /// period the new estimate gives, not the acknowledgment's time plus it.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.1-8")]
    public void ArmsTheProbeTimeoutFromTheLastElicitingPacket()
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
            Assert.Equal(0, c.Write(0, new byte[2000]));
            ulong sent = link.Now;
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> frames = Carried(link, Drain(link), 0);
            Assert.Equal(2, frames.Count);
            link.Now += 5000;
            Forge(link, Ack(frames[0].Pn));
            Assert.Equal(5000UL, QuicLoss.LatestRtt(c));
            Assert.Equal(sent + Period(c, QuicLoss.Application, mad), QuicLoss.Timer(c));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A loss time pending in a space whose keys go goes with them (RFC 9002 6.4, 6.2.2-3; quic_loss.asm's
    /// ha_quic_loss_forget): a client whose ClientHello took two Initial packets has the second acknowledged first, 30 ms on,
    /// by a forged server - the first is one number short of the threshold, so its loss time is set 9/8 of the sample after
    /// its send (6.1.2-3), the timer with it. Before then the server's flight completes the handshake and the client's
    /// first Handshake packet discards its Initial keys: the Initial space's loss time is gone, and the timer is no longer
    /// it.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.2-3")]
    public void ForgetsTheLossTimeOfASpaceItDiscards()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        ulong t0 = 1_000_000;
        using var endpoint = QuicEndpoint.Connect(client, t0);
        List<byte[]> flight = endpoint.Send(t0);
        Assert.Equal(2, flight.Count);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        byte[] initial = QuicWire.InitialSecrets(QuicApi.V1, odcid).Server;
        byte[] Initial(ulong pn, byte[] frames) => QuicWire.Long(0, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], pn,
            [.. frames, .. new byte[16]], QuicProtectTests.Aes128, initial);
        endpoint.Receive(Initial(0, [0x02, 0x01, 0x00, 0x00, 0x00]), t0 + 30_000);     // 1 alone acknowledged
        ulong lossTime = t0 + 30_000 + (30_000 / 8);
        Assert.Equal(lossTime, QuicLoss.LossTime(endpoint, QuicLoss.Initial));
        Assert.Equal(lossTime, QuicLoss.Timer(endpoint));
        using var fake = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id)));
        fake.Answer(flight, odcid, endpoint.Scid);
        (byte[] hello, byte[] rest, byte[] write, _, int suite) = fake.Last;
        static byte[] Crypto(byte[] data) => [0x06, 0x00, .. TlsQuic.Varint((ulong)data.Length), .. data];
        endpoint.Receive([.. Initial(1, Crypto(hello)), .. QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 0,
            Crypto(rest), suite, write)], t0 + 31_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.NotEmpty(endpoint.Send(t0 + 31_000));                // the Finished: the Initial keys go
        Assert.Empty(QuicLoss.Records(endpoint, QuicLoss.Initial));
        Assert.Equal(0UL, QuicLoss.LossTime(endpoint, QuicLoss.Initial));
        Assert.NotEqual(lossTime, QuicLoss.Timer(endpoint));
        QuicLoss.AssertCounts(endpoint);
    }

    /// <summary>
    /// A packet of an ACK alone leaves the bytes in flight as the ring drops it (quic_ack.asm's compaction releases an
    /// unreleased ACK-only head - nothing would ever acknowledge it - before it goes): a client's ClientHello, Initial 0 and
    /// 1; a forged server's Initial acknowledges 1 alone and PINGs - 0 one number short, its loss time 9/8 of the 30 ms
    /// sample on - and the client answers at once with Initial 2, an ACK alone in a datagram padded to 1,200 octets: in
    /// flight. At 0's loss time it is lost and its CRYPTO octets go again in Initial 3. The server acknowledges 3 and 1,
    /// 1.25 ms later: 2 is one short and sent 5 ms before - not lost, still unreleased - so the ring drops it as an ACK-only
    /// head under a later number acknowledged, and with it its octets leave the bytes in flight: nothing is left there.
    /// </summary>
    [Fact]
    public void CountsAnAcknowledgmentAloneOutAsItLeaves()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        ulong t0 = 1_000_000;
        using var endpoint = QuicEndpoint.Connect(client, t0);
        List<byte[]> flight = endpoint.Send(t0);
        Assert.Equal(2, flight.Count);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        byte[] initial = QuicWire.InitialSecrets(QuicApi.V1, odcid).Server;
        byte[] Initial(ulong pn, byte[] frames) => QuicWire.Long(0, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], pn,
            [.. frames, .. new byte[16]], QuicProtectTests.Aes128, initial);
        endpoint.Receive(Initial(0, [0x02, 0x01, 0x00, 0x00, 0x00, 0x01]), t0 + 30_000);   // 1 acknowledged, a PING
        ulong lost = QuicLoss.LossTime(endpoint, QuicLoss.Initial);
        Assert.Equal(t0 + 33_750, lost);
        Assert.NotEmpty(endpoint.Send(t0 + 30_000));                // Initial 2: the ACK alone, padded
        (int flags, int size, ulong _) = QuicLoss.Record(endpoint, QuicLoss.Initial, 2)!.Value;
        Assert.Equal(QuicLoss.InFlight, flags & (QuicLoss.InFlight | QuicLoss.AckEliciting | QuicLoss.Released));
        endpoint.Expire(lost);
        Assert.NotEmpty(endpoint.Send(lost));                       // Initial 3: 0's CRYPTO octets again
        Assert.Equal(QuicLoss.AckEliciting, QuicLoss.Record(endpoint, QuicLoss.Initial, 3)!.Value.Flags & QuicLoss.AckEliciting);
        Assert.Equal((ulong)size + (ulong)QuicLoss.Record(endpoint, QuicLoss.Initial, 3)!.Value.Size, QuicLoss.BytesInFlight(endpoint));
        // an ACK of 3 and 1: Largest 3, First ACK Range 0, then a gap of 0 below it and a range of 0 (1 alone)
        endpoint.Receive(Initial(1, [0x02, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00]), t0 + 35_000);
        Assert.Null(QuicLoss.Record(endpoint, QuicLoss.Initial, 2));
        Assert.Equal(0UL, QuicLoss.BytesInFlight(endpoint));
        QuicLoss.AssertCounts(endpoint);
    }

    /// <summary>
    /// Another path's challenge takes none of a timeout's probes (quic_send.asm: DPLPMTUD's probes and another path's
    /// probing packets answer to timers of their own, RFC 9000 8.2.1-3): a stream's packet lost; at the PTO the client also
    /// starts probing another path of its own. Its PATH_CHALLENGE goes first, on that path, in a burst of its own - and
    /// both probes still go on the active path, the stream's octets again and a PING.
    /// </summary>
    [Fact]
    public void KeepsItsProbesBesideAnotherPathsChallenge()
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
            Assert.NotEmpty(Drain(link));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            Assert.Equal(2, QuicLoss.Probes(c, QuicLoss.Application));
            QuicPath other = QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress);
            Assert.Equal(0, c.Probe(other, link.Now));
            List<(byte[] Datagram, QuicPath Path)> sent = c.SendAll(link.Now);
            Assert.True(sent.Count >= 3 && QuicPaths.Same(sent[0].Path.Local, other.Local), $"{sent.Count}");
            List<QuicWire.Packet> active = Opened(link, sent.Where(x => QuicPaths.Same(x.Path.Local, QuicLink.ClientPath.Local))
                .Select(x => x.Datagram));
            Assert.Equal(2, active.Count(p => p.Frames.Any(f => f.Type is 0x01 or (>= 0x08 and <= 0x0f))));
            Assert.Equal(0, QuicLoss.Probes(c, QuicLoss.Application));
        }
    }

    /// <summary>
    /// A server its amplification limit held arms its timer as soon as a datagram lifts the limit, whatever the datagram
    /// carries (RFC 9002 6.2.2.1-1, A.6; quic_recv.asm judges the active path's validation before the datagram and arms the
    /// timer after it): a long chain's flight sent to the limit and lost - the server can send nothing, so no timer is
    /// armed. Then a forged Initial of the client's, a PING padded to 1,200 octets that acknowledges nothing (nothing in
    /// it arms a timer on its own): three times its size more may go, and the probe timeout is armed again.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.2.1-1")]
    public void ArmsItsTimerOnceADatagramLiftsItsLimit()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, chain: LongChain());
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                 // the ClientHello
        }

        QuicEndpoint s = link.Server!;
        Assert.NotEmpty(s.SendAll(link.Now));                       // the flight to the amplification limit: lost
        Assert.Empty(s.SendAll(link.Now));
        Assert.Equal(0UL, QuicLoss.Timer(s));
        byte[] odcid = link.OriginalDcid;
        byte[] initial = QuicWire.InitialSecrets(QuicApi.V1, odcid).Client;
        byte[] ping = QuicWire.Long(0, QuicApi.V1, odcid, link.Client.Scid, [], 2, [0x01, .. new byte[1180]], QuicProtectTests.Aes128,
            initial);
        Assert.True(ping.Length >= 1200, $"{ping.Length}");
        s.Receive(ping, link.Now + 1000);
        Assert.NotEqual(0UL, QuicLoss.Timer(s));
        QuicLoss.AssertCounts(s);
    }

    /// <summary>
    /// An acknowledgment due at the same expiry as the loss timer is made due all the same (quic_conn.asm's expiry runs
    /// the loss timer, then the ACK deadline, at the call's time): the client's packet of an ACK alone (two PINGs of the
    /// server's ask for it at once), then a PING of its own; the forged server acknowledges the PING alone, 10 ms on -
    /// the ACK-only packet, one number short, gets a loss time, and then leaves the ring (4a-2: nothing would ever
    /// acknowledge it once a later number was) - and sends one more PING in order, an acknowledgment owed within
    /// max_ack_delay. At an expiry past both, the loss timer runs (declaring nothing: its packet is gone) and the owed
    /// acknowledgment goes in the next send.
    /// </summary>
    [Fact]
    public void SendsADueAcknowledgmentBesideALossTimer()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong mad = client.Config->Params.MaxAckDelay * 1000;
            Forge(link, [0x01]);
            Forge(link, [0x01]);
            ulong alone = Assert.Single(Opened(link, Drain(link))).Pn;
            List<ulong> ping = Pings(link, 1);
            link.Now += 10_000;
            Forge(link, Ack(ping[0]));
            ulong lossTime = QuicLoss.LossTime(c, QuicLoss.Application);
            Assert.NotEqual(0UL, lossTime);
            Assert.Null(QuicLoss.Record(c, QuicLoss.Application, alone));
            Assert.Equal(lossTime, QuicLoss.Timer(c));
            Forge(link, [0x01]);
            Assert.Empty(Drain(link));
            link.Now = Math.Max(lossTime, link.Now + mad);
            c.Expire(link.Now);
            Assert.Contains(Opened(link, Drain(link)), p => p.Frames.Any(f => f.Type is 0x02 or 0x03));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A lost copy of a retirement already acknowledged owes no other retirement (quic_cid.asm's ha_quic_ids_lost finds the
    /// entry by its number, not the first one still retiring): the forged server's NEW_CONNECTION_ID with Retire Prior To 1
    /// has the client retire sequence 0; that packet is lost, the PTO's probe carries the retirement again, and then the
    /// first packet is acknowledged - the entry forgotten. A second NEW_CONNECTION_ID, Retire Prior To 3, has the client
    /// retire 1 and 2 in one packet, in flight; two PINGs follow, and the acknowledgment of the last declares the probes
    /// lost but not that packet (two numbers short, just sent). The lost copy of the retirement of 0 owes nothing: no
    /// retirement goes - those of 1 and 2 are in flight still.
    /// </summary>
    [Fact]
    public void OwesNoOtherRetirementForALostCopy()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Forge(link, NewId(4, 1, 0x64));
            ulong first = Assert.Single(Carrying(Opened(link, Drain(link)), 0x19));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<QuicWire.Packet> probes = Opened(link, Drain(link));
            Assert.Equal([0UL], Retired(probes));
            Forge(link, Ack(first));
            Forge(link, NewId(5, 3, 0x65));
            List<QuicWire.Packet> retiring = Opened(link, Drain(link));
            Assert.Equal([1UL, 2UL], Retired(retiring));
            ulong pending = Assert.Single(Carrying(retiring, 0x19));
            List<ulong> pings = Pings(link, 2);
            Forge(link, Ack(pings[^1]));
            Assert.All(probes, p => Assert.True(QuicLoss.Record(c, QuicLoss.Application, p.Pn) is not { } r || (r.Flags & QuicLoss.Lost) != 0));
            Assert.Equal(0, QuicLoss.Record(c, QuicLoss.Application, pending)!.Value.Flags & QuicLoss.Released);
            Assert.Empty(Retired(Opened(link, Drain(link))));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A retirement that went twice may be acknowledged twice, for its first packet may have been late and not lost (quic_cid.asm's
    /// ha_quic_ids_acked): the second acknowledgment finds the ID forgotten already, and takes no other retirement for
    /// acknowledged. As above the client retires sequence 0, and the PTO's probe carries that again. Both packets are
    /// acknowledged, the second while the retirements of 1 and 2 are in flight; and these go again once their own time is over.
    /// (Met by chance beside busy processors on 2027-01-01: the coverage's listing had said that it cannot be.)
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.2-6#1")]
    public void TakesASecondAcknowledgmentOfARetirementForNothing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Forge(link, NewId(4, 1, 0x64));
            ulong first = Assert.Single(Carrying(Opened(link, Drain(link)), 0x19));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            ulong again = Assert.Single(Carrying(Opened(link, Drain(link)), 0x19));
            Forge(link, Ack(first));
            Forge(link, NewId(5, 3, 0x65));
            Assert.Equal([1UL, 2UL], Retired(Opened(link, Drain(link))));
            Forge(link, Ack(again));
            Assert.Empty(Retired(Opened(link, Drain(link))));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            Assert.Equal([1UL, 2UL], Retired(Opened(link, Drain(link))));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// Lost octets stay owed when the rest of the stream is acknowledged (quic_flow.asm's ha_quic_stream_acked: a stream
    /// settles - every octet sent taken for acknowledged - only with nothing in flight and nothing waiting in its recovery
    /// window): a stream's first 1,000 octets go, then 50 ms on its next 2,000 in two packets. The forged server
    /// acknowledges the last packet 10 ms on - the first, sent 60 ms before, is lost by the time threshold, its octets into
    /// the window, not sent yet - and then the middle one: nothing of the stream in flight any more, and still its first
    /// 1,000 octets go again.
    /// </summary>
    [Fact]
    public void KeepsLostOctetsOwedWhenTheRestIsAcknowledged()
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
            (ulong Pn, ulong Offset, ulong End, bool Fin) first = Assert.Single(Carried(link, Drain(link), 0));
            link.Now += 50_000;
            Assert.Equal(0, c.Write(0, new byte[2000]));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> later = Carried(link, Drain(link), 0);
            Assert.Equal(2, later.Count);
            link.Now += 10_000;
            Forge(link, Ack(later[1].Pn));
            Assert.Equal(QuicLoss.Lost, QuicLoss.Record(c, QuicLoss.Application, first.Pn) is { } r ? r.Flags & QuicLoss.Lost : QuicLoss.Lost);
            Forge(link, Ack(later[0].Pn, later[1].Pn));
            Assert.Equal([(first.Offset, first.End)], Spans(Carried(link, Drain(link), 0)));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// The newest credit goes again even when nothing else would ask for more (quic_flow.asm's ha_quic_frames_lost: a lost
    /// MAX_DATA still the latest is owed again): the client's connection window is 8,000 octets; the forged server sends
    /// 4,000 on the client's stream - half the window consumed, so MAX_DATA 12,000 goes - and then nothing: no more data
    /// whose consumption would owe a newer value. That packet is lost; once three later PINGs' acknowledgment declares it,
    /// MAX_DATA 12,000 goes again.
    /// </summary>
    [Fact]
    public void SendsTheOnlyCreditAgain()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: QuicPaths.Side(world, false, more: p =>
            p->Params.InitialMaxData = 8000));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            ForgeData(link, 0, 0, 4000);
            List<QuicWire.Packet> sent = Opened(link, Drain(link));
            QuicModel.Frame credit = sent.SelectMany(p => p.Frames).Single(f => f.Type == 0x10);
            Assert.Equal(12_000UL, credit.V1);
            ulong lost = Assert.Single(Carrying(sent, 0x10));
            List<ulong> acked = [.. sent.Select(p => p.Pn).Where(n => n != lost), .. Pings(link, 3)];
            Forge(link, Ack([.. acked]));
            Assert.Equal([12_000UL], Opened(link, Drain(link)).SelectMany(p => p.Frames).Where(f => f.Type == 0x10).Select(f => f.V1));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// Of two spaces' loss times the earlier arms the timer, whichever space it is in (RFC 9002 A.8's GetLossTimeAndSpace;
    /// quic_loss.asm's ql_earliest_loss): against a forged server, the client's Finished (its Handshake packet 0) and 2,000
    /// octets of 1-RTT data (packets 0 and 1). A Handshake PING of the server's draws the client's Handshake packet 1, an ACK
    /// alone, which the server acknowledges alone - Handshake packet 0 one number short, its loss time 9/8 of the RTT
    /// estimate after it was sent; a 1-RTT ACK of the data's packet 1 alone, an RTT sample, leaves packet 0 one short too.
    /// With the data sent beside the Finished and the Handshake acknowledgment first - no sample yet, so that loss time
    /// counts from the initial 333 ms (RFC 9002 6.2.2) - a 3 ms sample then sets the Application space's: that one is the
    /// earlier. With the data sent a millisecond after the Finished and the 1-RTT acknowledgment first, a 24 ms sample,
    /// both loss times count from it, and the Handshake acknowledgment comes 26 ms after the Finished, inside its 27 ms
    /// (a shorter sample would see the Finished declared lost at once, leaving that space no loss time): the Handshake
    /// space's, a millisecond before the data's, is the earlier. Both spaces hold a loss time either way, and the timer is
    /// the earlier one.
    /// </summary>
    /// <param name="applicationFirst">The Application space's loss time the earlier (else the Handshake space's).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9002-6.1.2-3")]
    public void ArmsTheEarlierOfTwoSpacesLossTimes(bool applicationFirst)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        ulong t0 = 1_000_000;
        using var endpoint = QuicEndpoint.Connect(client, t0);
        List<byte[]> flight = endpoint.Send(t0);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        // (the forged server's parameters let the client open a stream and send on it: the data's credit and one stream)
        using var fake = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id),
            (0x04, TlsQuic.Varint(1 << 20)), (0x06, TlsQuic.Varint(1 << 18)), (0x08, TlsQuic.Varint(1))));
        endpoint.Receive(fake.Answer(flight, odcid, endpoint.Scid), t0 + 30_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        ulong t1 = t0 + 30_000, dataAt = applicationFirst ? t1 : t1 + 1000;
        Assert.Equal(0, endpoint.OpenStream());
        if (!applicationFirst)
        {
            Assert.NotEmpty(endpoint.Send(t1));                     // the Finished alone
        }

        Assert.Equal(0, endpoint.Write(0, new byte[2000]));
        Assert.NotEmpty(endpoint.Send(dataAt));                     // the data in 1-RTT 0 and 1 (and the Finished)
        Assert.Equal(1u, QuicLoss.ElicitingCount(endpoint, QuicLoss.Handshake));
        Assert.Equal(2u, QuicLoss.ElicitingCount(endpoint, QuicLoss.Application));
        (_, _, byte[] write, _, int suite) = fake.Last;
        byte[] Handshake(ulong pn, byte[] frames) => QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], pn,
            [.. frames, .. new byte[Math.Max(0, 20 - frames.Length)]], suite, write);
        (byte[] secret, int oneRttSuite) = endpoint.Secret(3, false)!.Value;
        void HandshakeLeftShort(ulong at)
        {
            endpoint.Receive(Handshake(1, [0x01]), at);
            Assert.NotEmpty(endpoint.Send(at));                     // Handshake 1: an ACK alone
            endpoint.Receive(Handshake(2, [0x02, 0x01, 0x00, 0x00, 0x00]), at + 1000);
        }

        // The 1-RTT ACK of the data's packet 1 alone, received at `at`: an RTT sample of `sample` microseconds (ACK Delay 0).
        void ApplicationLeftShort(ulong at, ulong sample)
        {
            endpoint.Receive(QuicWire.Short(QuicApi.V1, endpoint.Scid, 0, [0x02, 0x01, 0x00, 0x00, 0x00, .. new byte[27]],
                oneRttSuite, secret), at);
            Assert.Equal(sample, QuicLoss.LatestRtt(endpoint));
        }

        if (applicationFirst)
        {
            HandshakeLeftShort(t1 + 1000);
            // (no RTT sample yet - the forged server's flight acknowledged nothing, and an ACK of a packet that elicited
            // nothing gives none (RFC 9002 5.1) -: the loss delay is 9/8 of the initial RTT, 333 ms (6.2.2))
            Assert.Equal(0UL, QuicLoss.LatestRtt(endpoint));
            Assert.Equal(t1 + 333_000 + (333_000 / 8), QuicLoss.LossTime(endpoint, QuicLoss.Handshake));
            ApplicationLeftShort(t1 + 3000, 3000);
        }
        else
        {
            // (both loss delays 27 ms, 9/8 of the 24 ms sample: the Finished's from t1, the data's from a millisecond later)
            ApplicationLeftShort(dataAt + 24_000, 24_000);
            HandshakeLeftShort(dataAt + 24_000);
            Assert.Equal((t1 + 27_000, dataAt + 27_000),
                (QuicLoss.LossTime(endpoint, QuicLoss.Handshake), QuicLoss.LossTime(endpoint, QuicLoss.Application)));
        }

        ulong handshake = QuicLoss.LossTime(endpoint, QuicLoss.Handshake), application = QuicLoss.LossTime(endpoint, QuicLoss.Application);
        Assert.True(handshake != 0 && application != 0 && (applicationFirst ? application < handshake : handshake < application),
            $"{application} {handshake}");
        Assert.Equal(applicationFirst ? application : handshake, QuicLoss.Timer(endpoint));
        QuicLoss.AssertCounts(endpoint);
    }

    /// <summary>
    /// A Retry forgets the probes a timeout left owed (RFC 9002 6.3: recovery starts over; quic_loss.asm's
    /// ha_quic_loss_forget): a client whose ClientHello takes one Initial packet (x25519's share alone) loses it; its PTO
    /// runs out - two probes owed - and before they go, the server's Retry to that ClientHello comes. No probe is owed any
    /// more, and the new first flight is the ClientHello alone, one packet: no PING owed from before goes with it.
    /// </summary>
    [Fact]
    public void ForgetsTheProbesOwedWhenARetryStartsOver()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, clientTls: t =>
        {
            t->Groups[0] = TlsEngine.X25519;
            t->GroupCount = 1;
            t->ShareCount = 1;
        });
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        List<(byte[] Datagram, QuicPath Path)> first = c.SendAll(link.Now);
        Assert.Single(first);
        Assert.Single(QuicLoss.Records(c, QuicLoss.Initial));
        byte[] retry = QuicConnTests.RetryGate(link, first[0].Datagram)!;
        link.Now = QuicLoss.Timer(c);
        c.Expire(link.Now);
        Assert.Equal(2, QuicLoss.Probes(c, QuicLoss.Initial));
        c.Receive(retry, link.Now);
        Assert.Equal(0, QuicLoss.Probes(c, QuicLoss.Initial));
        Assert.Single(c.SendAll(link.Now));
        Assert.Single(QuicLoss.Records(c, QuicLoss.Initial));
        QuicLoss.AssertCounts(c);
    }

    /// <summary>
    /// CRYPTO's recovery window widens down to a range below it (quic_loss.asm's ql_requeue: the window takes the lowest
    /// start of what is lost, RFC 9000 13.3's CRYPTO "retransmitted until all data has been acknowledged"): a server's
    /// long first flight in Handshake packets, all lost; a forged client's Handshake PING validates its address and the
    /// rest of the flight goes, lost too. At the server's PTO the probes reclaim the two oldest Handshake packets - the
    /// flight's start - and carry their octets again, lost as well. Three more PINGs draw three packets of an ACK alone
    /// from the server, and the client's acknowledgment of the last declares every Handshake packet before them lost: the
    /// flight's later packets first (not reclaimed: their octets into the window), then the probes, numbered after them
    /// but carrying the flight's start - the window's start moves down to 0, and what the server sends again starts there.
    /// </summary>
    [Fact]
    public void WidensTheCryptoWindowDownToTheLowestLoss()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, chain: LongChain());
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                 // the ClientHello
        }

        QuicEndpoint s = link.Server!;
        List<byte[]> lost = [.. s.SendAll(link.Now).Select(x => x.Datagram)];   // the flight, to the amplification limit
        s.Receive(HandshakeToServer(link, 0, [0x01]), link.Now);    // the address validated
        lost.AddRange(s.SendAll(link.Now).Select(x => x.Datagram));             // the rest of the flight
        List<QuicWire.Packet> handshake = [.. Read(link, false, lost).Where(p => p.Header.Type == 2)];
        Assert.True(handshake.Count >= 4, $"{handshake.Count}");
        link.Now = QuicLoss.Timer(s);
        s.Expire(link.Now);
        List<QuicWire.Packet> probes = [.. Read(link, false, s.SendAll(link.Now).Select(x => x.Datagram)).Where(p => p.Header.Type == 2)];
        Assert.True(probes.Count == 2 && probes.SelectMany(p => p.Frames).Any(f => f.Type == 0x06 && f.V1 == 0),
            string.Join(" | ", probes.Select(p => p.Pn + ":" + string.Join(",", p.Frames.Where(f => f.Type != 0)))));
        List<ulong> alone = [];
        for (ulong pn = 1; pn <= 3; pn++)
        {
            s.Receive(HandshakeToServer(link, pn, [0x01]), link.Now);
            alone.AddRange(Read(link, false, s.SendAll(link.Now).Select(x => x.Datagram)).Where(p => p.Header.Type == 2).Select(p => p.Pn));
        }

        Assert.True(alone.Count == 3 && alone.Min() > probes.Max(p => p.Pn), string.Join(",", alone));
        s.Receive(HandshakeToServer(link, 4, Ack(alone.Max())), link.Now);
        (ulong next, ulong end) = QuicLoss.CryptoWindow(s, QuicLoss.Handshake);
        Assert.True(next == 0 && end > 0, $"{next} {end}");
        List<QuicWire.Packet> again = [.. Read(link, false, s.SendAll(link.Now).Select(x => x.Datagram)).Where(p => p.Header.Type == 2)];
        Assert.Contains(again.SelectMany(p => p.Frames), f => f.Type == 0x06 && f.V1 == 0);
        QuicLoss.AssertCounts(s);
    }
}
