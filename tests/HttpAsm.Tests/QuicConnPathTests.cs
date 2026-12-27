using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's receive and acknowledgment paths (M4 step 4a-2), each driven to a branch the handshakes never
/// take: the received ranges growing, merging, filling and dropping their lowest (the floor), the ACKs written from
/// them read back by the tests' own reader, RTT samples on both sides of the peer's parameters, the timers, packets in
/// other versions routed by role and kind, 0-RTT a server holds and frees, the held packets' limits and passes.
/// </summary>
public sealed unsafe class QuicConnPathTests
{
    /// <summary>A connected link (the library's two sides, every datagram crossed).</summary>
    /// <param name="server">The server's side.</param>
    /// <param name="client">The client's side.</param>
    /// <param name="delay">The one-way delay, microseconds.</param>
    /// <returns>The link.</returns>
    private static QuicLink Connected(QuicSide server, QuicSide client, ulong delay = 10_000)
    {
        var link = new QuicLink(client, server) { Delay = delay };
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return link;
    }

    /// <summary>A 1-RTT packet forged from the server to the client.</summary>
    /// <param name="link">The link.</param>
    /// <param name="pn">The packet number.</param>
    /// <param name="payload">The frames (padded to 32 octets).</param>
    /// <returns>The packet.</returns>
    private static byte[] ToClient(QuicLink link, ulong pn, params byte[] payload)
    {
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        return QuicWire.Short(QuicApi.V1, link.Client.Scid, pn, [.. payload, .. new byte[Math.Max(0, 32 - payload.Length)]], suite, secret);
    }

    /// <summary>The ACK frames in the client's datagrams, read back with the client's 1-RTT secret.</summary>
    /// <param name="link">The link.</param>
    /// <param name="datagrams">The client's datagrams.</param>
    /// <param name="seen">The largest packet number of the client's read back so far (-1 for none): a number is decoded
    /// against it (RFC 9000 A.3), so the caller keeps it across calls; raised to each packet opened.</param>
    /// <returns>Each ACK as the set of numbers it acknowledges.</returns>
    private static List<SortedSet<ulong>> Acks(QuicLink link, List<byte[]> datagrams, ref long seen)
    {
        (byte[] secret, int suite) = link.SealedUnder(true, 3)!.Value;
        List<SortedSet<ulong>> acks = [];
        foreach (byte[] d in datagrams)
        {
            QuicModel.Header h = QuicModel.ReadHeader(d, link.Server!.Scid.Length)!;
            var opened = QuicWire.Open(d, h.PnOffset, QuicApi.V1, suite, secret, seen);
            Assert.NotNull(opened);
            seen = Math.Max(seen, (long)opened.Value.Pn);
            for (int at = 0; at < opened.Value.Payload.Length;)
            {
                long n = QuicModel.ReadFrame(opened.Value.Payload.AsSpan(at), 3, out QuicModel.Frame? f);
                Assert.True(n > 0);
                at += (int)n;
                if (f!.Type is not (0x02 or 0x03))
                {
                    continue;
                }

                acks.Add(Acknowledged(f));
            }
        }

        return acks;
    }

    /// <summary>The packet numbers one ACK frame acknowledges (RFC 9000 19.3.1: the first range down from Largest
    /// Acknowledged, then each Gap and ACK Range Length below it).</summary>
    /// <param name="f">The ACK frame, as the model read it (V1 Largest Acknowledged, V3 the range count, V4 the First ACK
    /// Range, Data the ranges' octets).</param>
    /// <returns>The numbers.</returns>
    private static SortedSet<ulong> Acknowledged(QuicModel.Frame f)
    {
        var set = new SortedSet<ulong>();
        ulong largest = f.V1, smallest = largest - f.V4;
        for (ulong v = smallest; v <= largest; v++)
        {
            set.Add(v);
        }

        int cursor = 0;
        byte[] ranges = f.Data ?? [];
        for (ulong i = 0; i < f.V3; i++)
        {
            Assert.True(QuicModel.TakeVarint(ranges, ref cursor, out ulong gap));
            Assert.True(QuicModel.TakeVarint(ranges, ref cursor, out ulong length));
            largest = smallest - gap - 2;
            smallest = largest - length;
            for (ulong v = smallest; v <= largest; v++)
            {
                set.Add(v);
            }
        }

        return set;
    }

    /// <summary>A datagram's coalesced packets cut apart by their headers (RFC 9000 12.2), each with its header.</summary>
    /// <param name="datagram">The datagram.</param>
    /// <param name="cidLength">The receiver's connection ID length (a short header's).</param>
    /// <returns>Each packet's octets and header.</returns>
    private static List<(byte[] Packet, QuicModel.Header Header)> Packets(byte[] datagram, int cidLength)
    {
        List<(byte[], QuicModel.Header)> packets = [];
        for (int at = 0; at < datagram.Length;)
        {
            QuicModel.Header h = QuicModel.ReadHeader(datagram[at..], cidLength)!;
            Assert.NotNull(h);
            packets.Add((datagram[at..(at + h.Length)], h));
            at += h.Length;
        }

        return packets;
    }

    /// <summary>The frames of a packet opened with a secret (the tests' own reader).</summary>
    /// <param name="packet">The packet.</param>
    /// <param name="header">Its header.</param>
    /// <param name="level">Its level (the frames it may carry): 0 Initial, 2 Handshake, 3 1-RTT.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="secret">The sender's write secret.</param>
    /// <returns>The frames, and the packet's number and its octets.</returns>
    private static (List<QuicModel.Frame> Frames, ulong Pn, int PnLength) Frames(byte[] packet, QuicModel.Header header, int level,
        int suite, byte[] secret)
    {
        var opened = QuicWire.Open(packet, header.PnOffset, QuicApi.V1, suite, secret, -1);
        Assert.NotNull(opened);
        List<QuicModel.Frame> frames = [];
        byte[] payload = opened.Value.Payload;
        for (int at = 0; at < payload.Length;)
        {
            long n = QuicModel.ReadFrame(payload.AsSpan(at), level, out QuicModel.Frame? f);
            Assert.True(n > 0);
            at += (int)n;
            frames.Add(f!);
        }

        return (frames, opened.Value.Pn, opened.Value.PnLength);
    }

    /// <summary>
    /// The received ranges (13.2.3: what an ACK reports) under every change: a number just below a range grows it down; one
    /// further below appends a range; one just above a lower range grows it up; one that touches both its neighbours
    /// merges them; past 32 ranges the lowest is dropped and the floor rises past it, and a number below every range then
    /// only raises the floor, after which a number under the floor counts as seen (12.3: not certain it is new). Each
    /// state's ACK, read back by the tests' reader, acknowledges exactly the numbers taken and kept; after more than 128
    /// unacknowledged packets the client's numbers take two octets.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.3-7", "RFC9000-12.3-11#1")]
    public void KeepsItsReceivedRangesAndReportsThem()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        var taken = new SortedSet<ulong> { 0 };            // the server's 1-RTT packet 0 (HANDSHAKE_DONE ...)
        void Ping(ulong pn)
        {
            link.Client.Receive(ToClient(link, pn, 0x01), link.Now);
            taken.Add(pn);
        }

        long seen = -1;
        List<SortedSet<ulong>> Flush() => Acks(link, link.Client.Send(link.Now), ref seen);
        foreach (ulong pn in new ulong[] { 10, 9, 5, 6, 8, 7 })
        {
            Ping(pn);
            Flush();
        }

        Ping(1000);
        SortedSet<ulong> merged = Assert.Single(Flush());
        Assert.Equal(new SortedSet<ulong> { 0, 5, 6, 7, 8, 9, 10, 1000 }, merged);
        // past 32 ranges: every other number from 2000 on, each its own range
        for (ulong pn = 2000; pn < 2000 + 2 * 40; pn += 2)
        {
            Ping(pn);
            Flush();
        }

        Ping(4000);
        SortedSet<ulong> full = Assert.Single(Flush());
        Assert.Contains(4000UL, full);
        Assert.DoesNotContain(0UL, full);                  // the lowest ranges went
        Assert.DoesNotContain(1000UL, full);
        Ping(1500);                                          // below every range when full: only the floor rises
        Flush();
        link.Client.Receive(ToClient(link, 1400, 0x1c, 0x0a, 0x00, 0x00), link.Now);   // under the floor: seen, dropped
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        for (ulong pn = 5000; pn < 5000 + 300; pn++)
        {
            Ping(pn);
            link.Client.Send(link.Now);
        }

        Assert.True(link.Client.SendAnswer >= 0);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// RTT samples (RFC 9002 5) on both sides of the peer's parameters, from a forged server, each estimate read back
    /// through the close's deadline (three PTOs: smoothed_rtt + max(4 rttvar, 1 ms) + max_ack_delay, 6.2.1) and held to
    /// <see cref="RttModel"/>, RFC 9002 5.3's arithmetic: the first sample (100 ms); a later one (120 ms) before the
    /// parameters are known, whose ACK Delay of 3,750 is scaled by the default exponent (RFC 9000 18.2: 3, so 30 ms) and,
    /// since subtracting it would leave 90 ms under min_rtt, is not subtracted; an acknowledgment of an older number after
    /// a newer one, whose own Largest Acknowledged is newly acknowledged - a sample too (5.1, A.7; until M4 step 4a-2's
    /// mutation testing the library also asked the space's largest to move up, and skipped it); an acknowledgment that
    /// arrives before its packet was sent by the caller's clock (a clock that went back: a sample of 0, never a wrapped
    /// one); after the handshake a sample under min_rtt (min_rtt falls) whose delay passes the sample itself (not
    /// subtracted) - in one case a delay field of 2^61 + 1, held to 2^40 before its shift (unheld it would wrap to 8
    /// microseconds and be subtracted); and an acknowledgment of a packet that was not ack-eliciting (no sample, 5.1-7).
    /// (M4 step 5a) And "uncapped": the second sample 129 ms with an ACK Delay of 28 ms - past the 25 ms any peer's
    /// max_ack_delay defaults to - subtracted whole, since before the handshake is confirmed the peer's max_ack_delay
    /// is ignored (5.3-3, 5.3-7.2: capped it would be 25 ms, or nothing at all from the parameters not read yet); the
    /// model never caps, min_rtt only ever falls (5.2-6#2: never refreshed upward).
    /// </summary>
    /// <param name="order">"in order" (0 then 1), "reversed" (1 then 0), "clock back" (0 acknowledged before t0), or
    /// "uncapped" (0 then 1, 1's delay past max_ack_delay).</param>
    [Theory]
    [InlineData("in order")]
    [InlineData("reversed")]
    [InlineData("clock back")]
    [InlineData("uncapped")]
    [Requirement("RFC9002-5.3-7.4", "RFC9002-5.2-2#1", "RFC9002-5.2-2#2", "RFC9002-5.1-7", "RFC9002-5.2-6#2",
        "RFC9002-5.3-3", "RFC9002-5.3-7.2")]
    public void TakesRttSamplesFromForgedAcknowledgments(string order)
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
        if (order == "in order")
        {
            endpoint.Receive(Initial(0, [0x02, 0x00, 0x00, 0x00, 0x00]), t0 + 100_000);
            endpoint.Receive(Initial(1, [0x02, 0x01, 0x4E, 0xA6, 0x00, 0x00]), t0 + 120_000);    // delay 3,750 x 8 us
        }
        else if (order == "uncapped")
        {
            endpoint.Receive(Initial(0, [0x02, 0x00, 0x00, 0x00, 0x00]), t0 + 100_000);
            endpoint.Receive(Initial(1, [0x02, 0x01, 0x4D, 0xAC, 0x00, 0x00]), t0 + 129_000);    // delay 3,500 x 8 us
        }
        else if (order == "clock back")
        {
            endpoint.Receive(Initial(0, [0x02, 0x00, 0x00, 0x00, 0x00]), t0 - 1000);              // before it was sent
            endpoint.Receive(Initial(1, [0x02, 0x01, 0x00, 0x00, 0x00]), t0 + 120_000);
        }
        else
        {
            endpoint.Receive(Initial(0, [0x02, 0x01, 0x00, 0x00, 0x00]), t0 + 100_000);          // 1 alone
            endpoint.Receive(Initial(1, [0x02, 0x00, 0x00, 0x00, 0x00]), t0 + 120_000);          // then 0
        }

        Assert.Equal(QuicApi.StateHandshake, endpoint.State);
        using var fake = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id)));
        byte[] answer = fake.Answer(flight, odcid, endpoint.Scid);
        // the forged answer's Initial is packet 0 again: rebuild it as 2 (0 and 1 were the ACKs)
        (byte[] hello, byte[] rest, byte[] write, byte[] read, int suite) = fake.Last;
        static byte[] Crypto(byte[] data) => [0x06, 0x00, .. TlsQuic.Varint((ulong)data.Length), .. data];
        endpoint.Receive([.. Initial(2, Crypto(hello)), .. QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 0,
            Crypto(rest), suite, write)], t0 + 130_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        List<byte[]> finished = endpoint.Send(t0 + 130_000);
        Assert.NotEmpty(finished);
        // its Handshake packet 0 (the Finished) acknowledged 5 ms on, with a delay of 80 ms (10,000 x 8 us) - or, in the
        // clock's case, a delay field of 2^61 + 1
        byte[] delay = order == "clock back" ? [0xE0, 0, 0, 0, 0, 0, 0, 0x01] : [0x80, 0x00, 0x27, 0x10];
        endpoint.Receive(QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 1,
            [0x02, 0x00, .. delay, 0x00, 0x00, .. new byte[16]], suite, write), t0 + 135_000);
        // a PING the client acknowledges in a Handshake packet of its own that elicits nothing, then that packet
        // acknowledged: no sample (5.1-7)
        endpoint.Receive(QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 2, [0x01, .. new byte[20]], suite, write),
            t0 + 136_000);
        Assert.NotEmpty(endpoint.Send(t0 + 136_000));
        endpoint.Receive(QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 3,
            [0x02, 0x01, 0x00, 0x00, 0x00, .. new byte[16]], suite, write), t0 + 137_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.DoesNotContain(endpoint.Events, e => e.Kind == QuicApi.EventClosed);
        var model = new RttModel();
        switch (order)
        {
            case "in order":
                model.Sample(100_000, 0);
                model.Sample(120_000, 3750);
                model.Sample(5000, 10_000);
                break;
            case "uncapped":
                model.Sample(100_000, 0);
                model.Sample(129_000, 3500);                    // 28 ms off whole: not capped before confirmation
                model.Sample(5000, 10_000);
                break;
            case "reversed":
                model.Sample(100_000, 0);                       // 1 alone
                model.Sample(120_000, 0);                       // then 0: its own largest, newly acknowledged
                model.Sample(5000, 10_000);
                break;
            default:
                model.Sample(0, 0);                             // acknowledged before it was sent: 0
                model.Sample(120_000, 0);
                model.Sample(5000, (1UL << 61) + 1);
                break;
        }

        ulong closing = t0 + 140_000;
        endpoint.Expire(closing);
        Assert.Equal(0, endpoint.Close(7, false));
        Assert.Equal(closing + model.ClosePeriod(25), endpoint.Deadline());
    }

    /// <summary>
    /// RFC 9002 5's estimator as the library keeps it (quic_ack.asm's ha_quic_rtt), in microseconds and integer
    /// arithmetic: the first sample sets min_rtt and smoothed_rtt to it and rttvar to half; each later one lowers min_rtt,
    /// takes the peer's ACK Delay (its field held to 2^40, then scaled by the default exponent 3 - the forged server sends
    /// none of its own - and not capped, the client never confirmed) off the sample when that leaves at least min_rtt, and
    /// blends: rttvar = (3 rttvar + |smoothed - adjusted|) / 4, smoothed = (7 smoothed + adjusted) / 8, each truncated.
    /// </summary>
    private sealed class RttModel
    {
        /// <summary>min_rtt.</summary>
        private ulong min;

        /// <summary>smoothed_rtt.</summary>
        private ulong smoothed;

        /// <summary>rttvar.</summary>
        private ulong rttvar;

        /// <summary>Whether a sample came.</summary>
        private bool any;

        /// <summary>One sample.</summary>
        /// <param name="latest">latest_rtt, microseconds.</param>
        /// <param name="delayField">The ACK frame's ACK Delay field, the peer's units.</param>
        public void Sample(ulong latest, ulong delayField)
        {
            if (!any)
            {
                (min, smoothed, rttvar, any) = (latest, latest, latest >> 1, true);
                return;
            }

            min = Math.Min(min, latest);
            ulong delay = Math.Min(delayField, 1UL << 40) << 3;
            ulong adjusted = latest >= delay && latest - delay >= min ? latest - delay : latest;
            ulong diff = smoothed > adjusted ? smoothed - adjusted : adjusted - smoothed;
            rttvar = ((3 * rttvar) + diff) >> 2;
            smoothed = ((7 * smoothed) + adjusted) >> 3;
        }

        /// <summary>Three PTOs (RFC 9000 10.2: the closing period), the peer's max_ack_delay in milliseconds.</summary>
        /// <param name="maxAckDelay">The peer's max_ack_delay, ms.</param>
        /// <returns>The period, microseconds.</returns>
        public ulong ClosePeriod(ulong maxAckDelay) => 3 * (smoothed + Math.Max(4 * rttvar, 1000UL) + (maxAckDelay * 1000));
    }

    /// <summary>
    /// The timers (httpasm_quic_expire, RFC 9000 13.2.1, 10.2): expiring with nothing due changes nothing; an ACK owed by
    /// max_ack_delay is owed at once only from its deadline on; a closing connection stays closing until its deadline and
    /// is closed after it. On a fast path (100 us each way) the close's three PTOs take the 1 ms granularity for rttvar
    /// (RFC 9002 6.2.1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.1-2", "RFC9000-10.2-5")]
    public void RunsItsTimersAtTheirDeadlines()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client, delay: 100);
        ulong now = link.Now;
        Assert.Empty(link.Client.Expire(now));
        Assert.Empty(link.Client.Send(now));
        link.Client.Receive(ToClient(link, 1, 0x01), now);
        ulong deadline = link.Client.Deadline();
        Assert.Equal(now + 25_000, deadline);
        link.Client.Expire(deadline - 1);
        Assert.Empty(link.Client.Send(deadline - 1));
        link.Client.Expire(deadline);
        Assert.Single(link.Client.Send(deadline));
        Assert.Equal(0, link.Client.Close(5, false));
        link.Client.Expire(deadline);                                   // (the close has no clock: its period begins with the first call that brings one)
        ulong end = link.Client.Deadline();
        Assert.True(end > deadline);
        // three PTOs: smoothed + max(4 rttvar, 1 ms) + max_ack_delay (25 ms); the fast path's rttvar is far under 1 ms
        Assert.InRange(end - deadline, 3UL * (1000 + 25_000), 3UL * (1000 + 25_000 + 2_000));
        link.Client.Expire(end - 1);
        Assert.Equal(QuicApi.StateClosing, link.Client.State);
        link.Client.Expire(end);
        Assert.Equal(QuicApi.StateClosed, link.Client.State);
    }

    /// <summary>
    /// Long headers in versions other than the connection's, routed by role and kind (RFC 9000 5.2; RFC 9369 4.1): a
    /// client drops a version 2 Handshake packet before any server packet (only an Initial can tell it the version) and a
    /// version 2 Initial it never offered; a server not switched drops a version 2 Initial (no original-version key
    /// held); a 0-RTT packet in neither version is dropped; and a server that switched to 2 drops a version 1 Handshake
    /// packet (4.1-8#2) but takes the client's version 1 Initials under the original key it keeps (4.1-7#2) - a late one
    /// opens and is a duplicate.
    /// </summary>
    [Fact]
    [Requirement("RFC9369-4.1-7#2", "RFC9369-4.1-8#2")]
    public void RoutesOtherVersionsByRoleAndKind()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var v1Server = new QuicSide(world, true, versions: [QuicApi.V1, QuicApi.V2]);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, v1Server);
        List<byte[]> flight = link.Client.Send(link.Now);
        link.Wire.AddRange(flight.Select(d => (true, d)));
        byte[] close = [0x1c, 0x0a, 0x00, 0x00, .. new byte[28]];
        byte[] v2Secret = QuicWire.InitialSecrets(QuicApi.V2, link.OriginalDcid).Server;
        link.Client.Receive(QuicWire.Long(2, QuicApi.V2, link.Client.Scid, ForgedServerId, [], 0, close, QuicProtectTests.Aes128,
            v2Secret), link.Now);
        link.Client.Receive(QuicWire.Long(0, QuicApi.V2, link.Client.Scid, ForgedServerId, [], 0, close, QuicProtectTests.Aes128,
            v2Secret), link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Client.State);
        foreach (byte[] d in flight)
        {
            link.Cross(true, d);
        }

        Assert.NotNull(link.Server);
        byte[] clientV2 = QuicWire.InitialSecrets(QuicApi.V2, link.OriginalDcid).Client;
        byte[] v2Initial = QuicWire.Long(0, QuicApi.V2, link.OriginalDcid, link.Client.Scid, [], 30, close, QuicProtectTests.Aes128,
            clientV2);
        link.Server!.Receive([.. v2Initial, .. new byte[1200 - v2Initial.Length]], link.Now);
        byte[] zeroRtt = QuicWire.Long(1, QuicApi.V2, link.OriginalDcid, link.Client.Scid, [], 31, close, QuicProtectTests.Aes128,
            new byte[32]);
        link.Server.Receive(zeroRtt, link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Server.State);

        using var v2Server = new QuicSide(world, true, versions: [QuicApi.V2, QuicApi.V1]);
        using var both = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        using var switched = new QuicLink(both, v2Server);
        List<byte[]> first = switched.Client.Send(switched.Now);
        foreach (byte[] d in first)
        {
            switched.Cross(true, d);
        }

        QuicEndpoint s = switched.Server!;
        byte[] v1Handshake = QuicWire.Long(2, QuicApi.V1, s.Scid, switched.Client.Scid, [], 0, close, QuicProtectTests.Aes128,
            new byte[32]);
        s.Receive([.. v1Handshake, .. new byte[1200 - v1Handshake.Length]], switched.Now);
        s.Receive(first[1], switched.Now);                      // a v1 Initial again: the original key, a duplicate
        byte[] v1ZeroRtt = QuicWire.Long(1, QuicApi.V1, switched.OriginalDcid, switched.Client.Scid, [], 40, close,
            QuicProtectTests.Aes128, new byte[32]);
        s.Receive(v1ZeroRtt, switched.Now);                     // 0-RTT stays in the original version: no key, dropped
        Assert.Equal(QuicApi.StateHandshake, s.State);
        switched.Run();
        Assert.True(switched.Client.State == QuicApi.StateConnected, switched.Describe());
    }

    /// <summary>The Source Connection ID forged server packets carry when no server answered yet.</summary>
    private static readonly byte[] ForgedServerId = [0xf0, 1, 2, 3, 4, 5, 6, 7];

    /// <summary>
    /// 0-RTT at a server (RFC 9001 4.1.4, 5.7): a 0-RTT packet that comes before the ClientHello is whole is held; once
    /// TLS took the hello without accepting early data the held one is freed unopened, and a later 0-RTT packet is
    /// dropped at once; a client drops any 0-RTT packet (it takes none). (M4 step 12a) Holding the early packet is RFC 9001
    /// 5.7-7's MAY, taken (retained in anticipation of the ClientHello); the client's drop is 5.6-8#2 and #3's (no 0-RTT
    /// packet decrypted, every one discarded).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.1.4-3#1", "RFC9001-5.7-7", "RFC9001-5.6-8#2", "RFC9001-5.6-8#3")]
    public void HoldsAndFreesEarlyDataItCannotOpen()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        byte[] close = [0x1c, 0x0a, 0x00, 0x00, .. new byte[28]];
        // (the flight's own Destination ID: the link learns it only from what crossed)
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        byte[] zeroRtt = QuicWire.Long(1, QuicApi.V1, odcid, link.Client.Scid, [], 50, close, QuicProtectTests.Aes128,
            new byte[32]);
        link.Cross(true, [.. flight[0][..1200], .. zeroRtt]);   // the hello's first half, and 0-RTT behind it
        Assert.Equal(QuicApi.StateHandshake, link.Server!.State);
        int* held = (int*)(link.Server.Connection + HeldCountOffset);
        Assert.Equal(1, *held);                                 // (the layout's guard: the one 0-RTT packet)
        link.Cross(true, flight[1]);                            // the hello whole: TLS takes it, no early data
        Assert.Equal(0, *held);                                 // freed unopened: its key can no longer come
        link.Server.Receive([.. flight[1], .. zeroRtt], link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Server.State);
        link.Client.Receive(QuicWire.Long(1, QuicApi.V1, link.Client.Scid, link.Server.Scid, [], 0, close, QuicProtectTests.Aes128,
            new byte[32]), link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Client.State);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
    }

    /// <summary>
    /// The held packets' limits and passes (RFC 9001 4.1.4; ha_quic_release): a client's 0-RTT packets are dropped, not
    /// held; a packet longer than a slot is not held, the fifth of five is not (four slots), a second goes to the next
    /// free slot - the Handshake ACK then acknowledges exactly the packets that were held and taken; a held 1-RTT packet in the slot before a
    /// held Handshake packet is taken on a second pass - the Handshake packet's Finished brings its key; and a datagram
    /// that drains the client leaves its held packets unopened.
    /// (M4 step 12a) Those it cannot hold are dropped: RFC 9000 5.2.1-2#1's other way.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.1.4-3#1")]
    [Requirement("RFC9000-5.2.1-2#1")]
    public void HoldsWithinItsSlotsAndReleasesInPasses()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(client, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var fake = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id)));
        fake.Answer(flight, odcid, endpoint.Scid);
        (byte[] hello, byte[] rest, byte[] write, byte[] read, int suite) = fake.Last;
        (int answer1, byte[] app, uint appSuite) = TlsQuic.Secret(fake.Tls.ConnectionPointer, 3, 1);
        Assert.True(answer1 > 0);
        // four 0-RTT packets first, which a client takes none of: dropped, never held (they would fill every slot)
        for (ulong pn = 0; pn < 4; pn++)
        {
            endpoint.Receive(QuicWire.Long(1, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], pn, [0x01, .. new byte[31]],
                QuicProtectTests.Aes128, new byte[32]), 1_005_000);
        }

        static byte[] Crypto(byte[] data) => [0x06, 0x00, .. TlsQuic.Varint((ulong)data.Length), .. data];
        byte[] oneRtt = QuicWire.Short(QuicApi.V1, endpoint.Scid, 0, [0x01, .. new byte[31]], (int)appSuite, app[..answer1]);
        byte[] handshake = QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 0, Crypto(rest), suite, write);
        byte[] big = QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 9, new byte[1600], suite, write);
        endpoint.Receive(oneRtt, 1_010_000);                    // slot 0
        endpoint.Receive(handshake, 1_010_000);                 // slot 1
        endpoint.Receive(big, 1_010_000);                       // longer than a slot: not held
        for (ulong pn = 20; pn < 23; pn++)                      // slots 2 and 3, then none free
        {
            endpoint.Receive(QuicWire.Long(2, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], pn, [0x01, .. new byte[31]], suite, write),
                1_010_000);
        }

        byte[] initial = QuicWire.InitialSecrets(QuicApi.V1, odcid).Server;
        endpoint.Receive(QuicWire.Long(0, QuicApi.V1, endpoint.Scid, ForgedServer.Id, [], 0, Crypto(hello), QuicProtectTests.Aes128,
            initial), 1_020_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.NotEqual(ulong.MaxValue, endpoint.Deadline());   // the held 1-RTT PING was taken: an ACK owed
        // the held Handshake packets taken were the flight (0) and the two PINGs that found slots (20, 21) - not the one
        // too long for a slot (9) nor the one past the four slots (22)
        SortedSet<ulong>? acked = null;
        foreach (byte[] d in endpoint.Send(1_020_000))
        {
            foreach ((byte[] packet, QuicModel.Header h) in Packets(d, ForgedServer.Id.Length).Where(x => x.Header.Type == 2))
            {
                acked = Acknowledged(Frames(packet, h, 2, suite, read).Frames.Single(f => f.Type is 0x02 or 0x03));
            }
        }

        Assert.Equal(new SortedSet<ulong> { 0, 20, 21 }, acked);

        using var other = QuicEndpoint.Connect(client, 2_000_000);
        List<byte[]> second = other.Send(2_000_000);
        byte[] odcid2 = QuicModel.ReadHeader(second[0], 8)!.Dcid;
        using var fake2 = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid2), (0x0f, ForgedServer.Id)));
        fake2.Answer(second, odcid2, other.Scid);
        (_, byte[] rest2, byte[] write2, _, int suite2) = fake2.Last;
        other.Receive(QuicWire.Long(2, QuicApi.V1, other.Scid, ForgedServer.Id, [], 0, Crypto(rest2), suite2, write2), 2_010_000);
        byte[] initial2 = QuicWire.InitialSecrets(QuicApi.V1, odcid2).Server;
        other.Receive(QuicWire.Long(0, QuicApi.V1, other.Scid, ForgedServer.Id, [], 0, [0x1c, 0x0a, 0x00, 0x00, .. new byte[28]],
            QuicProtectTests.Aes128, initial2), 2_020_000);
        Assert.Equal(QuicApi.StateDraining, other.State);
    }

    /// <summary>
    /// Coalesced packets and IDs at the edges of the datagram walk (RFC 9000 12.2, 7.2): a long header packet followed by a
    /// header cut short (the walk stops: the first is taken); a second packet whose Destination ID differs in length
    /// (ignored); a long header of a version the library does not speak (ignored); a server's long header from a Source
    /// ID of another length (7.2-7: dropped); a second HANDSHAKE_DONE (let be); a server's packets to the original ID when
    /// its own IDs are shorter, to an unknown ID, and to a zero-length one.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-12.2-4#3", "RFC9000-7.2-7")]
    public void WalksDatagramsAtTheirEdges()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, cidLength: 4);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
        byte[] initial = QuicWire.InitialSecrets(QuicApi.V1, link.OriginalDcid).Server;
        byte[] close = [0x1c, 0x0a, 0x00, 0x00, .. new byte[28]];
        byte[] Initial(byte[] dcid, byte[] scid, ulong pn, byte[] payload) =>
            QuicWire.Long(0, QuicApi.V1, dcid, scid, [], pn, payload, QuicProtectTests.Aes128, initial);
        link.Client.Receive([.. Initial(link.Client.Scid, link.Server!.Scid, 60, [0x01, .. new byte[31]]), 0xC0, 0x00], link.Now);
        link.Client.Receive([.. Initial(link.Client.Scid, link.Server.Scid, 61, [0x01, .. new byte[31]]),
            .. Initial(link.Client.Scid[..7], link.Server.Scid, 62, close)], link.Now);
        link.Client.Receive([0xC0, 0x1a, 0x2a, 0x3a, 0x4a, 8, .. link.Client.Scid, 4, 1, 2, 3, 4, .. new byte[40]], link.Now);
        link.Client.Receive(Initial(link.Client.Scid, [1, 2, 3], 63, close), link.Now);
        link.Client.Receive(ToClient(link, 1, 0x1e), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        // the server's own IDs are 4 octets: the client's first ID (8) is matched as the original
        byte[] clientInitial = QuicWire.InitialSecrets(QuicApi.V1, link.OriginalDcid).Client;
        byte[] late = QuicWire.Long(0, QuicApi.V1, link.OriginalDcid, link.Client.Scid, [], 70, [0x01, .. new byte[31]],
            QuicProtectTests.Aes128, clientInitial);
        link.Server.Receive([.. late, .. new byte[1200 - late.Length]], link.Now);
        byte[] stranger = QuicWire.Long(0, QuicApi.V1, [1, 2, 3, 4, 5, 6, 7], link.Client.Scid, [], 71, close, QuicProtectTests.Aes128,
            clientInitial);
        link.Server.Receive([.. stranger, .. new byte[1200 - stranger.Length]], link.Now);
        // an Initial to a zero-length ID: no ID of the server's (no Retry gave one either), and not the original
        byte[] noId = QuicWire.Long(0, QuicApi.V1, [], link.Client.Scid, [], 72, close, QuicProtectTests.Aes128, clientInitial);
        link.Server.Receive([.. noId, .. new byte[1200 - noId.Length]], link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Server.State);
    }

    /// <summary>A packet whose Length leaves too few octets for header protection's sample is dropped (RFC 9001 5.4.2) and
    /// the client goes on.</summary>
    [Fact]
    [Requirement("RFC9001-5.4.2-3")]
    public void DropsAPacketTooShortForItsSample()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Client.Send(link.Now);
        byte[] cut = [0xC1, 0, 0, 0, 1, 8, .. link.Client.Scid, 8, .. ForgedServerId, 0x00, 0x05, 0, 0, 1, 2, 3];
        link.Client.Receive(cut, link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Client.State);
        Assert.Empty(link.Client.Events);
    }

    /// <summary>
    /// A client whose random source fails when a Version Negotiation makes it start again - at the new first flight's ID
    /// (the first draw after its start), or at TLS's new ClientHello (the second: its random) - closes with
    /// INTERNAL_ERROR rather than starting half a new attempt.
    /// </summary>
    /// <param name="draw">The failing draw, counted after the client's start: 1 the ID, 2 TLS's.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public void ClosesWhenItCannotStartAgain(int draw)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        int draws;
        {
            var counting = new RandomScript();
            using var probe = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], random: counting);
            using QuicEndpoint e = QuicEndpoint.Connect(probe, 1000);
            draws = counting.Lengths.Count;
        }

        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], random: new RandomScript { FailAt = draws + draw });
        using QuicEndpoint endpoint = QuicEndpoint.Connect(client, 1000);
        List<byte[]> flight = endpoint.Send(1000);
        QuicModel.Header h = QuicModel.ReadHeader(flight[0], 8)!;
        byte[] vn = [0xC5, 0, 0, 0, 0, (byte)h.Scid.Length, .. h.Scid, (byte)h.Dcid.Length, .. h.Dcid, 0x6b, 0x33, 0x43, 0xcf];
        endpoint.Receive(vn, 2000);
        Assert.Equal(0x01UL, endpoint.Events.Single(e => e.Kind == QuicApi.EventClosed).A);
    }

    /// <summary>
    /// A connection keeps its first error (ha_quic_fail: only the first failure counts): a client that closed with its
    /// own error (PROTOCOL_VIOLATION) and then reads a packet whose frame does not parse (type 0x21, which no RFC
    /// assigns: FRAME_ENCODING_ERROR, RFC 9000 12.4) stays closing with the error it chose, reports no second CLOSED, and
    /// the CONNECTION_CLOSE it answers that packet with (10.2.1) still carries its own error.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2.1-5#3")]
    public void KeepsItsFirstErrorWhileClosing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.Close(0x0a, false));
        link.Client.Send(link.Now);                                  // the first CONNECTION_CLOSE
        int closed = link.Client.Events.Count(e => e.Kind == QuicApi.EventClosed);
        link.Client.Receive(ToClient(link, 1, 0x21), link.Now);
        Assert.Equal(QuicApi.StateClosing, link.Client.State);
        Assert.Equal(closed, link.Client.Events.Count(e => e.Kind == QuicApi.EventClosed));
        List<byte[]> answer = link.Client.Send(link.Now);
        byte[] datagram = Assert.Single(answer);
        (byte[] secret, int suite) = link.SealedUnder(true, 3)!.Value;
        QuicModel.Header h = QuicModel.ReadHeader(datagram, link.Server!.Scid.Length)!;
        var opened = QuicWire.Open(datagram, h.PnOffset, QuicApi.V1, suite, secret, -1);
        Assert.NotNull(opened);
        Assert.True(QuicModel.ReadFrame(opened.Value.Payload, 3, out QuicModel.Frame? frame) > 0);
        Assert.Equal((0x1cUL, 0x0aUL), ((ulong)frame!.Type, frame.V1));
    }

    /// <summary>
    /// An ACK Delay from a clock that went back (RFC 9000 13.2.5: the time since the largest acknowledged packet came,
    /// which cannot be negative): a client that took a PING at one time and sends its ACK at an earlier one reports a
    /// delay of 0, not a wrapped one; at a later time it reports the time since, in units of 2^3 microseconds (its
    /// ack_delay_exponent, the default).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.5-3")]
    public void ReportsNoAckDelayFromAClockThatWentBack()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        (byte[] secret, int suite) = link.SealedUnder(true, 3)!.Value;
        ulong Delay(ulong pn, ulong at)
        {
            link.Client.Receive(ToClient(link, pn, 0x01), link.Now);
            byte[] datagram = Assert.Single(link.Client.Send(at));
            (byte[] packet, QuicModel.Header h) = Packets(datagram, link.Server!.Scid.Length)[0];
            return Frames(packet, h, 3, suite, secret).Frames.Single(f => f.Type is 0x02 or 0x03).V2;
        }

        Assert.Equal(0UL, Delay(5, link.Now - 1000));
        Assert.Equal(8000UL / 8, Delay(7, link.Now + 8000));
    }

    /// <summary>The offset of the connection's held-packet count (include/quic/conn.inc's ha_quic_conn.held_count, a
    /// dword) - for the white-box checks, which first check the count they expect.</summary>
    private const int HeldCountOffset = 5276;

    /// <summary>
    /// After a server's first Initial, a client takes long headers from that Source ID alone (RFC 9000 7.2-7): an Initial
    /// from an ID of the same length but other octets, carrying a CONNECTION_CLOSE, is dropped unread.
    /// (M4 step 12a) The client's Destination ID followed the server's first Initial alone (RFC 9000 7.2-8#1); a later
    /// Initial with another Source ID is discarded (7.2-8#3).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.2-7")]
    [Requirement("RFC9000-7.2-8#1", "RFC9000-7.2-8#3")]
    public void DropsAnInitialFromAnotherIdOfItsLength()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        ulong t = 1_000_000;
        using var forged = new Forged(world, client, t);
        QuicEndpoint endpoint = forged.Endpoint;
        endpoint.Receive(forged.Initial(0, Forged.Crypto(0, forged.Server.Last.Initial)), t);
        byte[] other = [.. ForgedServer.Id[..^1], (byte)(ForgedServer.Id[^1] ^ 1)];
        endpoint.Receive(QuicWire.Long(0, QuicApi.V1, endpoint.Scid, other, [], 1, [0x1c, 0x0a, 0x00, 0x00, .. new byte[20]],
            QuicProtectTests.Aes128, forged.InitialSecret), t);
        Assert.Equal(QuicApi.StateHandshake, endpoint.State);
        Assert.DoesNotContain(endpoint.Events, e => e.Kind == QuicApi.EventClosed);
    }

    /// <summary>
    /// A client discards its Initial keys when it sends its first Handshake packet (RFC 9001 4.9.1): a server Initial
    /// that comes after - carrying a CONNECTION_CLOSE - is dropped, not read.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.9.1-2#1")]
    public void DropsInitialsAfterItsFirstHandshakePacket()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        ulong t = 1_000_000;
        using var forged = new Forged(world, client, t);
        QuicEndpoint endpoint = forged.Endpoint;
        (byte[] hello, byte[] rest, _, _, _) = forged.Server.Last;
        endpoint.Receive([.. forged.Initial(0, Forged.Crypto(0, hello)), .. forged.Handshake(0, Forged.Crypto(0, rest))], t);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.Contains(endpoint.Send(t), d => Packets(d, ForgedServer.Id.Length).Any(x => x.Header.Type == 2));
        endpoint.Receive(forged.Initial(1, [0x1c, 0x0a, 0x00, 0x00, .. new byte[20]]), t);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.DoesNotContain(endpoint.Events, e => e.Kind == QuicApi.EventClosed);
    }

    /// <summary>
    /// A Version Negotiation whose Supported Versions are not whole four-octet versions (RFC 9000 17.2.1) is discarded:
    /// one listing version 2 and two octets more neither starts the client again in version 2 nor ends it.
    /// </summary>
    [Fact]
    public void DiscardsAVersionNegotiationOfPartialVersions()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2]);
        using QuicEndpoint endpoint = QuicEndpoint.Connect(client, 1000);
        QuicModel.Header h = QuicModel.ReadHeader(endpoint.Send(1000)[0], 8)!;
        byte[] vn = [0xC5, 0, 0, 0, 0, (byte)h.Scid.Length, .. h.Scid, (byte)h.Dcid.Length, .. h.Dcid, 0x6b, 0x33, 0x43, 0xcf, 0x00, 0x00];
        endpoint.Receive(vn, 2000);
        Assert.Equal(QuicApi.StateHandshake, endpoint.State);
        Assert.Empty(endpoint.Events);
        Assert.All(endpoint.Send(3000), d => Assert.Equal(QuicApi.V1, BinaryPrimitives.ReadUInt32BigEndian(d.AsSpan(1))));
    }

    /// <summary>
    /// A server pads only an Initial datagram that carries an ack-eliciting Initial packet (RFC 9000 14.1-1#2): its ACK of
    /// a ClientHello's first half - the hello held whole before TLS takes it, nothing else to send - goes alone in a
    /// datagram of a few dozen octets, its amplification allowance (8.1) kept for its flight.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-14.1-1#2")]
    public void PadsOnlyAckElicitingInitialsAtAServer()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        List<byte[]> flight = link.Client.Send(link.Now);
        link.Cross(true, flight[0]);
        byte[] ack = Assert.Single(link.Server!.Send(link.Now));
        Assert.InRange(ack.Length, 40, 120);
        QuicWire.Packet initial = Assert.Single(QuicWire.Read(ack, false, link, link.InitialIds, link.Client.Scid.Length,
            new QuicWire.Track()));
        Assert.Equal(0, initial.Header.Type);
        Assert.All(initial.Frames, f => Assert.True(f.Type is 0x02 or 0x03 or 0x00, $"frame {f.Type}"));
    }

    /// <summary>
    /// A server coalesces its Initial and Handshake packets (RFC 9000 12.2; RFC 9001 4-3), each Handshake packet after
    /// the ServerHello's last octet (M4 step 12c: the client opens no Handshake packet before the whole ServerHello -
    /// quic_send.asm's header): an X25519 share's ServerHello, 90 octets, ends in the first datagram's Initial packet, and
    /// the whole Handshake flight follows it there; a hybrid share's, 1,178 octets, fills the first datagram's Initial
    /// packet alone and ends in the second's, which the Handshake flight follows. (Before 12c the hybrid's first datagram
    /// left a Handshake packet 96 octets behind part of the ServerHello: the client could only hold it until the second
    /// came, and a capture's decoder - the QUIC interop runner's - could not open it.) Over every datagram of the
    /// server's, no Handshake or 1-RTT packet comes before a flight it needs.
    /// </summary>
    /// <param name="group">The client's one group, and its share's.</param>
    /// <param name="layout">The packet types of the server's first flight's datagrams (the server's datagrams before the
    /// client's next), "/" between datagrams.</param>
    [Theory]
    [InlineData(TlsEngine.X25519, "0,2")]
    [InlineData(TlsEngine.X25519MlKem768, "0/0,2")]
    [Requirement("RFC9001-4-3")]
    public void CoalescesItsFirstFlight(ushort group, string layout)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, clientTls: c =>
        {
            c->Groups[0] = group;
            c->GroupCount = 1;
            c->ShareCount = 1;
        });
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
        List<byte[]> served = [.. link.Wire.Where(w => !w.FromClient).Select(w => w.Datagram)];
        List<byte[]> flight = [.. link.Wire.SkipWhile(w => w.FromClient).TakeWhile(w => !w.FromClient).Select(w => w.Datagram)];
        Assert.Equal(layout, string.Join("/", flight.Select(d =>
            string.Join(",", Packets(d, link.Client.Scid.Length).Select(x => x.Header.Type)))));
        link.Capture();
        var track = new QuicWire.Track();
        List<QuicWire.Packet> packets = [.. served.SelectMany(d => QuicWire.Read(d, false, link, link.InitialIds, link.Client.Scid.Length, track))];
        Assert.Null(QuicWire.FlightBeforeLaterPackets(packets));
        // The packet that took a datagram's rest filled it with its flight: no PADDING in the hybrid's first Initial packet
        // (its CRYPTO frame measured again to the rest's end, not left at the reserve's).
        Assert.DoesNotContain(packets[0].Frames, f => f.Type == 0x00);
    }

    /// <summary>
    /// (M4 step 12c) A server's 0.5-RTT data waits for its Handshake flight's last octet (quic_send.asm's rule of a flight
    /// before the packets that need it: the client opens no 1-RTT packet before the server's Finished - RFC 8446 7.1's key
    /// schedule): with an X25519 share (a ServerHello of 90 octets) and a leaf with two certificates after it, the
    /// Handshake flight overflows the first datagram's room after the Initial packet, so that datagram's Handshake packet
    /// takes the datagram's rest; the 1-RTT packet - the server's application wrote on a stream of its own as the client's
    /// flight came - goes in the second datagram, behind the flight's end. (Before, the first datagram's Handshake packet
    /// left a 1-RTT packet 96 octets the client could only hold until the second came.) Delivered, the handshake completes
    /// and the client reads the stream.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4-3")]
    public void SendsOneRttPacketsAfterItsHandshakeFlight()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] leaf = QuicWorld.P256.Certificate;
        using var server = new QuicSide(world, true, chain: [leaf, leaf]);
        using var client = new QuicSide(world, false, clientTls: c =>
        {
            c->Groups[0] = TlsEngine.X25519;
            c->GroupCount = 1;
            c->ShareCount = 1;
        });
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        long id = link.Server!.OpenStream(unidirectional: true);
        Assert.True(id >= 0, $"stream {id}");
        Assert.Equal(0, link.Server.Write((ulong)id, "an answer at 0.5-RTT"u8.ToArray(), fin: true));
        List<byte[]> flight = link.Server.Send(link.Now);
        link.Capture();
        var track = new QuicWire.Track();
        List<List<QuicWire.Packet>> read = [.. flight.Select(d => QuicWire.Read(d, false, link, link.InitialIds, link.Client.Scid.Length, track))];
        Assert.Equal("0,2/2,3", string.Join("/", read.Select(ps => string.Join(",", ps.Select(p => p.Header.Type)))));
        Assert.Null(QuicWire.FlightBeforeLaterPackets([.. read.SelectMany(x => x)]));
        foreach (byte[] d in flight)
        {
            link.Cross(false, d);
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal("an answer at 0.5-RTT"u8.ToArray(), link.Client.Delivered((ulong)id).Data);
    }

    /// <summary>
    /// A server takes no 1-RTT packet before its handshake completes (RFC 9001 5.7-4#1), though TLS gave it the 1-RTT
    /// read secret with its own flight: a client 1-RTT packet carrying a CONNECTION_CLOSE that comes before the client's
    /// Finished is held (5.7-4#2), and read once the Finished completes the handshake - the server reports CONNECTED,
    /// then CLOSED.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-5.7-4#1", "RFC9001-5.7-4#2")]
    public void HoldsOneRttPacketsUntilItsHandshakeCompletes()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        List<byte[]> fromServer = [];
        for (int round = 0; round < 4; round++)
        {
            fromServer.AddRange(link.Server!.Send(link.Now));
        }

        foreach (byte[] d in fromServer)
        {
            link.Cross(false, d);
        }

        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        link.Capture();
        (byte[] secret, int suite) = link.Secrets[(true, 3, true)];
        byte[] close = QuicWire.Short(QuicApi.V1, link.Server!.Scid, 100, [0x1c, 0x0a, 0x00, 0x00, .. new byte[28]], suite, secret);
        link.Server.Receive(close, link.Now);
        Assert.Equal(QuicApi.StateHandshake, link.Server.State);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d);
        }

        Assert.Equal([QuicApi.EventConnected, QuicApi.EventClosed], link.Server.Events.Select(e => e.Kind));
        Assert.Equal(QuicApi.StateDraining, link.Server.State);
    }

    /// <summary>The offset of the connection's packet number spaces (include/quic/conn.inc's ha_quic_conn.spaces) - for
    /// the white-box tests, which check what they find there before they change it.</summary>
    private const int SpacesOffset = 4160;

    /// <summary>A space's octets (ha_quic_space_size); its .next_pn first, .largest_acked at 8.</summary>
    private const int SpaceSize = 104;

    /// <summary>The offset of the write keys by level (ha_quic_conn.keys_tx).</summary>
    private const int KeysTxOffset = 4720;

    /// <summary>A client and a forged server's flight (the step 3 TLS server behind packets the test seals), its Initial
    /// taken: what the tests that number the server's packets themselves start from.</summary>
    private sealed class Forged : IDisposable
    {
        /// <summary>The client's connection.</summary>
        public QuicEndpoint Endpoint { get; }

        /// <summary>The forged server.</summary>
        public ForgedServer Server { get; }

        /// <summary>The client's first Destination ID (the Initial keys' input).</summary>
        public byte[] Odcid { get; }

        /// <summary>The server's Initial write secret.</summary>
        public byte[] InitialSecret { get; }

        /// <summary>Starts the client, answers its first flight with the forged server's.</summary>
        /// <param name="world">The world.</param>
        /// <param name="client">The client's side.</param>
        /// <param name="now">The client's start.</param>
        /// <param name="chain">The server's chain after its leaf (null: the leaf alone).</param>
        public Forged(QuicWorld world, QuicSide client, ulong now, IReadOnlyList<byte[]>? chain = null)
        {
            Endpoint = QuicEndpoint.Connect(client, now);
            List<byte[]> flight = Endpoint.Send(now);
            Odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
            Server = new ForgedServer(world, TlsQuic.Parameters((0x00, Odcid), (0x0f, ForgedServer.Id)), chain);
            Server.Answer(flight, Odcid, Endpoint.Scid);
            InitialSecret = QuicWire.InitialSecrets(QuicApi.V1, Odcid).Server;
        }

        /// <summary>A CRYPTO frame.</summary>
        /// <param name="offset">Its offset.</param>
        /// <param name="data">Its octets.</param>
        /// <returns>The frame.</returns>
        public static byte[] Crypto(int offset, byte[] data) =>
            [0x06, .. TlsQuic.Varint((ulong)offset), .. TlsQuic.Varint((ulong)data.Length), .. data];

        /// <summary>A server Initial packet to the client.</summary>
        /// <param name="pn">Its number.</param>
        /// <param name="frames">Its frames.</param>
        /// <returns>The packet.</returns>
        public byte[] Initial(ulong pn, byte[] frames) =>
            QuicWire.Long(0, QuicApi.V1, Endpoint.Scid, ForgedServer.Id, [], pn, frames, QuicProtectTests.Aes128, InitialSecret);

        /// <summary>A server Handshake packet to the client.</summary>
        /// <param name="pn">Its number.</param>
        /// <param name="frames">Its frames.</param>
        /// <returns>The packet.</returns>
        public byte[] Handshake(ulong pn, byte[] frames) =>
            QuicWire.Long(2, QuicApi.V1, Endpoint.Scid, ForgedServer.Id, [], pn, frames, Server.Last.Suite, Server.Last.WriteSecret);

        /// <summary>Frees the client and the server.</summary>
        public void Dispose()
        {
            Endpoint.Dispose();
            Server.Dispose();
        }
    }

    /// <summary>
    /// A number below every range when the ranges are full (RFC 9000 13.2.3: a receiver keeps the largest, and may drop
    /// the lowest ranges): a client whose Handshake space holds 32 ranges - a forged server's Handshake packets numbered
    /// 100, 102, ... 162 - takes packet 50, which fits under none: nothing is kept of it but the floor, which rises past
    /// it to 51; packets 40 and 50 again, under the floor now, are not taken (12.3: not certain they are new - their
    /// CONNECTION_CLOSEs are not acted on). The client's Handshake ACK acknowledges the 32 ranges, and neither 50 nor 40.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.3-6", "RFC9000-12.3-11#1", "RFC9000-13.2.3-5")]
    public void KeepsAFloorUnderFullRanges()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        ulong t = 1_000_000;
        using var forged = new Forged(world, client, t);
        QuicEndpoint endpoint = forged.Endpoint;
        (byte[] hello, byte[] rest, _, byte[] read, int suite) = forged.Server.Last;
        endpoint.Receive([.. forged.Initial(0, Forged.Crypto(0, hello)), .. forged.Handshake(100, Forged.Crypto(0, rest))], t);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        for (ulong pn = 102; pn <= 162; pn += 2)
        {
            endpoint.Receive(forged.Handshake(pn, [0x01, .. new byte[20]]), t);
        }

        endpoint.Receive(forged.Handshake(50, [0x01, .. new byte[20]]), t);
        endpoint.Receive(forged.Handshake(40, [0x1c, 0x0a, 0x00, 0x00, .. new byte[20]]), t);
        endpoint.Receive(forged.Handshake(50, [0x1c, 0x0a, 0x00, 0x00, .. new byte[20]]), t);   // 50 again: under the floor
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        SortedSet<ulong>? acked = null;
        foreach (byte[] d in endpoint.Send(t))
        {
            foreach ((byte[] packet, QuicModel.Header h) in Packets(d, ForgedServer.Id.Length).Where(x => x.Header.Type == 2))
            {
                acked = Acknowledged(Frames(packet, h, 2, suite, read).Frames.Single(f => f.Type is 0x02 or 0x03));
            }
        }

        Assert.NotNull(acked);
        Assert.Equal(Enumerable.Range(0, 32).Select(i => 100UL + (2UL * (ulong)i)), acked);
    }

    /// <summary>
    /// The sent records' ring (ha_quic_sent; 16 for Initial packets): a client that answers 17 forged Initial PINGs, each
    /// with an ACK in an Initial of its own (13.2.1: an Initial at once), sends past the ring - its oldest records go - and
    /// every answer still goes out first in its call, each acknowledging its PING. (M4 step 5a) A record pushed out before
    /// anything released it is taken for lost - one no ring holds could never be acknowledged or declared lost later - so
    /// once the ring is full the ClientHello's packets, the oldest, go first and their CRYPTO octets are sent again from
    /// offset 0, after the answers that pushed them out (the forged server never acknowledged them).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.1-2")]
    public void SendsPastItsInitialRecordRing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        ulong t = 1_000_000;
        using var forged = new Forged(world, client, t);
        QuicEndpoint endpoint = forged.Endpoint;
        byte[] clientInitial = QuicWire.InitialSecrets(QuicApi.V1, forged.Odcid).Client;
        List<ulong> resent = [];
        for (ulong pn = 0; pn < 17; pn++)
        {
            endpoint.Receive(forged.Initial(pn, [0x01, .. new byte[20]]), t + pn);
            // (M4 step 5b: each answer is a client's Initial, padded to 1,200 octets and so in flight - the forged server
            // acknowledging none, seventeen of them pass the initial window; the ring is this test's subject, not the window)
            QuicCc.Unhold(endpoint, t + pn);
            List<byte[]> sent = endpoint.Send(t + pn);
            Assert.NotEmpty(sent);
            (byte[] packet, QuicModel.Header h) = Packets(sent[0], ForgedServer.Id.Length)[0];
            Assert.Equal(0, h.Type);
            QuicModel.Frame ack = Frames(packet, h, 0, QuicProtectTests.Aes128, clientInitial).Frames.First(f => f.Type is 0x02 or 0x03);
            Assert.Equal(pn, ack.V1);
            foreach (byte[] d in sent.Skip(1))
            {
                (byte[] more, QuicModel.Header mh) = Packets(d, ForgedServer.Id.Length)[0];
                Assert.Equal(0, mh.Type);
                resent.AddRange(Frames(more, mh, 0, QuicProtectTests.Aes128, clientInitial).Frames.Where(f => f.Type == 0x06)
                    .Select(f => f.V1));
            }
        }

        Assert.NotEmpty(resent);
        Assert.Equal(0UL, resent[0]);
    }

    /// <summary>
    /// The first datagram a client sends after a server's flight carries an Initial (its ACK), a Handshake packet (its
    /// ACK and Finished) and - for two 0.5-RTT packets that came with the flight (13.2.2-4: a second ack-eliciting
    /// packet, an ACK at once) - a 1-RTT ACK; a datagram with an Initial is padded to 1,200 octets (RFC 9000 14.1), and
    /// the padding is the last packet's: the 1-RTT packet fills the datagram.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-14.1-1#1", "RFC9000-12.2-4#3")]
    public void PadsItsFirstHandshakeDatagramInItsLastPacket()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        ulong t = 1_000_000;
        using var forged = new Forged(world, client, t);
        QuicEndpoint endpoint = forged.Endpoint;
        (byte[] hello, byte[] rest, _, _, _) = forged.Server.Last;
        (int length, byte[] app, uint appSuite) = TlsQuic.Secret(forged.Server.Tls.ConnectionPointer, 3, 1);
        Assert.True(length > 0);
        byte[] Ping(ulong pn) => QuicWire.Short(QuicApi.V1, endpoint.Scid, pn, [0x01, .. new byte[31]], (int)appSuite, app[..length]);
        endpoint.Receive([.. forged.Initial(0, Forged.Crypto(0, hello)), .. forged.Handshake(0, Forged.Crypto(0, rest)), .. Ping(0)], t);
        endpoint.Receive(Ping(1), t);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        byte[] datagram = endpoint.Send(t)[0];
        Assert.Equal(QuicApi.MinDatagram, datagram.Length);
        List<(byte[] Packet, QuicModel.Header Header)> packets = Packets(datagram, ForgedServer.Id.Length);
        Assert.Equal([0, 2, 3], packets.Select(x => x.Header.Type));
        Assert.True(packets[2].Packet.Length > 30, $"{packets[2].Packet.Length}");   // it took the fill
    }

    /// <summary>
    /// A packet number far past the largest the peer acknowledged takes four octets (RFC 9000 17.1: a size that represents
    /// more than twice the range in flight) - as every number does since M4 step 12a (RFC 9001 9.5-2: HA_QUIC_PN_OCTETS),
    /// so here it is the receiver's side that counts: the client's 1-RTT space moved on to 2^26 (white-box: what 2^26 packets sent
    /// would leave, checked first to be the small count the handshake left), its ACK goes out with a four-octet number
    /// that a reader decodes as 2^26, and the server opens it too: the ACK inside acknowledges the test's forged packet 5,
    /// which the server never sent, and the server closes for it (13.1: PROTOCOL_VIOLATION, in an ACK frame) - which it
    /// could only do having decoded the number (a wrong one fails the AEAD, and the packet is dropped unread).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-17.1-4#1")]
    public void SendsFourOctetPacketNumbers()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        ulong* space = (ulong*)(link.Client.Connection + SpacesOffset + (2 * SpaceSize));
        Assert.InRange(space[0], 1UL, 16UL);                           // .next_pn: the layout's guard
        Assert.True(space[1] == ulong.MaxValue || space[1] < 16, $"{space[1]}");   // .largest_acked
        space[0] = 1UL << 26;
        link.Client.Receive(ToClient(link, 5, 0x01), link.Now);         // out of order: an ACK at once
        byte[] datagram = Assert.Single(link.Client.Send(link.Now));
        (byte[] secret, int suite) = link.SealedUnder(true, 3)!.Value;
        (byte[] packet, QuicModel.Header h) = Packets(datagram, link.Server!.Scid.Length)[0];
        (_, ulong pn, int pnLength) = Frames(packet, h, 3, suite, secret);
        Assert.Equal((1UL << 26, 4), (pn, pnLength));
        link.Server.Receive(datagram, link.Now);
        QuicSeen closed = Assert.Single(link.Server.Events, e => e.Kind == QuicApi.EventClosed);
        // (M4 step 5b: an ACK_ECN frame, 0x03 - the link carried the server's ECT(0) marks, which the client counts)
        Assert.Equal((0x0aUL, 0x03UL), (closed.A, closed.B));
    }

    /// <summary>
    /// AES-GCM's confidentiality limit (RFC 9001 6.6: 2^23 packets under one key): a client whose 1-RTT key has sealed
    /// 2^23 packets (white-box, the count checked first to be what the handshake left) seals nothing more under it. Since
    /// M4 step 4d the ACK it owes still goes, under the next generation's key: the key update (6.6-4#3: started from
    /// 2^23 - 2^16 on; QuicKeyUpdateTests) put that key in the write slot before anything was sealed - Key Phase 1, the
    /// slot's count that key's own, 1 -, and the packets after go under it too (its count 2), the read side still the
    /// server's first generation until the server answers.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-6.6-4#1", "RFC9001-6.6-4#2")]
    public void StopsSealingAtTheAesGcmLimit()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        QuicKey* key = *(QuicKey**)(link.Client.Connection + KeysTxOffset + (3 * 8));
        Assert.Equal(0x1301u, key->Suite);                              // the layout's guard: AES-128-GCM
        Assert.InRange(key->Sealed, 1UL, 16UL);
        Assert.Equal(0, QuicKeys.WritePhase(link.Client));
        key->Sealed = 1UL << 23;
        link.Client.Receive(ToClient(link, 5, 0x01), link.Now);         // an ACK owed at once
        Assert.Single(link.Client.Send(link.Now));
        Assert.Equal((1, 0, 1UL), (QuicKeys.WritePhase(link.Client), QuicKeys.ReadPhase(link.Client), key->Sealed));
        link.Client.Receive(ToClient(link, 7, 0x01), link.Now);
        Assert.Single(link.Client.Send(link.Now));
        Assert.Equal(2UL, key->Sealed);
    }

    /// <summary>
    /// The CRYPTO ring (RFC 9000 19.6, 7.5) under a forged server's Handshake flight of about 15 KB - its leaf and a long
    /// chain - cut into frames sent out of order: a frame stored below a later one already held; a frame that continues
    /// the stream, after which the ring drains up to a gap and stops; a held frame that wraps the 4,096-octet ring's end,
    /// drained in two runs; a frame that continues the stream over a held one (the held copy's bits cleared: left set,
    /// the ring would later read them as the octets of an offset 4,096 on, and give TLS stale octets - here 9,100 to
    /// 9,196, where a later frame is held up to 9,100); a frame held that ends exactly 4,096 octets past the stream's
    /// end (the room, taken); a frame of 4,200 octets that continues the stream past what the ring holds while that one
    /// waits (the clear capped at the ring). The client takes the flight whole and connects.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.5-2#1")]
    public void WrapsAndClearsItsCryptoRing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        byte[] leaf = QuicWorld.P256.Certificate;
        ulong t = 1_000_000;
        using var forged = new Forged(world, client, t, Enumerable.Repeat(leaf, (14_000 / leaf.Length) + 1).ToArray());
        QuicEndpoint endpoint = forged.Endpoint;
        (byte[] hello, byte[] rest, _, _, _) = forged.Server.Last;
        Assert.True(rest.Length > 13_400, $"{rest.Length}");
        endpoint.Receive(forged.Initial(0, Forged.Crypto(0, hello)), t);
        ulong pn = 0;
        void Send(int from, int to) => endpoint.Receive(forged.Handshake(pn++, Forged.Crypto(from, rest[from..to])), t);
        Send(0, 1000);          // the stream's start
        Send(3000, 3500);       // held
        Send(2000, 2500);       // held, below what is held already
        Send(1000, 2000);       // continues: drains 2000..2500, then stops at the gap
        Send(2500, 3000);       // continues: drains 3000..3500
        Send(3600, 4400);       // held across the ring's end (4,096)
        Send(3500, 3600);       // continues: drains the held frame in two runs
        Send(5000, 5100);       // held (ring 904..1003)
        Send(4400, 6000);       // continues over it: its bits cleared
        Send(9000, 9100);       // held (ring 808..907, beside the cleared 908..1003)
        Send(6000, 9000);       // continues: drains 9000..9100 and stops (908 is clear)
        Send(13_096, 13_196);   // held, ending at 9,100 + 4,096: exactly the room
        Send(9100, 13_300);     // 4,200 octets continuing past the ring's room while 13,096..13,196 waits
        Send(13_300, rest.Length);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.DoesNotContain(endpoint.Events, e => e.Kind == QuicApi.EventClosed);
    }
}
