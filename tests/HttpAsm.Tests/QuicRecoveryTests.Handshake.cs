// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// Loss recovery during the handshake (M4 step 5a; RFC 9002 6.2.1-6.2.4, 6.4): probes in every space with packets in flight,
/// the PTO's first period from kInitialRtt, the client's anti-deadlock PTO in both its forms, a server its amplification
/// limit holds arming none until a datagram lifts it, the spaces whose keys go forgotten with their timers and backoff,
/// every flight of the handshake lost once and recovered - and a whole connection over a lossy link.
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>A certificate chain long enough that the server's first flight passes the amplification limit of the client's
    /// first datagrams on its own: the P-256 leaf repeated (the client checks no chain in these tests).</summary>
    /// <returns>The certificates after the leaf.</returns>
    private static byte[][] LongChain()
    {
        byte[] leaf = QuicWorld.P256.Certificate;
        return Enumerable.Repeat(leaf, (9000 / leaf.Length) + 1).ToArray();
    }

    /// <summary>The packets of datagrams a side sent, opened with the tests' reader once the link captured both sides'
    /// secrets as they stand.</summary>
    /// <param name="link">The link.</param>
    /// <param name="fromClient">The client sent them.</param>
    /// <param name="datagrams">The datagrams.</param>
    /// <param name="cidLength">The receiver's connection ID length (the short header's Destination ID).</param>
    /// <returns>The packets, in order.</returns>
    private static List<QuicWire.Packet> Read(QuicLink link, bool fromClient, IEnumerable<byte[]> datagrams, int cidLength = 8)
    {
        link.Capture();
        var track = new QuicWire.Track();
        return [.. datagrams.SelectMany(d => QuicWire.Read(d, fromClient, link, link.InitialIds, cidLength, track))];
    }

    /// <summary>(M4 step 12c) Datagrams as an assertion's message tells them: each one's octets, then each packet's type,
    /// number and frames (CRYPTO with its offset and octets, PADDING runs counted) - what a layout assertion failed on.</summary>
    /// <param name="link">The link (its secrets: <see cref="Read"/>'s).</param>
    /// <param name="fromClient">The client sent them.</param>
    /// <param name="datagrams">The datagrams.</param>
    /// <returns>One line per datagram.</returns>
    private static string Layout(QuicLink link, bool fromClient, IEnumerable<byte[]> datagrams)
    {
        link.Capture();
        var track = new QuicWire.Track();
        return string.Join(" | ", datagrams.Select(d => $"{d.Length}: " + string.Join("; ",
            QuicWire.Read(d, fromClient, link, link.InitialIds, 8, track).Select(p => $"type {p.Header.Type} pn {p.Pn} [" +
                string.Join(",", p.Frames.Where(f => f.Type != 0x00).Select(f => f.Type == 0x06 ? $"CRYPTO {f.V1}+{f.Data?.Length ?? 0}" : $"{f.Type:x}"))
                + $"{(p.Frames.Any(f => f.Type == 0x00) ? ",PADDING" : "")}]"))));
    }

    /// <summary>
    /// The PTO across spaces (RFC 9002 6.2.1, 6.2.4): the server's first flight, an Initial and a Handshake packet sent
    /// together, is lost. With no RTT sample yet its period comes from kInitialRtt, 333 ms, and half that as its variance
    /// (6.2.2-1#2: 333 + 4 x 166.5 = 999 ms); the timer is the earlier of the two spaces' (6.2.1-6), the Application
    /// space's - nothing in it - out of it. At expiry the Initial space, whose PTO it was, owes two probes and the
    /// Handshake space one (6.2.4-2: ack-eliciting packets from the other spaces with packets in flight), each carrying its
    /// space's CRYPTO octets again from offset 0; the backoff is 1. Delivered, the probes complete the handshake. (M4 step
    /// 12a) CRYPTO data goes again at its own level (RFC 9001 4.9-2), and a probe of a level the server has moved past
    /// carries PADDING beside it, its datagram's 1,200 octets (4.9-4#2). (M4 step 12c) Since the rule of a flight before
    /// the packets that need it (quic_send.asm's header): the ServerHello - the hybrid share's, 1,178 octets - fills the
    /// first probe datagram's Initial packet and ends in the second's, and only then does the Handshake probe follow, in
    /// that second datagram; it is the datagram's last packet, so the padding is its own - Handshake a level the server has
    /// moved past too, holding the 1-RTT keys since its flight. (Before, the first datagram's Initial packet left the
    /// Handshake probe 96 octets the client could not open before the second datagram, and the second's Initial packet,
    /// last, took the padding.)
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.1-6", "RFC9002-6.2.4-2", "RFC9002-6.2.2-1#2", "RFC9001-4.9-2", "RFC9001-4.9-4#2")]
    public void ProbesEverySpaceWithPacketsInFlight()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        QuicEndpoint s = link.Server!;
        ulong sentAt = link.Now;
        Assert.NotEmpty(s.SendAll(link.Now));                       // the flight, lost
        Assert.True(QuicLoss.ElicitingCount(s, QuicLoss.Initial) > 0 && QuicLoss.ElicitingCount(s, QuicLoss.Handshake) > 0);
        Assert.Equal(999_000UL, Period(s, QuicLoss.Initial, 0));
        Assert.Equal(sentAt + 999_000, QuicLoss.Timer(s));
        link.Now = QuicLoss.Timer(s);
        s.Expire(link.Now);
        Assert.Equal(1u, QuicLoss.PtoCount(s));
        Assert.Equal((2, 1, 0), (QuicLoss.Probes(s, QuicLoss.Initial), QuicLoss.Probes(s, QuicLoss.Handshake),
            QuicLoss.Probes(s, QuicLoss.Application)));
        List<(byte[] Datagram, QuicPath Path)> probes = s.SendAll(link.Now);
        List<QuicWire.Packet> packets = Read(link, false, probes.Select(x => x.Datagram));
        string layout = Layout(link, false, probes.Select(x => x.Datagram));
        Assert.True(packets.Any(p => p.Header.Type == 0 && p.Frames.Any(f => f.Type == 0x06 && f.V1 == 0)), layout);
        Assert.True(packets.Any(p => p.Header.Type == 2 && p.Frames.Any(f => f.Type == 0x06 && f.V1 == 0)
            && p.Frames.Any(f => f.Type == 0x00)), layout);
        Assert.True(QuicWire.FlightBeforeLaterPackets(packets) is null, $"{QuicWire.FlightBeforeLaterPackets(packets)}: {layout}");
        Assert.True(probes.Count == 2 && probes.All(x => x.Datagram.Length == QuicApi.MinDatagram), layout);
        Assert.Equal((0, 0), (QuicLoss.Probes(s, QuicLoss.Initial), QuicLoss.Probes(s, QuicLoss.Handshake)));
        foreach ((byte[] d, QuicPath p) in probes)
        {
            link.Cross(false, d, p);
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && s.State == QuicApi.StateConnected, link.Describe());
        QuicLoss.AssertCounts(link.Client);
        QuicLoss.AssertCounts(s);
    }

    /// <summary>
    /// (The owner's "Repeat the hello", after M4) A client's first flight lost, the probe pair of its Initial PTO (RFC 9002
    /// 6.2.4-1#2: two probes in the space whose PTO ran out) carries its ClientHello as it went: a one-datagram hello - X25519
    /// alone - goes whole in both probes, each a CRYPTO frame from offset 0 (6.2.4-4#2: previously sent data MAY be sent),
    /// so either datagram alone lets a server answer; the hybrid share's two-datagram hello goes as its two halves, one a
    /// probe, as before. Neither pair holds a packet of a PING alone (6.2.4-1#3: each probe ack-eliciting all the same), and
    /// the next PTO (backoff 2: both earlier copies of the one-datagram hello unacknowledged, one range between them) repeats
    /// it the same way. Then the last pair's second datagram alone reaches the server - where a PING alone once met msquic,
    /// which acknowledged it under the client's own Destination ID and changed its Source ID after (RFC 9000 7.2-7 makes the
    /// client discard that) - and the handshake completes from it; the hybrid hello needs both of its pair's.
    /// </summary>
    /// <param name="x25519">The client offers X25519 alone (a one-datagram ClientHello), else the library's hybrid share.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9002-6.2.4-4#2", "RFC9002-6.2.4-1#2", "RFC9002-6.2.4-1#3")]
    public void RepeatsAOneDatagramClientHelloInBothProbes(bool x25519)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using QuicSide client = x25519
            ? new QuicSide(world, false, clientTls: c =>
            {
                c->Groups[0] = TlsEngine.X25519;
                c->GroupCount = 1;
                c->ShareCount = 1;
            })
            : new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        List<byte[]> flight = c.Send(link.Now);                     // lost
        Assert.Equal(x25519 ? 1 : 2, flight.Count);

        // Nothing has crossed the link yet, so the Initial keys' ID - the client's first Destination ID - comes from the
        // flight itself rather than the link's wire (QuicLink.InitialIds); each datagram is opened on its own.
        List<byte[]> ids = [QuicModel.ReadHeader(flight[0], 0)!.Dcid];
        List<QuicWire.Packet> Open(byte[] datagram)
        {
            link.Capture();
            return QuicWire.Read(datagram, true, link, ids, 8, new QuicWire.Track());
        }

        string Frames(IEnumerable<byte[]> datagrams) => string.Join(" | ", datagrams.Select(d => $"{d.Length}: " + string.Join("; ",
            Open(d).Select(p => $"type {p.Header.Type} pn {p.Pn} [" + string.Join(",", p.Frames.Where(f => f.Type != 0x00)
                .Select(f => f.Type == 0x06 ? $"CRYPTO {f.V1}+{f.Data?.Length ?? 0}" : $"{f.Type:x}")) + "]"))));

        int hello = flight.SelectMany(Open).SelectMany(p => p.Frames).Where(f => f.Type == 0x06).Sum(f => f.Data!.Length);
        Assert.True(hello > 0, Frames(flight));
        List<byte[]> pair = [];
        for (uint backoff = 1; backoff <= 2; backoff++)
        {
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            Assert.Equal((backoff, 2), (QuicLoss.PtoCount(c), QuicLoss.Probes(c, QuicLoss.Initial)));
            Assert.Equal(1, QuicLoss.HelloAgain(c));                // owed, taken only where a probe would carry nothing
            pair = c.Send(link.Now);
            string layout = Frames(pair);
            Assert.True(pair.Count == 2 && pair.All(d => d.Length >= QuicApi.MinDatagram), layout);
            List<List<QuicWire.Packet>> each = [.. pair.Select(Open)];
            Assert.All(each, packets => Assert.DoesNotContain(packets, p => p.Frames.Any(f => f.Type == 0x01)));
            List<(ulong Offset, int Length)>[] crypto = [.. each.Select(packets => packets.SelectMany(p => p.Frames)
                .Where(f => f.Type == 0x06).Select(f => (f.V1, f.Data!.Length)).ToList())];
            if (x25519)
            {
                Assert.All(crypto, frames => Assert.Equal([(0UL, hello)], frames));
            }
            else
            {
                Assert.True(crypto.All(frames => frames.Count == 1) && crypto[0][0].Offset == 0
                    && crypto[1][0].Offset == (ulong)crypto[0][0].Length && crypto[0][0].Length + crypto[1][0].Length == hello, layout);
            }

            Assert.Equal(0, QuicLoss.Probes(c, QuicLoss.Initial));
            QuicLoss.AssertCounts(c);
        }

        // The one-datagram hello's taken repeat is spent; the hybrid pair never reached it (its window is not empty at the
        // second probe), and nothing reads it without a probe owed.
        Assert.Equal(x25519 ? 0 : 1, QuicLoss.HelloAgain(c));
        if (!x25519)
        {
            link.Cross(true, pair[0]);
        }

        link.Cross(true, pair[1]);
        link.Run();
        Assert.True(c.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        QuicLoss.AssertCounts(c);
    }

    /// <summary>
    /// (The owner's "Repeat the hello", after M4) The repeat is a client's alone: a server's first flight lost under the
    /// X25519 share - its ServerHello one Initial packet's CRYPTO - its PTO owes two Initial probes and one Handshake probe
    /// (RFC 9002 6.2.4-2), and the second Initial probe, with nothing left in the window after the first took it, still
    /// goes as a PING (6.2.4-5): the server's amplification limit would pay for a second copy of its flight. No repeat is
    /// owed on the server's side at all; the probes, delivered, complete the handshake.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.4-5")]
    public void KeepsThePingInAServersSecondInitialProbe()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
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

        QuicEndpoint s = link.Server!;
        Assert.NotEmpty(s.Send(link.Now));                            // the flight, lost
        link.Now = QuicLoss.Timer(s);
        s.Expire(link.Now);
        Assert.Equal((2, 1), (QuicLoss.Probes(s, QuicLoss.Initial), QuicLoss.Probes(s, QuicLoss.Handshake)));
        Assert.Equal(0, QuicLoss.HelloAgain(s));
        List<byte[]> probes = s.Send(link.Now);
        string layout = Layout(link, false, probes);
        List<QuicWire.Packet> initials = [.. Read(link, false, probes).Where(p => p.Header.Type == 0)];
        Assert.True(initials.Count == 2, layout);
        Assert.True(initials[0].Frames.Any(f => f.Type == 0x06 && f.V1 == 0), layout);
        Assert.True(initials[1].Frames.Any(f => f.Type == 0x01) && !initials[1].Frames.Any(f => f.Type == 0x06), layout);
        Assert.Equal(0, QuicLoss.Probes(s, QuicLoss.Initial));
        foreach (byte[] d in probes)
        {
            link.Cross(false, d);
        }

        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && s.State == QuicApi.StateConnected, link.Describe());
    }

    /// <summary>
    /// The client's anti-deadlock PTO with Handshake keys (RFC 9002 6.2.2.1): the client's first flight is lost once, so its
    /// PTO runs out (backoff 1) and its probe brings the ClientHello again; the server's flight - a long chain - passes three
    /// times what came, so it sends exactly that much and stops, and arms no PTO while it can send nothing (6.2.2.1-1). Only
    /// the flight's first two datagrams reach the client (the ServerHello, which acknowledges its Initials, and the Handshake
    /// flight's start), and the client's acknowledgments are lost too - among them its first Handshake packet, whose sending
    /// discarded its Initial keys and with them its backoff (6.2.2-3). The client has nothing ack-eliciting in flight now,
    /// yet - unsure the server validated its address, no Handshake packet of its acknowledged - it keeps a PTO armed from
    /// its last send (6.2.2.1-3#1). At expiry it sends a Handshake packet, ack-eliciting - a PING, nothing else to carry
    /// (6.2.2.1-3#2). That datagram reaches the server and lifts its limit (a Handshake packet validates the client's
    /// address), the server's PTO is armed again (A.6: judged from the limit the datagram came under), and the handshake
    /// completes.
    /// (M4 step 12a) RFC 9000 8.1-6: a packet on the PTO, a Handshake packet once the client has Handshake keys.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.2.1-1", "RFC9002-6.2.2.1-3#1", "RFC9002-6.2.2.1-3#2")]
    [Requirement("RFC9000-8.1-6#1", "RFC9000-8.1-6#2")]
    public void BreaksTheDeadlockWithAHandshakeProbe()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, chain: LongChain());
        // (the client's CRYPTO ring room for the long chain's flight: its lost middle comes after its end, which a
        // 4,096-octet ring cannot hold out of order - RFC 9000 7.5's CRYPTO_BUFFER_EXCEEDED, as a real client of a small
        // room would close)
        using var client = new QuicSide(world, false, configure: c => c->CryptoRoom = 1 << 14);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);                       // the first flight, lost
        }

        link.Now = QuicLoss.Timer(c);
        c.Expire(link.Now);
        Assert.Equal(1u, QuicLoss.PtoCount(c));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                 // the probes: the ClientHello again
        }

        QuicEndpoint s = link.Server!;
        List<(byte[] Datagram, QuicPath Path)> limited = s.SendAll(link.Now);
        Assert.True(limited.Count > 1, link.Describe());
        Assert.Empty(s.SendAll(link.Now));                          // the amplification limit reached
        int received = link.Wire.Where(w => w.FromClient).Skip(2).Sum(w => w.Datagram.Length);   // (the probes: the
        Assert.Equal(3 * received, limited.Sum(x => x.Datagram.Length));                         // first flight was lost)
        Assert.True(QuicLoss.ElicitingCount(s, QuicLoss.Initial) + QuicLoss.ElicitingCount(s, QuicLoss.Handshake) > 0);
        Assert.Equal(0UL, QuicLoss.Timer(s));                       // 6.2.2.1-1: nothing could be sent, no PTO
        link.Cross(false, limited[0].Datagram, limited[0].Path);    // the first two datagrams alone arrive (the
        link.Cross(false, limited[1].Datagram, limited[1].Path);    // ServerHello, its ML-KEM share, takes two)
        link.Now += 2 * link.Delay;
        ulong answered = link.Now;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);                       // its acknowledgments, lost
        }

        Assert.Equal((0u, 0u, 0u), (QuicLoss.ElicitingCount(c, QuicLoss.Initial), QuicLoss.ElicitingCount(c, QuicLoss.Handshake),
            QuicLoss.ElicitingCount(c, QuicLoss.Application)));
        Assert.Empty(QuicLoss.Records(c, QuicLoss.Initial));        // its Initial keys gone with its first Handshake packet
        Assert.Equal(0u, QuicLoss.PtoCount(c));
        Assert.Equal(answered + Period(c, QuicLoss.Handshake, 0), QuicLoss.Timer(c));
        link.Now = QuicLoss.Timer(c);
        c.Expire(link.Now);
        Assert.Equal((0, 1), (QuicLoss.Probes(c, QuicLoss.Initial), QuicLoss.Probes(c, QuicLoss.Handshake)));
        List<(byte[] Datagram, QuicPath Path)> probe = c.SendAll(link.Now);
        List<QuicWire.Packet> packets = Read(link, true, probe.Select(x => x.Datagram));
        Assert.Contains(packets, p => p.Header.Type == 2 && p.Frames.Any(f => f.Type == 0x01));
        foreach ((byte[] d, QuicPath p) in probe)
        {
            link.Cross(true, d, p);
        }

        Assert.NotEqual(0UL, QuicLoss.Timer(s));                    // A.6: armed again once a datagram came
        link.Run();
        Assert.True(c.State == QuicApi.StateConnected && s.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(0u, QuicLoss.PtoCount(c));
        QuicLoss.AssertCounts(c);
        QuicLoss.AssertCounts(s);
    }

    /// <summary>
    /// The client's anti-deadlock PTO without Handshake keys (RFC 9002 6.2.2.1-3#3), and the backoff it keeps (A.7): the
    /// client's first flight goes unanswered once, so its PTO runs out (backoff 1) and its probes bring the ClientHello again.
    /// A forged server's Initial then only acknowledges the client's Initials - no ServerHello -, which leaves the client
    /// nothing ack-eliciting in flight and no Handshake key: its backoff stays 1 (A.7: reset only once the server validated
    /// its address, which an Initial's acknowledgment does not show) and its PTO is armed from that moment at twice the
    /// period the acknowledgment's sample gives. At expiry it sends an Initial packet, ack-eliciting (a PING), in a datagram
    /// of 1,200 octets at least - to earn the server more of its amplification allowance - so the padding it sends to do
    /// so never goes without a frame that elicits an acknowledgment (RFC 9000 13.2.7-1).
    /// (M4 step 12a) RFC 9000 8.1-6: a packet on the PTO, an Initial in a datagram of 1,200 octets without Handshake
    /// keys.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.2.1-3#1", "RFC9002-6.2.2.1-3#3", "RFC9000-13.2.7-1")]
    [Requirement("RFC9000-8.1-6#1", "RFC9000-8.1-6#2")]
    public void BreaksTheDeadlockWithAPaddedInitial()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide client = QuicPaths.Side(world, false);
        ulong t = 1_000_000_000;
        using QuicEndpoint c = QuicEndpoint.Connect(client, t);
        List<byte[]> flight = c.Send(t);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        ulong probed = QuicLoss.Timer(c);
        c.Expire(probed);
        Assert.Equal(1u, QuicLoss.PtoCount(c));
        flight.AddRange(c.SendAll(probed).Select(x => x.Datagram));
        var track = new QuicWire.Track();
        ulong[] pns = [.. flight.SelectMany(d => QuicWire.Read(d, true, null, [odcid], 8, track)).Select(p => p.Pn)];
        byte[] ack = [.. Ack(pns), .. new byte[20]];
        byte[] packet = QuicWire.Long(0, QuicApi.V1, c.Scid, ForgedServer.Id, [], 0, ack, QuicProtectTests.Aes128,
            QuicWire.InitialSecrets(QuicApi.V1, odcid).Server);
        ulong at = probed + 20_000;
        c.Receive(packet, at);
        Assert.Equal(0u, QuicLoss.ElicitingCount(c, QuicLoss.Initial));
        Assert.Equal(1u, QuicLoss.PtoCount(c));
        Assert.Equal(at + (2 * Period(c, QuicLoss.Initial, 0)), QuicLoss.Timer(c));
        c.Expire(QuicLoss.Timer(c));
        Assert.Equal(2u, QuicLoss.PtoCount(c));
        Assert.Equal(1, QuicLoss.Probes(c, QuicLoss.Initial));
        List<byte[]> probe = c.Send(QuicLoss.Timer(c));
        byte[] datagram = Assert.Single(probe);
        Assert.True(datagram.Length >= 1200, $"{datagram.Length}");
        QuicWire.Packet initial = Assert.Single(QuicWire.Read(datagram, true, null, [odcid], 8, track));
        Assert.Equal(0, initial.Header.Type);
        Assert.Contains(initial.Frames, f => f.Type == 0x01);

        // (The owner's "Repeat the hello", after M4) That probe lost too, the next timeout runs out with it in flight - an
        // Initial PTO whose only record is a PING's, no CRYPTO octet to reclaim: the window stays empty, so no repeat of the
        // hello is owed, and both probes go as PINGs - no CRYPTO frame, empty or not.
        ulong again = QuicLoss.Timer(c);
        c.Expire(again);
        Assert.Equal((3u, 2, 0), (QuicLoss.PtoCount(c), QuicLoss.Probes(c, QuicLoss.Initial), QuicLoss.HelloAgain(c)));
        List<QuicWire.Packet> pings = [.. c.Send(again).SelectMany(d => QuicWire.Read(d, true, null, [odcid], 8, track))];
        Assert.Equal(2, pings.Count);
        Assert.All(pings, p => Assert.True(p.Frames.Any(f => f.Type == 0x01) && !p.Frames.Any(f => f.Type == 0x06)));
    }

    /// <summary>
    /// The Application space has no PTO until the handshake is confirmed (RFC 9002 6.2.1-7: the peer may not yet have the
    /// keys to acknowledge it): a resuming client sends 0-RTT data of a stream with its first flight; on a link of 20 ms
    /// delays the server's flight - which acknowledges no 0-RTT packet yet (the Application space's acknowledgment may wait
    /// up to max_ack_delay) - comes 40 ms on, and the client sends its Finished. The 0-RTT packets' PTO, their send time
    /// plus the period and the peer's max_ack_delay, would come 15 ms before the Finished's; the timer is the Finished's -
    /// the Handshake space's - all the same.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.1-7")]
    public void LeavesTheApplicationSpaceOutUntilConfirmed()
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

        using var link = new QuicLink(client, server, now: later, session: session, early: true) { Delay = 20_000 };
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                 // the ClientHello
        }

        // the 0-RTT data in a packet of its own: one ack-eliciting packet, whose acknowledgment may wait (two would be
        // acknowledged at once - RFC 9000 13.2.2-4 - in the server's flight)
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[100], fin: true));
        ulong early = link.Now;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        uint flying = QuicLoss.ElicitingCount(c, QuicLoss.Application);
        Assert.Equal(1u, flying);
        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in link.Server!.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Now += link.Delay;
        ulong finished = link.Now;
        Assert.NotEmpty(c.SendAll(link.Now));
        Assert.Equal(flying, QuicLoss.ElicitingCount(c, QuicLoss.Application));    // the 0-RTT packets alone, unacknowledged
        Assert.Equal(early, QuicLoss.ElicitingTime(c, QuicLoss.Application));
        Assert.True(QuicLoss.ElicitingCount(c, QuicLoss.Handshake) > 0);
        ulong mad = server.Config->Params.MaxAckDelay;
        Assert.True(QuicLoss.ElicitingTime(c, QuicLoss.Application) + Period(c, QuicLoss.Application, mad)
            < finished + Period(c, QuicLoss.Handshake, 0));
        Assert.Equal(finished + Period(c, QuicLoss.Handshake, 0), QuicLoss.Timer(c));
    }

    /// <summary>
    /// (M4 step 12a) A packet held for its keys gives an RTT sample to its arrival, not to when it was taken (RFC 9002 5.3-8:
    /// the time it waited is a delay of the receiver's, not the path's): a resuming client sends its ClientHello, then 0-RTT
    /// data in two packets, on a link of 20 ms delays; the server's flight acknowledges both at once (RFC 9000 13.2.2-4) in
    /// a 1-RTT packet, which reaches the client 40 ms after they went - ahead of the flight's Initial and Handshake packets,
    /// which a reordering holds back 300 ms more. The client holds the 1-RTT packet (RFC 9001 5.7-8: none is taken before
    /// the handshake completes) and takes it once the late packets complete the handshake: the Initial's acknowledgment
    /// samples the 340 ms its ClientHello waited, the held packet's the 40 ms to its arrival - the latest RTT, and the least.
    /// Counting the 300 ms it was held made that sample 340 ms too. The 1-RTT packet held until the handshake completed is
    /// RFC 9001 5.7-1's and 5.7-8's rule: no 1-RTT packet is decrypted, or taken, before then.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-5.3-8", "RFC9001-5.7-1", "RFC9001-5.7-8")]
    public void LeavesTheTimeAPacketWasHeldOutOfItsSample()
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

        using var link = new QuicLink(client, server, now: later, session: session, early: true) { Delay = 20_000 };
        QuicEndpoint c = link.Client;
        ulong sent = link.Now;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                 // the ClientHello
        }

        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[2000], fin: true));     // two 0-RTT packets: acknowledged at once
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.Equal(2u, QuicLoss.ElicitingCount(c, QuicLoss.Application));
        Assert.Equal(sent, QuicLoss.ElicitingTime(c, QuicLoss.Application));   // sent with the ClientHello, at the start
        link.Now += link.Delay;
        List<(byte[] Octets, QuicPath Path)> ahead = [], behind = [];
        foreach ((byte[] d, QuicPath p) in link.Server!.SendAll(link.Now))
        {
            int at = ShortHeaderAt(d);
            if (at > 0)
            {
                behind.Add((d[..at], p));                           // the Initial and Handshake packets
            }

            if (at < d.Length)
            {
                ahead.Add((d[at..], p));                            // the 1-RTT packets after them
            }
        }

        Assert.NotEmpty(ahead);
        foreach ((byte[] d, QuicPath p) in ahead)
        {
            link.Cross(false, d, p);                                // at the client: sent + 40 ms
        }

        Assert.NotEqual(QuicApi.StateConnected, c.State);
        Assert.Equal(0UL, QuicPaths.RttFlags(c));                   // held: nothing taken from it yet
        link.Now += 300_000;
        foreach ((byte[] d, QuicPath p) in behind)
        {
            link.Cross(false, d, p);                                // sent + 340 ms
        }

        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.Equal(0u, QuicLoss.ElicitingCount(c, QuicLoss.Application));     // the held packet acknowledged both
        Assert.Equal(2 * link.Delay, QuicLoss.LatestRtt(c));
        Assert.Equal(2 * link.Delay, QuicCc.MinRtt(c));
        // the Initial's sample first (340 ms: smoothed_rtt set to it), then the held packet's (40 ms: an eighth of it
        // blended in; the server's ACK Delay 0 both times, nothing sent later than it came): (7 x 340 + 40) / 8 ms
        Assert.Equal(302_500UL, QuicPaths.SmoothedRtt(c));
    }

    /// <summary>
    /// (M4 step 12a) The acknowledgment of a packet held for its keys counts the time it was held in its ACK Delay (RFC
    /// 9000 13.2.5-2#2: a delay of keys not there yet is large and unlikely to repeat - the peer takes it out of its RTT
    /// sample, as 5.3-8 has us take it out of ours): as above, a resuming client's 0-RTT data on a link of 20 ms delays, the
    /// server's flight - here with 0.5-RTT data, its answer on the stream, in its 1-RTT packet - and that packet reaching the
    /// client 40 ms after the client's flight left, held 300 ms until the late Initial and Handshake packets complete the
    /// handshake. The client's acknowledgment of the held packet, sent as the handshake completes, reports an ACK Delay of
    /// exactly those 300 ms; counted from when it was taken instead, it reported 0.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.5-2#2")]
    public void ReportsTheTimeAPacketWasHeldInItsAckDelay()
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

        using var link = new QuicLink(client, server, now: later, session: session, early: true) { Delay = 20_000 };
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, "request"u8.ToArray(), fin: true));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                 // the ClientHello and the 0-RTT request
        }

        Assert.Equal(0, link.Server!.Write(0, "answer"u8.ToArray(), fin: true));    // 0.5-RTT: in the 1-RTT packet
        link.Now += link.Delay;
        List<(byte[] Octets, QuicPath Path)> ahead = [], behind = [];
        foreach ((byte[] d, QuicPath p) in link.Server.SendAll(link.Now))
        {
            int at = ShortHeaderAt(d);
            if (at > 0)
            {
                behind.Add((d[..at], p));
            }

            if (at < d.Length)
            {
                ahead.Add((d[at..], p));
            }
        }

        Assert.NotEmpty(ahead);
        ulong arrived = link.Now + link.Delay;
        foreach ((byte[] d, QuicPath p) in ahead)
        {
            link.Cross(false, d, p);                                // at the client at 40 ms: held
        }

        Assert.NotEqual(QuicApi.StateConnected, c.State);
        link.Now += 300_000;
        foreach ((byte[] d, QuicPath p) in behind)
        {
            link.Cross(false, d, p);                                // at 340 ms: the handshake completes
        }

        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.Equal("answer"u8.ToArray(), c.Delivered(0).Data);
        ulong exponent = client.Config->Params.AckDelayExponent;
        // The handshake's last flight goes at once; the 1-RTT acknowledgment at its deadline (within max_ack_delay of
        // the packet's taking): its ACK Delay counts from the packet's arrival, the 300 ms held among it.
        link.Capture();                                             // (the reader's keys: nothing crossed through it)
        ulong when = link.Now + link.Delay;
        QuicModel.Frame? ack = null;
        for (int i = 0; i < 4 && ack is null; i++)
        {
            c.Expire(when);
            ack = Opened(link, c.SendAll(when).Select(x => x.Datagram)).Where(p => p.Header.Type == 3).SelectMany(p => p.Frames)
                .FirstOrDefault(f => f.Type is 0x02 or 0x03);
            if (ack is null)
            {
                when = Math.Max(when + 1, c.Deadline());
            }
        }

        Assert.NotNull(ack);
        Assert.True(when - arrived >= 300_000, $"{when - arrived} us");
        Assert.Equal((when - arrived) >> (int)exponent, ack!.V2);
    }

    /// <summary>Where a datagram's first short-header packet starts: past its coalesced long-header packets, each walked by
    /// its Length (no key needed) - the datagram's length when every packet in it has a long header.</summary>
    /// <param name="d">The datagram.</param>
    /// <returns>The offset.</returns>
    private static int ShortHeaderAt(byte[] d)
    {
        fixed (byte* p = d)
        {
            nuint at = 0;
            QuicHeaderView view;
            while (at < (nuint)d.Length && (p[at] & 0x80) != 0)
            {
                Assert.Equal(0, Native.QuicHeader(p + at, (nuint)d.Length - at, 8, &view));
                at += (nuint)view.Length;
            }

            return (int)at;
        }
    }

    /// <summary>
    /// A space whose keys go leaves recovery (RFC 9002 6.4, 6.2.2-3): the server's datagrams are lost until the client's PTO
    /// has run out, so the client's backoff stands at 1 or more when its first Handshake packet goes; with it the client's
    /// Initial keys go (RFC 9001 4.9.1) - and with them its Initial records, loss time, PTO base, probes and CRYPTO window,
    /// out of the bytes in flight, and the backoff back to 0 (discarded keys are progress). Once both sides are connected and
    /// quiet neither holds anything of its Initial or Handshake space, and the counts agree with what is left.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.4-1#1", "RFC9002-6.2.2-3")]
    public void ForgetsTheSpacesItDiscards()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        uint backoff = 0;
        bool checkedDiscard = false;
        QuicPaths.Drive(link, deliver: (fromClient, d, p) =>
        {
            QuicEndpoint c = link.Client;
            if (!fromClient && backoff == 0 && QuicLoss.PtoCount(c) == 0)
            {
                return false;                                       // the server's datagrams, till the client's PTO ran out
            }

            if (fromClient && !checkedDiscard && Read(link, true, [d]).Any(x => x.Header.Type == 2))
            {
                // the client's first Handshake packet went: its Initial space forgotten, the backoff reset
                checkedDiscard = true;
                Assert.True(backoff >= 1, $"{backoff}");
                Assert.Equal(0u, QuicLoss.PtoCount(c));
                Assert.Empty(QuicLoss.Records(c, QuicLoss.Initial));
                Assert.Equal((0UL, 0UL, 0u, 0), (QuicLoss.LossTime(c, QuicLoss.Initial), QuicLoss.ElicitingTime(c, QuicLoss.Initial),
                    QuicLoss.ElicitingCount(c, QuicLoss.Initial), QuicLoss.Probes(c, QuicLoss.Initial)));
                QuicLoss.AssertCounts(c);
            }

            backoff = Math.Max(backoff, QuicLoss.PtoCount(c));
            return true;
        });
        Assert.True(checkedDiscard, link.Describe());
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        foreach (QuicEndpoint e in new[] { link.Client, link.Server! })
        {
            foreach (int space in new[] { QuicLoss.Initial, QuicLoss.Handshake })
            {
                Assert.Empty(QuicLoss.Records(e, space));
                Assert.Equal((0UL, 0UL, 0u, 0), (QuicLoss.LossTime(e, space), QuicLoss.ElicitingTime(e, space),
                    QuicLoss.ElicitingCount(e, space), QuicLoss.Probes(e, space)));
                (ulong next, ulong end) = QuicLoss.CryptoWindow(e, space);
                Assert.Equal((0UL, 0UL), (next, end));
            }

            QuicLoss.AssertCounts(e);
        }
    }

    /// <summary>
    /// Every flight of the handshake lost once is recovered (RFC 9002 6.2.4; RFC 9000 13.3): the client's first flight, the
    /// server's, the client's Finished, the server's HANDSHAKE_DONE - sent again until acknowledged (13.3-3.16). In each case
    /// the handshake completes and is confirmed (the client's Handshake space forgotten: HANDSHAKE_DONE came), and a stream
    /// carries data both ways after.
    /// (M4 step 12a) The server's Initial sent again is RFC 9000 17.2.2-7's MAY, taken.
    /// </summary>
    /// <param name="what">The flight lost.</param>
    [Theory]
    [InlineData("the client's first flight")]
    [InlineData("the server's first flight")]
    [InlineData("the client's Finished")]
    [InlineData("HANDSHAKE_DONE")]
    [Requirement("RFC9000-13.3-3.16")]
    [Requirement("RFC9000-17.2.2-7")]
    public void RecoversEveryLostFlightOfTheHandshake(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        // (seeded draws: the flights packetized the same every run - CompletesOverALossyLink's note)
        using QuicSide server = QuicPaths.Side(world, true, random: new RandomScript { Seeded = new Random(1000) });
        using QuicSide client = QuicPaths.Side(world, false, random: new RandomScript { Seeded = new Random(1001) });
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        int lostCount = 0;
        ulong? burst = null;                                        // the clock of the burst being lost
        QuicPaths.Drive(link, deliver: (fromClient, d, p) =>
        {
            if (burst is { } at && at != link.Now)
            {
                return true;                                        // the burst that held it went: the rest crosses
            }

            List<QuicWire.Packet> packets = Read(link, fromClient, [d]);
            bool hit = what switch
            {
                "the client's first flight" => fromClient && packets.Any(x => x.Header.Type == 0 && x.Frames.Any(f => f.Type == 0x06)),
                "the server's first flight" => !fromClient && packets.Any(x => x.Frames.Any(f => f.Type == 0x06)),
                "the client's Finished" => fromClient && packets.Any(x => x.Header.Type == 2 && x.Frames.Any(f => f.Type == 0x06)),
                _ => !fromClient && packets.Any(x => x.Frames.Any(f => f.Type == 0x1e)),
            };
            if (!hit && burst is null)
            {
                return true;
            }

            burst = link.Now;                                       // every datagram of that burst is lost with it
            lostCount++;
            return false;
        });
        Assert.True(lostCount > 0, link.Describe());
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        Assert.Empty(QuicLoss.Records(link.Client, QuicLoss.Handshake));
        Assert.Equal(0u, QuicLoss.ElicitingCount(link.Client, QuicLoss.Handshake));
        long stream = link.Client.OpenStream();
        byte[] data = [.. Enumerable.Range(0, 5000).Select(i => (byte)i)];
        Assert.Equal(0, link.Client.Write((ulong)stream, data, fin: true));
        QuicPaths.Drive(link);
        (byte[] got, bool fin) = link.Server.Delivered((ulong)stream);
        Assert.True(fin && got.AsSpan().SequenceEqual(data), $"{got.Length} of {data.Length}, fin {fin}");
        QuicLoss.AssertCounts(link.Client);
        QuicLoss.AssertCounts(link.Server);
    }

    /// <summary>
    /// A whole connection over a lossy link (RFC 9002 6; RFC 9000 13.3): every datagram either way lost at a rate, by a seed -
    /// the handshake, then 64 KB each way on a stream of each side with the FIN - completes with every octet delivered in
    /// order and nothing more; at the end, both sides' counts agree with their records.
    /// (M4 step 12a) The octets sent again are the octets first sent - read from the caller's buffers, which stay
    /// unchanged until acknowledged - so every stream arrives equal to what was written (RFC 9000 2.2-4#1).
    /// </summary>
    /// <param name="seed">The loss pattern's seed.</param>
    /// <param name="percent">The loss rate, percent of datagrams.</param>
    [Theory]
    [InlineData(1, 5)]
    [InlineData(2, 10)]
    [InlineData(3, 20)]
    [InlineData(4, 30)]
    [InlineData(5, 40)]
    [Requirement("RFC9000-2.2-4#1")]
    public void CompletesOverALossyLink(int seed, int percent)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        // (both sides drawing from seeded generators: the same packets every run, so the seed's pattern loses the same
        // ones - drawn from the system, a signature's length moves the flight's packets and the pattern with them)
        using QuicSide server = QuicPaths.Side(world, true, more: c => c->Params.MaxIdleTimeout = 600_000,
            random: new RandomScript { Seeded = new Random((seed * 2) + 1000) });
        using QuicSide client = QuicPaths.Side(world, false, more: c => c->Params.MaxIdleTimeout = 600_000,
            random: new RandomScript { Seeded = new Random((seed * 2) + 1001) });
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        var random = new Random(seed);
        bool Deliver(bool fromClient, byte[] d, QuicPath p) => random.Next(100) >= percent;
        QuicPaths.Drive(link, rounds: 400, horizon: 120_000_000, deliver: Deliver);
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        byte[] up = new byte[64 * 1024], down = new byte[64 * 1024];
        new Random(seed + 100).NextBytes(up);
        new Random(seed + 200).NextBytes(down);
        long mine = link.Client.OpenStream(), theirs = link.Server.OpenStream();
        Assert.Equal(0, link.Client.Write((ulong)mine, up, fin: true));
        Assert.Equal(0, link.Server.Write((ulong)theirs, down, fin: true));
        QuicPaths.Drive(link, rounds: 4000, horizon: 120_000_000, deliver: Deliver);
        (byte[] got, bool fin) = link.Server.Delivered((ulong)mine);
        Assert.True(fin && got.AsSpan().SequenceEqual(up), $"{got.Length} of {up.Length}, fin {fin}");
        (got, fin) = link.Client.Delivered((ulong)theirs);
        Assert.True(fin && got.AsSpan().SequenceEqual(down), $"{got.Length} of {down.Length}, fin {fin}");
        QuicLoss.AssertCounts(link.Client);
        QuicLoss.AssertCounts(link.Server);
    }
}
