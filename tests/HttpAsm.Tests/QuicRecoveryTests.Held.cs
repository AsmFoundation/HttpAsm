// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// (M5 step C4a) A handshake that the congestion window holds (RFC 9002 6.2.1, 6.2.2.1, 7; quic_loss.asm's ha_quic_pto_time):
/// a client's Finished waiting behind 0-RTT or 1-RTT data that fills the window, which nothing can acknowledge before the server
/// has that Finished. RFC 9002's own pseudocode (A.8's GetPtoTimeAndSpace) sets no timer there - the Application space has
/// none before the handshake is confirmed, the Handshake space nothing in flight - so the connection stood still until its
/// idle timeout: found by the upstream's HTTP/3 stress, 60 handshakes at once with one datagram in seven lost, one to three
/// of which never ended. The probe timeout now covers the CRYPTO octets the window holds, and a client's anti-deadlock
/// timeout whatever else is in flight; a probe passes the window (7.5-1#1).
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>More tokens than any test sends octets: the pacer out of a test's way, so what holds a datagram is the
    /// window alone.</summary>
    private const ulong Unheld = 1 << 24;

    /// <summary>A first connection's session, saved - what a resuming client offers with 0-RTT - and the clock past it.</summary>
    /// <param name="world">The world (its ticket clocks move on by a second).</param>
    /// <param name="client">The client's configuration.</param>
    /// <param name="server">The server's, its tickets allowing 0-RTT.</param>
    /// <returns>The session, and a clock a second later.</returns>
    private static (byte[] Session, ulong Later) FirstSession(QuicWorld world, QuicSide client, QuicSide server)
    {
        using var first = new QuicLink(client, server);
        first.Run();
        Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
        byte[]? session = first.Client.SaveSession(0);
        Assert.NotNull(session);
        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        return (session, first.Now + 1_000_000);
    }

    /// <summary>Whether a datagram the client sent holds a Handshake packet with a CRYPTO frame: its Finished.</summary>
    /// <param name="link">The link (its secrets as they stand).</param>
    /// <param name="datagram">The datagram.</param>
    /// <returns>True when it does.</returns>
    private static bool HoldsFinished(QuicLink link, byte[] datagram) =>
        Read(link, true, [datagram]).Any(p => p.Header.Type == 2 && p.Frames.Any(f => f.Type == 0x06));

    /// <summary>Fills the client's window with a stream's data and loses every datagram of it: afterwards the window has no
    /// room for a datagram, and nothing of the Application space will be acknowledged.</summary>
    /// <param name="link">The link, its client with keys to send stream data under.</param>
    /// <param name="octets">The stream's octets (its FIN with them): more than the window.</param>
    /// <returns>The stream.</returns>
    private static ulong FillAndLose(QuicLink link, byte[] octets)
    {
        QuicEndpoint c = link.Client;
        long stream = c.OpenStream();
        Assert.True(stream >= 0, link.Describe());
        Assert.Equal(0, c.Write((ulong)stream, octets, fin: true));
        QuicCc.SetTokens(c, Unheld, link.Now);
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.True(QuicCc.Window(c) - QuicLoss.BytesInFlight(c) < QuicApi.MinDatagram,
            $"in flight {QuicLoss.BytesInFlight(c)} of {QuicCc.Window(c)}: {link.Describe()}");
        return (ulong)stream;
    }

    /// <summary>
    /// A Finished lost for the second time inside one recovery period, behind a full window (RFC 9002 6.2.1, 7-7), as the
    /// stress met it. The client connects and sends its Finished with a window of 1-RTT data, all of it lost. Its Handshake
    /// timeout probes twice: the Finished again, and - nothing else to carry - a PING. The PING alone arrives; its
    /// acknowledgment declares the first Finished lost, which begins a recovery period (its one datagram past the window
    /// spent on what was due, new stream data: the Finished was on its way again), then the time threshold the second. That
    /// loss begins no new period, so the Finished owed again finds the window full of 1-RTT packets the server cannot open
    /// without it. The probe timeout is set all the same - from the Handshake space's last ack-eliciting packet, as if it
    /// were still in flight - and its probe passes the window: the handshake completes, and every octet of the stream
    /// arrives.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.5-1#1", "RFC9002-7-7")]
    public void SendsALostFinishedTheWindowHolds()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        link.Now += link.Delay;
        QuicEndpoint s = link.Server!;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Now += link.Delay;
        Assert.Equal(QuicApi.StateConnected, c.State);
        byte[] data = [.. Enumerable.Range(0, 40_000).Select(i => (byte)(i * 7))];
        ulong stream = FillAndLose(link, data);                     // the Finished, and a window of 1-RTT data: lost
        Assert.Equal(1u, QuicLoss.ElicitingCount(c, QuicLoss.Handshake));

        link.Now = QuicLoss.Timer(c);                               // the Handshake space's timeout
        c.Expire(link.Now);
        Assert.Equal(2, QuicLoss.Probes(c, QuicLoss.Handshake));
        int finished = 0, crossed = 0;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            if (HoldsFinished(link, d))
            {
                finished++;
                QuicPaths.Lose(link, true, d, p);                   // the probe with the Finished, lost again
            }
            else
            {
                crossed++;
                link.Cross(true, d, p);                             // the PING
            }
        }

        Assert.True(finished == 1 && crossed >= 1, $"{finished} with the Finished, {crossed} others: {link.Describe()}");
        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);                                // the PING's acknowledgment
        }

        link.Now += link.Delay;
        Assert.NotEqual(0UL, QuicCc.RecoveryStart(c));              // the recovery period the first Finished's loss began
        QuicCc.SetTokens(c, Unheld, link.Now);
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            Assert.False(HoldsFinished(link, d), link.Describe());  // (on its way again, as far as the client knows)
            QuicPaths.Lose(link, true, d, p);
        }

        ulong due = QuicLoss.LossTime(c, QuicLoss.Handshake);
        Assert.True(due > link.Now, link.Describe());
        link.Now = due;
        c.Expire(link.Now);                                         // the time threshold: the second Finished lost
        Assert.Equal(0u, QuicLoss.ElicitingCount(c, QuicLoss.Handshake));
        (ulong next, ulong end) = QuicLoss.CryptoWindow(c, QuicLoss.Handshake);
        Assert.True(next == 0 && end > 0, $"the Finished owed again: [{next}, {end})");
        QuicCc.SetTokens(c, Unheld, link.Now);
        Assert.Empty(c.SendAll(link.Now));                          // held: the window is past full
        Assert.True(QuicLoss.BytesInFlight(c) >= QuicCc.Window(c));
        ulong timeout = QuicLoss.ElicitingTime(c, QuicLoss.Handshake)
            + (Period(c, QuicLoss.Handshake, 0) << (int)QuicLoss.PtoCount(c));
        Assert.Equal(timeout, QuicLoss.Timer(c));
        Assert.True(c.Deadline() == timeout, $"{c.Deadline()} is not the timeout, {timeout}");

        link.Now = timeout;
        c.Expire(link.Now);
        Assert.Equal((2, 1), (QuicLoss.Probes(c, QuicLoss.Handshake), QuicLoss.Probes(c, QuicLoss.Application)));
        List<(byte[] Datagram, QuicPath Path)> probes = c.SendAll(link.Now);
        Assert.Contains(probes, x => HoldsFinished(link, x.Datagram));
        Assert.Equal(0, QuicLoss.Probes(c, QuicLoss.Handshake));
        foreach ((byte[] d, QuicPath p) in probes)
        {
            link.Cross(true, d, p);
        }

        QuicPaths.Drive(link, rounds: 200);
        Assert.True(s.State == QuicApi.StateConnected, link.Describe());
        (byte[] got, bool fin) = s.Delivered(stream);
        Assert.True(fin && got.AsSpan().SequenceEqual(data), $"{got.Length} of {data.Length}, fin {fin}");
        QuicLoss.AssertCounts(c);
        QuicLoss.AssertCounts(s);
    }

    /// <summary>
    /// The anti-deadlock timeout with 0-RTT data in flight (RFC 9002 6.2.2.1-3#1: a client that has no acknowledgment of a
    /// Handshake packet MUST keep its PTO timer set - "even if there are no packets in flight", and with some). A resuming
    /// client's hello arrives; of the server's flight only the first datagram does, which acknowledges the hello and carries
    /// part of the ServerHello. The client has no Handshake keys yet and nothing in its Initial space in flight - only 0-RTT
    /// data, a window of it, all lost - and its timer runs all the same: an Initial packet of 1,200 octets at least
    /// (6.2.2.1-3#3), one probe, beside one of the 0-RTT data's (6.2.4-2). A.8's pseudocode, which looks for the timeout among
    /// the spaces with packets in flight and stops at an unconfirmed Application space, set none. Then the rest of the
    /// server's flight arrives: the client completes the handshake with its Finished never sent and its window full. Its
    /// timeout, with no packet of the space to count from, counts from then - and stays there however often the connection is
    /// asked to send meanwhile -, and its probes carry the Finished past the window: the connection completes with every octet
    /// of the 0-RTT stream delivered.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.2.1-3#1", "RFC9002-6.2.2.1-3#2", "RFC9002-6.2.2.1-3#3", "RFC9002-7.5-1#1")]
    public void KeepsTheAntiDeadlockTimeoutWithEarlyDataInFlight()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later) = FirstSession(world, client, server);
        using var link = new QuicLink(client, server, now: later, session: session, early: true) { ServerConsumes = true };
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);                                 // the ClientHello
        }

        link.Now += link.Delay;
        QuicEndpoint s = link.Server!;
        List<(byte[] Datagram, QuicPath Path)> flight = s.SendAll(link.Now);
        Assert.True(flight.Count >= 2, link.Describe());            // (the hybrid share's ServerHello takes two)
        link.Cross(false, flight[0].Datagram, flight[0].Path);
        link.Now += link.Delay;
        Assert.Equal((0u, 0u), (QuicLoss.ElicitingCount(c, QuicLoss.Initial), QuicLoss.ElicitingCount(c, QuicLoss.Handshake)));
        byte[] data = [.. Enumerable.Range(0, 40_000).Select(i => (byte)(i * 11))];
        ulong stream = FillAndLose(link, data);                     // 0-RTT, lost
        Assert.True(QuicLoss.ElicitingCount(c, QuicLoss.Application) > 0);
        Assert.Equal(0u, QuicLoss.PtoCount(c));
        Assert.Equal(link.Now + Period(c, QuicLoss.Initial, 0), QuicLoss.Timer(c));

        link.Now = QuicLoss.Timer(c);
        c.Expire(link.Now);
        Assert.Equal((1, 0, 1), (QuicLoss.Probes(c, QuicLoss.Initial), QuicLoss.Probes(c, QuicLoss.Handshake),
            QuicLoss.Probes(c, QuicLoss.Application)));
        List<(byte[] Datagram, QuicPath Path)> probe = c.SendAll(link.Now);
        List<QuicWire.Packet> packets = Read(link, true, probe.Select(x => x.Datagram));
        Assert.Contains(packets, p => p.Header.Type == 0 && p.Frames.Any(f => f.Type == 0x01));
        Assert.True(probe[0].Datagram.Length >= QuicApi.MinDatagram, $"{probe[0].Datagram.Length}");
        foreach ((byte[] d, QuicPath p) in probe)
        {
            QuicPaths.Lose(link, true, d, p);
        }

        foreach ((byte[] d, QuicPath p) in flight.Skip(1))
        {
            link.Cross(false, d, p);                                // the rest of the server's flight
        }

        link.Now += link.Delay;
        Assert.Equal(QuicApi.StateConnected, c.State);
        QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c));             // (what the probe's acknowledgment-free wait left: full)
        QuicCc.SetTokens(c, Unheld, link.Now);
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            Assert.False(HoldsFinished(link, d), link.Describe());  // acknowledgments alone: the Finished is held
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Equal(0u, QuicLoss.ElicitingCount(c, QuicLoss.Handshake));
        Assert.Equal(0UL, QuicLoss.ElicitingTime(c, QuicLoss.Handshake));
        ulong timer = link.Now + (Period(c, QuicLoss.Handshake, 0) << (int)QuicLoss.PtoCount(c));
        Assert.Equal(timer, QuicLoss.Timer(c));                     // nothing sent in the space to count from: from now
        link.Now += 1000;
        Assert.Empty(c.SendAll(link.Now));                          // asked again while the window holds it: the timeout stays
        Assert.Equal(timer, QuicLoss.Timer(c));                     // where it was set, or a busy connection's never came
        link.Now = timer;
        c.Expire(link.Now);
        Assert.Equal(2, QuicLoss.Probes(c, QuicLoss.Handshake));    // (octets to carry: the pair of a space's own timeout)
        probe = c.SendAll(link.Now);
        Assert.Contains(probe, x => HoldsFinished(link, x.Datagram));
        foreach ((byte[] d, QuicPath p) in probe)
        {
            link.Cross(true, d, p);
        }

        QuicPaths.Drive(link, rounds: 200);
        Assert.True(s.State == QuicApi.StateConnected, link.Describe());
        (byte[] got, bool fin) = s.Delivered(stream);
        Assert.True(fin && got.AsSpan().SequenceEqual(data), $"{got.Length} of {data.Length}, fin {fin}");
        QuicLoss.AssertCounts(c);
        QuicLoss.AssertCounts(s);
    }

    /// <summary>
    /// A Finished due once a Handshake packet of the client's was acknowledged - so no anti-deadlock timeout runs any more
    /// (RFC 9002 6.2.2.1-3#1) - gets its timeout as the window holds it (quic_send.asm's .held). A
    /// resuming client reads the ServerHello whole but not the Handshake packet behind it (cut from its datagram), fills its
    /// window with 0-RTT data, all lost, and probes its timeout with a Handshake PING, which arrives and is acknowledged: a
    /// server's Handshake packet acknowledged one of the client's, and nothing arms its timer. Then the server's own timeout
    /// brings the rest of its flight. The client's Finished, never sent, finds the window full; the send call that holds it
    /// sets the timer - from the space's last ack-eliciting packet, the PING -, and its probe carries the Finished past the
    /// window.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.2.2.1-3#2", "RFC9002-7.5-1#1", "RFC9002-7-7")]
    public void TimesAFinishedAsTheWindowHoldsIt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later) = FirstSession(world, client, server);
        using var link = new QuicLink(client, server, now: later, session: session, early: true) { ServerConsumes = true };
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        link.Now += link.Delay;
        QuicEndpoint s = link.Server!;
        List<(byte[] Datagram, QuicPath Path)> flight = s.SendAll(link.Now);
        Assert.True(flight.Count >= 2, link.Describe());
        foreach ((byte[] d, QuicPath p) in flight)
        {
            // each datagram cut behind its Initial packet: what is coalesced after it - the Handshake flight - is lost
            QuicWire.Packet first = Read(link, false, [d])[0];
            if (first.Header.Type == 0)
            {
                link.Cross(false, d[..first.Size], p);
            }
        }

        link.Now += link.Delay;
        Assert.True(c.Secret(2, true) is not null && c.State != QuicApi.StateConnected, link.Describe());
        byte[] data = [.. Enumerable.Range(0, 40_000).Select(i => (byte)(i * 13))];
        ulong stream = FillAndLose(link, data);
        link.Now = QuicLoss.Timer(c);
        c.Expire(link.Now);
        Assert.Equal((0, 1, 1), (QuicLoss.Probes(c, QuicLoss.Initial), QuicLoss.Probes(c, QuicLoss.Handshake),
            QuicLoss.Probes(c, QuicLoss.Application)));             // 6.2.2.1-3#2: a Handshake packet, its keys there
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        link.Now += link.Delay;
        List<(byte[] Datagram, QuicPath Path)> answer = s.SendAll(link.Now);
        foreach ((byte[] d, QuicPath p) in answer)
        {
            // its acknowledgment of the PING, without the flight should the same call have sent that again
            if (!Read(link, false, [d]).Any(x => x.Frames.Any(f => f.Type == 0x06)))
            {
                link.Cross(false, d, p);
            }
        }

        link.Now += link.Delay;
        Assert.True(QuicLoss.PeerAcknowledged(c, QuicLoss.Handshake) >= 0, link.Describe());
        QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c));             // full again: nothing the server acknowledged was 0-RTT's
        QuicCc.SetTokens(c, Unheld, link.Now);
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Equal(0UL, QuicLoss.Timer(c));                       // validated, nothing of the handshake in flight or due
        for (int i = 0; i < 4 && c.State != QuicApi.StateConnected; i++)
        {
            if (QuicLoss.Timer(s) != 0 && QuicLoss.Timer(s) > link.Now)
            {
                link.Now = QuicLoss.Timer(s);
            }

            s.Expire(link.Now);                                     // the server's timeout: its Handshake flight again
            foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
            {
                // no datagram past the one that completes the client's handshake, and that one cut behind its long-header
                // packets: a 1-RTT acknowledgment (of the 0-RTT packet that went with the PING) would have the timer
                // judged again, before any send call held the Finished
                int cut = Read(link, false, [d]).Where(x => x.Header.Type <= 2).Sum(x => x.Size);
                if (c.State != QuicApi.StateConnected && cut > 0)
                {
                    link.Cross(false, d[..cut], p);
                }
            }

            link.Now += link.Delay;
        }

        Assert.True(c.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(0UL, QuicLoss.Timer(c));                       // the Finished is due, and no send call held it yet
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            Assert.False(HoldsFinished(link, d), link.Describe());
            QuicPaths.Lose(link, true, d, p);
        }

        ulong held = QuicLoss.Timer(c);                             // from the PING, the space's last ack-eliciting packet
        Assert.Equal(QuicLoss.ElicitingTime(c, QuicLoss.Handshake) + (Period(c, QuicLoss.Handshake, 0) << (int)QuicLoss.PtoCount(c)),
            held);
        link.Now = Math.Max(link.Now, held);
        c.Expire(link.Now);
        List<(byte[] Datagram, QuicPath Path)> probes = c.SendAll(link.Now);
        Assert.Contains(probes, x => HoldsFinished(link, x.Datagram));
        foreach ((byte[] d, QuicPath p) in probes)
        {
            link.Cross(true, d, p);
        }

        QuicPaths.Drive(link, rounds: 200);
        Assert.True(s.State == QuicApi.StateConnected, link.Describe());
        (byte[] got, bool fin) = s.Delivered(stream);
        Assert.True(fin && got.AsSpan().SequenceEqual(data), $"{got.Length} of {data.Length}, fin {fin}");
        QuicLoss.AssertCounts(c);
        QuicLoss.AssertCounts(s);
    }

    /// <summary>
    /// CRYPTO octets a client never got to send ask for no timeout once their space is discarded (RFC 9001 4.9.2: nothing is
    /// sent in it any more). The client is connected with its Finished held - its window closed - when a server confirms the
    /// handshake it could not have completed (HANDSHAKE_DONE before that Finished: a peer's fault a client cannot see), so the
    /// Handshake keys go. Its data then flies and is lost: the timer is the Application space's alone, and the timeout owes
    /// probes in no other space. A probe owed where nothing can be sent would never be paid off - and while probes are owed
    /// the window holds nothing back (7.5-1#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-6.4-1#1")]
    public void AsksNoTimeoutForADiscardedSpacesOctets()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in link.Server!.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Now += link.Delay;
        Assert.Equal(QuicApi.StateConnected, c.State);
        ulong window = QuicCc.Window(c);
        QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c));             // closed: the Finished waits
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            Assert.False(HoldsFinished(link, d), link.Describe());
            QuicPaths.Lose(link, true, d, p);
        }

        Forge(link, [0x1e]);                                        // HANDSHAKE_DONE
        Assert.True(QuicLoss.Discarded(c, QuicLoss.Handshake), link.Describe());
        Assert.Equal(0UL, QuicLoss.Timer(c));
        QuicCc.SetWindow(c, window);
        ulong sent = link.Now;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[2000], fin: true));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            QuicPaths.Lose(link, true, d, p);
        }

        Assert.Equal(sent + Period(c, QuicLoss.Application, server.Config->Params.MaxAckDelay), QuicLoss.Timer(c));
        link.Now = QuicLoss.Timer(c);
        c.Expire(link.Now);
        Assert.Equal((0, 0, 2), (QuicLoss.Probes(c, QuicLoss.Initial), QuicLoss.Probes(c, QuicLoss.Handshake),
            QuicLoss.Probes(c, QuicLoss.Application)));
        QuicLoss.AssertCounts(c);
    }

    /// <summary>
    /// Connections whose client fills its window the moment it may, over a link that loses one datagram in seven each way:
    /// 250 loss patterns a case, each from its seed, a full handshake or one resumed with 0-RTT. Every one ends with both
    /// sides connected and 40,000 octets delivered whole with their FIN. A pattern that leaves both sides without a timer
    /// ends the run early (<see cref="QuicPaths.Drive"/>), which is how a stall shows here.
    /// </summary>
    /// <param name="first">The first seed.</param>
    /// <param name="early">The client resumes, its data in 0-RTT packets.</param>
    [Theory]
    [InlineData(0, false)]
    [InlineData(250, false)]
    [InlineData(500, true)]
    [InlineData(750, true)]
    [Requirement("RFC9002-7.5-1#1")]
    public void CompletesWithItsWindowFullWhateverIsLost(int first, bool early)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        // (seeded draws, as CompletesOverALossyLink's: the same packets every run, so a seed's pattern loses the same ones)
        using var server = new QuicSide(world, true, maxEarlyData: 16384, random: new RandomScript { Seeded = new Random(first + 1) });
        using var client = new QuicSide(world, false, random: new RandomScript { Seeded = new Random(first + 2) });
        byte[] data = [.. Enumerable.Range(0, 40_000).Select(i => (byte)(i * 3))];
        var stalled = new List<string>();
        for (int seed = first; seed < first + 250; seed++)
        {
            byte[]? session = null;
            ulong now = 0;
            if (early)
            {
                (session, now) = FirstSession(world, client, server);
            }

            using var link = new QuicLink(client, server, now: now, session: session, early: early) { ServerConsumes = true };
            var random = new Random(seed);
            bool Deliver(bool fromClient, byte[] d, QuicPath p) => random.Next(7) != 0;
            long stream = -1;
            for (int round = 0; round < 40 && stream < 0; round++)
            {
                // the stream opened and written as soon as the client may: under 0-RTT at once, else once it is connected
                if (early || link.Client.State == QuicApi.StateConnected)
                {
                    stream = link.Client.OpenStream();
                    if (stream >= 0)
                    {
                        Assert.Equal(0, link.Client.Write((ulong)stream, data, fin: true));
                        break;
                    }
                }

                QuicPaths.Drive(link, rounds: 1, deliver: Deliver);
            }

            QuicPaths.Drive(link, rounds: 600, deliver: Deliver);
            bool whole = false;
            if (stream >= 0 && link.Server is { } s)
            {
                (byte[] got, bool fin) = s.Delivered((ulong)stream);
                whole = fin && got.AsSpan().SequenceEqual(data);
            }

            if (!whole || link.Client.State != QuicApi.StateConnected || link.Server!.State != QuicApi.StateConnected)
            {
                stalled.Add($"seed {seed}: client {link.Client.State}, server {link.Server?.State}, stream {stream}, whole {whole}, "
                    + $"after {(link.Now - (now == 0 ? 1_000_000_000 : now)) / 1000} ms");
            }
        }

        Assert.True(stalled.Count == 0, $"{stalled.Count} of 250: {string.Join("; ", stalled.Take(8))}");
    }
}
