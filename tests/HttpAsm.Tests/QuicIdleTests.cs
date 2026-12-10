// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's idle timeout (M4 step 4d; RFC 9000 10.1) and httpasm_quic_ping (10.1.1, 10.1.2): the effective
/// timeout is the smaller of the two sides' non-zero max_idle_timeout (ours alone before the peer's parameters come, none
/// when both are 0), never under three PTOs (10.1-4); it restarts with every packet taken and with the first ack-eliciting
/// packet sent after one (10.1-2); when it runs out the connection ends silently - CLOSED with EF_IDLE, nothing sent, every
/// call refused. A PING keeps a quiet connection alive. The tests run their own clocks: the harness's drivers never wait for
/// the idle timeout (QuicEndpoint.TimerDeadline).
/// </summary>
public sealed unsafe class QuicIdleTests
{
    /// <summary>A side of the harness's defaults but its max_idle_timeout (milliseconds; 0: none announced).</summary>
    /// <param name="world">The world.</param>
    /// <param name="server">The server's role.</param>
    /// <param name="milliseconds">Its max_idle_timeout (0: the parameter left out).</param>
    /// <returns>The side.</returns>
    private static QuicSide Side(QuicWorld world, bool server, ulong milliseconds) => QuicPaths.Side(world, server, more: c =>
    {
        c->Params.MaxIdleTimeout = milliseconds;
        if (milliseconds == 0)
        {
            c->Params.Present &= ~(1UL << 0x01);
        }
    });

    /// <summary>
    /// A quiet connection ends silently (RFC 9000 10.1): both sides announce 30 seconds; with nothing sent or taken, the
    /// client's one timer is the idle timeout's end, 30 seconds after its timer's start; at that end, not a microsecond
    /// before, expire closes it at once - CLOSED with EF_IDLE, error 0, frame type 0 -, no datagram goes, and every call
    /// refuses after (the state the caller's to discard).
    /// </summary>
    [Fact]
    public void ClosesSilentlyWhenIdle()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = Side(world, true, 30_000);
        using QuicSide client = Side(world, false, 30_000);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        ulong end = c.Deadline();
        Assert.Equal(QuicKeys.IdleFrom(c) + 30_000_000, end);
        Assert.Equal(ulong.MaxValue, c.TimerDeadline());
        c.Expire(end - 1);
        Assert.Equal(QuicApi.StateConnected, c.State);
        int told = c.Events.Count;
        c.Expire(end);
        Assert.Equal(QuicApi.StateClosed, c.State);
        QuicSeen closed = Assert.Single(c.Events.Skip(told));
        Assert.Equal((QuicApi.EventClosed, QuicApi.EfIdle, 0UL, 0UL), (closed.Kind, closed.Flags, closed.A, closed.B));
        Assert.Empty(c.Send(end));
        Assert.Equal(-1, c.SendAnswer);
        Assert.Equal(ulong.MaxValue, c.Deadline());
        Assert.Equal(-1, c.Ping());
        Assert.Equal(-1, c.UpdateKeys(end));
    }

    /// <summary>
    /// The effective timeout is the smaller of the two announced (RFC 9000 10.1): a server of 10 seconds and a client of 30
    /// both time out 10 seconds after their timers start; a side that announces none takes the peer's; with neither
    /// announcing one there is none - no deadline at all on a quiet connection. A timeout past 2^50 milliseconds (35,000
    /// years) is held there: both sides announcing 2^61 - whose microseconds would wrap to 0, no timeout - take 2^50.
    /// </summary>
    /// <param name="serverMs">The server's max_idle_timeout.</param>
    /// <param name="clientMs">The client's.</param>
    /// <param name="effectiveMs">The timeout both take.</param>
    [Theory]
    [InlineData(10_000UL, 30_000UL, 10_000UL)]
    [InlineData(30_000UL, 10_000UL, 10_000UL)]
    [InlineData(0UL, 10_000UL, 10_000UL)]
    [InlineData(10_000UL, 0UL, 10_000UL)]
    [InlineData(0UL, 0UL, 0UL)]
    [InlineData(1UL << 61, 1UL << 61, 1UL << 50)]
    public void TakesTheSmallerTimeout(ulong serverMs, ulong clientMs, ulong effectiveMs)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = Side(world, true, serverMs);
        using QuicSide client = Side(world, false, clientMs);
        using QuicLink link = QuicPaths.Connected(client, server);
        foreach (QuicEndpoint e in new[] { link.Client, link.Server! })
        {
            Assert.Equal(effectiveMs * 1000, QuicKeys.IdleTimeout(e));
            Assert.Equal(effectiveMs == 0 ? ulong.MaxValue : QuicKeys.IdleFrom(e) + (effectiveMs * 1000), e.Deadline());
        }
    }

    /// <summary>
    /// The idle timeout is never under three PTOs (RFC 9000 10.1-4): both sides announce 100 ms on a link of 200 ms each
    /// way, whose PTO passes 400 ms - so a second after the client's last packet it is still open, and it closes only at
    /// the end three PTOs give, which its deadline names.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.1-4")]
    public void NeverTimesOutUnderThreePtos()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = Side(world, true, 100);
        using QuicSide client = Side(world, false, 100);
        using var link = new QuicLink(client, server) { Delay = 200_000 };
        link.Run();
        QuicEndpoint c = link.Client;
        Assert.Equal(QuicApi.StateConnected, c.State);
        ulong pto = QuicPaths.SmoothedRtt(c) + Math.Max(4 * QuicPaths.RttVar(c), 1000) + 25_000;
        ulong from = QuicKeys.IdleFrom(c), end = c.Deadline();
        Assert.Equal(from + (3 * pto), end);
        Assert.True(3 * pto > 1_000_000, $"{pto}");
        c.Expire(from + 1_000_000);
        Assert.Equal(QuicApi.StateConnected, c.State);
        c.Expire(end);
        Assert.Equal(QuicApi.StateClosed, c.State);
    }

    /// <summary>
    /// What restarts the idle timer (RFC 9000 10.1-2): a packet taken does - the client takes the server's PING and its
    /// timer starts at that moment -; the first ack-eliciting packet sent after it does - the client's PING a second later
    /// starts it again -; the ones after that do not - a second PING another second on leaves it where it was, so a sender
    /// the peer no longer answers still times out -; nor does a packet that elicits nothing (the client's ACK alone). The
    /// client's datagrams after the server's PING are dropped: nothing more is taken.
    /// </summary>
    [Fact]
    public void RestartsOnPacketsTakenAndTheFirstElicitingSent()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = Side(world, true, 30_000);
        using QuicSide client = Side(world, false, 30_000);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        link.Now += 1_000_000;
        Assert.Equal(0, s.Ping());
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        ulong t0 = link.Now + link.Delay;                               // when the client took it
        Assert.Equal(t0, QuicKeys.IdleFrom(c));
        ulong ack = c.Deadline();                                       // its ACK, at our max_ack_delay: it elicits nothing
        Assert.True(ack < t0 + 30_000_000, $"{ack - t0}");
        c.Expire(ack);
        Assert.NotEmpty(c.SendAll(ack));
        Assert.Equal(t0, QuicKeys.IdleFrom(c));
        Assert.Equal(0, c.Ping());
        Assert.NotEmpty(c.SendAll(t0 + 1_000_000));
        Assert.Equal(t0 + 1_000_000, QuicKeys.IdleFrom(c));             // the first ack-eliciting one sent
        Assert.Equal(0, c.Ping());
        Assert.NotEmpty(c.SendAll(t0 + 2_000_000));
        Assert.Equal(t0 + 1_000_000, QuicKeys.IdleFrom(c));             // not the one after it
        c.Expire(t0 + 1_000_000 + 30_000_000);
        Assert.Equal(QuicApi.StateClosed, c.State);
    }

    /// <summary>
    /// A PING keeps a quiet connection (RFC 9000 10.1.1, 10.1.2): both sides announce 10 seconds; every 5 seconds the
    /// client pings - a 1-RTT packet carrying a PING frame, ack-eliciting - and the server's acknowledgment comes back, so
    /// a minute on both are open; once the pings stop, the client closes 10 seconds after the last packet it took.
    /// </summary>
    [Fact]
    public void KeepsAQuietConnectionWithPings()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = Side(world, true, 10_000);
        using QuicSide client = Side(world, false, 10_000);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        for (int i = 0; i < 12; i++)
        {
            link.Now += 5_000_000;
            int mark = link.Wire.Count;
            Assert.Equal(0, c.Ping());
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            Assert.Contains(QuicPaths.Packets(link, mark), p => p.FromClient && p.Packet.Frames.Any(f => f.Type == 0x01));
            link.Now = Math.Max(link.Now, s.Deadline());                // the server's ACK, at its max_ack_delay
            s.Expire(link.Now);
            foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
            {
                link.Cross(false, d, p);
            }

            Assert.Equal((QuicApi.StateConnected, QuicApi.StateConnected), (c.State, s.State));
        }

        ulong end = c.Deadline();
        Assert.Equal(QuicKeys.IdleFrom(c) + 10_000_000, end);
        c.Expire(end);
        Assert.Equal(QuicApi.StateClosed, c.State);
    }

    /// <summary>
    /// (M4 step 12a) A sender blocked by flow control keeps its connection (RFC 9000 4.1-10#2: it says so again when it has
    /// nothing ack-eliciting in flight): both sides announce 10 seconds; the server lets the client's streams take 3,000
    /// octets and consumes nothing, and the client writes 5,000 on stream 0 - STREAM_DATA_BLOCKED at 3,000 goes, and is
    /// acknowledged. With nothing in flight the client says it again half its idle timeout after its timer's start, the
    /// frame at the same limit, its packet acknowledged - so a minute on, past six idle timeouts, both sides are open.
    /// Once the server consumes, its credit lets the rest go, and the keep-alive ends: quiet, the client's one timer is its
    /// idle timeout's end, and no STREAM_DATA_BLOCKED goes after the credit.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.1-10#2")]
    public void KeepsABlockedConnectionWithItsBlockedFrames()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: cfg =>
        {
            cfg->Params.MaxIdleTimeout = 10_000;
            cfg->Params.InitialMaxStreamDataBidiRemote = 3000;
        });
        using QuicSide client = Side(world, false, 10_000);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[5000]));
        ulong start = link.Now;
        int mark = link.Wire.Count;
        QuicPaths.Drive(link, rounds: 200, horizon: 6_000_000);
        Assert.True(link.Now >= start + 60_000_000, $"{(link.Now - start) / 1000} ms on");
        Assert.Equal((QuicApi.StateConnected, QuicApi.StateConnected), (c.State, s.State));
        List<QuicModel.Frame> told = [.. QuicPaths.FramesOf(link, true, 0x15, mark).Select(f => f.Frame)];
        Assert.True(told.Count >= 7, $"{told.Count} STREAM_DATA_BLOCKED");
        Assert.All(told, f => Assert.Equal((0UL, 3000UL), (f.V1, f.V2)));

        // The credit: the rest goes, and nothing is said again.
        Assert.Equal(0, s.Consumed(0, 3000));
        int credited = link.Wire.Count;
        QuicPaths.Drive(link, horizon: 6_000_000);
        Assert.Equal(5000, s.Delivered(0).Data.Length);
        Assert.Empty(QuicPaths.FramesOf(link, true, 0x15, credited));
        Assert.Equal(QuicKeys.IdleFrom(c) + 10_000_000, c.Deadline());
    }

    /// <summary>
    /// (M4 step 12a) The keep-alive waits for nothing in flight (RFC 9000 4.1-10#2: "when it has no ack-eliciting packets
    /// in flight"): the same blocked client, its STREAM_DATA_BLOCKED told and acknowledged, sends a PING, and from then
    /// on every datagram of the server's is lost. Its probes go (RFC 9002 6.2), something of its own always in flight,
    /// and no STREAM_DATA_BLOCKED goes with them - past half its idle timeout and past its whole, too.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.1-10#2")]
    public void SaysNothingAgainWhileItsPacketsAreInFlight()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: cfg =>
        {
            cfg->Params.MaxIdleTimeout = 10_000;
            cfg->Params.InitialMaxStreamDataBidiRemote = 3000;
        });
        using QuicSide client = Side(world, false, 10_000);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[5000]));
        int told = link.Wire.Count;
        QuicPaths.Drive(link, horizon: 1_000_000);
        Assert.Contains(QuicPaths.FramesOf(link, true, 0x15, told), f => f.Frame.V2 == 3000);
        Assert.Equal(0u, QuicLoss.ElicitingCount(c, QuicLoss.Application));
        int mark = link.Wire.Count;
        Assert.Equal(0, c.Ping());
        ulong pinged = link.Now;
        // (Drive runs every timer the client names before its idle timeout's end - its probes', which back off, and the
        // keep-alive's if it named one - and stops when the next probe's would come after that end)
        QuicPaths.Drive(link, rounds: 400, horizon: 20_000_000, deliver: (fromClient, _, _) => fromClient);
        Assert.True(QuicPaths.SentBy(link, true, mark).Count >= 3, link.Describe());     // the PING and its probes
        Assert.NotEqual(0u, QuicLoss.ElicitingCount(c, QuicLoss.Application));         // never acknowledged
        Assert.Equal(pinged + 10_000_000, c.Deadline());                               // the idle timeout's end next
        link.Now = c.Deadline();
        c.Expire(link.Now);
        Assert.Equal(QuicApi.StateClosed, c.State);
        Assert.Empty(QuicPaths.FramesOf(link, true, 0x15, mark));
    }

    /// <summary>
    /// (M4 step 12a) Nothing waiting, nothing is said again (RFC 9000 4.1-10#2: a sender that is flow control limited):
    /// the connection lets the client send 3,000 octets, which stream 0 takes whole; then stream 4 asks for 2,000 more -
    /// DATA_BLOCKED at 3,000 goes, and is acknowledged - and is reset before any of them went (its final size 0: the
    /// connection still at its limit, the server consuming nothing). Half its idle timeout on, with nothing in flight,
    /// the client sends no DATA_BLOCKED: the connection is at its limit, but no stream waits for it.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.1-10#2")]
    public void SaysNothingAgainOnceNothingWaits()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: cfg =>
        {
            cfg->Params.MaxIdleTimeout = 10_000;
            cfg->Params.InitialMaxData = 3000;
        });
        using QuicSide client = Side(world, false, 10_000);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[3000]));
        QuicPaths.Drive(link, horizon: 1_000_000);
        Assert.Equal(3000, link.Server!.Delivered(0).Data.Length);
        Assert.Equal(4, c.OpenStream());
        Assert.Equal(0, c.Write(4, new byte[2000]));
        int told = link.Wire.Count;
        QuicPaths.Drive(link, horizon: 1_000_000);
        Assert.Contains(QuicPaths.FramesOf(link, true, 0x14, told), f => f.Frame.V1 == 3000);
        Assert.Equal(0, c.ResetStream(4, 0x77));
        QuicPaths.Drive(link, horizon: 1_000_000);                 // the RESET_STREAM, acknowledged
        Assert.Equal(0u, QuicLoss.ElicitingCount(c, QuicLoss.Application));
        int mark = link.Wire.Count;
        link.Now = QuicKeys.IdleFrom(c) + 5_000_000;
        QuicPaths.Drive(link, horizon: 1_000_000);
        Assert.Empty(QuicPaths.FramesOf(link, true, 0x14, mark));
        Assert.Empty(QuicPaths.FramesOf(link, true, 0x15, mark));
    }

    /// <summary>
    /// (M4 step 12a) With no idle timeout at all - neither side announces one (RFC 9000 10.1: disabled) - nothing ends a
    /// blocked sender's connection, so nothing is said again for it: the same blocked client, its STREAM_DATA_BLOCKED told
    /// and acknowledged, names no timer within the next minute, and two minutes on - driven through whatever its timers
    /// then name - has sent no STREAM_DATA_BLOCKED more, still connected.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.1-10#2")]
    public void SaysNothingAgainWithNoIdleTimeout()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: cfg =>
        {
            cfg->Params.MaxIdleTimeout = 0;
            cfg->Params.Present &= ~(1UL << 0x01);
            cfg->Params.InitialMaxStreamDataBidiRemote = 3000;
        });
        using QuicSide client = Side(world, false, 0);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[5000]));
        int mark = link.Wire.Count;
        QuicPaths.Drive(link, horizon: 1_000_000);
        Assert.Contains(QuicPaths.FramesOf(link, true, 0x15, mark), f => f.Frame.V2 == 3000);
        Assert.Equal(0u, QuicLoss.ElicitingCount(c, QuicLoss.Application));
        Assert.True(c.Deadline() > link.Now + 60_000_000, $"{c.Deadline()} at {link.Now}");
        int settled = link.Wire.Count;
        link.Now += 120_000_000;
        QuicPaths.Drive(link, rounds: 200, horizon: 1_000_000);
        Assert.Empty(QuicPaths.FramesOf(link, true, 0x15, settled));
        Assert.Equal(QuicApi.StateConnected, c.State);
    }

    /// <summary>A PING is refused before the connection is connected - while the handshake runs - with -1, nothing owed
    /// (httpasm_quic_ping).</summary>
    [Fact]
    public void RefusesAPingBeforeTheHandshakeEnds()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = Side(world, true, 30_000);
        using QuicSide client = Side(world, false, 30_000);
        using var link = new QuicLink(client, server);
        Assert.Equal(-1, link.Client.Ping());
        link.Run();
        Assert.Equal(0, link.Client.Ping());
    }

    /// <summary>
    /// A handshake that never answers ends the same way (RFC 9000 10.1: our own timeout counts until the peer's parameters
    /// come): a client whose server is never reached sends its first flight and closes silently 30 seconds after it
    /// started. The test runs every timer the client names on the way and sends what each makes owed, lost; nothing it
    /// sends restarts the idle timer, since nothing was taken after its first flight. Until loss recovery (M4 step 5)
    /// gives the handshake's probes timers of their own, the idle end is the only timer it names.
    /// </summary>
    [Fact]
    public void EndsAHandshakeNobodyAnswers()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = Side(world, true, 30_000);
        using QuicSide client = Side(world, false, 30_000);
        using var link = new QuicLink(client, server);
        QuicEndpoint c = link.Client;
        ulong start = link.Now, at = start;
        Assert.Equal(start + 30_000_000, c.Deadline());                 // from the start, before anything went
        Assert.NotEmpty(c.SendAll(start));
        List<ulong> timers = [];
        for (int i = 0; i < 16 && c.State != QuicApi.StateClosed; i++)
        {
            at = c.Deadline();
            timers.Add(at - start);
            c.Expire(at);
            c.SendAll(at);                                              // the probes, lost
        }

        Assert.Equal(QuicApi.StateClosed, c.State);
        Assert.Equal(start + 30_000_000, at);
        Assert.Equal(start, QuicKeys.IdleFrom(c));
        Assert.Equal(30_000_000UL, timers[^1]);
        Assert.Contains(c.Events, v => v.Kind == QuicApi.EventClosed && v.Flags == QuicApi.EfIdle);
    }
}
