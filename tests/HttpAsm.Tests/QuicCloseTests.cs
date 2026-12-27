// Licensed to the AsmFoundation under the Apache License, Version 2.0.

using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// The closing, draining and stateless reset rules that M4 step 4d names (RFC 9000 10.2, 10.3) beside the ones 4a-2 and 4c
/// proved (QuicConnTests, QuicConnRulesTests, QuicConnFrameTests, QuicPathEdgeTests): the CONNECTION_CLOSE in every packet
/// type a side can write before the handshake is confirmed (10.2.3), each role, and (since step 5a) in 1-RTT alone once it
/// is, by a client confirmed early that still holds its Initial key; a closing server's answers to an address it
/// has not validated held to three times what came from it (10.2.1-7); the closing and draining periods kept whole
/// (10.2-6#2); a fatal error told in a CONNECTION_CLOSE (10.3-2); and a datagram taken as a stateless reset whatever its
/// first octet says (10.3-15#2), but never one of whose packets opened (10.3.1-2#1).
/// </summary>
public sealed unsafe class QuicCloseTests
{
    /// <summary>The CONNECTION_CLOSE frames of one side's packets from datagram <paramref name="mark"/> on, with each packet's
    /// type (0 Initial, 2 Handshake, 3 1-RTT): every such packet must carry exactly one.</summary>
    /// <param name="link">The link.</param>
    /// <param name="fromClient">The client's packets (else the server's).</param>
    /// <param name="mark">The first datagram's index.</param>
    /// <returns>The packet types and their frames, in wire order.</returns>
    private static List<(int Type, QuicModel.Frame Close)> Closes(QuicLink link, bool fromClient, int mark) =>
    [
        .. QuicPaths.Packets(link, mark).Where(p => p.FromClient == fromClient)
            .Select(p => (p.Packet.Header.Type, Assert.Single(p.Packet.Frames, f => f.Type is 0x1c or 0x1d))),
    ];

    /// <summary>
    /// A server that closes before the handshake is confirmed - here before its first flight left, so the client has no
    /// Handshake key - sends its CONNECTION_CLOSE in an Initial, a Handshake and a 1-RTT packet (RFC 9000 10.2.3: it cannot
    /// know which keys the client has; 10.2.3-2.1 Initial and Handshake, 10.2.3-2.3 Handshake and 1-RTT and an Initial too).
    /// The application's error goes whole in the 1-RTT packet alone; in the others it is APPLICATION_ERROR with no reason
    /// (10.2.3-3). The client, which can read only the Initial, takes that one and drains.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2.3-2.1", "RFC9000-10.2.3-2.3#2", "RFC9000-10.2.3-1#2")]
    public void ServerClosesInEveryPacketTypeBeforeConfirmation()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d, link.Client.LastPath);
        }

        QuicEndpoint s = link.Server!;
        Assert.Equal(0, s.Close(0x99, true, "secret state"u8.ToArray()));
        link.Capture();                                                 // its Handshake and 1-RTT secrets, for the reader
        int mark = link.Wire.Count;
        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        List<(int Type, QuicModel.Frame Close)> closes = Closes(link, false, mark);
        Assert.Equal([0, 2, 3], closes.Select(c => c.Type));
        Assert.All(closes[..2], c => Assert.Equal((0x1cUL, 0x0cUL, 0UL, 0), (c.Close.Type, c.Close.V1, c.Close.V2, c.Close.Data?.Length ?? 0)));
        Assert.Equal((0x1dUL, 0x99UL), (closes[2].Close.Type, closes[2].Close.V1));
        Assert.Equal("secret state"u8.ToArray(), closes[2].Close.Data);
        Assert.Equal(QuicApi.StateDraining, link.Client.State);
        QuicSeen closed = Assert.Single(link.Client.Events, v => v.Kind == QuicApi.EventClosed);
        Assert.Equal((QuicApi.EfPeer, 0x0cUL), (closed.Flags, closed.A));
    }

    /// <summary>
    /// A client that closes once its handshake is complete but before it is confirmed (no HANDSHAKE_DONE yet) sends its
    /// CONNECTION_CLOSE in a Handshake and a 1-RTT packet (RFC 9000 10.2.3-2.3#1: the server may not process 1-RTT packets
    /// yet) - and in an Initial, since it has sent no Handshake packet and so still holds that key. The server, its
    /// handshake not complete, takes the first it can read and drains with APPLICATION_ERROR.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2.3-2.3#1", "RFC9000-10.2.3-1#2")]
    public void ClientClosesInEveryPacketTypeBeforeConfirmation()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d, link.Client.LastPath);
        }

        link.Capture();
        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in link.Server!.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Capture();
        link.Now += link.Delay;
        QuicEndpoint c = link.Client;
        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.Equal(0, c.Close(0x99, true, "secret state"u8.ToArray()));
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        List<(int Type, QuicModel.Frame Close)> closes = Closes(link, true, mark);
        Assert.Equal([0, 2, 3], closes.Select(x => x.Type));
        Assert.All(closes[..2], x => Assert.Equal((0x1cUL, 0x0cUL, 0UL, 0), (x.Close.Type, x.Close.V1, x.Close.V2, x.Close.Data?.Length ?? 0)));
        Assert.Equal((0x1dUL, 0x99UL), (closes[2].Close.Type, closes[2].Close.V1));
        Assert.Equal(QuicApi.StateDraining, link.Server.State);
        QuicSeen closed = Assert.Single(link.Server.Events, v => v.Kind == QuicApi.EventClosed);
        Assert.Equal((QuicApi.EfPeer, 0x0cUL), (closed.Flags, closed.A));
    }

    /// <summary>
    /// A client confirmed before it sent any Handshake packet still holds its Initial key - RFC 9001 4.9.1 discards it with
    /// the first Handshake packet sent, and the forged server's HANDSHAKE_DONE came right after its flight, before the
    /// client's Finished could go - and closes in one 1-RTT packet all the same (RFC 9000 10.2.3-1#1: once the handshake is
    /// confirmed, every CONNECTION_CLOSE goes in 1-RTT; the Handshake key went with the confirmation, RFC 9001 4.9.2), the
    /// application's error whole, as 0x1d. (A server that confirms before it could have the client's Finished breaks RFC
    /// 9001 4.1.2; the client cannot tell, and keeps the rule. M4 step 5a's coverage gate asked for the case: no
    /// deterministic test reached ha_quic_wants' refusal of an Initial space a confirmed connection still holds.)
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2.3-1#1")]
    public void ClosesIn1RttAloneOnceConfirmedWithItsInitialKeyHeld()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var side = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(side, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var server = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id),
            (0x01, TlsQuic.Varint(30_000)), (0x04, TlsQuic.Varint(1 << 20))));
        endpoint.Receive(server.Answer(flight, odcid, endpoint.Scid), 1_030_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        (byte[] secret, int suite) = server.ApplicationSecret();
        endpoint.Receive(QuicWire.Short(QuicApi.V1, endpoint.Scid, 0, [0x1e, .. new byte[31]], suite, secret), 1_031_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.False(QuicLoss.Discarded(endpoint, QuicLoss.Initial));      // no Handshake packet sent: the key held
        Assert.True(QuicLoss.Discarded(endpoint, QuicLoss.Handshake));     // confirmed (RFC 9001 4.9.2)
        Assert.Equal(0, endpoint.Close(0x99, true, "bye"u8.ToArray()));

        // One datagram, one 1-RTT packet - an Initial would come first in it, under a long header - carrying the close.
        byte[] datagram = Assert.Single(endpoint.Send(1_032_000));
        Assert.Equal(0, datagram[0] & 0x80);
        (byte[] write, int writeSuite) = endpoint.Secret(3, true)!.Value;
        QuicModel.Header header = QuicModel.ReadHeader(datagram, ForgedServer.Id.Length)!;
        var opened = QuicWire.Open(datagram, header.PnOffset, QuicApi.V1, writeSuite, write, -1);
        Assert.NotNull(opened);
        List<QuicModel.Frame> frames = [];
        byte[] payload = opened.Value.Payload;
        for (int at = 0; at < payload.Length;)
        {
            long n = QuicModel.ReadFrame(payload.AsSpan(at), 3, out QuicModel.Frame? frame);
            Assert.True(n > 0);
            at += (int)n;
            frames.Add(frame!);
        }

        QuicModel.Frame close = Assert.Single(frames, f => f.Type is 0x1c or 0x1d);
        Assert.Equal((0x1dUL, 0x99UL), ((ulong)close.Type, close.V1));
        Assert.Equal("bye"u8.ToArray(), close.Data);
        Assert.Equal(QuicApi.StateClosing, endpoint.State);
    }

    /// <summary>
    /// A closing server answers an address it has not validated with at most three times what came from it (RFC 9000
    /// 10.2.1-7, the limit 8.1 keeps before validation): the client offers X25519 alone, so its first flight is one
    /// 1,200-octet datagram (a hybrid key share would take two, and three times those would cover every answer below);
    /// the server closes, with a 512-octet reason, before the client's Handshake packet could validate the address, and
    /// one-octet datagrams keep coming from it. Its CONNECTION_CLOSE answers the 1st, 2nd, 4th ... of them (10.2.1-3),
    /// and what it sent stays within three times what it took, so the later answers are held back or cut short. (The
    /// other way 10.2.1-7 allows - discarding what comes from an unvalidated address - is what a closing server does with
    /// a new address: QuicPathEdgeTests.TakesNoNewPathWhileClosing.)
    /// (M4 step 12a) The close goes again as packets keep coming (RFC 9000 11.1-3).
    /// (M4 step 12c) Every answer holds its spaces' closes as a tail of Initial, Handshake, 1-RTT: an allowance too small
    /// for all three drops the earlier ones (the reserves an earlier packet leaves its later ones), never the later - the
    /// server's flight never went, yet closing keeps the reserves (quic_send.asm: no CRYPTO frame goes while closing, so
    /// no packet takes the datagram's rest for its flight).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2.1-7")]
    [Requirement("RFC9000-11.1-3")]
    public void AnswersAnUnvalidatedAddressWithinThreeTimesWhatCameWhileClosing()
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
            link.Cross(true, d, link.Client.LastPath);
        }

        QuicEndpoint s = link.Server!;
        long received = link.Wire.Where(w => w.FromClient).Sum(w => (long)w.Datagram.Length), sent = 0;
        Assert.Equal(QuicApi.MinDatagram, received);
        Assert.Equal(0, s.Close(0x99, true, [.. Enumerable.Repeat((byte)'x', 512)]));
        List<(int After, int Octets)> answers = [];
        for (int i = 0; i <= 64; i++)
        {
            if (i > 0)
            {
                s.Receive([0x40], link.Now, QuicLink.ServerPath);       // counted as come from the address; opens nothing
                received++;
            }

            foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
            {
                sent += d.Length;
                answers.Add((i, d.Length));
                List<int> types = [];
                for (int at = 0; at < d.Length;)
                {
                    QuicModel.Header h = QuicModel.ReadHeader(d[at..], link.Client.Scid.Length)!;
                    types.Add(h.Type);
                    at += h.Length;
                }

                string spaces = string.Join(",", types);
                Assert.True(spaces is "0,2,3" or "2,3" or "3", $"answer {answers.Count} ({d.Length} octets): {spaces}");
            }

            Assert.True(sent <= 3 * received, $"{sent} octets sent for {received} taken: {string.Join(", ", answers)}");
        }

        string story = string.Join(", ", answers);
        Assert.Equal(QuicApi.StateClosing, s.State);
        Assert.True(answers.Count >= 2, story);
        // the schedule's answers (its first close, then datagrams 1, 2, 4 ... 64: eight), each whole, would pass the limit
        Assert.True(8 * (long)answers[0].Octets > 3 * received, story);
        Assert.True(sent > 3 * received - answers[0].Octets, story);   // and the limit, not the schedule, held it
    }

    /// <summary>
    /// (M4 step 12c) A closing server keeps the reserves for its closes even with its flight owed: its first flight - a
    /// long chain - spends the whole amplification allowance of the client's one datagram (RFC 9000 8.1), its Handshake
    /// flight's end still owed, and it closes; one-octet datagrams keep coming, each lending three octets more, so its
    /// closes go in datagrams of a few dozen octets to a few hundred (10.2.1-3's schedule, held back by the limit). Every
    /// answer holds its levels' closes as a tail of Initial, Handshake, 1-RTT - a room short for all three drops the
    /// earlier ones - and some answer holds the 1-RTT close alone. The Handshake level's owed flight changes nothing:
    /// closing writes no CRYPTO frame, so no packet takes the datagram's rest for a flight (quic_send.asm), which would
    /// have sent a Handshake close alone, or nothing, where the 1-RTT close fits.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2.1-7")]
    public void KeepsItsClosesReservesWithItsFlightOwed()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] leaf = QuicWorld.P256.Certificate;
        using var server = new QuicSide(world, true, chain: Enumerable.Repeat(leaf, (9000 / leaf.Length) + 1).ToArray());
        using var client = new QuicSide(world, false, clientTls: c =>
        {
            c->Groups[0] = TlsEngine.X25519;
            c->GroupCount = 1;
            c->ShareCount = 1;
        });
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d, link.Client.LastPath);
        }

        QuicEndpoint s = link.Server!;
        long received = link.Wire.Where(w => w.FromClient).Sum(w => (long)w.Datagram.Length);
        long sent = s.SendAll(link.Now).Sum(x => (long)x.Datagram.Length);
        Assert.Equal(3 * received, sent);                                   // the flight took the whole allowance
        Assert.Equal(0, s.Close(0x99, true, []));
        List<string> answers = [];
        for (int i = 1; i <= 160; i++)
        {
            s.Receive([0x40], link.Now, QuicLink.ServerPath);               // counted as come from the address; opens nothing
            received++;
            foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
            {
                sent += d.Length;
                List<int> types = [];
                for (int at = 0; at < d.Length;)
                {
                    QuicModel.Header h = QuicModel.ReadHeader(d[at..], link.Client.Scid.Length)!;
                    types.Add(h.Type);
                    at += h.Length;
                }

                answers.Add($"{i}: {d.Length} {string.Join(",", types)}");
                Assert.True(types.SequenceEqual([0, 2, 3]) || types.SequenceEqual([2, 3]) || types.SequenceEqual([3]),
                    string.Join("; ", answers));
            }

            Assert.True(sent <= 3 * received, $"{sent} octets sent for {received} taken: {string.Join("; ", answers)}");
        }

        Assert.Equal(QuicApi.StateClosing, s.State);
        Assert.Contains(answers, a => a.EndsWith(" 3", StringComparison.Ordinal));
        Assert.Contains(answers, a => a.EndsWith(" 0,2,3", StringComparison.Ordinal));
    }

    /// <summary>
    /// The closing and draining periods are kept whole (RFC 9000 10.2-6#2: a server that keeps its socket open for new
    /// connections SHOULD NOT end them early; 10.2-5: three PTOs at least): the client closes; a microsecond before its
    /// deadline it is still closing, and the draining server a microsecond before its own still draining; each is closed at
    /// its deadline exactly.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.2-6#2", "RFC9000-10.2-5")]
    public void KeepsTheClosingAndDrainingPeriodsWhole()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        Assert.Equal(0, c.Close(0x99, true));
        foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.Equal((QuicApi.StateClosing, QuicApi.StateDraining), (c.State, s.State));
        foreach ((QuicEndpoint e, int state) in new[] { (c, QuicApi.StateClosing), (s, QuicApi.StateDraining) })
        {
            ulong end = e.Deadline();
            Assert.True(end > link.Now && end != ulong.MaxValue, $"{end}");
            e.Expire(end - 1);
            Assert.Equal(state, e.State);
            e.Expire(end);
            Assert.Equal(QuicApi.StateClosed, e.State);
        }
    }

    /// <summary>
    /// (M5's client, C5) The closing period of a connection that was quiet before its close: httpasm_quic_close brings no time, and the last call that did is five
    /// seconds back, far more than three PTOs. The period begins with the first send or timer's run after it, whichever that is and whatever came before
    /// it, and is kept whole from there (RFC 9000 10.2-5). Until then the deadline is a past one, which has a loop call at once; and the timer's run that
    /// this brings leaves the CONNECTION_CLOSE owed. (Until 2026-12-27 the period was counted from the last call. The timer's run, where it came first, ended the
    /// connection there, its close never sent, and the client heard nothing until its own timeouts: H3ClientRulesTests.ReportsTheConnectionsEnd
    /// failed that way now and then on a busy machine, and holds its server up right behind the close since.)
    /// </summary>
    /// <param name="first">The first call after the close.</param>
    [Theory]
    [InlineData("send")]
    [InlineData("expire")]
    [InlineData("receive")]
    [Requirement("RFC9000-10.2-5", "RFC9000-10.2-6#2")]
    public void CountsTheClosingPeriodFromTheClose(string first)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        link.Now += 5_000_000;
        Assert.Equal(0, s.Close(0x99, true));
        Assert.True(s.Deadline() < link.Now, $"{s.Deadline()} at {link.Now}");
        if (first == "expire")
        {
            Assert.Empty(s.Expire(link.Now));
        }
        else if (first == "receive")
        {
            Assert.Equal(0, c.Ping());                                  // what the client sent before it heard of the close
            foreach ((byte[] d, QuicPath p) in c.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            link.Now += link.Delay;                                     // (they were on their way for as long)
        }

        Assert.Equal(QuicApi.StateClosing, s.State);
        int mark = link.Wire.Count;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        (int type, QuicModel.Frame close) = Assert.Single(Closes(link, fromClient: false, mark));
        Assert.Equal((3, 0x1dUL, 0x99UL), (type, close.Type, close.V1));
        Assert.Equal(QuicApi.StateDraining, c.State);

        // Three PTOs from here: each the smoothed round trip, 1 ms at least for its variation, and the client's max_ack_delay, 25 ms.
        ulong end = s.Deadline();
        Assert.Equal(link.Now + 3 * (QuicPaths.SmoothedRtt(s) + Math.Max(4 * QuicPaths.RttVar(s), 1000) + 25_000), end);
        s.Expire(end - 1);
        Assert.Equal(QuicApi.StateClosing, s.State);
        s.Expire(end);
        Assert.Equal(QuicApi.StateClosed, s.State);
    }

    /// <summary>
    /// A fatal error is told in a CONNECTION_CLOSE (RFC 9000 10.3-2: never by going silent or by a stateless reset while
    /// a frame can carry it): a packet whose frame type is unknown (0x21: FRAME_ENCODING_ERROR, 12.4-16) makes the server
    /// send CONNECTION_CLOSE in a 1-RTT packet with that error and that frame type, which the client takes and drains.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.3-2")]
    public void TellsAFatalErrorInAConnectionClose()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        link.Cross(true, QuicPaths.ToServer(link, 400, [0x21]));
        int mark = link.Wire.Count;
        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        (int type, QuicModel.Frame close) = Assert.Single(Closes(link, false, mark));
        Assert.Equal((3, 0x1cUL, 0x07UL, 0x21UL), (type, close.Type, close.V1, close.V2));
        Assert.Equal(QuicApi.StateClosing, s.State);
        Assert.Equal(QuicApi.StateDraining, link.Client.State);
        QuicSeen told = Assert.Single(link.Client.Events, v => v.Kind == QuicApi.EventClosed);
        Assert.Equal((QuicApi.EfPeer, 0x07UL, 0x21UL), (told.Flags, told.A, told.B));
    }

    /// <summary>
    /// A datagram one of whose packets opened is no stateless reset, whatever it ends in (RFC 9000 10.3.1-2#1: the check
    /// MAY be skipped then, and is): the client, its handshake complete but not confirmed (so it still reads Handshake
    /// packets, and knows the server's token from its transport parameters), takes a datagram of a Handshake packet
    /// carrying a PING - forged under the server's real Handshake key - followed by the server's stateless reset, its token
    /// last; the PING opens, the rest is dropped, and the client stays connected. The same reset alone then ends it - the
    /// token was a live one.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.3.1-2#1")]
    public void ChecksForAResetOnlyWhenNothingOpened()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            link.Cross(true, d, link.Client.LastPath);
        }

        link.Capture();
        link.Now += link.Delay;
        foreach ((byte[] d, QuicPath p) in link.Server!.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Capture();
        QuicEndpoint c = link.Client;
        Assert.Equal(QuicApi.StateConnected, c.State);
        byte[] cid = link.Server.Scid;
        byte[] token = new byte[16];
        byte[] reset = new byte[64];
        fixed (byte* k = server.ResetKeyOctets)
        fixed (byte* i = cid)
        fixed (byte* t = token)
        fixed (byte* r = reset)
        {
            Native.QuicResetToken(k, 32, i, (nuint)cid.Length, t);
            Assert.Equal(43, Native.QuicStatelessReset(t, 44, server.Config->Random, server.Config->RandomContext, r, 64));
        }

        (byte[] secret, int suite) = link.SealedUnder(false, 2)!.Value;    // the server's Handshake key
        byte[] handshake = QuicWire.Long(2, QuicApi.V1, c.Scid, cid, [], 50, [0x01, .. new byte[31]], suite, secret);
        Assert.DoesNotContain(c.Receive([.. handshake, .. reset[..43]], link.Now), v => v.Kind == QuicApi.EventClosed);
        Assert.Equal(QuicApi.StateConnected, c.State);
        QuicSeen closed = Assert.Single(c.Receive(reset[..43], link.Now), v => v.Kind == QuicApi.EventClosed);
        Assert.Equal(QuicApi.EfReset | QuicApi.EfPeer, closed.Flags);
        Assert.Equal(QuicApi.StateDraining, c.State);
    }

    /// <summary>
    /// A datagram none of whose packets opened, ending in a stateless reset token of the peer's, is a stateless reset
    /// whatever its first octet says (RFC 9000 10.3-15#2: another version may let a reset carry a long header): the
    /// server's reset, rewritten to begin with a long header - of an unknown version, or of version 1 as a Handshake packet
    /// that cannot open - still ends the client, CLOSED with RESET, draining.
    /// </summary>
    /// <param name="version">The long header's version.</param>
    [Theory]
    [InlineData(0x1a2a3a4aU)]
    [InlineData(1U)]
    [Requirement("RFC9000-10.3-15#2")]
    public void TakesAResetWhateverItsFirstOctetSays(uint version)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        byte[] cid = link.Server!.Scid;
        byte[] token = new byte[16];
        byte[] reset = new byte[64];
        long n;
        fixed (byte* k = server.ResetKeyOctets)
        fixed (byte* c = cid)
        fixed (byte* t = token)
        fixed (byte* r = reset)
        {
            Native.QuicResetToken(k, 32, c, (nuint)cid.Length, t);
            n = Native.QuicStatelessReset(t, 44, server.Config->Random, server.Config->RandomContext, r, 64);
        }

        Assert.Equal(43, n);
        reset[0] = (byte)(0xe0 | (reset[0] & 0x0f));                    // a long header, the QUIC bit, type 2
        BinaryPrimitives.WriteUInt32BigEndian(reset.AsSpan(1), version);
        Assert.Equal(token, reset[27..43]);
        List<QuicSeen> events = link.Client.Receive(reset[..43], link.Now);
        QuicSeen closed = Assert.Single(events);
        Assert.Equal((QuicApi.EventClosed, QuicApi.EfReset | QuicApi.EfPeer), (closed.Kind, closed.Flags));
        Assert.Equal(QuicApi.StateDraining, link.Client.State);
        Assert.Empty(link.Client.Send(link.Now));
    }
}
