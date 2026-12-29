// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// What goes again when a packet is lost (M4 step 5a; RFC 9000 13.3, quic_flow.asm's ha_quic_frames_lost): never the packet,
/// each frame by its own rule - stream data before anything new, RESET_STREAM unchanged, the newest credit, a BLOCKED frame
/// only while still blocked, HANDSHAKE_DONE until acknowledged, a fresh NEW_TOKEN, connection IDs, tickets - and a DATAGRAM
/// never. The losses are the network's: a datagram dropped on a link whose real peer's acknowledgments then declare it
/// lost, or the PTO reclaims what it carried.
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>A link driven to quiet, the first datagram of one side's that carries a frame of a type lost on the way
    /// (with every other datagram of its burst); the rest crosses.</summary>
    /// <param name="link">The link.</param>
    /// <param name="fromClient">The side whose datagram is lost: the client's.</param>
    /// <param name="type">The frame type that marks it.</param>
    /// <param name="also">More frame types that mark it too (any one of them).</param>
    /// <returns>Whether such a datagram came and was lost.</returns>
    private static bool LoseFirst(QuicLink link, bool fromClient, ulong type, params ulong[] also)
    {
        ulong? burst = null;
        QuicPaths.Drive(link, deliver: (client, d, p) =>
        {
            if (burst is { } at)
            {
                return at != link.Now || client != fromClient;
            }

            if (client != fromClient || !Read(link, client, [d]).Any(x => x.Frames.Any(f => f.Type == type || also.Contains(f.Type))))
            {
                return true;
            }

            burst = link.Now;
            return false;
        });
        return burst is not null;
    }

    /// <summary>
    /// A RESET_STREAM goes again unchanged (RFC 9000 13.3-3.4: "The content of a RESET_STREAM frame MUST NOT change when it
    /// is sent again"): the client resets a stream it sent data on, and the packet with its RESET_STREAM is lost; the frame
    /// goes again with the same stream, error and final size - and no octet of the reset stream goes again - and once
    /// acknowledged, never again.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.3-3.4")]
    public void SendsAResetAgainUnchanged()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            long s = c.OpenStream();
            Assert.Equal(0, c.Write((ulong)s, new byte[3000]));
            QuicPaths.Drive(link);
            int mark = link.Wire.Count;
            Assert.Equal(0, c.ResetStream((ulong)s, 77));
            Assert.True(LoseFirst(link, true, 0x04));
            List<QuicModel.Frame> resets = [.. QuicPaths.FramesOf(link, true, 0x04, mark).Select(f => f.Frame)];
            Assert.True(resets.Count >= 2, link.Describe());
            Assert.All(resets, r => Assert.Equal(((ulong)s, 77UL, 3000UL), (r.V1, r.V2, r.V3)));
            Assert.DoesNotContain(QuicPaths.Packets(link, mark), p => p.FromClient && p.Packet.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f));
            Assert.Contains(link.Server!.Events, e => e.Kind == QuicApi.EventStreamReset && e.A == (ulong)s);
            int settled = link.Wire.Count;
            link.Now += 10_000_000;
            QuicPaths.Drive(link);
            Assert.Empty(QuicPaths.FramesOf(link, true, 0x04, settled));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// (M4 step 12a) A STOP_SENDING that finds data in flight is answered with RESET_STREAM, and the lost data never goes
    /// again (RFC 9000 3.5-4#3): the client writes 3,000 octets on a stream, of which only the burst's first datagram crosses;
    /// the server, which saw the stream's start, stops it with error 9. The client resets the stream at once (3.5-4#2's
    /// deferral not taken) - error 9, its final size the 3,000 octets sent - and once its lost packets are declared lost,
    /// none of their octets goes again: after the stop, no STREAM frame of the stream leaves the client, and its counts
    /// agree with its records.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-3.5-4#3")]
    public void AnswersAStopSendingWithAResetNotItsLostData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            long s = c.OpenStream();
            Assert.Equal(0, c.Write((ulong)s, new byte[3000]));
            List<(byte[] Datagram, QuicPath Path)> burst = [.. c.SendAll(link.Now)];
            Assert.True(burst.Count >= 2, link.Describe());
            link.Cross(true, burst[0].Datagram, burst[0].Path);        // the rest of the burst is lost
            Assert.Equal(0, link.Server!.StopStream((ulong)s, 9));
            int mark = link.Wire.Count;
            QuicPaths.Drive(link);
            List<QuicModel.Frame> resets = [.. QuicPaths.FramesOf(link, true, 0x04, mark).Select(f => f.Frame)];
            Assert.Contains(resets, r => r.V1 == (ulong)s && r.V2 == 9 && r.V3 == 3000);
            Assert.DoesNotContain(QuicPaths.Packets(link, mark), p => p.FromClient
                && p.Packet.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == (ulong)s));
            Assert.Equal(0u, QuicLoss.ElicitingCount(c, QuicLoss.Application));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// The newest credit goes again (RFC 9000 13.3: a lost MAX_STREAM_DATA or MAX_DATA is sent again with the value it
    /// should carry now, never the old one; 13.3-3.8: none once the stream's size is known): the client's stream window is
    /// 4,000 octets and its connection's 8,000, the server writes 40,000 on a stream, and the client consumes as data comes -
    /// each window half-used owes new credit. The first packet with a MAX_STREAM_DATA (or with a MAX_DATA) is lost - the
    /// server, held at the limit it had, cannot send what would make the client owe more; the credit goes again and every
    /// octet arrives; the values the client sent never go down; and once the FIN came no MAX_STREAM_DATA goes.
    /// </summary>
    /// <param name="lost">The frame type whose first packet is lost: 0x11 MAX_STREAM_DATA, 0x10 MAX_DATA.</param>
    [Theory]
    [InlineData(0x11UL)]
    [InlineData(0x10UL)]
    [Requirement("RFC9000-13.3-3.8")]
    public void SendsTheNewestCreditAgain(ulong lost)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false, more: c =>
        {
            c->Params.InitialMaxStreamDataBidiRemote = 4000;
            c->Params.InitialMaxData = 8000;
        });
        (QuicLink link, _, _) = Connected(world, server, client);
        using (link)
        {
            long s = link.Server!.OpenStream();
            byte[] data = [.. Enumerable.Range(0, 40_000).Select(i => (byte)(i * 7))];
            Assert.Equal(0, link.Server.Write((ulong)s, data, fin: true));
            int mark = link.Wire.Count;
            Assert.True(LoseFirst(link, true, lost));
            QuicPaths.Drive(link);
            (byte[] got, bool fin) = link.Client.Delivered((ulong)s);
            Assert.True(fin && got.AsSpan().SequenceEqual(data), $"{got.Length} of {data.Length}, fin {fin}");
            List<ulong> streamCredit = [.. QuicPaths.FramesOf(link, true, 0x11, mark).Where(f => f.Frame.V1 == (ulong)s).Select(f => f.Frame.V2)];
            List<ulong> connectionCredit = [.. QuicPaths.FramesOf(link, true, 0x10, mark).Select(f => f.Frame.V1)];
            Assert.True(streamCredit.Count >= 2 && connectionCredit.Count >= 2, link.Describe());
            Assert.Equal(streamCredit.Order(), streamCredit);
            Assert.Equal(connectionCredit.Order(), connectionCredit);
            // (every server datagram crossed: the FIN reached the client in the first one that carried it)
            int finAt = QuicPaths.Packets(link, mark).First(p => !p.FromClient
                && p.Packet.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f && (f.Type & 1) != 0 && f.V1 == (ulong)s)).Datagram;
            Assert.DoesNotContain(QuicPaths.Packets(link, finAt + 1), p => p.FromClient
                && p.Packet.Frames.Any(f => f.Type == 0x11 && f.V1 == (ulong)s));
            QuicLoss.AssertCounts(link.Client);
        }
    }

    /// <summary>
    /// A BLOCKED frame goes again only while still blocked (RFC 9000 13.3: "only while the sender is blocked on the limit for
    /// that scope"), in each of its three scopes - the server consumes nothing and raises no limit: a stream the server lets
    /// take 3,000 octets, of which the client writes 5,000 (STREAM_DATA_BLOCKED at 3,000); a connection allowed 3,000 octets,
    /// the same write (DATA_BLOCKED at 3,000); one bidirectional stream allowed, a second asked for (STREAMS_BLOCKED at 1).
    /// The packet that first tells it is lost; the frame goes again at the same limit, the client still blocked - and stops
    /// once it is acknowledged: nothing more in the ten seconds after. (M4 step 12a) Flow control's two frames are said again
    /// only as RFC 9000 4.1-10#2 asks, half the idle timeout (30 seconds here) after the idle timer's start with nothing in
    /// flight - at the same limit; STREAMS_BLOCKED, a stream count's and no flow control's, never.
    /// </summary>
    /// <param name="scope">"stream", "connection" or "streams".</param>
    [Theory]
    [InlineData("stream")]
    [InlineData("connection")]
    [InlineData("streams")]
    [Requirement("RFC9000-4.1-10#2")]
    public void SendsABlockedFrameAgainWhileBlocked(string scope)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: c =>
        {
            switch (scope)
            {
                case "stream":
                    c->Params.InitialMaxStreamDataBidiRemote = 3000;
                    break;
                case "connection":
                    c->Params.InitialMaxData = 3000;
                    break;
                default:
                    c->Params.InitialMaxStreamsBidi = 1;
                    break;
            }
        });
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        long s = link.Client.OpenStream();
        Assert.True(s >= 0);
        (ulong type, ulong limit) = scope switch
        {
            "stream" => (0x15UL, 3000UL),
            "connection" => (0x14UL, 3000UL),
            _ => (0x16UL, 1UL),
        };
        if (scope == "streams")
        {
            Assert.Equal(-1, link.Client.OpenStream());            // the second: STREAMS_BLOCKED owed
        }
        else
        {
            Assert.Equal(0, link.Client.Write((ulong)s, new byte[5000], fin: true));
        }

        int mark = link.Wire.Count;
        Assert.True(LoseFirst(link, true, type));
        List<QuicModel.Frame> blocked = [.. QuicPaths.FramesOf(link, true, type, mark).Select(f => f.Frame)];
        Assert.True(blocked.Count >= 2, link.Describe());
        Assert.All(blocked, b => Assert.Equal(limit, type == 0x15 ? b.V2 : b.V1));
        // (LoseFirst drives on to its horizon, the keep-alive's frames among what it sends: the cycle it stopped in ends
        // first - every frame acknowledged - and the count starts after)
        QuicPaths.Drive(link, horizon: 1_000_000);
        int settled = link.Wire.Count;
        link.Now += 10_000_000;
        QuicPaths.Drive(link, horizon: 1_000_000);                 // (short of the half idle timeout's keep-alive)
        Assert.Empty(QuicPaths.FramesOf(link, true, type, settled));
        QuicLoss.AssertCounts(link.Client);
        link.Now = QuicKeys.IdleFrom(link.Client) + 15_000_000;
        QuicPaths.Drive(link, horizon: 1_000_000);
        List<QuicModel.Frame> again = [.. QuicPaths.FramesOf(link, true, type, settled).Select(f => f.Frame)];
        if (scope == "streams")
        {
            Assert.Empty(again);
        }
        else
        {
            Assert.NotEmpty(again);
            Assert.All(again, b => Assert.Equal(limit, type == 0x15 ? b.V2 : b.V1));
        }

        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// What the handshake's confirmation brings goes again when it is lost (RFC 9000 13.3): the server's first 1-RTT
    /// datagram - HANDSHAKE_DONE, a NEW_TOKEN, the session tickets in CRYPTO, its NEW_CONNECTION_IDs - is lost. HANDSHAKE_DONE
    /// goes again until acknowledged and not after (13.3-3.16); a NEW_TOKEN goes again (a fresh one); the tickets' CRYPTO
    /// octets go again from the same offsets; the same connection IDs go again by their sequence numbers. The client ends
    /// confirmed (its Handshake space forgotten), with a token, its sessions and the server's IDs told.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.3-3.16")]
    public void SendsTheConfirmationsFramesAgain()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        Assert.True(LoseFirst(link, false, 0x1e));
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        List<(QuicModel.Frame Frame, QuicPath Path, byte[] Dcid)> done = QuicPaths.FramesOf(link, false, 0x1e);
        Assert.True(done.Count >= 2, link.Describe());
        Assert.True(QuicPaths.FramesOf(link, false, 0x07).Count >= 2, link.Describe());
        // ... and not after the client's first acknowledgment of a packet that carried it (13.3-3.16: "until it is
        // acknowledged" - the server takes each datagram as it crosses, so it knew before its next send)
        List<(bool FromClient, QuicPath Path, int Datagram, QuicWire.Packet Packet)> all = QuicPaths.Packets(link);
        HashSet<ulong> carriers = [.. all.Where(p => !p.FromClient && p.Packet.Frames.Any(f => f.Type == 0x1e)).Select(p => p.Packet.Pn)];
        int acknowledged = all.First(p => p.FromClient && p.Packet.Header.Type == 3 && p.Packet.Frames.Any(f => f.Type is 0x02 or 0x03
            && QuicWire.AckRanges(f).Any(r => carriers.Any(n => n >= r.Low && n <= r.High)))).Datagram;
        Assert.DoesNotContain(all, p => !p.FromClient && p.Datagram > acknowledged && p.Packet.Frames.Any(f => f.Type == 0x1e));
        List<ulong> ids = [.. QuicPaths.FramesOf(link, false, 0x18).Select(f => f.Frame.V1)];
        Assert.All(ids.Distinct(), n => Assert.True(ids.Count(i => i == n) >= 2, $"{n}: {string.Join(",", ids)}"));
        List<ulong> tickets = [.. QuicPaths.Packets(link).Where(p => !p.FromClient && p.Packet.Header.Type == 3)
            .SelectMany(p => p.Packet.Frames.Where(f => f.Type == 0x06).Select(f => f.V1))];
        Assert.All(tickets.Distinct(), o => Assert.True(tickets.Count(t => t == o) >= 2, $"{o}: {string.Join(",", tickets)}"));
        Assert.Empty(QuicLoss.Records(link.Client, QuicLoss.Handshake));
        Assert.Contains(link.Client.Events, e => e.Kind == QuicApi.EventNewToken);
        Assert.Contains(link.Client.Events, e => e.Kind == QuicApi.EventSession);
        int settled = link.Wire.Count;
        link.Now += 10_000_000;
        QuicPaths.Drive(link);
        Assert.Empty(QuicPaths.FramesOf(link, false, 0x1e, settled));
        QuicLoss.AssertCounts(link.Client);
        QuicLoss.AssertCounts(link.Server);
    }

    /// <summary>
    /// A DATAGRAM is never sent again (RFC 9221 5.2: DATAGRAM frames are not retransmitted on loss): both sides take DATAGRAM
    /// frames; the client's one datagram is lost, and however long the link runs no second copy goes and the server is told
    /// none - though the packet's loss was detected (the PTO's probe went, a PING, nothing to carry again).
    /// </summary>
    [Fact]
    public void NeverSendsADatagramAgain()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        static void Datagrams(QuicConfig* c)
        {
            c->Params.MaxDatagramFrameSize = 1200;
            c->Params.Present |= 1UL << 0x20;
        }

        using QuicSide server = QuicPaths.Side(world, true, more: Datagrams);
        using QuicSide client = QuicPaths.Side(world, false, more: Datagrams);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        int mark = link.Wire.Count;
        Assert.True(link.Client.SendDatagram([1, 2, 3, 4]) >= 0);
        Assert.True(LoseFirst(link, true, 0x30, 0x31));
        Assert.Single(QuicPaths.FramesOf(link, true, 0x31, mark).Concat(QuicPaths.FramesOf(link, true, 0x30, mark)));
        Assert.DoesNotContain(link.Server!.Events, e => e.Kind == QuicApi.EventDatagram);
        Assert.NotEmpty(QuicPaths.FramesOf(link, true, 0x01, mark));
        QuicLoss.AssertCounts(link.Client);
    }

    /// <summary>
    /// Data sent again goes before new data (RFC 9000 13.3-4): six packets of a stream; the forged server's acknowledgment
    /// of the fourth declares the first lost; the caller writes 3,000 octets more meanwhile - and the client's next packets
    /// carry the first packet's octets before any of the new ones.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.3-4")]
    public void SendsDataAgainBeforeNewData()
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
            Assert.Equal(0, c.Write(0, new byte[6000]));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 0);
            ulong end = sent[^1].End;
            link.Now += 10_000;
            Forge(link, Ack(sent[3].Pn));
            Assert.Equal(0, c.Write(0, new byte[3000]));
            // (5b: the loss halves the window; what goes first is this test's subject, so the window lets everything go)
            QuicCc.Unhold(c, link.Now);
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> next = Carried(link, Drain(link), 0);
            int firstNew = next.FindIndex(f => f.Offset >= end);
            Assert.True(firstNew > 0, string.Join(";", next));
            Assert.Equal([(sent[0].Offset, sent[0].End)], Spans(next.Take(firstNew)));
        }
    }

    /// <summary>
    /// Octets lost in the middle of a stream go again while nothing is left of it but its end: the frame that brings them does not tell the end, for they
    /// do not reach it (RFC 9000 19.8), and the end follows at once, with no octet of its own. So it is where a program
    /// ends its stream after the last octets went, and where the end had gone alone and was lost too. (The way there was taken for one that nothing can take until
    /// 2026-12-29: the coverage gate had met it twice in a week, each time in one process of ten thousand.)
    /// </summary>
    /// <param name="wentToo">The end had gone by then, in a packet of its own that was lost as well.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TellsTheEndBehindOctetsThatGoAgain(bool wentToo)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong stream = (ulong)c.OpenStream(), other = (ulong)c.OpenStream();
            List<ulong> sent = [];
            for (ulong i = 0; i < 4; i++)
            {
                Assert.Equal(0, c.Write(stream, new byte[300]));
                (ulong pn, ulong offset, ulong end, bool fin) = Assert.Single(Carried(link, Drain(link), stream));
                Assert.Equal((i * 300, i * 300 + 300, false), (offset, end, fin));
                sent.Add(pn);
            }

            ulong? alone = null;
            if (wentToo)
            {
                Assert.Equal(0, c.Write(stream, [], fin: true));
                (ulong pn, ulong offset, ulong end, bool fin) = Assert.Single(Carried(link, Drain(link), stream));
                Assert.Equal((1200UL, 1200UL, true), (offset, end, fin));
                alone = pn;
            }

            // Three packets behind them, whose acknowledgment tells that those before are lost (RFC 9002 6.1.1).
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal(0, c.Write(other, new byte[10]));
                sent.Add(Assert.Single(Carried(link, Drain(link), other)).Pn);
            }

            if (alone is null)
            {
                Assert.Equal(0, c.Write(stream, [], fin: true));                // (nothing is sent before the acknowledgment is there)
            }

            Forge(link, Ack([.. sent.Where(pn => pn != sent[1])]));
            QuicCc.Unhold(c, link.Now);
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> again = Carried(link, Drain(link), stream);
            Assert.Equal([(300UL, 600UL, false), (1200UL, 1200UL, true)], again.Select(f => (f.Offset, f.End, f.Fin)));
            Forge(link, Ack([.. again.Select(f => f.Pn).Distinct()]));
            Assert.Equal((1200UL, true), Acked(link, stream));
            QuicLoss.AssertCounts(c);
        }
    }
    /// <summary>
    /// An acknowledged range that the acknowledged prefix passes whole is dropped (4b's acknowledged ranges, quic_flow.asm's
    /// ha_quic_stream_acked; M4 step 5e: with CUBIC the default, no lossy test's timing led there any more): three packets
    /// of a stream, 100 octets each, unanswered until the probe timeout, whose probe carries the oldest packets' octets
    /// again from the stream's start (RFC 9002 6.2-3: reclaimed, nothing declared lost); then the second packet's own
    /// acknowledgment keeps its range above the prefix, and the probe's moves the prefix past that range at once - dropped
    /// whole. That acknowledgment also takes the first and the third for lost (sent a probe timeout before): the third's
    /// octets go again, and with every packet acknowledged the stream's octets all are - its ACKED event names 300.
    /// </summary>
    [Fact]
    public void DropsAnAcknowledgedRangeThePrefixPassesWhole()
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

            // 100 octets written and sent: one packet, its frame
            (ulong Pn, ulong Offset, ulong End, bool Fin) Hundred()
            {
                Assert.Equal(0, c.Write(0, new byte[100]));
                return Assert.Single(Carried(link, Drain(link), 0));
            }

            var first = Hundred();
            var second = Hundred();
            var third = Hundred();
            Assert.Equal((0UL, 100UL, 200UL, 300UL), (first.Offset, second.Offset, third.Offset, third.End));
            for (int i = 0; i < 8 && QuicLoss.PtoCount(c) == 0; i++)
            {
                link.Now = Math.Max(link.Now, c.Deadline());
                c.Expire(link.Now);
            }

            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> probes = Carried(link, Drain(link), 0);
            var probe = probes.First(f => f.Offset == 0);
            Assert.True(probe.End >= 200, string.Join(";", probes));   // (past the second packet's range)
            link.Now += 1_000;
            Forge(link, Ack(second.Pn));
            Assert.DoesNotContain(c.Events, e => e.Kind == QuicApi.EventAcked && e.A == 0);    // (kept above the prefix)
            Forge(link, Ack(second.Pn, probe.Pn));
            Assert.Equal(probe.End, c.Events.Where(e => e.Kind == QuicApi.EventAcked && e.A == 0).Max(e => e.B));
            // the first and the third, sent a probe timeout before, were lost by the time threshold with that
            // acknowledgment: the third's octets go again, and every packet in flight is acknowledged
            Assert.NotEmpty(Carried(link, Drain(link), 0));
            link.Now += 1_000;
            Forge(link, Ack([second.Pn, probe.Pn, .. QuicLoss.Records(c, QuicLoss.Application).Select(r => r.Pn)]));
            Assert.Equal(300UL, c.Events.Where(e => e.Kind == QuicApi.EventAcked && e.A == 0).Max(e => e.B));
            QuicLoss.AssertCounts(c);
        }
    }
}
