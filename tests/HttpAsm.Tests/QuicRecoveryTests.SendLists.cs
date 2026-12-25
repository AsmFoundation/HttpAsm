// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// The send lists, one for each urgency, and how streams leave them (M5's client; quic_flow.asm's ha_quic_unlist). A stream's sending may
/// end while it stands in its list: acknowledged after all once a probe timeout had put it there to go again, or reset, and that
/// acknowledged, while more urgent streams kept it waiting. Such a stream leaves the list there and then, whoever stands around it, and
/// its slot with it as its end is told: the peer's stream gives its credit back (MAX_STREAMS, RFC 9000 4.6), and one of ours makes room
/// for the next. Until then a stream that ended so kept its slot for the connection's life, and once as many had as the peer may open at
/// a time the connection stood still: found by the handler's random scenarios over HTTP/3 with one request allowed at a time, a request in
/// ten thousand waiting for good.
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>A client's configuration that lets the server open a few bidirectional streams at a time and has a few slots for its own.</summary>
    /// <param name="world">The world.</param>
    /// <param name="theirs">The server's bidirectional streams at a time (initial_max_streams_bidi).</param>
    /// <param name="ours">The client's slots for streams of its own (config.streams).</param>
    /// <returns>The configuration, disposed by the caller.</returns>
    private static QuicSide FewStreams(QuicWorld world, ulong theirs, uint ours = 4) => QuicPaths.Side(world, false, more: c =>
    {
        c->Params.InitialMaxStreamsBidi = theirs;
        c->Streams = ours;
    });

    /// <summary>The limits that MAX_STREAMS frames for bidirectional streams (RFC 9000 19.11) in packets give.</summary>
    /// <param name="packets">The packets.</param>
    /// <returns>The limits, in the packets' order.</returns>
    private static List<ulong> Allowed(IEnumerable<QuicWire.Packet> packets) =>
        [.. packets.SelectMany(p => p.Frames).Where(f => f.Type == 0x12).Select(f => f.V1)];

    /// <summary>
    /// The one stream the server may open at a time ends as it waits to go again: the client answered it with 3,000 octets and the FIN,
    /// nothing came back, and its probe timeout put the oldest of them into the stream's recovery window, the stream into its send
    /// list; before a probe left, the acknowledgment of them all came, late. The stream is over in both directions, nothing of it goes
    /// again, and the very next packet lets the server open its second stream. Moved to another urgency first, the stream stands in
    /// that one's list, and leaves it the same way.
    /// </summary>
    /// <param name="moved">The caller gives the stream another urgency while it waits (httpasm_quic_stream_priority).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GivesBackAStreamAcknowledgedAsItWaitsToGoAgain(bool moved)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: FewStreams(world, 1));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Forge(link, StreamFrame(1, 0, 100, fin: true));
            Assert.Equal(0, c.Write(1, new byte[3000], fin: true));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 1);
            Assert.Equal([(0UL, 3000UL)], Spans(sent));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);                                         // two packets' octets owed again, no probe sent yet
            if (moved)
            {
                Assert.Equal(0, c.Priority(1, 6));
            }

            Forge(link, Ack([.. sent.Select(f => f.Pn)]));
            Assert.Equal((3000UL, true), Acked(link, 1));
            Assert.Equal((1UL, 1UL), QuicLoss.PeersStreams(c));
            List<QuicWire.Packet> next = Opened(link, Drain(link));
            Assert.Empty(StreamFrames(next, 1));
            Assert.Equal([2UL], Allowed(next));
            Forge(link, StreamFrame(5, 0, 100, fin: true));
            Assert.Equal((100, true), (c.Delivered(5).Data.Length, c.Delivered(5).Fin));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A stream leaves its send list from any place in it, and the streams around it go on. Four of the server's streams are answered
    /// with 1,000 octets and the FIN each, a packet a stream, and nothing comes back: the first probe timeout sends the two oldest
    /// again, and the second puts all four into the send list, the two it reclaims and each stream's head of line. The acknowledgment
    /// of some of the first packets comes before a probe leaves: those streams are over and their slots free, whichever stood first,
    /// last or between, and each of the others goes again whole. Acknowledged too, they end likewise, and nothing is left.
    /// </summary>
    /// <param name="acknowledged">Which of the four streams' first packets are acknowledged while they wait, a bit each.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(10)]
    [InlineData(11)]
    [InlineData(12)]
    [InlineData(13)]
    [InlineData(14)]
    [InlineData(15)]
    public void LeavesASendListFromAnyPlace(int acknowledged)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: FewStreams(world, 4));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong[] ids = [1, 5, 9, 13];
            List<ulong> first = [], all = [];
            foreach (ulong id in ids)
            {
                Forge(link, StreamFrame(id, 0, 10, fin: true));
                Assert.Equal(0, c.Write(id, new byte[1000], fin: true));
                (ulong pn, ulong offset, ulong end, bool fin) = Assert.Single(Carried(link, Drain(link), id));
                Assert.Equal((0UL, 1000UL, true), (offset, end, fin));
                first.Add(pn);
            }

            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            all.AddRange(Opened(link, Drain(link)).Select(p => p.Pn));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            Assert.Equal(2u, QuicLoss.PtoCount(c));
            List<int> over = [.. Enumerable.Range(0, 4).Where(i => (acknowledged & (1 << i)) != 0)];
            Forge(link, Ack([.. over.Select(i => first[i])]));
            Assert.Equal((4UL, (ulong)over.Count), QuicLoss.PeersStreams(c));
            QuicCc.Unhold(c, link.Now);
            List<QuicWire.Packet> again = Opened(link, Drain(link));
            for (int i = 0; i < 4; i++)
            {
                List<(ulong Offset, ulong End)> want = over.Contains(i) ? [] : [(0UL, 1000UL)];
                Assert.Equal(want, Spans(StreamFrames(again, ids[i])).Select(s => (s.Offset, s.End)));
            }

            all.AddRange(again.Select(p => p.Pn));
            Forge(link, Ack([.. first, .. all]));
            Assert.Equal((4UL, 4UL), QuicLoss.PeersStreams(c));
            Assert.All(ids, id => Assert.Equal((1000UL, true), Acked(link, id)));
            Assert.DoesNotContain(Opened(link, Drain(link)).SelectMany(p => p.Frames), f => f.Type is >= 0x08 and <= 0x0f);
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A stream the peer has no more use for gives its credit back though more urgent data takes every packet: the client sends 200,000
    /// octets on each of two streams of its own at urgency 0, and its answer on the one stream the server may open waits behind them, at 3.
    /// The server stops that answer (STOP_SENDING, as a browser that drops an image does); the client's RESET_STREAM goes with the next
    /// packets, and once it is acknowledged the server may open another stream, with most of the urgent octets still to go. Were the slot
    /// kept until a packet had room for its urgency, the peer's requests would wait for as long as the urgent answers last.
    /// </summary>
    /// <remarks>Two of them, for a packet that one stream has filled is looked through to the last list, and the reset stream would leave its own
    /// before its reset is acknowledged; the second one's header finds no room, and that ends the look.</remarks>
    [Fact]
    public void GivesBackAStreamResetBehindMoreUrgentData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: FewStreams(world, 1));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            foreach (ulong urgent in new ulong[] { 0, 4 })
            {
                Assert.Equal((long)urgent, c.OpenStream());
                Assert.Equal(0, c.Priority(urgent, 0));
                Assert.Equal(0, c.Write(urgent, new byte[200_000]));
            }

            Forge(link, StreamFrame(1, 0, 100, fin: true));
            Assert.Equal(0, c.Write(1, new byte[2000], fin: true));
            List<QuicWire.Packet> sent = Opened(link, Drain(link));
            Assert.Empty(StreamFrames(sent, 1));                        // the urgent streams fill the window
            Forge(link, [.. Ack([.. sent.Take(4).Select(p => p.Pn)]), .. Frame(0x05, 1, 8)]);
            link.Now += 1_000;
            QuicCc.Unhold(c, link.Now);
            QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c) + 6_000);
            List<QuicWire.Packet> reset = Opened(link, Drain(link));
            Assert.Single(Carrying(reset, 0x04));
            Assert.Empty(StreamFrames(reset, 1));
            Assert.Equal((1UL, 0UL), QuicLoss.PeersStreams(c));         // over for the peer too, once it says it has the reset
            Forge(link, Ack([.. reset.Select(p => p.Pn)]));
            Assert.Equal((1UL, 1UL), QuicLoss.PeersStreams(c));
            link.Now += 1_000;
            QuicCc.Unhold(c, link.Now);
            QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c) + 6_000);
            List<QuicWire.Packet> next = Opened(link, Drain(link));
            Assert.Equal([2UL], Allowed(next));
            Assert.True(StreamFrames(next, 0).Concat(StreamFrames(next, 4)).Max(f => f.End) < 100_000, "the urgent streams' octets had to go first");
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A stream of ours that ends as it waits to go again makes room for the next at once: the client has one slot for its own streams.
    /// Its first is answered to the end, and its own octets are acknowledged after a probe timeout took them for lost, before a probe
    /// left. As the call that told all this returns, and before anything is sent, the client may open its second stream.
    /// </summary>
    [Fact]
    public void MakesRoomForItsNextStreamAsTheLastOneEnds()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: FewStreams(world, 1, ours: 1));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[3000], fin: true));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 0);
            Assert.Equal(-1, c.OpenStream());                           // its one slot is taken
            Forge(link, StreamFrame(0, 0, 100, fin: true));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            Forge(link, Ack([.. sent.Select(f => f.Pn)]));
            Assert.Equal((3000UL, true), Acked(link, 0));
            Assert.Equal(1u, QuicLoss.FreeSlots(c));
            Assert.Equal(4, c.OpenStream());
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>The seeds of <see cref="SendsItsStreamsInTheirListsOrder"/> and <see cref="FreesEverySlotOverALossyLink"/>.</summary>
    /// <returns>The numbers.</returns>
    public static TheoryData<int> SlotSeeds() => [.. Enumerable.Range(1, 40)];

    /// <summary>
    /// Packets carry the streams in their lists' order, whatever moves in them: always the most urgent list's first one, which goes to
    /// that list's end while it has more (RFC 9218 10: the more urgent first, equals by turns). Six streams of the client's go a packet at
    /// a time; between the packets, by the seed, one moves to another urgency or to its own list's end, gets more octets, and with its
    /// last ones the FIN, comes back to a list that it had left with nothing to send, or is reset; and now and then everything sent is
    /// acknowledged. Eight queues beside the connection say whose turn each frame is, to the last octet written.
    /// </summary>
    /// <param name="seed">What decides the steps.</param>
    [Theory]
    [MemberData(nameof(SlotSeeds))]
    public void SendsItsStreamsInTheirListsOrder(int seed)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            var random = new Random(seed);
            List<ulong>[] lists = [.. Enumerable.Range(0, 8).Select(_ => new List<ulong>())];
            ulong[] ids = [.. Enumerable.Range(0, 6).Select(_ => (ulong)c.OpenStream())];
            Dictionary<ulong, int> urgency = ids.ToDictionary(id => id, _ => 3);
            Dictionary<ulong, ulong> written = ids.ToDictionary(id => id, _ => 0UL);
            HashSet<ulong> ended = [];                                  // finished or reset: nothing more is written to them
            List<ulong> unacknowledged = [];
            int frames = 0;
            for (int step = 0; step < 400; step++)
            {
                ulong id = ids[random.Next(ids.Length)];
                switch (random.Next(20))
                {
                    case < 4:
                        int to = random.Next(8);
                        Assert.Equal(0, c.Priority(id, (uint)to));
                        if (lists[urgency[id]].Remove(id))
                        {
                            lists[to].Add(id);
                        }

                        urgency[id] = to;
                        break;
                    case < 9:
                        int octets = random.Next(1, 6000);
                        bool fin = random.Next(12) == 0;
                        if (!ended.Contains(id) && c.Write(id, new byte[octets], fin) == 0)    // (refused with its segments all taken)
                        {
                            written[id] += (ulong)octets;
                            if (!lists[urgency[id]].Contains(id))
                            {
                                lists[urgency[id]].Add(id);
                            }

                            if (fin)
                            {
                                ended.Add(id);
                            }
                        }

                        break;
                    case 9 when random.Next(4) == 0 && ended.Add(id):
                        Assert.Equal(0, c.ResetStream(id, 5));
                        lists[urgency[id]].Remove(id);                  // (its place is passed over, or gone once the reset is acknowledged)
                        break;
                    case 10 when unacknowledged.Count > 0:
                        Forge(link, Ack([.. unacknowledged]));
                        unacknowledged.Clear();
                        break;
                    default:
                        Packet();
                        break;
                }
            }

            for (int i = 0; i < 400 && lists.Any(l => l.Count > 0); i++)
            {
                Packet();
            }

            Assert.All(lists, l => Assert.Empty(l));
            Assert.True(frames > 30, $"{frames} frames");
            unacknowledged.AddRange(Opened(link, Drain(link)).Select(p => p.Pn));
            if (unacknowledged.Count > 0)                               // (the last step may have been the acknowledgment of all of it)
            {
                Forge(link, Ack([.. unacknowledged]));
            }

            Assert.DoesNotContain(Opened(link, Drain(link)).SelectMany(p => p.Frames), f => f.Type is >= 0x08 and <= 0x0f);
            QuicLoss.AssertCounts(c);

            // One packet, as the window and the pacer have room for one: each of its STREAM frames is of the stream whose turn it is.
            void Packet()
            {
                QuicCc.Unhold(c, link.Now);
                QuicCc.SetWindow(c, QuicLoss.BytesInFlight(c) + QuicPaths.Pmtu(c, QuicPaths.ActiveSlot(c)).Mtu);
                foreach (QuicWire.Packet packet in Opened(link, c.Send(link.Now)))
                {
                    unacknowledged.Add(packet.Pn);
                    foreach (QuicModel.Frame frame in packet.Frames.Where(f => f.Type is >= 0x08 and <= 0x0f))
                    {
                        List<ulong> list = Assert.Single(lists.Where(l => l.Count > 0).Take(1));
                        Assert.True(list[0] == frame.V1, $"seed {seed}: stream {frame.V1} went, {list[0]} was the next: "
                            + string.Join(" | ", lists.Select(l => string.Join(",", l))));
                        list.RemoveAt(0);
                        frames++;
                        if (frame.V2 + (ulong)(frame.Data?.Length ?? 0) < written[frame.V1])
                        {
                            list.Add(frame.V1);
                        }
                    }
                }
            }
        }
    }

    /// <summary>
    /// Whatever two sides do with their streams over a link that loses, every slot is free again once all is over. Each side may have a
    /// few streams at a time and keeps opening as many as it may; at random, by the seed, it writes to them (nothing, an octet, or up
    /// to 60,000), finishes, resets or stops them and changes their urgency, answers the other side's, while up to a quarter of the
    /// datagrams either way are lost. Then the link loses nothing more, every stream is finished, and each side has all its own slots
    /// free and gave the other's streams back one for one; what a stream delivered to its FIN is what was written to it.
    /// </summary>
    /// <param name="seed">What decides both sides' steps and which datagrams are lost.</param>
    [Theory]
    [MemberData(nameof(SlotSeeds))]
    public void FreesEverySlotOverALossyLink(int seed)
    {
        Platform.RequireLinuxX64();
        var random = new Random(seed);
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, more: Few, random: new RandomScript { Seeded = new Random((seed * 2) + 5000) });
        using QuicSide client = QuicPaths.Side(world, false, more: Few, random: new RandomScript { Seeded = new Random((seed * 2) + 5001) });
        using var link = new QuicLink(client, server) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        QuicPaths.Drive(link);
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        int percent = random.Next(4) * 8;
        bool Deliver(bool fromClient, byte[] datagram, QuicPath at) => random.Next(100) >= percent;
        SlotUser[] sides = [new(link.Client, random, 0), new(link.Server, random, 1)];
        for (int step = 0; step < 40; step++)
        {
            foreach (SlotUser side in sides)
            {
                side.Act();
            }

            QuicPaths.Drive(link, rounds: random.Next(1, 4), deliver: Deliver);
        }

        // Every stream finished, the other side's too as they show themselves, over a link that loses nothing more.
        for (int round = 0; round < 40; round++)
        {
            foreach (SlotUser side in sides)
            {
                side.Finish();
            }

            QuicPaths.Drive(link, rounds: 400, horizon: 120_000_000);
        }

        for (int i = 0; i < 2; i++)
        {
            QuicEndpoint e = sides[i].Endpoint;
            string state = $"seed {seed}, side {i}: {QuicLoss.Sends(e.Connection)} {QuicLoss.Pool(e.Connection)}";
            Assert.True(e.State == QuicApi.StateConnected, state);
            foreach (bool unidirectional in new[] { false, true })
            {
                (ulong opened, ulong retired) = QuicLoss.PeersStreams(e, unidirectional);
                Assert.True(opened == retired, $"{opened} opened, {retired} given back; {state}");
            }

            Assert.True(QuicLoss.FreeSlots(e) == 5, $"{QuicLoss.FreeSlots(e)} of 5 slots free; {state}");
            sides[i].AssertDelivered(sides[1 - i]);
            QuicLoss.AssertCounts(e);
        }

        static void Few(QuicConfig* c)
        {
            c->Params.MaxIdleTimeout = 600_000;
            c->Params.InitialMaxStreamsBidi = 4;
            c->Params.InitialMaxStreamsUni = 2;
            c->Streams = 5;
        }
    }

    /// <summary>One side of <see cref="FreesEverySlotOverALossyLink"/>: what it does with its streams, and what it wrote to each.</summary>
    /// <param name="endpoint">Its connection.</param>
    /// <param name="random">The test's generator, which both sides draw from in turn.</param>
    /// <param name="side">0 the client, 1 the server: the lowest bit of the streams it opens (RFC 9000 2.1).</param>
    private sealed class SlotUser(QuicEndpoint endpoint, Random random, ulong side)
    {
        /// <summary>The streams whose sending part is open yet: its own, and the other side's bidirectional ones it heard of.</summary>
        private readonly List<ulong> sending = [];

        /// <summary>The streams that may still bring something: its own bidirectional ones and the other side's.</summary>
        private readonly List<ulong> receiving = [];

        /// <summary>The octets written to each stream so far.</summary>
        private readonly Dictionary<ulong, int> written = [];

        /// <summary>How many of the connection's events were looked at.</summary>
        private int seen;

        /// <summary>Its connection.</summary>
        public QuicEndpoint Endpoint => endpoint;

        /// <summary>One step: the news taken in, new streams opened as far as they may be, and something done with each open one, or nothing.</summary>
        public void Act()
        {
            Hear();
            while (random.Next(3) != 0)
            {
                bool unidirectional = random.Next(4) == 0;
                long id = endpoint.OpenStream(unidirectional);
                if (id < 0)
                {
                    break;
                }

                sending.Add((ulong)id);
                if (!unidirectional)
                {
                    receiving.Add((ulong)id);
                }
            }

            foreach (ulong id in sending.ToList())
            {
                switch (random.Next(10))
                {
                    case < 4:
                        Write(id, random.Next(5) switch { 0 => 0, 1 => 1, 2 => 500, 3 => 5_000, _ => random.Next(60_000) }, random.Next(2) == 0);
                        break;
                    case 4:
                        Assert.Equal(0, endpoint.ResetStream(id, 7));
                        sending.Remove(id);
                        break;
                    case < 8:
                        Assert.Equal(0, endpoint.Priority(id, (uint)random.Next(8)));
                        break;
                }
            }

            foreach (ulong id in receiving.ToList())
            {
                if (random.Next(20) == 0)
                {
                    endpoint.StopStream(id, 9);                         // (refused where the stream was just read to its end)
                    receiving.Remove(id);
                }
            }
        }

        /// <summary>The news taken in, and every sending part still open finished.</summary>
        public void Finish()
        {
            Hear();
            foreach (ulong id in sending.ToList())
            {
                Write(id, 0, fin: true);
            }
        }

        /// <summary>Every stream that delivered its FIN here delivered what the other side wrote to it.</summary>
        /// <param name="other">The other side.</param>
        public void AssertDelivered(SlotUser other)
        {
            foreach (ulong id in endpoint.Events.Where(e => e.Kind == QuicApi.EventStream && (e.Flags & QuicApi.EfFin) != 0).Select(e => e.A))
            {
                byte[] data = endpoint.Delivered(id).Data;
                int octets = other.written.GetValueOrDefault(id);
                Assert.True(data.AsSpan().SequenceEqual(Octets(id, 0, octets)), $"stream {id}: {data.Length} octets came of {octets}, or others");
            }
        }

        /// <summary>The octets of a stream from an offset on: each tells its stream and its place, so that one in the wrong place or of
        /// another stream shows.</summary>
        /// <param name="id">The stream.</param>
        /// <param name="offset">The first one's offset.</param>
        /// <param name="count">How many.</param>
        /// <returns>The octets.</returns>
        private static byte[] Octets(ulong id, int offset, int count)
        {
            byte[] octets = new byte[count];
            for (int i = 0; i < count; i++)
            {
                octets[i] = (byte)((id * 37) + ((ulong)(offset + i) * 7) + ((ulong)(offset + i) >> 8));
            }

            return octets;
        }

        /// <summary>Writes octets to a stream, and its FIN; one the library has no segment for (config.segments) is left for later.</summary>
        /// <param name="id">The stream.</param>
        /// <param name="count">The octets.</param>
        /// <param name="fin">Ends the stream's sending part.</param>
        private void Write(ulong id, int count, bool fin)
        {
            int at = written.GetValueOrDefault(id);
            if (endpoint.Write(id, Octets(id, at, count), fin) != 0)
            {
                return;
            }

            written[id] = at + count;
            if (fin)
            {
                sending.Remove(id);
            }
        }

        /// <summary>Takes in what the connection told since the last time: streams the other side opened, and those it stopped, whose
        /// sending part the library reset with that.</summary>
        private void Hear()
        {
            for (; seen < endpoint.Events.Count; seen++)
            {
                QuicSeen e = endpoint.Events[seen];
                if (e.Kind is not (QuicApi.EventStream or QuicApi.EventStreamReset or QuicApi.EventStopSending))
                {
                    continue;
                }

                if ((e.Flags & QuicApi.EfOpened) != 0)
                {
                    receiving.Add(e.A);
                    if ((e.A & 2) == 0)
                    {
                        sending.Add(e.A);
                    }
                }

                if (e.Kind == QuicApi.EventStopSending)
                {
                    sending.Remove(e.A);
                }
                else if (e.Kind == QuicApi.EventStreamReset || (e.Flags & QuicApi.EfFin) != 0)
                {
                    receiving.Remove(e.A);
                }
            }

            Assert.All(sending, id => Assert.True((id & 2) == 0 || (id & 1) == side, $"stream {id} takes nothing from side {side}"));
        }
    }
}
