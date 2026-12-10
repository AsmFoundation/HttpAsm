namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's streams' bookkeeping held to its exact values (M4 step 4b's mutation testing): the stream index
/// in an index of four entries, the pool's blocks told as one event and reused, the moments credit opens (half a window,
/// exactly), the credit a reset gives back, stream limits raised once and at the right moment, the acknowledgment
/// ranges full, the slots of streams that ended freed, DATAGRAM frames at their urgency, and 0-RTT's refusal leaving no
/// record behind. The forged-server helpers are the first part's.
/// </summary>
public sealed unsafe partial class QuicStreamEdgeTests
{
    /// <summary>The client's packets until it has nothing more to send now, every one acknowledged by the forged server -
    /// so no record waits at the rings' heads.</summary>
    /// <param name="link">The link.</param>
    /// <param name="track">The test's packet-number tracker.</param>
    /// <returns>The packets' frames, in order.</returns>
    private static List<QuicModel.Frame> Flush(QuicLink link, QuicWire.Track track)
    {
        List<QuicWire.Packet> packets = Drain(link, link.Now, track);
        if (packets.Count > 0)
        {
            Forge(link, Ack([.. packets.Select(p => p.Pn)]));
        }

        return [.. packets.SelectMany(p => p.Frames)];
    }

    /// <summary>The one STREAM event among a call's events: its stream and offset.</summary>
    /// <param name="told">The events.</param>
    /// <returns>The event's stream and offset.</returns>
    private static (ulong Stream, ulong Offset) One(List<QuicSeen> told)
    {
        QuicSeen e = Assert.Single(told, e => e.Kind == QuicApi.EventStream);
        return (e.A, e.B);
    }

    /// <summary>
    /// The stream index at its smallest under churn: one stream of ours and one of the peer's at a time (an index of four
    /// entries for two slots), 60 rounds of new IDs - each round ours opens, the peer's opens beside it, ours ends, the
    /// peer's is found again and ends - so probes wrap past the index's end, collide and shift back every way. Every frame
    /// finds its own stream: each event names the stream the frame named.
    /// </summary>
    [Fact]
    public void KeepsStreamsFindableInATinyIndex()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams one = QuicSide.DefaultParams();
        one.InitialMaxStreamsBidi = 1;
        one.InitialMaxStreamsUni = 0;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: one, configure: c => c->Streams = 1);
        using QuicLink link = Connected(server, client);
        var track = new QuicWire.Track();
        ulong peer = 1;
        for (int round = 0; round < 60; round++)
        {
            long opened = link.Client.OpenStream();
            Assert.True(opened >= 0, $"round {round}: no stream of ours");
            ulong ours = (ulong)opened;
            Assert.Equal((peer, 0UL), One(Forge(link, StreamFrame(peer, 0, [1]))));
            Assert.Equal(0, link.Client.Write(ours, [], fin: true));
            Flush(link, track);
            Assert.Equal((ours, 0UL), One(Forge(link, StreamFrame(ours, 0, [], fin: true))));
            Assert.Equal((peer, 1UL), One(Forge(link, StreamFrame(peer, 1, [2]))));
            Assert.Equal((peer, 2UL), One(Forge(link, StreamFrame(peer, 2, [], fin: true))));
            Assert.Equal(0, link.Client.Write(peer, [], fin: true));
            Flush(link, track);
            Assert.Contains(Flush(link, track).Concat(Flush(link, track)), f => f.Type == 0x12);   // MAX_STREAMS: the next may open
            peer += 4;
        }

        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>The index entry a stream's ID starts its probe at, as quic_stream.asm computes it (the 64-bit product with
    /// 0x9E3779B97F4A7C15, its high half, masked to the index's size).</summary>
    /// <param name="id">The stream's ID.</param>
    /// <param name="mask">The index's size less 1.</param>
    /// <returns>The home entry.</returns>
    private static ulong Home(ulong id, ulong mask) => unchecked((id * 0x9E3779B97F4A7C15UL) >> 32) & mask;

    /// <summary>
    /// The stream index's probes and backward shifts in every arrangement, built on purpose: three slots of ours (an index
    /// of eight entries) and streams kept or ended by their home entries, known from the index's hash (our IDs, multiples
    /// of 4, land on the odd entries of so small an index for their first hundred or so: the plan uses odd homes): two
    /// streams homed at the last entry (the second wraps to the first entry, and moves back across the end when the first
    /// ends); a run of three homed at one entry whose first ends (both others move, one after the other); two homed at
    /// one entry and one two entries on, whose first ends (the second moves, the third stays); a stream displaced by
    /// another, ended first (its removal probes past the other). Four times over, and after every step every live stream
    /// is found: the forged server's next octet on each is told on that very stream.
    /// </summary>
    [Fact]
    public void KeepsStreamsFindableAsTheirEntriesShift()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams wide = QuicSide.DefaultParams();
        wide.InitialMaxStreamsBidi = 2000;
        QuicParams none = QuicSide.DefaultParams();
        none.InitialMaxStreamsBidi = 0;
        none.InitialMaxStreamsUni = 0;
        using var server = new QuicSide(world, true, parameters: wide);
        using var client = new QuicSide(world, false, parameters: none, configure: c => c->Streams = 3);
        using QuicLink link = Connected(server, client);
        var track = new QuicWire.Track();
        const ulong mask = 7;                                              // 3 slots: an index of 8
        Dictionary<ulong, ulong> told = [];                               // each live stream's octets told

        // A stream of ours ended: our FIN acknowledged, the peer's FIN told (its slot freed, its entry removed).
        void End(ulong id)
        {
            Assert.Equal(0, link.Client.Write(id, [], fin: true));
            Flush(link, track);
            Assert.Equal((id, told[id]), One(Forge(link, StreamFrame(id, told[id], [], fin: true))));
            told.Remove(id);
            Check();
        }

        // Every live stream found: the peer's next octet on each told on it.
        void Check()
        {
            foreach (ulong id in told.Keys.ToList())
            {
                Assert.Equal((id, told[id]), One(Forge(link, StreamFrame(id, told[id], [(byte)id]))));
                told[id]++;
            }
        }

        // The next stream of ours homed at an entry (the ones homed elsewhere ended at once).
        ulong Open(ulong home)
        {
            while (true)
            {
                long opened = link.Client.OpenStream();
                Assert.True(opened >= 0, $"no stream of ours homed at {home} (live: {string.Join(",", told.Keys)})");
                ulong id = (ulong)opened;
                told[id] = 0;
                if (Home(id, mask) == home)
                {
                    Check();
                    return id;
                }

                End(id);
            }
        }

        for (int round = 0; round < 4; round++)
        {
            ulong h = new ulong[] { 1, 3, 5, 1 }[round];                  // the runs' home
            // Two at the last entry: the second wraps; the first ends, the second moves back across the end.
            ulong a = Open(mask);
            ulong b = Open(mask);
            End(a);
            End(b);
            // A run of three at h (at h, h + 1, h + 2); the first ends: both others move, one after the other.
            a = Open(h);
            b = Open(h);
            ulong c = Open(h);
            End(a);
            End(b);
            End(c);
            // h, h (displaced to h + 1) and h + 2 (at its home); the first ends: the second moves, the third stays.
            a = Open(h);
            b = Open(h);
            c = Open(h + 2);
            End(a);
            End(b);
            End(c);
            // A displaced stream ended first: its removal probes past the stream at its home.
            a = Open(h);
            b = Open(h);
            End(b);
            End(a);
        }

        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// A large index takes its homes from the product's top bits (past 2^13 entries: ha_quic_layout's choice): the client
    /// lets the peer open 10,000 bidirectional streams (an index of 32,768 entries); the forged server opens the first
    /// 2,000 with one frame on the last of them (RFC 9000 3.2-6), then sends an octet on every hundred-and-seventh - each
    /// told on its own stream - and ends a few hundred of them, each frame found on the stream it names.
    /// </summary>
    [Fact]
    public void FindsStreamsInALargeIndex()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams many = QuicSide.DefaultParams();
        many.InitialMaxStreamsBidi = 10_000;
        many.InitialMaxData = 1 << 24;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: many);
        using QuicLink link = Connected(server, client);
        Forge(link, StreamFrame((4 * 1999) + 1, 0, []));
        for (ulong k = 0; k < 2000; k += 107)
        {
            ulong id = (4 * k) + 1;
            Assert.Equal((id, 0UL), One(Forge(link, StreamFrame(id, 0, [(byte)k]))));
        }

        for (ulong k = 1; k < 2000; k += 5)
        {
            ulong id = (4 * k) + 1;
            ulong at = k % 107 == 0 ? 1UL : 0UL;
            Assert.Equal((id, at), One(Forge(link, StreamFrame(id, at, [], fin: true))));
        }

        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// A frame held whole past a gap is told as one event once the gap fills: 1,000 octets at offset 100 take four blocks
    /// of the pool side by side (taken lowest first), and the 100 octets before them, told in place, are followed by one
    /// event of all 1,000 from the pool.
    /// </summary>
    [Fact]
    public void TellsAHeldFrameAsOneEvent()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, StreamFrame(1, 100, Pattern(1000, 1)));
        List<QuicSeen> told = [.. Forge(link, StreamFrame(1, 0, Pattern(100, 2))).Where(e => e.Kind == QuicApi.EventStream)];
        Assert.Equal([(0UL, 100UL), (100UL, 1000UL)], told.Select(e => (e.B, e.Length)));
        Assert.Equal([.. Pattern(100, 2), .. Pattern(1000, 1)], link.Client.Delivered(1).Data);
    }

    /// <summary>
    /// Every block of the pool is used again: 120 of its 128 blocks hold 30 frames of 1,024 octets past a gap (told as one
    /// event of 30,720 octets once the gap fills - blocks side by side whose octets follow on); the next call frees them,
    /// and 120 blocks hold the next 30 frames past the next gap - the blocks freed in the first quarter of the pool as
    /// well as the rest. Every octet is delivered once, in order, from both rounds.
    /// </summary>
    [Fact]
    public void ReusesEveryBlockOfThePool()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        List<byte> all = [];
        ulong at = 0;
        for (int round = 0; round < 2; round++)
        {
            byte[] first = Pattern(1, round);
            for (int i = 0; i < 30; i++)
            {
                Forge(link, StreamFrame(1, at + 1 + (ulong)(i * 1024), Pattern(1024, (round * 30) + i)));
            }

            List<QuicSeen> told = [.. Forge(link, StreamFrame(1, at, first)).Where(e => e.Kind == QuicApi.EventStream)];
            Assert.Equal([1UL, 30_720UL], told.Select(e => e.Length));
            all.AddRange(first);
            for (int i = 0; i < 30; i++)
            {
                all.AddRange(Pattern(1024, (round * 30) + i));
            }

            at += 1 + (30 * 1024);
        }

        Assert.Equal(all.ToArray(), link.Client.Delivered(1).Data);
    }

    /// <summary>
    /// The peer's frames about its own sending on our send-only stream are a STREAM_STATE_ERROR (RFC 9000 19.8-3, 19.4-3,
    /// 19.13-2): the client's unidirectional stream 2, opened, gets a STREAM frame, a RESET_STREAM or a
    /// STREAM_DATA_BLOCKED from the forged server, and closes with 0x05.
    /// </summary>
    /// <param name="frame">Which frame the forged server sends on stream 2.</param>
    [Theory]
    [Requirement("RFC9000-19.8-3", "RFC9000-19.4-3", "RFC9000-19.13-2")]
    [InlineData("stream")]
    [InlineData("reset")]
    [InlineData("blocked")]
    public void RefusesThePeersSendingFramesOnItsSendOnlyStream(string frame)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(2, link.Client.OpenStream(unidirectional: true));
        Assert.Equal(0, link.Client.Write(2, [1, 2, 3]));
        Forge(link, frame switch
        {
            "stream" => StreamFrame(2, 0, [1]),
            "reset" => Frame(0x04, 2, 1, 0),
            _ => Frame(0x15, 2, 0),
        });
        Assert.Equal(0x05UL, link.Client.Events.FirstOrDefault(e => e.Kind == QuicApi.EventClosed)?.A);
    }

    /// <summary>
    /// MAX_STREAMS goes once the peer's credit left is half its slots or less, and once per value (RFC 9000 4.6): of 4
    /// unidirectional streams the peer may open, it opens stream 3 and ends it (credit left 3 of 4: more than half, nothing
    /// owed yet); it opens stream 7 (credit left 2: half - MAX_STREAMS of 5 goes, the streams retired plus the slots); it
    /// opens stream 11 (5 is what was advertised: nothing to raise, nothing sent).
    /// </summary>
    [Fact]
    public void RaisesThePeersStreamLimitOnceHalfItsCreditIsUsed()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams four = QuicSide.DefaultParams();
        four.InitialMaxStreamsUni = 4;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: four);
        using QuicLink link = Connected(server, client);
        var track = new QuicWire.Track();
        Forge(link, StreamFrame(3, 0, [1], fin: true));
        Assert.DoesNotContain(Flush(link, track), f => f.Type == 0x13);
        Forge(link, StreamFrame(7, 0, [1]));
        Assert.Single(Flush(link, track), f => f.Type == 0x13 && f.V1 == 5);
        Forge(link, StreamFrame(11, 0, [1]));
        Assert.DoesNotContain(Flush(link, track), f => f.Type == 0x13);
    }

    /// <summary>
    /// Credit opens at exactly half a window consumed (RFC 9000 4.2): stream windows of 1,000 and a connection window of
    /// 4,000; 999 octets on each of streams 1, 5 and 9; 499 consumed of stream 1 owe nothing, the 500th owes
    /// MAX_STREAM_DATA of 1,500; 1,999 consumed in all owe no MAX_DATA, the 2,000th owes MAX_DATA of 6,000.
    /// (M4 step 12a) Credit sent at half a window is RFC 9000 4.2-2's MAY, taken: early enough for a lost frame to be
    /// recovered before the sender waits on it.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.2-2")]
    public void OpensItsWindowsAtExactlyHalfAWindow()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams windows = QuicSide.DefaultParams();
        windows.InitialMaxStreamDataBidiRemote = 1000;
        windows.InitialMaxData = 4000;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: windows);
        using QuicLink link = Connected(server, client);
        link.Client.AutoConsume = false;
        var track = new QuicWire.Track();
        foreach (ulong id in new ulong[] { 1, 5, 9 })
        {
            Forge(link, StreamFrame(id, 0, new byte[999]));
        }

        Flush(link, track);
        Assert.Equal(0, link.Client.Consumed(1, 499));
        Assert.DoesNotContain(Flush(link, track), f => f.Type is 0x10 or 0x11);
        Assert.Equal(0, link.Client.Consumed(1, 1));
        List<QuicModel.Frame> half = Flush(link, track);
        Assert.Single(half, f => f.Type == 0x11 && f.V1 == 1 && f.V2 == 1500);
        Assert.DoesNotContain(half, f => f.Type == 0x10);
        Assert.Equal(0, link.Client.Consumed(5, 999));
        Assert.Equal(0, link.Client.Consumed(9, 500));
        Assert.DoesNotContain(Flush(link, track), f => f.Type == 0x10);       // 1,999 consumed
        Assert.Equal(0, link.Client.Consumed(9, 1));
        Assert.Single(Flush(link, track), f => f.Type == 0x10 && f.V1 == 6000);
    }

    /// <summary>
    /// A reset gives the connection its credit back (RFC 9000 4.5-3: the final size counts against it, and nobody will
    /// consume those octets): a connection window of 2,000, 1,500 octets on stream 1 not consumed (nothing owed), then
    /// the peer's RESET_STREAM at 1,500 - MAX_DATA of 3,500 goes.
    /// </summary>
    [Fact]
    public void GivesTheConnectionItsCreditBackOnAReset()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxData = 2000;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: narrow);
        using QuicLink link = Connected(server, client);
        link.Client.AutoConsume = false;
        var track = new QuicWire.Track();
        Forge(link, StreamFrame(1, 0, new byte[1500]));
        Assert.DoesNotContain(Flush(link, track), f => f.Type == 0x10);
        Forge(link, Frame(0x04, 1, 4, 1500));
        Assert.Single(Flush(link, track), f => f.Type == 0x10 && f.V1 == 3500);
    }

    /// <summary>
    /// A block held already is not held again (a retransmission takes no room): 256 octets at offset 256 held, then sent
    /// again 200 times - the pool's 128 blocks would not hold them twice; 100 blocks of another stream's octets past a
    /// gap are still held, and everything is delivered once the gaps fill.
    /// </summary>
    [Fact]
    public void HoldsARetransmittedBlockOnce()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        for (int i = 0; i < 201; i++)
        {
            Forge(link, StreamFrame(1, 256, Pattern(256, 1)));
        }

        for (int i = 0; i < 25; i++)
        {
            Forge(link, StreamFrame(5, 1 + (ulong)(i * 1024), Pattern(1024, 10 + i)));
        }

        Forge(link, StreamFrame(1, 0, Pattern(256, 0)));
        Forge(link, StreamFrame(5, 0, [7]));
        Assert.Equal([.. Pattern(256, 0), .. Pattern(256, 1)], link.Client.Delivered(1).Data);
        Assert.Equal([7, .. Enumerable.Range(0, 25).SelectMany(i => Pattern(1024, 10 + i))], link.Client.Delivered(5).Data);
    }

    /// <summary>
    /// A held block the stream overtook is freed untold: 256 octets at 256 held, then 0-511 in place - one event tells all
    /// 512, and the held block (every octet of it told) gives no event of its own, not even an empty one.
    /// </summary>
    [Fact]
    public void ForgetsAHeldBlockTheStreamOvertook()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, StreamFrame(1, 256, Pattern(256, 1)));
        byte[] whole = [.. Pattern(256, 0), .. Pattern(256, 1)];
        QuicSeen e = Assert.Single(Forge(link, StreamFrame(1, 0, whole)), e => e.Kind == QuicApi.EventStream);
        Assert.Equal((0UL, 512UL), (e.B, e.Length));
        Assert.DoesNotContain(link.Client.Expire(link.Now), x => x.Kind == QuicApi.EventStream);
    }

    /// <summary>
    /// No ACKED follows the caller's reset (httpasm.h: the buffers are its own again at once): the forged server's
    /// acknowledgment of stream 0's packet comes with four other streams' octets in a call of 8 events (4 for data), so
    /// ACKED waits; the caller resets stream 0 - the next call tells no ACKED for it.
    /// </summary>
    [Fact]
    public void TellsNoAcknowledgmentAfterAReset()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[100]));
        var track = new QuicWire.Track();
        List<QuicWire.Packet> sent = Drain(link, link.Now, track);
        List<QuicSeen> told = Forge(link, [.. Ack([.. sent.Select(p => p.Pn)]), .. StreamFrame(1, 0, [1]), .. StreamFrame(5, 0, [2]),
            .. StreamFrame(9, 0, [3]), .. StreamFrame(13, 0, [4])], capacity: QuicApi.EventsMin);
        Assert.DoesNotContain(told, e => e.Kind == QuicApi.EventAcked);
        Assert.Equal(0, link.Client.ResetStream(0, 9));
        Assert.DoesNotContain(link.Client.Expire(link.Now), e => e.Kind == QuicApi.EventAcked && e.A == 0);
    }

    /// <summary>
    /// STOP_SENDING once the FIN was told is refused (httpasm.h: the receiving part is ending; RFC 9000 3.5: nothing to
    /// stop): stream 1's three octets and FIN told, not consumed yet - the stop answers -1.
    /// </summary>
    [Fact]
    public void RefusesToStopAStreamWhoseFinWasTold()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        link.Client.AutoConsume = false;
        Forge(link, StreamFrame(1, 0, [1, 2, 3], fin: true));
        Assert.True(link.Client.Delivered(1).Fin);
        Assert.Equal(-1, link.Client.StopStream(1, 5));
    }

    /// <summary>
    /// A stream we stopped ends, freeing its slot: of one unidirectional stream the peer may open, stream 3 comes with its
    /// final size (an empty frame with the FIN at 100: nothing told), the caller stops it - its receiving part ends with
    /// the final size known; once STOP_SENDING went the stream ends, and MAX_STREAMS lets the peer open its next.
    /// </summary>
    [Fact]
    public void EndsAStreamItStopped()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams one = QuicSide.DefaultParams();
        one.InitialMaxStreamsUni = 1;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: one);
        using QuicLink link = Connected(server, client);
        var track = new QuicWire.Track();
        Forge(link, StreamFrame(3, 100, [], fin: true));
        Assert.Equal(0, link.Client.StopStream(3, 7));
        List<QuicModel.Frame> frames = [.. Flush(link, track), .. Flush(link, track)];
        Assert.Single(frames, f => f.Type == 0x05 && f.V1 == 3 && f.V2 == 7);
        Assert.Single(frames, f => f.Type == 0x13 && f.V1 == 2);
    }

    /// <summary>
    /// DATAGRAM frames go at their own urgency (RFC 9218 and the library's HTTPASM_QUIC_DATAGRAMS): datagrams at urgency 7
    /// after a stream at 0 - the STREAM frame comes first in the packet; datagrams at 0 before a stream at 7 - the DATAGRAM
    /// frame comes first. (M4 step 12a) The API RFC 9221 5.1 asks for - the datagrams' priority against each stream's -,
    /// and a DATAGRAM frame coalesced with others in one packet (5's MAY).
    /// </summary>
    /// <param name="datagramsFirst">The datagrams' urgency is 0 and the stream's 7 (else the other way).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9221-5.1-4", "RFC9221-5-1#2")]
    public void SendsDatagramsAtTheirUrgency(bool datagramsFirst)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Priority(0, datagramsFirst ? 7u : 0u));
        Assert.Equal(0, link.Client.Priority(QuicApi.Datagrams, datagramsFirst ? 0u : 7u));
        Assert.Equal(0, link.Client.Write(0, [1, 2, 3]));
        Assert.True(link.Client.SendDatagram([4, 5, 6]) >= 0);
        List<ulong> kinds = [.. Frames(link, link.Client.Send(link.Now)).Select(f => f.Type).Where(t => t is (>= 0x08 and <= 0x0f) or 0x30 or 0x31)];
        Assert.Equal(2, kinds.Count);
        Assert.Equal(datagramsFirst, kinds[0] is 0x30 or 0x31);
    }

    /// <summary>
    /// The acknowledged prefix moves at once when a range at it comes while the set above it is full: twelve packets of
    /// stream 0, the forged server acknowledging 2, 4, 6 and 8 (four ranges above the prefix, separated by gaps: the set
    /// is full - and, M4 step 5a, packets 0, 1, 3 and 5 declared lost on the way, three numbers or more short of the
    /// largest: RFC 9002 6.1.1), then the first packet that carries their octets again, offset 0 on - the prefix moves
    /// over its octets (ACKED tells them) without a place in the set.
    /// </summary>
    [Fact]
    public void MovesThePrefixWhileItsRangesAreFull()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[12_000], fin: true));
        QuicCc.Unhold(link.Client, link.Now);                           // (5b: eleven packets at once, past the window)
        List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, link.Client.Send(link.Now), 0);
        Assert.True(sent.Count >= 10, string.Join(";", sent));
        foreach (int i in new[] { 2, 4, 6, 8 })
        {
            Forge(link, Ack(sent[i].Pn));
        }

        Assert.Equal((0UL, false), Acked(link, 0));
        List<(ulong Pn, ulong Offset, ulong End, bool Fin)> again = Carried(link, link.Client.Send(link.Now), 0);
        Assert.Equal(0UL, again[0].Offset);
        Forge(link, Ack(again[0].Pn));
        Assert.Equal((again[0].End, false), Acked(link, 0));
    }

    /// <summary>
    /// A range the full set lets go lands nowhere else: the server lets stream 0 take 12,000 octets; 12,001 written send
    /// 12,000 and owe STREAM_DATA_BLOCKED at 12,000 once; the forged server acknowledges the odd packets - five ranges above
    /// the prefix, the fifth let go - and one more octet written at the same limit owes no second STREAM_DATA_BLOCKED (the
    /// stream's record of it untouched).
    /// </summary>
    [Fact]
    public void KeepsItsBlockedRecordThroughAFullSetOfRanges()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams limit = QuicSide.DefaultParams();
        limit.InitialMaxStreamDataBidiRemote = 12_000;
        using var server = new QuicSide(world, true, parameters: limit);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[12_001]));
        var track = new QuicWire.Track();
        QuicCc.Unhold(link.Client, link.Now);                           // (5b: eleven packets at once, past the window)
        List<QuicWire.Packet> packets = [.. Drain(link, link.Now, track), .. Drain(link, link.Now, track)];
        List<QuicWire.Packet> data = [.. packets.Where(p => p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f))];
        Assert.True(data.Count >= 10, $"{data.Count} packets of data");
        Assert.Single(packets.SelectMany(p => p.Frames), f => f.Type == 0x15 && f.V2 == 12_000);
        foreach (int i in new[] { 1, 3, 5, 7, 9 })
        {
            Forge(link, Ack(data[i].Pn));
        }

        Assert.Equal(0, link.Client.Write(0, [1]));
        Assert.DoesNotContain(Drain(link, link.Now, track).SelectMany(p => p.Frames), f => f.Type == 0x15);
    }

    /// <summary>
    /// 0-RTT's refusal forgets its packets' records (RFC 9002 6.4: the server processed none, and acknowledges none): a
    /// server of other parameters refuses the client's 0-RTT; the client then sends 400,000 octets on a new stream through
    /// a real exchange - more packets than the Application space's 256 records, which must keep moving as packets are
    /// acknowledged - and the server gets them all.
    /// </summary>
    [Fact]
    public void ForgetsTheRecordsOfRefused0RttPackets()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later, _) = EarlySession(world, server, client);
        QuicParams changed = QuicSide.DefaultParams();
        changed.InitialMaxData = 2 << 20;
        changed.InitialMaxStreamDataBidiRemote = 1 << 20;
        using var other = new QuicSide(world, true, maxEarlyData: 16384, parameters: changed);
        using var link = new QuicLink(client, other, now: later, session: session, early: true) { ServerConsumes = true };
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, Pattern(3000, 1), fin: true));
        link.Run();
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfRejected, link.Client.Events.Single(e => e.Kind == QuicApi.EventConnected).Flags);
        Assert.Equal(0, link.Client.OpenStream());
        byte[] data = Pattern(400_000, 3);
        Assert.Equal(0, link.Client.Write(0, data, fin: true));
        for (int i = 0; i < 20 && !link.Server!.Delivered(0).Fin; i++)
        {
            link.Run();
        }

        (byte[] got, bool fin) = link.Server!.Delivered(0);
        Assert.True(fin, $"{got.Length} of {data.Length} octets arrived");
        Assert.Equal(data, got);
    }

    /// <summary>
    /// 0-RTT's refusal keeps the caller's urgency for datagrams (a setting of the connection's, not a stream's): the
    /// client sets urgency 7 for its datagrams, its 0-RTT is refused (every stream and the queue start over); afterwards a
    /// stream at the default urgency 3 still goes before a datagram.
    /// </summary>
    [Fact]
    public void KeepsTheDatagramsUrgencyThroughA0RttRefusal()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, maxEarlyData: 16384, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        (byte[] session, ulong later, _) = EarlySession(world, server, client);
        QuicParams changed = QuicSide.DefaultParams();
        changed.MaxDatagramFrameSize = 1200;
        changed.Present |= 1UL << 0x20;
        changed.InitialMaxData = 2 << 20;
        using var other = new QuicSide(world, true, maxEarlyData: 16384, parameters: changed);
        using var link = new QuicLink(client, other, now: later, session: session, early: true);
        Assert.Equal(0, link.Client.Priority(QuicApi.Datagrams, 7));
        link.Run();
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfRejected, link.Client.Events.Single(e => e.Kind == QuicApi.EventConnected).Flags);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, [1, 2, 3]));
        Assert.True(link.Client.SendDatagram([4, 5, 6]) >= 0);
        link.Capture();
        List<ulong> kinds = [.. Frames(link, link.Client.Send(link.Now)).Select(f => f.Type).Where(t => t is (>= 0x08 and <= 0x0f) or 0x30 or 0x31)];
        Assert.Equal(2, kinds.Count);
        Assert.True(kinds[0] is >= 0x08 and <= 0x0f, string.Join(",", kinds));
    }

    /// <summary>
    /// Consumption of octets told before a reset or a stop is accepted and changes nothing (httpasm.h): a connection
    /// window of 100; stream 1's 30 octets and the peer's RESET_STREAM at 50 in one packet (the receive takes the reset
    /// before the caller sees the octets' event); stream 5's 20 octets, then the caller's stop. The caller consumes both
    /// as told - each answers 0 - and MAX_DATA counts each stream once, by its reset's and its stop's credit: 170.
    /// </summary>
    [Fact]
    public void AcceptsConsumptionAfterAResetAsNothing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxData = 100;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: narrow);
        using QuicLink link = Connected(server, client);
        link.Client.AutoConsume = false;
        var track = new QuicWire.Track();
        List<QuicSeen> told = Forge(link, [.. StreamFrame(1, 0, new byte[30]), .. Frame(0x04, 1, 9, 50)]);
        Assert.Contains(told, e => e.Kind == QuicApi.EventStream && e.A == 1 && e.Length == 30);
        Assert.Contains(told, e => e.Kind == QuicApi.EventStreamReset && e.A == 1);
        Assert.Equal(0, link.Client.Consumed(1, 30));
        Forge(link, StreamFrame(5, 0, new byte[20]));
        Assert.Equal(0, link.Client.StopStream(5, 2));
        Assert.Equal(0, link.Client.Consumed(5, 20));
        Assert.Single(Flush(link, track), f => f.Type == 0x10 && f.V1 == 170);
    }
}
