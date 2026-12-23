using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4h) The receive window of a QUIC stream that grows (quic_stream.asm's ha_quic_window_next): the client, its connection made with a server
/// of the library, reads what the test forges in the server's name, a chosen number of octets at a chosen time, and its MAX_STREAM_DATA are read
/// from its packets. The clock is the test's, so two round trips and a microsecond less are told apart.
/// </summary>
public sealed unsafe class QuicWindowTests
{
    /// <summary>A stream's window as the client's parameters give it.</summary>
    private const int First = 4_000;

    /// <summary>What it may grow to in these tests: not a power of two of <see cref="First"/>, so the last step is cut.</summary>
    private const int Most = 20_000;

    /// <summary>The window of the streams the server opens: narrower, as an HTTP/3 client gives its server's control and QPACK streams.</summary>
    private const int Unidirectional = 1_000;

    /// <summary>A client whose streams have <see cref="First"/> octets of window, connected to a quiet server.</summary>
    /// <param name="most">config.window_most.</param>
    /// <param name="act">The test, given the reader.</param>
    private static void Read(int most, Action<Reader> act)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams windows = QuicSide.DefaultParams();
        windows.InitialMaxStreamDataBidiLocal = First;
        windows.InitialMaxStreamDataBidiRemote = First;
        windows.InitialMaxStreamDataUni = Unidirectional;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: windows, configure: c => c->WindowMost = (ulong)most);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        act(new Reader(link));
    }

    /// <summary>A reader that takes half its window in just under two round trips each time is what the server waits for: the window doubles with each
    /// MAX_STREAM_DATA after the first, which only starts the clock, up to config.window_most, and stays there.</summary>
    [Fact]
    public void DoublesWhatItsReaderWaitsFor() => Read(Most, r =>
    {
        ulong s = r.Open();
        Assert.Null(r.Take(s, 1_999));
        Assert.Equal(6_000UL, r.Take(s, 1));                        // 2,000 consumed + 4,000: the first half, nothing to time it from
        r.Pass((2 * r.Rtt) - 1);
        Assert.Equal(12_000UL, r.Take(s, 2_000));                   // 4,000 + 8,000
        Assert.Null(r.Take(s, 3_999));                              // half of the new window, not of the old
        r.Pass((2 * r.Rtt) - 1);
        Assert.Equal(24_000UL, r.Take(s, 1));                       // 8,000 + 16,000
        Assert.Equal(36_000UL, r.Take(s, 8_000));                   // 16,000 + 20,000: 32,000 would be past the most
        Assert.Equal(46_000UL, r.Take(s, 10_000));                  // as wide as it gets
        Assert.Equal(56_000UL, r.Take(s, 10_000));
    });

    /// <summary>Half a window in two round trips or more: the window is not what the server waits for, and it stays, however often.</summary>
    [Fact]
    public void KeepsAWindowTheServerDoesNotWaitFor() => Read(Most, r =>
    {
        ulong s = r.Open();
        for (ulong consumed = 2_000; consumed <= 20_000; consumed += 2_000)
        {
            Assert.Equal(consumed + First, r.Take(s, 2_000));
            r.Pass(2 * r.Rtt);
        }
    });

    /// <summary>Without config.window_most (0), or with one no wider than the stream's window, nothing grows, however fast the reader.</summary>
    /// <param name="most">config.window_most.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(First - 1)]
    [InlineData(First)]
    public void KeepsItsParametersWindowUnlessToldOtherwise(int most) => Read(most, r =>
    {
        ulong s = r.Open();
        for (ulong consumed = 2_000; consumed <= 20_000; consumed += 2_000)
        {
            Assert.Equal(consumed + First, r.Take(s, 2_000));
        }
    });

    /// <summary>A stream whose window did not grow teaches the connection nothing: the server's own streams, narrower by the parameters, stay as narrow, whether
    /// windows may grow or not (config.window_most 0, as in every server). Mutation testing's QW11.</summary>
    /// <param name="most">config.window_most.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(Most)]
    public void LeavesNarrowerStreamsAsTheyAreUnlessOneGrew(int most) => Read(most, r =>
    {
        ulong wide = r.Open(), narrow = r.FromTheServer(3);
        Assert.Equal(6_000UL, r.Take(wide, 2_000));
        for (ulong consumed = 500; consumed <= 3_000; consumed += 500)
        {
            Assert.Null(r.Take(narrow, 499));                       // past a quarter of its window, which a wider one learned would be due at
            Assert.Equal(consumed + Unidirectional, r.Take(narrow, 1));
            r.Pass(2 * r.Rtt);
        }
    });

    /// <summary>A MAX_STREAM_DATA lost and written again says nothing of its reader: the window stays, and the next half is timed from the frame that went
    /// first, not from its repetition - half a window two round trips after the first is slow, though the repetition went a microsecond after it.</summary>
    [Fact]
    public void TimesNothingByAFrameWrittenAgain() => Read(Most, r =>
    {
        ulong s = r.Open();
        Assert.Equal(6_000UL, r.Take(s, 2_000));
        r.Pass(1);
        Assert.Null(r.Take(s, 500));
        Assert.Equal(6_500UL, r.LoseTheLast(s));                    // 2,500 + 4,000: what it says by now
        r.Pass((2 * r.Rtt) - 1);
        Assert.Equal(8_500UL, r.Take(s, 2_000));                    // 4,500 + 4,000: two round trips after the first
        r.Pass((2 * r.Rtt) - 1);
        Assert.Equal(14_500UL, r.Take(s, 2_000));                   // 6,500 + 8,000: and now it is what the server waits for
    });

    /// <summary>What a stream grew to, its connection's later streams take over, with the MAX_STREAM_DATA that goes once a quarter of their own window is
    /// consumed: a stream shorter than that sends none. From there each grows by itself, and the widest is what the next takes.</summary>
    [Fact]
    public void LetsLaterStreamsBeginWhereOneCameTo() => Read(Most, r =>
    {
        ulong a = r.Open(), b = r.Open(), c = r.Open(), d = r.Open();
        Assert.Equal(6_000UL, r.Take(a, 2_000));
        Assert.Equal(12_000UL, r.Take(a, 2_000));                   // the connection came to 8,000
        Assert.Null(r.Take(b, 999));
        Assert.Equal(9_000UL, r.Take(b, 1));                        // 1,000 + 8,000
        Assert.Null(r.Take(b, 3_999));
        Assert.Equal(21_000UL, r.Take(b, 1));                       // 5,000 + 16,000: a half of its own, at once
        Assert.Equal(17_000UL, r.Take(c, 1_000));                   // 1,000 + 16,000
        Assert.Equal(20_001UL, r.Take(a, 1));                       // 4,001 + 16,000: the first is the narrow one now
        Assert.Null(r.Take(d, 999));                                // and one that ends before a quarter hears nothing
    });

    /// <summary>config.window_most is 2^30 at most: httpasm_quic_config_init refuses more.</summary>
    [Fact]
    public void RefusesAWindowNoPathFills()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        foreach ((ulong most, bool taken) in new[] { (1UL << 30, true), ((1UL << 30) + 1, false), (ulong.MaxValue, false) })
        {
            using var side = new QuicSide(world, false);
            side.Config->WindowMost = most;
            Assert.Equal(taken ? 0 : -1, Native.QuicConfigInit(side.Config));
        }
    }

    /// <summary>From end to end: 2 MiB from the library's server to its client over a path of 50 ms each way, the stream's window 16 KiB at first. A window that
    /// stays brings 16 KiB a round trip, 128 of them; one that grows to 1 MiB brings it all in 16 at most, about what the server's own slow start takes.</summary>
    [Fact]
    public void BringsFarDataInFewRoundTrips()
    {
        Platform.RequireLinuxX64();
        ulong grown = Trips(1 << 20), held = Trips(0);
        Assert.True(held >= 120, $"{held} round trips at 16 KiB each");
        Assert.True(grown <= 16, $"{grown} round trips with a window that grows");

        static ulong Trips(ulong most)
        {
            using var world = new QuicWorld();
            QuicParams windows = QuicSide.DefaultParams();
            windows.InitialMaxStreamDataBidiLocal = 16 << 10;
            windows.InitialMaxData = 64 << 20;
            using var server = new QuicSide(world, true, configure: c => c->Flight = 4096);
            using var client = new QuicSide(world, false, parameters: windows, configure: c => c->WindowMost = most);
            const ulong OneWay = 50_000, Step = 500;
            using var link = new QuicLink(client, server) { Delay = OneWay };
            link.Client.AutoConsume = true;
            link.Run();
            QuicEndpoint near = link.Client, far = link.Server!;
            ulong got = 0, now = link.Now;
            bool ended = false;
            near.KeepEvents = false;
            near.Observe = e =>
            {
                got += e.Kind == QuicApi.EventStream ? (ulong)e.Length : 0;
                ended |= e.Kind == QuicApi.EventStream && (e.Flags & QuicApi.EfFin) != 0;
            };
            ulong stream = (ulong)near.OpenStream();
            Assert.Equal(0, near.Write(stream, [1], fin: true));
            byte* body = (byte*)NativeMemory.AllocZeroed(2 << 20);      // (referenced until acknowledged: past every call here)
            try
            {
                // Half a millisecond at a time, each datagram due after the way's delay, so that the pacer sends as it would on such a path.
                var way = new Queue<(ulong Due, bool Down, byte[] Datagram)>();
                bool asked = false;
                ulong start = now;
                for (; !ended && now < start + 60_000_000; now += Step)
                {
                    while (way.TryPeek(out var first) && first.Due <= now)
                    {
                        way.Dequeue();
                        (first.Down ? near : far).Receive(first.Datagram, now, first.Down ? QuicLink.ClientPath : QuicLink.ServerPath);
                        if (!first.Down && !asked)
                        {
                            asked = true;                                   // the request: 2 MiB for it
                            Assert.Equal(0, far.WriteNative(stream, body, 2 << 20, fin: true));
                        }
                    }

                    foreach (QuicEndpoint side in new[] { near, far })
                    {
                        if (side.Deadline() <= now)
                        {
                            side.Expire(now);
                        }

                        foreach (byte[] datagram in side.Send(now))
                        {
                            way.Enqueue((now + OneWay, side == far, datagram));
                        }
                    }
                }

                Assert.Equal(2UL << 20, got);
                Assert.True(ended, "the stream never ended");
                return (now - start) / (2 * OneWay);
            }
            finally
            {
                NativeMemory.Free(body);
            }
        }
    }

    /// <summary>The client's side of one test: streams it opened, the octets forged on them and consumed, and what it said for them.</summary>
    /// <param name="link">The link, both sides connected and quiet.</param>
    private sealed class Reader(QuicLink link)
    {
        /// <summary>The first packet number the forged server uses: past any its real side sent.</summary>
        private const ulong FirstPn = 1_000;

        /// <summary>The forged packets so far.</summary>
        private ulong forged;

        /// <summary>The octets of each stream so far, all consumed.</summary>
        private readonly Dictionary<ulong, ulong> taken = [];

        /// <summary>Reads the client's packets, its packet numbers in order.</summary>
        private readonly QuicWire.Track track = new();

        /// <summary>The number of the client's last packet with a MAX_STREAM_DATA.</summary>
        private ulong last;

        /// <summary>The client's smoothed round trip (us), by which it judges.</summary>
        public ulong Rtt => QuicLoss.SmoothedRtt(link.Client);

        /// <summary>Opens a stream of the client's, its request a single octet with the FIN, and lets it go.</summary>
        /// <returns>Its ID.</returns>
        public ulong Open()
        {
            ulong id = (ulong)link.Client.OpenStream();
            Assert.Equal(0, link.Client.Write(id, [1], fin: true));
            Drain();
            taken[id] = 0;
            return id;
        }

        /// <summary>Names a stream that the server opens with its first octets.</summary>
        /// <param name="id">Its ID: 1 modulo 4 for a bidirectional one, 3 modulo 4 for a unidirectional one (RFC 9000 2.1).</param>
        /// <returns>The same.</returns>
        public ulong FromTheServer(ulong id)
        {
            taken[id] = 0;
            return id;
        }

        /// <summary>Lets time pass.</summary>
        /// <param name="us">Microseconds.</param>
        public void Pass(ulong us) => link.Now += us;

        /// <summary>The next octets of a stream come, and are consumed at once.</summary>
        /// <param name="id">The stream.</param>
        /// <param name="octets">How many.</param>
        /// <returns>The MAX_STREAM_DATA the client sends for the stream then, or null.</returns>
        public ulong? Take(ulong id, int octets)
        {
            for (int left = octets; left > 0;)
            {
                int now = Math.Min(left, 1_000);
                List<byte> frame = [0x0e];                          // STREAM with an offset and a length
                QuicModel.PutVarint(frame, id);
                QuicModel.PutVarint(frame, taken[id]);
                QuicModel.PutVarint(frame, (ulong)now);
                frame.AddRange(new byte[now]);
                Forge([.. frame]);
                Assert.Equal(0, link.Client.Consumed(id, (ulong)now));
                taken[id] += (ulong)now;
                left -= now;
            }

            return Said(id);
        }

        /// <summary>The client's last packet with a MAX_STREAM_DATA is lost: the three that follow it, PINGs, are acknowledged without it.</summary>
        /// <param name="id">The stream whose frame it was.</param>
        /// <returns>What the client says for the stream then.</returns>
        public ulong? LoseTheLast(ulong id)
        {
            ulong lost = last, newest = 0;
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal(0, link.Client.Ping());
                newest = Drain().Max(p => p.Pn);
            }

            List<byte> ack = [0x02];                                // the packets behind it, in one range
            QuicModel.PutVarint(ack, newest);
            QuicModel.PutVarint(ack, 0);
            QuicModel.PutVarint(ack, 0);
            QuicModel.PutVarint(ack, newest - lost - 1);
            Forge([.. ack]);
            return Said(id);
        }

        /// <summary>One packet in the server's name, at the clock's time.</summary>
        /// <param name="payload">Its frames.</param>
        private void Forge(byte[] payload)
        {
            (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
            byte[] padded = [.. payload, .. new byte[Math.Max(0, 32 - payload.Length)]];
            link.Client.Receive(QuicWire.Short(QuicApi.V1, link.Client.Scid, FirstPn + forged++, padded, suite, secret), link.Now);
        }

        /// <summary>The client's packets until it has nothing more to send now.</summary>
        /// <returns>The packets.</returns>
        private List<QuicWire.Packet> Drain()
        {
            List<QuicWire.Packet> packets = [];
            for (List<byte[]> burst = link.Client.Send(link.Now); burst.Count > 0; burst = link.Client.Send(link.Now))
            {
                packets.AddRange(burst.SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track)));
            }

            return packets;
        }

        /// <summary>What the client sends now says of a stream's limit.</summary>
        /// <param name="id">The stream.</param>
        /// <returns>Its MAX_STREAM_DATA (one at most), or null.</returns>
        private ulong? Said(ulong id)
        {
            ulong? said = null;
            foreach (QuicWire.Packet packet in Drain())
            {
                foreach (QuicModel.Frame frame in packet.Frames.Where(f => f.Type == 0x11 && f.V1 == id))
                {
                    Assert.Null(said);
                    said = frame.V2;
                    last = packet.Pn;
                }
            }

            return said;
        }
    }
}
