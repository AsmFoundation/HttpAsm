namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's streams (M4 step 4b; RFC 9000 2-4, 19.4-19.14; RFC 9221; RFC 9001 4.6), end to end between the
/// library's own client and server: data both ways on both kinds of stream, delivered in order (inside the datagram, or
/// from the reassembly pool when it came early or found the event array full), flow control held to by the sender and
/// opened by the reader's consumption, stream limits raised as streams end, resets and STOP_SENDING, urgency, DATAGRAM
/// frames, 0-RTT accepted and refused. Every exchange's wire is opened with the tests' own keys and audited
/// (<see cref="Audit"/>): no frame passes a limit its receiver sent, no final size changes.
/// </summary>
public sealed unsafe class QuicStreamTests
{
    /// <summary>A client and a server of the library, connected and quiet.</summary>
    /// <param name="server">The server's side.</param>
    /// <param name="client">The client's side.</param>
    /// <param name="consume">Both sides consume their stream data as it comes.</param>
    /// <returns>The link.</returns>
    private static QuicLink Connected(QuicSide server, QuicSide client, bool consume = true)
    {
        var link = new QuicLink(client, server) { ServerConsumes = consume };
        link.Client.AutoConsume = consume;
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return link;
    }

    /// <summary>Asserts a stream delivered exactly these octets, then its FIN.</summary>
    /// <param name="side">The receiving side.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="expected">The octets.</param>
    private static void AssertDelivered(QuicEndpoint side, ulong stream, byte[] expected)
    {
        (byte[] data, bool fin) = side.Delivered(stream);
        Assert.True(fin, $"stream {stream}: no FIN after {data.Length} octets");
        Assert.Equal(expected, data);
    }

    /// <summary>Octets of a test pattern: the stream's own seed, so two streams' data never look alike.</summary>
    /// <param name="length">The octets.</param>
    /// <param name="seed">The stream's seed.</param>
    /// <returns>The pattern.</returns>
    private static byte[] Pattern(int length, int seed) =>
        [.. Enumerable.Range(0, length).Select(i => (byte)((i * 31) + (i >> 8) + (seed * 101)))];

    /// <summary>
    /// Opens every datagram of the link's wire (the tests' keys) and audits each direction's stream frames against what the
    /// receiver advertised before them, in wire order: no STREAM frame ends past the stream's largest limit sent so far
    /// (the receiver's initial one for its kind, then its MAX_STREAM_DATA: RFC9000-4.1-3, 19.10-8#1), the streams' highest
    /// offsets never sum past the largest MAX_DATA (19.9-6#1), no stream ID passes the receiver's stream limit
    /// (19.11-7#1), a final size never changes and no data passes it (4.5-4), and no frame follows a stream's RESET_STREAM
    /// but RESET_STREAM itself (3.3-2#2).
    /// </summary>
    /// <param name="link">The link.</param>
    /// <returns>Each direction's frames from 0-RTT and 1-RTT packets, in wire order (true: the client's).</returns>
    private static Dictionary<bool, List<QuicModel.Frame>> Audit(QuicLink link)
    {
        var track = new QuicWire.Track();
        var frames = new Dictionary<bool, List<QuicModel.Frame>> { [true] = [], [false] = [] };
        string wire = link.Describe();
        foreach ((bool fromClient, byte[] d) in link.Wire)
        {
            int cidLength = (int)(fromClient ? link.ServerSide.Config->CidLength : link.ClientSide.Config->CidLength);
            QuicModel.Header? first = QuicModel.ReadHeader(d, cidLength);
            if (first is null || first.Type > 3)
            {
                continue;
            }

            foreach (QuicWire.Packet p in QuicWire.Read(d, fromClient, link, link.InitialIds, cidLength, track))
            {
                Assert.True(p.Pn != ulong.MaxValue && p.Whole, $"a packet that does not open whole\n{wire}");
                if (p.Header.Type is 1 or 3)
                {
                    frames[fromClient].AddRange(p.Frames);
                }
            }
        }

        foreach (bool sender in new[] { true, false })
        {
            QuicParams limits = (sender ? link.ServerSide : link.ClientSide).Config->Params;
            ulong maxData = limits.InitialMaxData;
            ulong[] maxStreams = [limits.InitialMaxStreamsBidi, limits.InitialMaxStreamsUni];
            var streamLimit = new Dictionary<ulong, ulong>();
            var highest = new Dictionary<ulong, ulong>();
            var final = new Dictionary<ulong, ulong>();
            var reset = new HashSet<ulong>();
            // what the receiver sent, in wire order, interleaved with the sender's frames
            List<(bool FromClient, QuicModel.Frame Frame)> both = [];
            var tracks = new QuicWire.Track();
            foreach ((bool fromClient, byte[] d) in link.Wire)
            {
                int cidLength = (int)(fromClient ? link.ServerSide.Config->CidLength : link.ClientSide.Config->CidLength);
                QuicModel.Header? h = QuicModel.ReadHeader(d, cidLength);
                if (h is null || h.Type > 3)
                {
                    continue;
                }

                foreach (QuicWire.Packet p in QuicWire.Read(d, fromClient, link, link.InitialIds, cidLength, tracks))
                {
                    if (p.Header.Type is 1 or 3)
                    {
                        both.AddRange(p.Frames.Select(f => (fromClient, f)));
                    }
                }
            }

            foreach ((bool from, QuicModel.Frame f) in both)
            {
                if (from != sender)
                {
                    // the receiver's limits as it raises them
                    switch (f.Type)
                    {
                        case 0x10: maxData = Math.Max(maxData, f.V1); break;
                        case 0x11: streamLimit[f.V1] = Math.Max(Limit(f.V1), f.V2); break;
                        case 0x12: maxStreams[0] = Math.Max(maxStreams[0], f.V1); break;
                        case 0x13: maxStreams[1] = Math.Max(maxStreams[1], f.V1); break;
                    }

                    continue;
                }

                if (f.Type is >= 0x08 and <= 0x0f or 0x04 or 0x15)
                {
                    ulong id = f.V1;
                    bool ours = (id & 1) == (sender ? 0UL : 1UL);
                    Assert.True(!ours || (id >> 2) < maxStreams[(int)((id >> 1) & 1)], $"stream {id} past the limit\n{wire}");
                    Assert.True(f.Type == 0x04 || !reset.Contains(id), $"a frame on stream {id} after its RESET_STREAM\n{wire}");
                }

                if (f.Type is >= 0x08 and <= 0x0f)
                {
                    ulong id = f.V1;
                    ulong end = f.V2 + (ulong)(f.Data?.Length ?? 0);
                    Assert.True(end <= Limit(id), $"stream {id} to {end} past its limit {Limit(id)}\n{wire}");
                    ulong before = highest.GetValueOrDefault(id);
                    if (end > before)
                    {
                        highest[id] = end;
                    }

                    Assert.True(highest.Values.Aggregate(0UL, (a, b) => a + b) <= maxData, $"past MAX_DATA {maxData}\n{wire}");
                    if (final.TryGetValue(id, out ulong size))
                    {
                        Assert.True(end <= size && ((f.Type & 1) == 0 || end == size), $"stream {id} past its final size\n{wire}");
                    }
                    else if ((f.Type & 1) != 0)
                    {
                        final[id] = end;
                    }
                }

                if (f.Type == 0x04)
                {
                    reset.Add(f.V1);
                    Assert.True(!final.TryGetValue(f.V1, out ulong size) || size == f.V3, $"stream {f.V1}'s final size changed\n{wire}");
                    final[f.V1] = f.V3;
                }
            }

            // the receiver's initial limit for a stream the sender writes on, by who opened it and its kind (RFC 9000 18.2)
            ulong Limit(ulong id)
            {
                if (streamLimit.TryGetValue(id, out ulong l))
                {
                    return l;
                }

                bool senderOpened = (id & 1) == (sender ? 0UL : 1UL);
                return (id & 2) != 0 ? limits.InitialMaxStreamDataUni
                    : senderOpened ? limits.InitialMaxStreamDataBidiRemote : limits.InitialMaxStreamDataBidiLocal;
            }
        }

        return frames;
    }

    /// <summary>
    /// A bidirectional stream carries a request and its answer: the client opens stream 0 and writes 5 octets with the
    /// FIN; the server's first STREAM event says the stream is the peer's and new (EF_OPENED) and carries the octets with
    /// EF_FIN; the server answers 100,000 octets with the FIN on the same stream, which the client gets whole and in order
    /// (RFC9000-2.2-2); each side's ACKED ends at its octets with EF_FIN; both streams then leave their slots - a write to
    /// the ID is refused, and the ID is never handed out again (RFC9000-2.1-2: the next stream is 4).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-2", "RFC9000-2.1-2")]
    public void ExchangesDataOnABidirectionalStream()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        long id = link.Client.OpenStream();
        Assert.Equal(0, id);
        Assert.Equal(0, link.Client.Write(0, "hello"u8.ToArray(), fin: true));
        link.Run();
        QuicSeen first = link.Server!.Events.First(e => e.Kind == QuicApi.EventStream);
        Assert.Equal((0UL, 0UL), (first.A, first.B));
        Assert.True((first.Flags & QuicApi.EfOpened) != 0, link.Describe());
        (byte[] request, bool requestFin) = link.Server.Delivered(0);
        Assert.Equal("hello"u8.ToArray(), request);
        Assert.True(requestFin);
        byte[] answer = Pattern(100_000, 1);
        Assert.Equal(0, link.Server.Write(0, answer, fin: true));
        link.Run(rounds: 400);
        (byte[] got, bool fin) = link.Client.Delivered(0);
        Assert.True(answer.AsSpan().SequenceEqual(got) && fin, $"{got.Length} octets, fin {fin}\n{link.Describe()}");
        QuicSeen clientAcked = link.Client.Events.Last(e => e.Kind == QuicApi.EventAcked && e.A == 0);
        Assert.Equal((5UL, QuicApi.EfFin), (clientAcked.B, clientAcked.Flags));
        QuicSeen serverAcked = link.Server.Events.Last(e => e.Kind == QuicApi.EventAcked && e.A == 0);
        Assert.Equal((100_000UL, QuicApi.EfFin), (serverAcked.B, serverAcked.Flags));
        Assert.Equal(-1, link.Client.Write(0, [1]));
        Assert.Equal(-1, link.Server.Write(0, [1]));
        Assert.Equal(4, link.Client.OpenStream());
        Audit(link);
    }

    /// <summary>
    /// Unidirectional streams both ways: the client's stream 2 and the server's stream 3 each carry 20,000 octets with the
    /// FIN to the other side, delivered in order; neither side may write on the other's (a receive-only stream: -1), nor
    /// report consumption on its own (send-only: -1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-2")]
    public void CarriesUnidirectionalStreamsBothWays()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(2, link.Client.OpenStream(unidirectional: true));
        Assert.Equal(3, link.Server!.OpenStream(unidirectional: true));
        byte[] up = Pattern(20_000, 2), down = Pattern(20_000, 3);
        Assert.Equal(0, link.Client.Write(2, up, fin: true));
        Assert.Equal(0, link.Server.Write(3, down, fin: true));
        link.Run(rounds: 200);
        AssertDelivered(link.Server, 2, up);
        AssertDelivered(link.Client, 3, down);
        Assert.Equal(-1, link.Server.Write(2, [1]));
        Assert.Equal(-1, link.Client.Write(3, [1]));
        Audit(link);
    }

    /// <summary>
    /// Flow control the receiver advertised is held to, and opens with consumption: a server of 4,096-octet stream windows
    /// and an 8,192-octet connection window takes 100,000 octets on one stream and 30,000 on another, consuming as they
    /// come - its MAX_STREAM_DATA and MAX_DATA go out as half a window is consumed, never waiting for a BLOCKED frame
    /// (RFC9000-4.2-5); the client's STREAM frames never pass a limit it was sent (4.1-3, 19.10-8#1, 19.9-6#1, the audit),
    /// and it says when it waits (STREAM_DATA_BLOCKED and DATA_BLOCKED, 4.1-10#1, 19.12-1, 19.13-1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.1-3", "RFC9000-2.2-6", "RFC9000-4.2-5", "RFC9000-19.10-8#1", "RFC9000-19.9-6#1")]
    [Requirement("RFC9000-4.1-10#1", "RFC9000-19.12-1", "RFC9000-19.13-1")]
    public void HoldsToFlowControlAndOpensItWithConsumption()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams small = QuicSide.DefaultParams();
        small.InitialMaxData = 8192;
        small.InitialMaxStreamDataBidiRemote = 4096;
        using var server = new QuicSide(world, true, parameters: small);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        byte[] a = Pattern(100_000, 4), b = Pattern(30_000, 5);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(4, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, a, fin: true));
        Assert.Equal(0, link.Client.Write(4, b, fin: true));
        link.Run(rounds: 2000);
        AssertDelivered(link.Server!, 0, a);
        AssertDelivered(link.Server!, 4, b);
        Dictionary<bool, List<QuicModel.Frame>> frames = Audit(link);
        Assert.Contains(frames[false], f => f.Type == 0x11);
        Assert.Contains(frames[false], f => f.Type == 0x10);
        Assert.Contains(frames[true], f => f.Type == 0x15);
    }

    /// <summary>
    /// Urgency orders the streams a packet carries (RFC9000-2.3-3: the application's priority; RFC 9218's scale), and equal
    /// streams share in turn: three streams written at once - urgency 7, 0 and 3 - go out the most urgent first (every
    /// STREAM frame of the urgency 0 stream before the urgency 3 stream's first, and its last before the urgency 7
    /// stream's first); two of equal urgency alternate frame by frame (round robin). Each stream's data arrives whole.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.3-3")]
    public void SendsTheMostUrgentStreamsFirstAndEqualOnesInTurn()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        ulong[] ids = [(ulong)link.Client.OpenStream(), (ulong)link.Client.OpenStream(), (ulong)link.Client.OpenStream(),
            (ulong)link.Client.OpenStream()];
        Assert.Equal(0, link.Client.Priority(ids[0], 7));
        Assert.Equal(0, link.Client.Priority(ids[1], 0));
        Assert.Equal(0, link.Client.Priority(ids[2], 3));
        Assert.Equal(0, link.Client.Priority(ids[3], 3));
        Assert.Equal(-1, link.Client.Priority(ids[0], 8));
        Assert.Equal(-1, link.Client.Priority(1000, 1));
        byte[][] data = [.. ids.Select((id, i) => Pattern(12_000, 10 + i))];
        for (int i = 0; i < ids.Length; i++)
        {
            Assert.Equal(0, link.Client.Write(ids[i], data[i], fin: true));
        }

        link.Run(rounds: 200);
        for (int i = 0; i < ids.Length; i++)
        {
            AssertDelivered(link.Server!, ids[i], data[i]);
        }

        List<ulong> order = [.. Audit(link)[true].Where(f => f.Type is >= 0x08 and <= 0x0f).Select(f => f.V1)];
        Assert.True(order.LastIndexOf(ids[1]) < order.IndexOf(ids[2]), string.Join(",", order));
        Assert.True(order.LastIndexOf(ids[2]) < order.IndexOf(ids[0]) && order.LastIndexOf(ids[3]) < order.IndexOf(ids[0]),
            string.Join(",", order));
        List<ulong> equal = [.. order.Where(id => id == ids[2] || id == ids[3])];
        for (int i = 1; i < Math.Min(6, equal.Count); i++)
        {
            Assert.NotEqual(equal[i - 1], equal[i]);
        }
    }

    /// <summary>
    /// The peer's stream limit is held to and raised as streams end: a server that lets the client open two bidirectional
    /// streams (initial_max_streams_bidi 2) - the client's third open is refused and STREAMS_BLOCKED goes once, at that
    /// limit (RFC9000-4.6-3#1, 4.6-6#1, 19.11-7#1, 19.14-1); once the server answered both streams and they ended, it raises
    /// the limit without being asked (MAX_STREAMS 4, 4.6-6#2), the client hears of it (STREAMS: two more) and opens stream 8.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.6-3#1", "RFC9000-4.6-6#1", "RFC9000-4.6-6#2", "RFC9000-19.11-7#1", "RFC9000-19.14-1")]
    public void RaisesTheStreamLimitAsStreamsEnd()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams two = QuicSide.DefaultParams();
        two.InitialMaxStreamsBidi = 2;
        using var server = new QuicSide(world, true, parameters: two);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(4, link.Client.OpenStream());
        Assert.Equal(-1, link.Client.OpenStream());
        Assert.Equal(-1, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "a"u8.ToArray(), fin: true));
        Assert.Equal(0, link.Client.Write(4, "b"u8.ToArray(), fin: true));
        link.Run();
        Assert.Equal(0, link.Server!.Write(0, "A"u8.ToArray(), fin: true));
        Assert.Equal(0, link.Server.Write(4, "B"u8.ToArray(), fin: true));
        link.Run();
        Dictionary<bool, List<QuicModel.Frame>> frames = Audit(link);
        QuicModel.Frame blocked = Assert.Single(frames[true], f => f.Type == 0x16);
        Assert.Equal(2UL, blocked.V1);
        Assert.Contains(frames[false], f => f.Type == 0x12 && f.V1 == 4);
        QuicSeen more = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventStreams);
        Assert.Equal(2UL, more.A);
        Assert.Equal(8, link.Client.OpenStream());
    }

    /// <summary>
    /// A stream reset (RFC 9000 3.1, 19.4): the client writes 30,000 octets, then resets the stream with error 7 at once -
    /// what was not sent never is, its final size what was; the server hears STREAM_RESET with the error and that final
    /// size, after whatever data came first, and nothing after it. A second reset is refused, and so is a write.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-3.3-2#2", "RFC9000-4.5-4")]
    public void ResetsAStream()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, Pattern(30_000, 7)));
        foreach (byte[] d in link.Client.Send(link.Now).Take(3))
        {
            link.Cross(true, d);        // three datagrams' worth of it out before the reset
        }

        Assert.Equal(0, link.Client.ResetStream(0, 7));
        Assert.Equal(-1, link.Client.ResetStream(0, 7));
        Assert.Equal(-1, link.Client.Write(0, [1]));
        Assert.Equal(-1, link.Client.ResetStream(0, 1UL << 62));
        link.Run();
        QuicSeen reset = Assert.Single(link.Server!.Events, e => e.Kind == QuicApi.EventStreamReset);
        Assert.Equal((0UL, 7UL), (reset.A, reset.B));
        QuicModel.Frame frame = Assert.Single(Audit(link)[true], f => f.Type == 0x04);
        Assert.Equal((0UL, 7UL), (frame.V1, frame.V2));
        Assert.Equal(frame.V3, reset.Length);
        int at = link.Server.Events.IndexOf(reset);
        Assert.DoesNotContain(link.Server.Events.Skip(at), e => e.Kind == QuicApi.EventStream && e.A == 0);
        Assert.True(link.Server.Delivered(0).Data.Length <= (int)frame.V3);
    }

    /// <summary>
    /// (M4 step 12a) A stream reset before its first octet went (RFC 9000 3.1-10's MAY, taken): the client opens stream 0
    /// and resets it with error 5 at once - RESET_STREAM is the first frame that names it, its final size 0, and no STREAM
    /// frame of it ever goes; the server's first and only event of the stream is its STREAM_RESET (error 5, final size 0).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-3.1-10")]
    public void ResetsAStreamBeforeItsFirstOctet()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.ResetStream(0, 5));
        link.Run();
        QuicSeen told = Assert.Single(link.Server!.Events, e => e.A == 0 && e.Kind is QuicApi.EventStreamReset or QuicApi.EventStream);
        Assert.Equal((QuicApi.EventStreamReset, 5UL, 0UL), (told.Kind, told.B, told.Length));
        List<QuicModel.Frame> sent = Audit(link)[true];
        QuicModel.Frame first = sent.First(f => f.Type is 0x04 or (>= 0x08 and <= 0x0f) && f.V1 == 0);
        Assert.Equal((0x04UL, 5UL, 0UL), (first.Type, first.V2, first.V3));
        Assert.DoesNotContain(sent, f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0);
    }

    /// <summary>
    /// (M4 step 12a) Flow control holds for the direction still open once the other ended (RFC 9000 4.4-3): the client's
    /// stream windows are 4,000 octets, its connection's 8,000; it writes "hello" with the FIN on stream 0, which the
    /// server takes whole - the client's sending part ends once acknowledged - and the server answers 60,000 octets with the
    /// FIN on the same stream. The client consumes as data comes: its MAX_STREAM_DATA frames for stream 0 keep coming after
    /// its own direction ended, the server never sends past what they allow (the wire audit), and every octet arrives.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.4-3")]
    public void KeepsFlowControlForTheDirectionStillOpen()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxStreamDataBidiLocal = 4000;
        narrow.InitialMaxData = 8000;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: narrow);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "hello"u8.ToArray(), fin: true));
        link.Run();
        Assert.Contains(link.Client.Events, e => e.Kind == QuicApi.EventAcked && e.A == 0 && (e.Flags & QuicApi.EfFin) != 0);
        byte[] answer = Pattern(60_000, 9);
        Assert.Equal(0, link.Server!.Write(0, answer, fin: true));
        link.Run(rounds: 400);
        AssertDelivered(link.Client, 0, answer);
        // (every MAX_STREAM_DATA of stream 0 follows the client's own direction's end: the client raises it only as it
        // consumes the answer, which began after; the audit holds the server to each)
        Dictionary<bool, List<QuicModel.Frame>> frames = Audit(link);
        Assert.True(frames[true].Count(f => f.Type == 0x11 && f.V1 == 0) >= 10, link.Describe());
    }

    /// <summary>
    /// STOP_SENDING (RFC 9000 3.5, 19.5): the server stops the client's stream 0 with error 9 after its first data; the
    /// client hears STOP_SENDING (9) and its side is reset with that code (3.5-4#1, 3.5-5#1: RESET_STREAM 9 on the wire);
    /// the server, which asked, hears no STREAM_RESET - the stream ends quietly. The client's later write is refused.
    /// (M4 step 12a) RFC 9000 3.5-5#2's MAY, taken: the RESET_STREAM that answers our STOP_SENDING is not told, its
    /// error code ignored.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-3.5-4#1", "RFC9000-3.5-5#1")]
    [Requirement("RFC9000-3.5-5#2")]
    public void StopsAStreamAndTheSenderResetsIt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, Pattern(5000, 8)));
        link.Run();
        Assert.Equal(0, link.Server!.StopStream(0, 9));
        Assert.Equal(-1, link.Server.StopStream(0, 9));
        link.Run();
        QuicSeen stop = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventStopSending);
        Assert.Equal((0UL, 9UL), (stop.A, stop.B));
        Dictionary<bool, List<QuicModel.Frame>> frames = Audit(link);
        Assert.Contains(frames[false], f => f.Type == 0x05 && f.V1 == 0 && f.V2 == 9);
        Assert.Contains(frames[true], f => f.Type == 0x04 && f.V1 == 0 && f.V2 == 9);
        Assert.DoesNotContain(link.Server.Events, e => e.Kind == QuicApi.EventStreamReset);
        Assert.Equal(-1, link.Client.Write(0, [1]));
    }

    /// <summary>
    /// DATAGRAM frames (RFC 9221): both sides take frames of up to 1,200 octets; the client's five datagrams - empty, small,
    /// the largest a packet holds - arrive in order as DATAGRAM events (5-2), in 1-RTT packets (5-3, 6-1), numbered 0 to 4
    /// by the sender; one larger than the server's max_datagram_frame_size is refused (3-3#2); a side whose peer took none
    /// refuses them all (3-3#1). Each goes at the client's next send (5-1: as soon as the window allows).
    /// </summary>
    [Fact]
    [Requirement("RFC9221-3-3#1", "RFC9221-3-3#2", "RFC9221-5-2", "RFC9221-5-3", "RFC9221-6-1", "RFC9221-5-1#1")]
    public void SendsDatagramsTheyTake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        using QuicLink link = Connected(server, client);
        byte[][] sent = [[], "x"u8.ToArray(), Pattern(300, 20), Pattern(1000, 21), Pattern(1150, 22)];
        for (int i = 0; i < sent.Length; i++)
        {
            Assert.Equal(i, link.Client.SendDatagram(sent[i]));
        }

        Assert.Equal(-1, link.Client.SendDatagram(new byte[1198]));
        link.Run();
        List<QuicSeen> got = [.. link.Server!.Events.Where(e => e.Kind == QuicApi.EventDatagram)];
        Assert.Equal(sent.Length, got.Count);
        for (int i = 0; i < sent.Length; i++)
        {
            Assert.Equal(sent[i], got[i].Data ?? []);
        }

        using var plain = new QuicSide(world, true);
        using QuicLink none = Connected(plain, client);
        Assert.Equal(-1, none.Client.SendDatagram("y"u8.ToArray()));
    }

    /// <summary>
    /// (M4 step 12a) A packet of DATAGRAM frames alone is acknowledged as any ack-eliciting packet is, which RFC 9221 5.2
    /// asks receivers to support delaying: one such packet, on an idle connection, draws no ACK from the server at once -
    /// its send is empty - and one within the server's max_ack_delay (25 ms) of its arrival.
    /// (M4 step 12a) An extension frame causes an ACK frame to be sent (RFC 9000 19.21-4#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9221-5.2-1")]
    [Requirement("RFC9000-19.21-4#2")]
    public void DelaysTheAcknowledgmentOfDatagramsAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.SendDatagram("alone"u8.ToArray()));
        byte[] packet = Assert.Single(link.Client.Send(link.Now));
        link.Server!.Receive(packet, link.Now);
        Assert.Single(link.Server.Events, e => e.Kind == QuicApi.EventDatagram);
        Assert.Empty(link.Server.Send(link.Now));                  // not at once
        ulong due = link.Server.TimerDeadline();
        Assert.InRange(due, link.Now + 1, link.Now + 25_000);       // the delayed acknowledgment's timer
        link.Server.Expire(due);
        byte[] answer = Assert.Single(link.Server.Send(due));       // the acknowledgment: nothing else is owed
        link.Client.Receive(answer, due);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// (M4 step 12a) A DATAGRAM frame that finds no room in the receive call's event array is dropped (RFC 9221 5.3: a
    /// receiver MAY drop what it cannot process): six datagrams in one packet, taken with the smallest array the library
    /// asks for (HTTPASM_QUIC_EVENTS_MIN, 8: its reserve of four kept for the connection's own events) - four come in the
    /// slots below the reserve, two are dropped, and the connection goes on (the next datagram taken).
    /// </summary>
    [Fact]
    [Requirement("RFC9221-5.3-2")]
    public void DropsDatagramsPastTheEventsRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        using QuicLink link = Connected(server, client);
        for (int i = 0; i < 6; i++)
        {
            Assert.Equal(i, link.Client.SendDatagram([(byte)i]));
        }

        byte[] packet = Assert.Single(link.Client.Send(link.Now));
        List<QuicSeen> taken = link.Server!.Receive(packet, link.Now, capacity: 8);
        Assert.True(taken.Count(e => e.Kind == QuicApi.EventDatagram) == 4,
            $"events: {string.Join(", ", taken.Select(e => $"{e.Kind}/{e.Flags}"))}");
        Assert.Equal(new byte[][] { [0], [1], [2], [3] }, taken.Where(e => e.Kind == QuicApi.EventDatagram).Select(e => e.Data!));
        Assert.Equal(QuicApi.StateConnected, link.Server.State);
        Assert.Equal(6, link.Client.SendDatagram([6]));
        link.Run();
        Assert.Contains(link.Server.Events, e => e.Kind == QuicApi.EventDatagram && e.Data is [6]);
        Assert.DoesNotContain(link.Server.Events, e => e.Kind == QuicApi.EventDatagram && e.Data is [4] or [5]);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// (M4 step 12a) DATAGRAM frames wait for the congestion window like data (RFC 9221 5.4): the client fills its window
    /// with a stream's data, none of it acknowledged, and queues a datagram - its next send holds it, and the datagram
    /// goes only once the server's acknowledgments open the window, arriving after all.
    /// (M4 step 12a) An extension frame is congestion controlled (RFC 9000 19.21-4#1).
    /// </summary>
    [Fact]
    [Requirement("RFC9221-5.4-1#1")]
    [Requirement("RFC9000-19.21-4#1")]
    public void HoldsDatagramsForTheCongestionWindow()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        using QuicLink link = Connected(server, client);
        link.ServerConsumes = true;
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[200_000]));
        var held = new List<byte[]>();
        for (List<byte[]> more = link.Client.Send(link.Now); more.Count > 0; more = link.Client.Send(link.Now))
        {
            held.AddRange(more);
        }

        Assert.NotEmpty(held);                                      // the window's worth, then nothing more
        Assert.Equal(0, link.Client.SendDatagram("waits"u8.ToArray()));
        Assert.Empty(link.Client.Send(link.Now));                   // the window is full: the datagram waits too
        foreach (byte[] d in held)
        {
            link.Cross(true, d);
        }

        Assert.DoesNotContain(link.Server!.Events, e => e.Kind == QuicApi.EventDatagram);
        link.Run();
        Assert.Contains(link.Server.Events, e => e.Kind == QuicApi.EventDatagram && e.Data is not null
            && e.Data.AsSpan().SequenceEqual("waits"u8));
    }

    /// <summary>A first connection that leaves the client a session allowing 0-RTT (its server's tickets carry
    /// max_early_data), and the time to resume at.</summary>
    /// <param name="world">The world (its ticket clocks moved on for the resumption).</param>
    /// <param name="server">The server's side (made with maxEarlyData).</param>
    /// <param name="client">The client's side.</param>
    /// <returns>The session and a time after the first connection.</returns>
    private static (byte[] Session, ulong Later) Session(QuicWorld world, QuicSide server, QuicSide client)
    {
        using var first = new QuicLink(client, server);
        first.Run();
        Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
        byte[] session = first.Client.SaveSession(0)!;
        Assert.NotNull(session);
        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        return (session, first.Now + 1_000_000);
    }

    /// <summary>
    /// Streams and datagrams in 0-RTT (RFC 9000 7.4.1, RFC 9001 4.6, RFC 9221 3): a resuming client opens a stream and
    /// writes a request with the FIN, and queues a datagram, before its first flight leaves - under the limits it remembers
    /// from the server's parameters (7.4.1-5, 7.4.1-12#1; RFC9221-3-6#1: its max_datagram_frame_size kept too). Both go in a
    /// 0-RTT packet of its first flight; the server hears them flagged EF_EARLY (replayable data) and answers; the client's
    /// handshake ends with EARLY; no 0-RTT packet follows the client's first 1-RTT packet (RFC9001-5.6-9).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.4.1-5", "RFC9000-7.4.1-12#1", "RFC9221-3-6#1", "RFC9001-5.6-9")]
    public void SendsStreamsAndDatagramsIn0Rtt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, maxEarlyData: 16384, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        (byte[] session, ulong later) = Session(world, server, client);
        using var link = new QuicLink(client, server, now: later, session: session, early: true) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "GET /early"u8.ToArray(), fin: true));
        Assert.Equal(0, link.Client.SendDatagram("ping"u8.ToArray()));
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly,
            Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags);
        QuicSeen request = Assert.Single(link.Server.Events, e => e.Kind == QuicApi.EventStream && e.A == 0);
        Assert.Equal(QuicApi.EfOpened | QuicApi.EfFin | QuicApi.EfEarly, request.Flags);
        Assert.Equal("GET /early"u8.ToArray(), request.Data);
        QuicSeen ping = Assert.Single(link.Server.Events, e => e.Kind == QuicApi.EventDatagram);
        Assert.Equal(QuicApi.EfEarly, ping.Flags);
        Assert.Equal("ping"u8.ToArray(), ping.Data);
        Assert.Equal(0, link.Server.Write(0, "200"u8.ToArray(), fin: true));
        link.Run();
        AssertDelivered(link.Client, 0, "200"u8.ToArray());
        // the wire: the first datagram's 0-RTT packet carries both; none after the client's first 1-RTT packet
        var track = new QuicWire.Track();
        bool sawOneRtt = false, sawEarly = false;
        foreach ((bool fromClient, byte[] d) in link.Wire.Where(w => w.FromClient))
        {
            foreach (QuicWire.Packet p in QuicWire.Read(d, true, link, link.InitialIds, 8, track))
            {
                if (p.Header.Type == 1)
                {
                    Assert.False(sawOneRtt, $"a 0-RTT packet after the client's first 1-RTT one\n{link.Describe()}");
                    sawEarly |= p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f) && p.Frames.Any(f => f.Type == 0x31);
                }

                sawOneRtt |= p.Header.Type == 3;
            }
        }

        Assert.True(sawEarly, link.Describe());
        Audit(link);
    }

    /// <summary>
    /// 0-RTT refused (RFC 9001 4.6.2): a server whose transport parameters changed since the ticket (its 0-RTT context no
    /// longer matches: it cannot accept 0-RTT while changing what 0-RTT relied on, RFC 9000 7.4.1-6#2, 7.4.1-11) resumes the
    /// session but refuses the early data, processing none of it (4.6.2-2#1); the client's
    /// CONNECTED says REJECTED, and every stream it opened is gone - reset with its state (4.6.2-3): a write to stream 0
    /// is refused, and the next stream it opens is stream 0 again, whose data then reaches the server in 1-RTT; nothing
    /// more goes in 0-RTT (5.6-7). (M4 step 12a) Raised initial_max_data, or a max_datagram_frame_size lowered from 1,200
    /// to 1,000: either refuses - a server accepts 0-RTT only with every parameter the ticket's connection sent, so the
    /// datagram size it then sends is never below that one's (RFC 9221 3).
    /// </summary>
    /// <param name="changed">Which parameter the second server has otherwise.</param>
    [Theory]
    [InlineData("initial_max_data")]
    [InlineData("max_datagram_frame_size")]
    [Requirement("RFC9001-4.6.2-3", "RFC9001-4.6.2-2#1", "RFC9001-5.6-7", "RFC9000-7.4.1-6#2", "RFC9000-7.4.1-11", "RFC9221-3-6#2")]
    public void ResetsEveryStreamWhen0RttIsRefused(string changed)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams first = QuicSide.DefaultParams();
        QuicParams second = QuicSide.DefaultParams();
        if (changed == "initial_max_data")
        {
            second.InitialMaxData = 2 << 20;
        }
        else
        {
            first.MaxDatagramFrameSize = 1200;
            first.Present |= 1UL << 0x20;
            second.MaxDatagramFrameSize = 1000;
            second.Present |= 1UL << 0x20;
        }

        using var server = new QuicSide(world, true, maxEarlyData: 16384, parameters: first);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later) = Session(world, server, client);
        using var other = new QuicSide(world, true, maxEarlyData: 16384, parameters: second);
        using var link = new QuicLink(client, other, now: later, session: session, early: true) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "GET /early"u8.ToArray(), fin: true));
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected, link.Describe());
        QuicSeen connected = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected);
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfRejected, connected.Flags);
        Assert.DoesNotContain(link.Server.Events, e => e.Kind == QuicApi.EventStream);
        Assert.Equal(-1, link.Client.Write(0, [1]));
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "GET /again"u8.ToArray(), fin: true));
        link.Run();
        QuicSeen again = Assert.Single(link.Server.Events, e => e.Kind == QuicApi.EventStream && e.A == 0);
        Assert.Equal(QuicApi.EfOpened | QuicApi.EfFin, again.Flags);
        Assert.Equal("GET /again"u8.ToArray(), again.Data);
    }

    /// <summary>
    /// Stream data that finds the event array full waits in the reassembly pool and is told later, in order: twenty
    /// streams of 20 octets each (a client configured for 32 of its own: config.streams), in one datagram, given to a
    /// server with an array of HTTPASM_QUIC_EVENTS_MIN (eight: four slots below the reserve) - four STREAM events come at
    /// once, the deadline is then 0 (due now), and expire tells the rest; every stream's data whole, each once.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-2")]
    public void HoldsDataPastAFullEventArrayUntilItIsTold()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, configure: c => c->Streams = 32);
        using QuicLink link = Connected(server, client);
        ulong[] ids = [.. Enumerable.Range(0, 20).Select(_ => (ulong)link.Client.OpenStream())];
        Assert.Equal(76UL, ids[^1]);
        foreach (ulong id in ids)
        {
            Assert.Equal(0, link.Client.Write(id, Pattern(20, (int)id), fin: true));
        }

        List<byte[]> datagrams = link.Client.Send(link.Now);
        Assert.Single(datagrams);
        link.Wire.Add((true, datagrams[0]));
        List<QuicSeen> first = link.Server!.Receive(datagrams[0], link.Now, capacity: QuicApi.EventsMin);
        Assert.Equal(QuicApi.EventsMin - QuicApi.EventsReserve, first.Count(e => e.Kind == QuicApi.EventStream));
        Assert.Equal(0UL, link.Server.Deadline());
        for (int r = 0; r < 20 && link.Server.Deadline() == 0; r++)
        {
            link.Server.Expire(link.Now);
        }

        Assert.NotEqual(0UL, link.Server.Deadline());
        foreach (ulong id in ids)
        {
            AssertDelivered(link.Server, id, Pattern(20, (int)id));
        }
    }

    /// <summary>
    /// Data that comes early waits in the pool and is told when the gap fills (RFC9000-2.2-2: in order): the client's 30,000
    /// octets on one stream, its datagrams handed to the server in the order 0, 2, 3, 1, 4 ... - nothing of 2 and 3 is told
    /// before 1 comes, and then all of it, in order.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-2")]
    public void HoldsDataThatComesEarlyUntilTheGapFills()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        byte[] data = Pattern(30_000, 30);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, data, fin: true));
        QuicCc.Unhold(link.Client, link.Now);                           // (5b: 30,000 octets at once, past the window)
        List<byte[]> datagrams = link.Client.Send(link.Now);
        Assert.True(datagrams.Count >= 5, $"{datagrams.Count} datagrams");
        int[] order = [0, 2, 3, 1, .. Enumerable.Range(4, datagrams.Count - 4)];
        for (int i = 0; i < order.Length; i++)
        {
            link.Wire.Add((true, datagrams[order[i]]));
            int told = link.Server!.Receive(datagrams[order[i]], link.Now).Count(e => e.Kind == QuicApi.EventStream);
            if (i is 1 or 2)
            {
                Assert.Equal(0, told);      // past the gap: held, nothing told
            }
        }

        AssertDelivered(link.Server!, 0, data);
        link.Run();
        Assert.Equal(QuicApi.EfFin, link.Client.Events.Last(e => e.Kind == QuicApi.EventAcked).Flags);
    }

    /// <summary>
    /// A packet whose stream data finds no room in the reassembly pool is dropped unacknowledged (RFC 9000 2.2, 13.1: only
    /// a packet whose frames were all processed is acknowledged), for its sender to send again: a server with a pool of one
    /// block takes the client's datagrams 0 and 2 - 2 is past the gap and larger than the block: its first block held,
    /// then no room - then 1, which fills the gap; its acknowledgments name 0 and 1 and never 2, and what it told is 0's
    /// and 1's octets and the block of 2's it held (2's rest waits for the sender, step 5's retransmission).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.1-1")]
    public void DropsAPacketItCannotHoldUnacknowledged()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, configure: c => c->Reassembly = 1024);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, Pattern(10_000, 40), fin: true));
        List<byte[]> datagrams = link.Client.Send(link.Now);
        Assert.True(datagrams.Count >= 4, $"{datagrams.Count} datagrams");
        var track = new QuicWire.Track();
        ulong[] pns = [.. datagrams.Select(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track).Single().Pn)];
        foreach (int i in new[] { 0, 2, 1 })
        {
            link.Wire.Add((true, datagrams[i]));
            link.Server!.Receive(datagrams[i], link.Now);
        }

        (byte[] told, bool fin) = link.Server!.Delivered(0);
        Assert.False(fin);
        Assert.Equal(Pattern(10_000, 40)[..told.Length], told);
        Assert.True(told.Length > 2 * QuicApi.PoolBlock, $"{told.Length} octets told");

        link.Server!.Expire(link.Now + 1_000_000);        // its ACK due
        var serverTrack = new QuicWire.Track();
        List<(ulong Low, ulong High)> acked = [];
        foreach (byte[] d in link.Server.Send(link.Now + 1_000_000))
        {
            foreach (QuicWire.Packet p in QuicWire.Read(d, false, link, link.InitialIds, 8, serverTrack))
            {
                foreach (QuicModel.Frame f in p.Frames.Where(f => f.Type is 0x02 or 0x03))
                {
                    acked.AddRange(QuicWire.AckRanges(f));
                }
            }
        }

        Assert.NotEmpty(acked);
        bool Acked(ulong pn) => acked.Any(r => pn >= r.Low && pn <= r.High);
        Assert.True(Acked(pns[0]) && Acked(pns[1]), $"pns {string.Join(",", pns)} acked {string.Join(",", acked)}");
        Assert.False(Acked(pns[2]), string.Join(",", acked));
    }

    /// <summary>
    /// The stream calls' refusals (httpasm.h): a write on an unknown stream, of nothing without a FIN, after the FIN, past
    /// the segments (two here, until an acknowledgment frees one); consumption on an unknown stream, on our own
    /// unidirectional one, or past what was delivered; a reset on an unknown stream, on the peer's unidirectional one, with
    /// an error of 2^62; a stop on our own unidirectional stream or with such an error; a datagram without a queue; and
    /// every call once the connection is closing.
    /// </summary>
    [Fact]
    public void RefusesStreamCallsItCannotTake()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, configure: c => c->Segments = 2);
        using QuicLink link = Connected(server, client, consume: false);
        Assert.Equal(-1, link.Client.Write(0, [1]));
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(-1, link.Client.Write(0, []));
        Assert.Equal(0, link.Client.Write(0, [1]));
        Assert.Equal(0, link.Client.Write(0, [2]));
        Assert.Equal(-1, link.Client.Write(0, [3]));     // both segments in use
        link.Run();
        Assert.Equal(0, link.Client.Write(0, [3], fin: true));
        Assert.Equal(-1, link.Client.Write(0, [4]));     // after the FIN
        Assert.Equal(2, link.Client.OpenStream(unidirectional: true));
        Assert.Equal(-1, link.Client.Consumed(2, 0));
        Assert.Equal(-1, link.Client.Consumed(12, 0));
        Assert.Equal(-1, link.Client.StopStream(2, 0));
        Assert.Equal(-1, link.Client.StopStream(0, 1UL << 62));
        Assert.Equal(-1, link.Client.ResetStream(12, 0));
        Assert.Equal(-1, link.Client.ResetStream(2, 1UL << 62));
        Assert.Equal(-1, link.Client.SendDatagram([1]));
        Assert.Equal(3, link.Server!.OpenStream(unidirectional: true));
        Assert.Equal(0, link.Server.Write(3, [9, 9], fin: false));
        link.Run();
        Assert.Equal(-1, link.Client.ResetStream(3, 0));
        Assert.Equal(-1, link.Client.Consumed(3, 3));     // two delivered
        Assert.Equal(0, link.Client.Consumed(3, 2));
        Assert.Equal(0, link.Client.Close(0, false));
        Assert.Equal(-1, link.Client.OpenStream());
        Assert.Equal(-1, link.Client.Write(0, [5]));
        Assert.Equal(-1, link.Client.Consumed(3, 0));
        Assert.Equal(-1, link.Client.Priority(0, 1));
        Assert.Equal(-1, link.Client.ResetStream(0, 0));
    }

    /// <summary>
    /// httpasm_quic_config_init's stream fields (httpasm.h): 0 takes the defaults - 16 streams of ours, 8 segments, a pool
    /// of 32,768, a DATAGRAM queue of 4,096 only when the parameters take DATAGRAM frames -, a pool rounds up to whole
    /// blocks; it refuses more than 65,536 slots in all (the peer's from the parameters and ours) - either kind of the
    /// peer's past it alone too; exactly 65,536 is taken -, 4,097 segments, a pool past 64 MiB, a queue past 16 MiB.
    /// </summary>
    [Fact]
    public void NormalizesAndBoundsItsStreamConfiguration()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using (var side = new QuicSide(world, false))
        {
            QuicConfig* c = side.Config;
            Assert.Equal(0, side.Answer);
            Assert.Equal((16u, 8u, 32768u, 0u), (c->Streams, c->Segments, c->Reassembly, c->DatagramRoom));
        }

        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 65535;
        datagrams.Present |= 1UL << 0x20;
        using (var side = new QuicSide(world, false, parameters: datagrams, configure: c => c->Reassembly = 1000))
        {
            Assert.Equal(0, side.Answer);
            Assert.Equal((1024u, 4096u), (side.Config->Reassembly, side.Config->DatagramRoom));
        }

        QuicParams many = QuicSide.DefaultParams();
        many.InitialMaxStreamsBidi = 65536 - 3 - 16 + 1;
        using (var side = new QuicSide(world, false, parameters: many))
        {
            Assert.Equal(-1, side.Answer);
        }

        QuicParams exact = QuicSide.DefaultParams();
        exact.InitialMaxStreamsBidi = 65536 - 3 - 16;                      // every slot there is: taken
        using (var side = new QuicSide(world, false, parameters: exact))
        {
            Assert.Equal(0, side.Answer);
        }

        QuicParams bidi = QuicSide.DefaultParams();
        bidi.InitialMaxStreamsBidi = 65537;
        QuicParams uni = QuicSide.DefaultParams();
        uni.InitialMaxStreamsUni = 65537;
        foreach (QuicParams alone in new[] { bidi, uni })
        {
            using var side = new QuicSide(world, false, parameters: alone);
            Assert.Equal(-1, side.Answer);
        }

        foreach (QuicConfigSetter bad in new QuicConfigSetter[]
        {
            c => c->Segments = 4097,
            c => c->Reassembly = (64 << 20) + 1,
            c => c->DatagramRoom = (16 << 20) + 1,
            c => c->Streams = 65536,
        })
        {
            using var side = new QuicSide(world, false, configure: bad);
            Assert.Equal(-1, side.Answer);
        }
    }
}
