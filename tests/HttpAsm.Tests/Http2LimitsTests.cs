using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// What a server lets one HTTP/2 connection take (httpasm_h2_limits): how many requests at once, how much content ahead on a stream and on the connection, how large a frame, and HPACK's table. Each is a number that the server says in its SETTINGS and then
/// has to hold to, at its least and at its most, and where a client has thousands of requests open every frame still has to find its own.
/// </summary>
/// <remarks>The ASP.NET Core server passes Kestrel's settings on as these, and <see cref="AspNetCoreHttp2Tests"/> asks both servers the same. Until 2027-01-01 all of them were constants of the library.</remarks>
public sealed class Http2LimitsTests
{
    /// <summary>-EINVAL.</summary>
    private const int Invalid = -22;

    /// <summary>The numbers that the SETTINGS go by (RFC 9113 6.5.2).</summary>
    private const int TableSize = 1, MaxStreams = 3, StreamWindow = 4, MaxFrame = 5, MaxList = 6;

    /// <summary>A server with these limits and one worker.</summary>
    /// <param name="handler">Its handler.</param>
    /// <param name="limits">The limits.</param>
    /// <param name="maxBody">How long a content may be; 0: the library's default, 1 MiB.</param>
    /// <returns>It, started.</returns>
    private static TestServer Serve(Action<Exchange> handler, H2Limits limits, ulong maxBody = 0) =>
        new(handler, workers: 1, maxBody: maxBody, edit: (ref ServerOptions options) => options.Http2 = limits);

    /// <summary>A client that takes as many octets of answers as come: by itself it would take 65,535 on a connection, for it never gives any back, and the server would wait for it behind them.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The client, its handshake done.</returns>
    private static H2Connection Taker(TestServer server)
    {
        var client = new H2Connection(server.Port);
        client.SendU32(H2Connection.WindowUpdate, 0, 0x7FFFFFFF - 65_535);
        return client;
    }

    /// <summary>A content's octets in few letters: how many, and the beginning of their SHA-256.</summary>
    /// <param name="content">The content.</param>
    /// <returns>"12 0123abcd".</returns>
    private static string Said(byte[] content) => $"{content.Length} {Convert.ToHexStringLower(SHA256.HashData(content))[..8]}";

    // ---- what a server may be told ---------------------------------------------------------------------------

    /// <summary>A number that HTTP/2 has no way to say, or that could mean two things, makes no server; each at its least and its most makes one.</summary>
    /// <param name="what">The limit.</param>
    /// <param name="value">Its value.</param>
    /// <param name="fits">Whether it is one.</param>
    [Theory]
    [InlineData("streams", 1u, true)]
    [InlineData("streams", 0x7FFFFFFFu, true)]
    [InlineData("streams", 0x80000000u, false)]
    [InlineData("stream window", 1u, true)]
    [InlineData("stream window", 0x7FFFFFFFu, true)]
    [InlineData("stream window", 0x80000000u, false)]
    [InlineData("connection window", 1u, false)]
    [InlineData("connection window", 65_534u, false)]
    [InlineData("connection window", 65_535u, true)]
    [InlineData("connection window", 0x7FFFFFFFu, true)]
    [InlineData("connection window", 0x80000000u, false)]
    [InlineData("frame", 1u, false)]
    [InlineData("frame", 16_383u, false)]
    [InlineData("frame", 16_384u, true)]
    [InlineData("frame", 16_777_215u, true)]
    [InlineData("frame", 16_777_216u, false)]
    [InlineData("frame", 0xFFFFFFFFu, false)]
    [InlineData("table", 1u, true)]
    [InlineData("table", 0x1000000u, true)]
    [InlineData("table", 0x1000001u, false)]
    [InlineData("table", 0xFFFFFFFEu, false)]
    [InlineData("table", H2Limits.NoTable, true)]
    [InlineData("flags", H2Limits.PlainFields, true)]
    [InlineData("flags", H2Limits.PingIsActivity, true)]
    [InlineData("flags", 4u, false)]
    [InlineData("flags", 0x80000001u, false)]
    [InlineData("ping delay", 1u, true)]
    [InlineData("ping delay", 0xFFFFFFFFu, true)]
    [InlineData("ping timeout alone", 1u, false)]
    public unsafe void AServerIsMadeOfWhatHttp2CanSay(string what, uint value, bool fits)
    {
        Platform.RequireLinuxX64();
        var limits = new H2Limits();
        switch (what)
        {
            case "streams": limits.MaxStreams = value; break;
            case "stream window": limits.StreamWindow = value; break;
            case "connection window": limits.ConnectionWindow = value; break;
            case "frame": limits.MaxFrame = value; break;
            case "table": limits.Table = value; break;
            case "flags": limits.Flags = value; break;
            case "ping delay": limits.PingDelayMs = value; break;
            default: limits.PingTimeoutMs = value; break;
        }

        var options = new ServerOptions { RingSlots = 16, Address4 = 0x0100007F, Workers = 1, Http2 = limits };
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        if (server != 0)
        {
            Native.ServerDestroy(server);
        }

        Assert.Equal((fits, fits ? 0 : Invalid), (server != 0, error));
    }

    /// <summary>
    /// A connection begins with what the server says of itself: the limits, each where it stands for something else than HTTP/2's own number, and a connection's window by the update that raises it, for SETTINGS cannot (RFC 9113 6.9.2).
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.5.2-2.10.2#1")]
    public void TellsItsClientsWhatTheyMayDo()
    {
        Platform.RequireLinuxX64();
        foreach ((H2Limits limits, (int, uint)[] settings, uint raised) in new (H2Limits, (int, uint)[], uint)[]
        {
            (default, [(MaxStreams, 100), (StreamWindow, 262_144), (MaxList, 65_536)], 16_777_216 - 65_535),
            (new() { MaxStreams = 1, StreamWindow = 1, ConnectionWindow = 65_535, MaxFrame = 16_384, Table = 4_096 }, [(MaxStreams, 1), (StreamWindow, 1), (MaxList, 65_536)], 0),
            (new() { MaxStreams = 0x7FFFFFFF, StreamWindow = 0x7FFFFFFF, ConnectionWindow = 0x7FFFFFFF, MaxFrame = 16_777_215, Table = 0x1000000 },
                [(TableSize, 0x1000000), (MaxStreams, 0x7FFFFFFF), (StreamWindow, 0x7FFFFFFF), (MaxFrame, 16_777_215), (MaxList, 65_536)], 0x7FFFFFFF - 65_535),
            (new() { ConnectionWindow = 65_536, Table = H2Limits.NoTable }, [(TableSize, 0), (MaxStreams, 100), (StreamWindow, 262_144), (MaxList, 65_536)], 1),
            (new() { MaxFrame = 16_385, Table = 4_097 }, [(TableSize, 4_097), (MaxStreams, 100), (StreamWindow, 262_144), (MaxFrame, 16_385), (MaxList, 65_536)], 16_777_216 - 65_535),
        })
        {
            using TestServer server = Serve(static x => x.Respond(200), limits);
            using var client = new H2Connection(server.Port, handshake: false);
            client.SendRaw(H2Connection.Preface);
            client.SendSettings();
            H2Frame first = client.ReadFrame()!;
            Assert.Equal((H2Connection.Settings, 0, 0), (first.Type, first.Flags, first.Stream));
            Assert.Equal<(int, uint)>(settings, first.Payload.Chunk(6).Select(static one => ((int)BinaryPrimitives.ReadUInt16BigEndian(one), BinaryPrimitives.ReadUInt32BigEndian(one.AsSpan(2)))));
            H2Frame second = client.ReadFrame()!;
            if (raised != 0)
            {
                Assert.Equal((H2Connection.WindowUpdate, 0, raised), (second.Type, second.Stream, BinaryPrimitives.ReadUInt32BigEndian(second.Payload)));
                second = client.ReadFrame()!;
            }

            Assert.Equal((H2Connection.Settings, H2Connection.Ack), (second.Type, second.Flags));
        }
    }

    // ---- how many requests at once ---------------------------------------------------------------------------

    /// <summary>
    /// A client has as many requests open as the server says, and one more is refused unprocessed (REFUSED_STREAM: the client may send it again); each that is answered makes room for another. The numbers are those at which a connection's streams
    /// change their place: 132 are in its state's own table, and above that they have one of their own, of 512 and twice as many each time.
    /// </summary>
    /// <param name="most">The limit.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(100)]
    [InlineData(132)]
    [InlineData(133)]
    [InlineData(512)]
    [InlineData(513)]
    [InlineData(3_000)]
    [Requirement("RFC9113-5.1.2-3#2")]
    public void SoManyRequestsAndNoMore(int most)
    {
        Platform.RequireLinuxX64();
        var held = new ConcurrentQueue<Exchange>();
        using TestServer server = Serve(x =>
        {
            x.Defer();
            held.Enqueue(x);
        }, new() { MaxStreams = (uint)most });
        using var client = new H2Connection(server.Port);
        int next = 1;
        for (int round = 0; round < 3; round++)
        {
            while (next / 2 - Answered(round) < most)
            {
                client.SendRequest(next, path: $"/{next}");
                next += 2;
            }

            client.SendRequest(next, path: "/one-too-many");
            Assert.Equal(H2Connection.RefusedStream, client.ExpectReset(next));
            next += 2;
            Assert.True(SpinWait.SpinUntil(() => held.Count == most, 10_000), $"{held.Count} of {most} came");
            // (In another order than they came: each answer has to find its own stream among all that are left.)
            Exchange[] answers = [.. held.OrderBy(static x => Scrambled(x.Target))];
            held.Clear();
            foreach (Exchange x in answers)
            {
                Assert.Equal(0, x.Respond(200, x.Target));
            }

            foreach (Exchange x in answers)
            {
                int stream = int.Parse(x.Target[1..]);
                H2Response answer = client.ReadResponse(stream);
                Assert.Equal((200, x.Target), (answer.Status, Encoding.ASCII.GetString(answer.Body)));
            }
        }

        // (Each round answers all that it held, and has one refused.)
        int Answered(int round) => round * (most + 1);
        static uint Scrambled(string target) => uint.Parse(target[1..]) * 2_654_435_761;
    }

    /// <summary>
    /// Thousands of uploads at once, their frames in any order, and streams that end, are reset and begin all the while: every frame finds its own stream, whichever place that has by then, and every content arrives as it was sent. So the index of a large
    /// table of streams is held to what it is for: no id is lost where another leaves, and none is found that is gone.
    /// </summary>
    /// <param name="seed">What the order comes from.</param>
    /// <param name="most">How many uploads at the most.</param>
    /// <param name="steps">How many frames.</param>
    [Theory]
    [InlineData(1, 100, 8_000)]
    [InlineData(2, 400, 12_000)]
    [InlineData(3, 1_100, 16_000)]
    [InlineData(4, 4_000, 24_000)]
    public void EveryFrameFindsItsStreamAmongMany(int seed, int most, int steps)
    {
        Platform.RequireLinuxX64();
        using TestServer server = Serve(static x => x.Respond(200, $"{x.Target} {Said(x.Body)}"), new() { MaxStreams = (uint)most });
        using H2Connection client = Taker(server);
        var random = new Random(seed);
        var open = new List<(int Stream, List<byte> Sent)>();
        var ended = new List<(int Stream, string Expected)>();
        int next = 1, resets = 0, largest = 0;
        for (int step = 0; step < steps; step++)
        {
            // (Two frames of three open a stream until there are all that there may be, and one of four from then on.)
            bool grows = largest < most;
            if (open.Count < most && (open.Count == 0 || random.Next(12) < (grows ? 8 : 3)))
            {
                client.SendRequest(next, endStream: false, method: "POST", path: $"/{next}");
                open.Add((next, []));
                largest = Math.Max(largest, open.Count);
                next += 2;
                continue;
            }

            int at = random.Next(open.Count);
            (int stream, List<byte> sent) = open[at];
            int what = random.Next(grows ? 40 : 8);
            if (what == 0 && resets < next / 40)                       // (a client that resets more than it lets end is another test's)
            {
                client.SendU32(H2Connection.RstStream, stream, H2Connection.Cancel);
                open.RemoveAt(at);
                resets++;
                continue;
            }

            byte[] piece = new byte[random.Next(1, 40)];
            random.NextBytes(piece);
            sent.AddRange(piece);
            bool last = what is > 0 and < 4;
            client.SendFrame(H2Connection.Data, last ? H2Connection.EndStream : 0, stream, piece);
            if (last)
            {
                open.RemoveAt(at);
                ended.Add((stream, $"/{stream} {Said([.. sent])}"));
            }

            if (ended.Count == 200)
            {
                ReadAll();
            }
        }

        foreach ((int stream, List<byte> sent) in open)
        {
            client.SendFrame(H2Connection.Data, H2Connection.EndStream, stream, []);
            ended.Add((stream, $"/{stream} {Said([.. sent])}"));
        }

        ReadAll();
        Assert.Equal(most, largest);
        // (And behind all of them the connection is as good as new, with its table of its own given back once it rests.)
        client.SendRequest(next, path: "/last");
        Assert.Equal($"/last {Said([])}", Encoding.ASCII.GetString(client.ReadResponse(next).Body));

        void ReadAll()
        {
            foreach ((int stream, string expected) in ended)
            {
                Assert.Equal(expected, Encoding.ASCII.GetString(client.ReadResponse(stream).Body));
            }

            ended.Clear();
        }
    }

    /// <summary>What the server pushes has its place beside all that a client may have open, also where these have a table of their own, and is answered and ended like any other stream.</summary>
    [Fact]
    public void PushesHaveTheirPlaceAmongMany()
    {
        Platform.RequireLinuxX64();
        const int Most = 700, Pushes = 32;
        var held = new ConcurrentQueue<Exchange>();
        using TestServer server = Serve(x =>
        {
            if (x.Target == "/pushes")
            {
                for (int i = 0; i < Pushes; i++)
                {
                    Assert.Equal(0, x.Push("GET", $"/pushed-{i}", "127.0.0.1", "http")!.Respond(200, $"pushed {i}"));
                }

                x.Respond(200, "pushed them");
                return;
            }

            x.Defer();
            held.Enqueue(x);
        }, new() { MaxStreams = Most });
        using var client = new H2Connection(server.Port);
        for (int i = 0; i < Most - 1; i++)
        {
            client.SendRequest(2 * i + 1, path: $"/{2 * i + 1}");
        }

        for (int round = 0; round < 3; round++)
        {
            int stream = 2 * (Most + round) + 1;
            client.SendRequest(stream, path: "/pushes");
            Assert.Equal("pushed them", Encoding.ASCII.GetString(client.ReadResponse(stream).Body));
            foreach (int promised in client.PromiseOrder.Skip(round * Pushes).ToArray())
            {
                string asked = client.Promised[promised].Single(static field => field.Name == ":path").Value;
                Assert.Equal(asked.Replace("/pushed-", "pushed "), Encoding.ASCII.GetString(client.ReadResponse(promised).Body));
            }

            Assert.Equal((round + 1) * Pushes, client.PromiseOrder.Count);
        }

        Assert.True(SpinWait.SpinUntil(() => held.Count == Most - 1, 10_000));
        foreach (Exchange x in held)
        {
            Assert.Equal(0, x.Respond(200, x.Target));
        }

        foreach (Exchange x in held)
        {
            Assert.Equal(x.Target, Encoding.ASCII.GetString(client.ReadResponse(int.Parse(x.Target[1..])).Body));
        }
    }

    /// <summary>
    /// A change of the client's own window changes that of every stream it has, so it costs the server the more the more there are: a glitch, and another for each 128 of them. A client that does nothing else is told to calm down
    /// (ENHANCE_YOUR_CALM), one with a few streams behind some ten thousand changes, and is told nothing behind that. Without a stream it costs nothing.
    /// </summary>
    /// <param name="streams">How many streams the client has open.</param>
    /// <param name="calls">How many times it changes its window.</param>
    /// <param name="ends">Whether that is too much.</param>
    /// <exception cref="IOException">The server closed the connection and did not say why.</exception>
    [Theory]
    [InlineData(0, 16_000, false)]
    [InlineData(1, 9_000, false)]
    [InlineData(1, 16_000, true)]
    [InlineData(100, 9_000, false)]
    [InlineData(100, 16_000, true)]
    [InlineData(1_280, 800, false)]
    [InlineData(1_280, 4_000, true)]
    public void AWindowThatChangesForManyStreamsCostsItsPrice(int streams, int calls, bool ends)
    {
        Platform.RequireLinuxX64();
        var held = new ConcurrentQueue<Exchange>();
        using TestServer server = Serve(x =>
        {
            x.Defer();
            held.Enqueue(x);
        }, new() { MaxStreams = 2_000 });
        using var client = new H2Connection(server.Port);
        for (int i = 0; i < streams; i++)
        {
            client.SendRequest(2 * i + 1, path: $"/{2 * i + 1}");
        }

        Assert.True(SpinWait.SpinUntil(() => held.Count == streams, 10_000));
        uint? code = null;
        try
        {
            for (int call = 0; call < calls && code is null; call += 100)
            {
                client.SendFrames([.. Enumerable.Range(0, 100).Select(static i => (H2Connection.Settings, 0, 0, (byte[])[0, 4, 0, 0, (byte)(64 + i % 2), 0]))]);
                for (int acknowledged = 0; acknowledged < 100 && code is null;)
                {
                    H2Frame frame = client.ReadFrame() ?? throw new IOException("closed without a word");
                    acknowledged += frame.Type == H2Connection.Settings ? 1 : 0;
                    code = frame.Type == H2Connection.GoAway ? BinaryPrimitives.ReadUInt32BigEndian(frame.Payload.AsSpan(4)) : null;
                }
            }

            if (code is not null)
            {
                Assert.Null(client.ReadFrame());    // (the frame that was one too many is neither heeded nor acknowledged)
            }
        }
        finally
        {
            foreach (Exchange x in held)
            {
                x.Respond(200, x.Target);
            }
        }

        Assert.Equal(ends ? H2Connection.EnhanceYourCalm : null, code);
        if (!ends)
        {
            foreach (Exchange x in held)
            {
                Assert.Equal(x.Target, Encoding.ASCII.GetString(client.ReadResponse(int.Parse(x.Target[1..])).Body));
            }
        }
    }

    // ---- how far ahead ---------------------------------------------------------------------------------------

    /// <summary>
    /// An upload goes through whatever the windows, by a client that keeps to them: it sends as much as it may, and the server gives back what came, all of it in the end, once that is half of a window. So neither runs dry, also where one is a single
    /// octet. Nothing came with an empty frame, of which the short uploads send one each time, so nothing is given back for it: a client takes an update of 0 for an error (RFC 9113 6.9).
    /// </summary>
    /// <param name="stream">A stream's window.</param>
    /// <param name="connection">The connection's.</param>
    /// <param name="content">The content's octets.</param>
    [Theory]
    [InlineData(1, 65_535, 300)]
    [InlineData(2, 65_535, 300)]
    [InlineData(1_000, 65_535, 200_000)]
    [InlineData(65_535, 65_535, 1_000_000)]
    [InlineData(1_000_000, 65_536, 1_000_000)]
    [InlineData(786_432, 1_048_576, 5_000_000)]
    [InlineData(0x7FFFFFFF, 0x7FFFFFFF, 5_000_000)]
    public void AnUploadGoesThroughWhateverTheWindows(int stream, int connection, int content)
    {
        Platform.RequireLinuxX64();
        using TestServer server = Serve(static x => x.Respond(200, Said(x.Body)), new() { StreamWindow = (uint)stream, ConnectionWindow = (uint)connection }, maxBody: 8_000_000);
        using var client = new H2Connection(server.Port);
        byte[] octets = new byte[content];
        new Random(content).NextBytes(octets);
        long mayOnStream = stream, mayOnConnection = connection;
        client.SendRequest(1, endStream: false, method: "POST");
        for (int at = 0; at < content;)
        {
            int now = (int)Math.Min(Math.Min(mayOnStream, mayOnConnection), Math.Min(16_384, content - at));
            if (now > 0)
            {
                if (content < 1_000)
                {
                    client.SendFrame(H2Connection.Data, 0, 1, []);
                }

                client.SendFrame(H2Connection.Data, at + now == content ? H2Connection.EndStream : 0, 1, octets.AsSpan(at, now));
                (at, mayOnStream, mayOnConnection) = (at + now, mayOnStream - now, mayOnConnection - now);
                continue;
            }

            // (Nothing may be sent: the server owes an update, and the test would end here without it.)
            H2Frame update = client.Expect(H2Connection.WindowUpdate);
            uint back = BinaryPrimitives.ReadUInt32BigEndian(update.Payload);
            Assert.NotEqual(0u, back);
            if (update.Stream == 0)
            {
                mayOnConnection += back;
            }
            else
            {
                mayOnStream += back;
            }

            Assert.True(mayOnStream <= stream && mayOnConnection <= connection, $"the windows are {mayOnStream} and {mayOnConnection}");
        }

        Assert.Equal(Said(octets), Encoding.ASCII.GetString(client.ReadResponse(1).Body));
    }

    /// <summary>A client that sends an octet more than it may on a stream ends the stream, and one that does on the connection ends the connection: FLOW_CONTROL_ERROR either way (RFC 9113 6.9.1). Just so many it may.</summary>
    /// <param name="stream">A stream's window.</param>
    /// <param name="connection">The connection's.</param>
    /// <param name="may">How many octets it may send at once.</param>
    /// <param name="ends">Whether one more ends the connection.</param>
    [Theory]
    [InlineData(1_000, 1_000_000, 1_000, false)]
    [InlineData(262_144, 65_535, 65_535, true)]
    [InlineData(100_000, 100_000, 100_000, true)]
    public void NobodySendsFurtherAhead(int stream, int connection, int may, bool ends)
    {
        Platform.RequireLinuxX64();
        using TestServer server = Serve(static x => x.Respond(200, Said(x.Body)), new() { StreamWindow = (uint)stream, ConnectionWindow = (uint)connection, MaxFrame = 1_000_000 });
        foreach (int more in new[] { 0, 1 })
        {
            using var client = new H2Connection(server.Port);
            client.SendRequest(1, endStream: false, method: "POST");
            client.SendFrame(H2Connection.Data, H2Connection.EndStream, 1, new byte[may + more]);
            if (more == 0)
            {
                Assert.Equal(Said(new byte[may]), Encoding.ASCII.GetString(client.ReadResponse(1).Body));
                continue;
            }

            if (ends)
            {
                Assert.Equal(H2Connection.FlowControlError, client.ExpectGoAway());
                continue;
            }

            Assert.Equal(H2Connection.FlowControlError, client.ExpectReset(1));
            client.SendRequest(3);
            Assert.Equal(Said([]), Encoding.ASCII.GetString(client.ReadResponse(3).Body));
        }
    }

    // ---- how large a frame -----------------------------------------------------------------------------------

    /// <summary>A frame may have as many octets as the server says, a head's as well as a content's, and with one more it ends the connection (FRAME_SIZE_ERROR). (Above 16,777,215 a frame cannot say what it has.)</summary>
    /// <param name="most">The limit.</param>
    [Theory]
    [InlineData(16_384)]
    [InlineData(16_385)]
    [InlineData(100_000)]
    [InlineData(3_000_000)]
    [InlineData(16_777_215)]
    [Requirement("RFC9113-4.2-2", "RFC9113-4.2-4#1", "RFC9113-4.2-4#2")]
    public void AFrameMayHaveSoMuch(int most)
    {
        Platform.RequireLinuxX64();
        var limits = new H2Limits { MaxFrame = (uint)most, StreamWindow = 0x7FFFFFFF, ConnectionWindow = 0x7FFFFFFF };
        using var server = new TestServer(static x => x.Respond(200, $"{x.Field("x")?.Length} {Said(x.Body)}"), workers: 1, maxBody: 20_000_000, limits: new H1Limits { MaxHead = 17_000_000 },
            edit: (ref ServerOptions options) => options.Http2 = limits);
        byte[] octets = new byte[most + 1];
        new Random(most).NextBytes(octets);
        using (var client = new H2Connection(server.Port))
        {
            client.SendRequest(1, endStream: false, method: "POST");
            client.SendFrame(H2Connection.Data, 0, 1, octets.AsSpan(0, most));
            client.SendFrame(H2Connection.Data, H2Connection.EndStream, 1, octets.AsSpan(most));
            Assert.Equal($" {Said(octets)}", Encoding.ASCII.GetString(client.ReadResponse(1).Body));

            // A head in one frame that is full of one value.
            byte[] before = client.Block((":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "t"));
            int value = most - before.Length - 3;
            value -= Integer(value).Length;
            byte[] head = [.. before, 0x00, 1, (byte)'x', .. Integer(value), .. Enumerable.Repeat((byte)'v', value)];
            Assert.Equal(most, head.Length);
            client.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, 3, head);
            Assert.Equal($"{value} {Said([])}", Encoding.ASCII.GetString(client.ReadResponse(3).Body));
        }

        foreach (int type in most == 16_777_215 ? [] : new[] { H2Connection.Data, H2Connection.Headers, 200 })
        {
            using var client = new H2Connection(server.Port);
            client.SendRequest(1, endStream: false, method: "POST");
            try
            {
                client.SendFrame(type, 0, type == H2Connection.Headers ? 3 : 1, octets);
            }
            catch (System.Net.Sockets.SocketException)
            {
                // (The server has hung up by the frame's first nine octets, and took no more of it.)
            }

            Assert.Equal(H2Connection.FrameSizeError, client.ExpectGoAway());
        }

        // An integer as HPACK writes it behind a prefix of seven bits (RFC 7541 5.1).
        static byte[] Integer(int value)
        {
            var written = new List<byte>();
            if (value < 127)
            {
                return [(byte)value];
            }

            written.Add(127);
            for (value -= 127; value >= 128; value >>= 7)
            {
                written.Add((byte)(value & 127 | 128));
            }

            written.Add((byte)value);
            return [.. written];
        }
    }

    // ---- HPACK's table ---------------------------------------------------------------------------------------

    /// <summary>A field that is written out and goes into no table: what .NET's own client sends, whatever the server's table.</summary>
    /// <param name="fields">The fields, less than 127 octets each.</param>
    /// <returns>The block.</returns>
    private static byte[] WrittenOut(params (string Name, string Value)[] fields) => Literals(0x00, fields);

    /// <summary>The same, and each goes into the table, whatever the encoder would think of it.</summary>
    /// <param name="fields">The fields.</param>
    /// <returns>The block.</returns>
    private static byte[] Kept(params (string Name, string Value)[] fields) => Literals(0x40, fields);

    /// <summary>Literal fields with names of their own (RFC 7541 6.2), no string coded.</summary>
    /// <param name="first">The first octet of each: 0x00, or 0x40 where it goes into the table.</param>
    /// <param name="fields">The fields.</param>
    /// <returns>The block.</returns>
    private static byte[] Literals(byte first, (string Name, string Value)[] fields) =>
        [.. fields.SelectMany(field => (byte[])[first, (byte)field.Name.Length, .. Encoding.ASCII.GetBytes(field.Name), (byte)field.Value.Length, .. Encoding.ASCII.GetBytes(field.Value)])];

    /// <summary>A GET's pseudo-fields, written out.</summary>
    private static byte[] Get => WrittenOut((":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "t"));

    /// <summary>
    /// A client's table may have as many octets as the server says, more than HTTP/2's own or less, and what it refers to is there: hundreds of heads with fields that come again, go out of the table and come back. A size above that ends the connection
    /// (COMPRESSION_ERROR).
    /// </summary>
    /// <remarks>The server's own table, for its answers, lies behind the client's in one block of memory. These heads fill the client's of 8,192 and 16,384 octets to where it ends, so that one which began sooner would be written over.</remarks>
    /// <param name="table">The server's table; 0: none.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(40)]
    [InlineData(100)]
    [InlineData(4_095)]
    [InlineData(4_096)]
    [InlineData(4_097)]
    [InlineData(8_192)]
    [InlineData(16_384)]
    [InlineData(65_536)]
    [InlineData(0x1000000)]
    public void AClientsTableMayHaveSoMuch(int table)
    {
        Platform.RequireLinuxX64();
        using TestServer server = Serve(static x => x.Respond(200, x.Target + string.Concat(x.Fields.Where(static field => field.Name.StartsWith("x-")).Select(static field => $";{field.Name}={field.Value}"))),
            new() { Table = table == 0 ? H2Limits.NoTable : (uint)table });
        using (var client = new H2Connection(server.Port))
        {
            client.UseTable((uint)table, all: true);
            var random = new Random(table);
            for (int i = 0; i < 400; i++)
            {
                (string, string)[] fields = [.. Enumerable.Range(0, random.Next(4)).Select(_ => ($"x-{random.Next(5)}", new string((char)('a' + random.Next(5)), 1 << random.Next(7))))];
                string path = $"/{random.Next(20)}";
                client.SendRequest(2 * i + 1, path: path, extra: fields);
                Assert.Equal(path + string.Concat(fields.Select(static field => $";{field.Item1}={field.Item2}")), Encoding.ASCII.GetString(client.ReadResponse(2 * i + 1).Body));
            }
        }

        using (var client = new H2Connection(server.Port))
        {
            // (One octet more than it may have: 0x20 begins a size, and 31 stands for what follows.)
            int size = table + 1;
            var block = new List<byte> { size < 31 ? (byte)(0x20 | size) : (byte)0x3F };
            for (int rest = size - 31; size >= 31;)
            {
                block.Add((byte)(rest & 127 | (rest >= 128 ? 128 : 0)));
                rest >>= 7;
                if (rest == 0)
                {
                    break;
                }
            }

            client.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, 1, [.. block, .. Get]);
            Assert.Equal(H2Connection.CompressionError, client.ExpectGoAway());
        }
    }

    /// <summary>
    /// A client whose table the server makes smaller than HTTP/2's own, and that never says so: as long as what it keeps fits the smaller one it is served, for .NET's own client keeps nothing and never speaks of it. The entry that would not fit ends the
    /// connection: this side would forget an older one, and the client would go on naming it.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-4.3.1-4#2")]
    public void AClientThatSaysNothingOfASmallerTableIsServedWhileItFits()
    {
        Platform.RequireLinuxX64();
        using TestServer server = Serve(static x => x.Respond(200, $"{x.Field("a")}{x.Field("b")}"), new() { Table = 100 });
        using var client = new H2Connection(server.Port);
        int stream = -1;
        for (int i = 0; i < 20; i++)
        {
            Assert.Equal($"{i}", Ask([.. Get, .. WrittenOut(("a", $"{i}"))]));
        }

        // 32 octets and the strings each (RFC 7541 4.1): 50, and another 50 behind it.
        string first = new('1', 17), second = new('2', 17);
        Assert.Equal(first, Ask([.. Get, .. Kept(("a", first))]));
        Assert.Equal(first + second, Ask([.. Get, 0x80 | 62, .. Kept(("b", second))]));
        Assert.Equal(first + second, Ask([.. Get, 0x80 | 62, 0x80 | 63]));
        Send([.. Get, .. Kept(("c", ""))]);
        Assert.Equal(H2Connection.CompressionError, client.ExpectGoAway());

        // And where it says so it goes on, with what fits then.
        using var other = new H2Connection(server.Port);
        foreach ((byte[] block, string expected) in new (byte[], string)[]
        {
            ([.. Get, .. Kept(("a", first), ("b", second))], first + second), ([0x3F, 69, .. Get, .. Kept(("a", "x"))], "x"),            // (100: the oldest goes)
            ([.. Get, 0x80 | 62, 0x80 | 63], "x" + second), ([0x20, .. Get, .. Kept(("a", "y"))], "y"), ([.. Get, .. WrittenOut(("b", "z"))], "z"),
        })
        {
            other.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream += 2, block);
            Assert.Equal(expected, Encoding.ASCII.GetString(other.ReadResponse(stream).Body));
        }

        string Ask(byte[] block)
        {
            Send(block);
            return Encoding.ASCII.GetString(client.ReadResponse(stream).Body);
        }

        void Send(byte[] block) => client.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream += 2, block);
    }

    /// <summary>
    /// Until a client has seen the server's SETTINGS it goes by HTTP/2's own 4,096 octets, and fills its table so: what it keeps then is there. Once it has acknowledged a smaller one its next head has to begin with a word of it, for some of that is too much
    /// now; a head that does not ends the connection, and one that does is served.
    /// </summary>
    /// <param name="says">Whether the client says so.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9113-4.3.1-4#2")]
    public void AClientHasHttp2sTableUntilItKnowsBetter(bool says)
    {
        Platform.RequireLinuxX64();
        using TestServer server = Serve(static x => x.Respond(200, $"{x.Field("a")}{x.Field("b")}"), new() { Table = 200 });
        using var client = new H2Connection(server.Port, handshake: false);
        client.SendRaw(H2Connection.Preface);
        client.SendSettings();
        int stream = 1;
        for (int i = 0; i < 30; i++)
        {
            client.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream, [.. Get, .. Kept(("a", new string((char)('a' + i % 26), 100)))]);
            stream += 2;
        }

        // (All thirty are there: 133 octets each, 3,990 in all. The oldest is number 91.)
        client.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream, [.. Get, 0x80 | 91]);
        Assert.Equal(new string('a', 100), Encoding.ASCII.GetString(client.ReadResponse(stream).Body));
        client.SendFrame(H2Connection.Settings, H2Connection.Ack, 0, []);
        stream += 2;
        client.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream, [.. says ? (byte[])[0x3F, 200 - 31 - 128 | 128, 1] : [], .. Get, .. WrittenOut(("b", "b"))]);
        if (!says)
        {
            Assert.Equal(H2Connection.CompressionError, client.ExpectGoAway());
            return;
        }

        Assert.Equal("b", Encoding.ASCII.GetString(client.ReadResponse(stream).Body));
        stream += 2;
        client.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream, [.. Get, 0x80 | 62]);          // (the newest is left, and it alone)
        Assert.Equal(new string('d', 100), Encoding.ASCII.GetString(client.ReadResponse(stream).Body));
        client.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream + 2, [.. Get, 0x80 | 63]);
        Assert.Equal(H2Connection.CompressionError, client.ExpectGoAway());
    }

    /// <summary>The answer's header blocks of a few requests that are alike, as they come, on one connection.</summary>
    /// <param name="limits">The server's limits.</param>
    /// <param name="settings">The client's SETTINGS.</param>
    /// <returns>The blocks, and how many octets the client's table had behind each.</returns>
    private static (byte[] Block, uint Table)[] Blocks(H2Limits limits, params (int, uint)[] settings)
    {
        using TestServer server = Serve(static x => x.Respond(200, "", ("x-own", "the same each time"), ("x-two", "as well")), limits);
        using var client = new H2Connection(server.Port, settings: settings);
        client.UseTable(Math.Min(client.ServerSettings.GetValueOrDefault(TableSize, 4_096u), 4_096u));
        return [.. Enumerable.Range(0, 4).Select(i =>
        {
            client.SendRequest(2 * i + 1);
            H2Frame head = client.Expect(H2Connection.Headers, 2 * i + 1);
            Assert.Equal("the same each time", client.Decoded[2 * i + 1].Single(static field => field.Name == "x-own").Value);
            return (head.Payload, client.DecoderSize);
        })];
    }

    /// <summary>
    /// What the server's own heads keep in the client's table goes by the same number, and by what the client allows; with HTTPASM_H2_PLAIN_FIELDS, or no table at all, they keep nothing and write each field out each time, and the client is told so once,
    /// at the beginning of the first: one whose limit shrinks may insist on that word.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-4.3.1-4#1")]
    public void AnswersKeepAsMuchAsTheLimitsSay()
    {
        Platform.RequireLinuxX64();
        (byte[] Block, uint Table)[] usual = Blocks(default);
        Assert.NotEqual(0x20, usual[0].Block[0] & 0xE0);
        int least = usual.Skip(1).Min(static one => one.Block.Length);      // (one of them may have a Date of its own, 32 octets, where a second has just gone by: CI, 2027-01-01)
        Assert.True(least < usual[0].Block.Length / 2, $"{usual[0].Block.Length} and then {least} octets");
        Assert.True(usual[3].Table > 0);
        foreach ((H2Limits limits, (int, uint)[] settings) in new (H2Limits, (int, uint)[])[]
        {
            (new() { Flags = H2Limits.PlainFields }, []), (new() { Table = H2Limits.NoTable }, []), (new() { Flags = H2Limits.PlainFields, Table = 65_536 }, [(TableSize, 65_536)]), (default, [(TableSize, 0)]),
            (new() { Table = H2Limits.NoTable }, [(TableSize, 0)]), (new() { Flags = H2Limits.PlainFields }, [(TableSize, 100)]),
        })
        {
            (byte[] Block, uint Table)[] plain = Blocks(limits, settings);
            Assert.Equal(0x20, plain[0].Block[0]);                     // (a size of nothing)
            foreach ((byte[] block, uint table) in plain.Skip(1))
            {
                Assert.Equal(plain[0].Block.Length - 1, block.Length);
                Assert.Contains("the same each time", Encoding.Latin1.GetString(block));
                Assert.Equal(0u, table);
            }
        }

        // A table of 200 octets, whoever asked for it, has the two fields, 90 in all, and never more than it may.
        foreach ((H2Limits limits, (int, uint)[] settings) in new (H2Limits, (int, uint)[])[] { (new() { Table = 200 }, []), (default, [(TableSize, 200)]), (new() { Table = 8_000 }, [(TableSize, 200)]), (new() { Table = 200 }, [(TableSize, 8_000)]) })
        {
            (byte[] Block, uint Table)[] small = Blocks(limits, settings);
            Assert.Equal([0x3F, 0xA9, 0x01], small[0].Block[..3]);
            Assert.All(small, static one => Assert.InRange(one.Table, 1u, 200u));
            Assert.True(small[3].Block.Length < small[0].Block.Length, $"{small[0].Block.Length} and then {small[3].Block.Length} octets");
        }
    }

    /// <summary>A connection that rests gives its room back, a large table's as well as that of many streams, and has it again with all that was in its tables once its client comes back.</summary>
    /// <param name="table">The client's table.</param>
    [Theory]
    [InlineData(100)]
    [InlineData(200_000)]
    public void AConnectionThatRestedKnowsWhatItKnew(int table)
    {
        Platform.RequireLinuxX64();
        var held = new ConcurrentQueue<Exchange>();
        using TestServer server = Serve(x =>
        {
            if (x.Target != "/held")
            {
                x.Respond(200, x.Field("x") ?? "");
                return;
            }

            x.Defer();
            held.Enqueue(x);
        }, new() { Table = (uint)table, MaxStreams = 1_000 });
        using H2Connection client = Taker(server);
        client.UseTable((uint)table, all: true);
        int stream = -1;
        for (int round = 0; round < 3; round++)
        {
            int first = stream + 2;
            for (int i = 0; i < 600; i++)
            {
                client.SendRequest(stream += 2, path: "/held");
            }

            Assert.True(SpinWait.SpinUntil(() => held.Count == 600, 10_000));
            while (held.TryDequeue(out Exchange? x))
            {
                x.Respond(200, "held");
            }

            for (int i = first; i <= stream; i += 2)
            {
                client.ReadResponse(i);
            }

            // (Of 200,000 octets these 400 values take 53,200, and of 100 none fits.)
            for (int again = 0; again < 2; again++)
            {
                for (int i = 0; i < 400; i++)
                {
                    string value = $"{round}-{i}-".PadRight(100, 'v');
                    client.SendRequest(stream += 2, extra: ("x", value));
                    Assert.Equal(value, Encoding.ASCII.GetString(client.ReadResponse(stream).Body));
                }

                Thread.Sleep(2_300);                                   // (a state that nobody used for a second is folded at the next look, a second apart)
            }
        }
    }
}
