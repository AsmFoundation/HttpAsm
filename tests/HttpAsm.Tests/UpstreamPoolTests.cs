using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What a worker keeps for an upstream, and for how long (src/HttpAsm/pools.asm): a pool while it has a connection to it or a request for it, and nothing behind that. httpasm_upstream_in_use says so from outside.
/// And how it finds one among many: by a table that grows with them, and is as good when many of them went.
/// </summary>
[Trait("Heap", "checked")]                                                  // again under glibc's checked allocator (run_heap): who frees a pool, a table or an upstream, and when, is what these are about
public sealed class UpstreamPoolTests
{
    /// <summary>
    /// An origin whose connections cost no thread each, for the tests that have hundreds: it answers each request with the number of the connection it came over, and closes one when the test, or a target of /close, says so.
    /// </summary>
    internal sealed class ManyConnections : IDisposable
    {
        /// <summary>The listener.</summary>
        private readonly Socket listener = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

        /// <summary>The connections that are open, by number.</summary>
        private readonly ConcurrentDictionary<int, Socket> open = new();

        /// <summary>How many came.</summary>
        private int count;

        /// <summary>Listens on a port of its own.</summary>
        internal ManyConnections()
        {
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(4096);
            Port = ((IPEndPoint)listener.LocalEndPoint!).Port;
            _ = AcceptAsync();
        }

        /// <summary>The port.</summary>
        internal int Port { get; }

        /// <summary>How many connections came so far.</summary>
        internal int Count => Volatile.Read(ref count);

        /// <summary>How many are open: neither side ended them.</summary>
        internal int Open => open.Count;

        /// <summary>What a request for /later waits for before it is answered.</summary>
        internal Task Later { get; set; } = Task.CompletedTask;

        /// <summary>Whether a connection is open: neither side ended it.</summary>
        /// <param name="number">Its number.</param>
        /// <returns>True while it is.</returns>
        internal bool IsOpen(int number) => open.ContainsKey(number);

        /// <summary>Ends a connection from this side.</summary>
        /// <param name="number">Its number.</param>
        internal void Close(int number)
        {
            if (open.TryGetValue(number, out Socket? socket))
            {
                socket.Shutdown(SocketShutdown.Send);
            }
        }

        /// <summary>Accepts until it is disposed.</summary>
        /// <returns>Its end.</returns>
        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    Socket socket = await listener.AcceptAsync();
                    int number = Interlocked.Increment(ref count);
                    open[number] = socket;
                    _ = ServeAsync(socket, number);
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                // the test is over
            }
        }

        /// <summary>Answers a connection's requests until it ends.</summary>
        /// <param name="socket">It.</param>
        /// <param name="number">Its number.</param>
        /// <returns>Its end.</returns>
        private async Task ServeAsync(Socket socket, int number)
        {
            byte[] buffer = new byte[4096];
            try
            {
                while (true)
                {
                    int at = 0;
                    while (!buffer.AsSpan(0, at).EndsWith("\r\n\r\n"u8))
                    {
                        int n = await socket.ReceiveAsync(buffer.AsMemory(at));
                        if (n == 0)
                        {
                            return;
                        }

                        at += n;
                    }

                    if (buffer.AsSpan(0, at).StartsWith("GET /never"u8))
                    {
                        continue;                                           // no answer: the request waits for whoever ends it
                    }

                    if (buffer.AsSpan(0, at).StartsWith("GET /later"u8))
                    {
                        await Later;
                    }

                    bool last = buffer.AsSpan(0, at).StartsWith("GET /close"u8);
                    string body = number.ToString(CultureInfo.InvariantCulture);
                    await socket.SendAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n{(last ? "Connection: close\r\n" : "")}\r\n{body}"));
                    if (last)
                    {
                        socket.Shutdown(SocketShutdown.Send);
                    }
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                // the client went, or the test is over
            }
            finally
            {
                open.TryRemove(number, out _);
                socket.Dispose();
            }
        }

        /// <summary>Stops it, and ends every connection.</summary>
        public void Dispose()
        {
            listener.Dispose();
            foreach (Socket socket in open.Values)
            {
                socket.Dispose();
            }
        }
    }

    /// <summary>Asks an upstream, and waits for the answer.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <returns>The number of the connection that carried it.</returns>
    internal static int Ask(StreamEngine engine, nint upstream, string target = "/")
    {
        StreamCall call = engine.Message(upstream, new PinMessage { Flags = 0, Target = target }).Finish();
        Assert.Equal((0, 200), call.Outcome);
        return int.Parse(call.Text, CultureInfo.InvariantCulture);
    }

    /// <summary>Asks an upstream many times at once, more often than the engine has workers, so that each of those has a turn for it, and connections that idle afterwards.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="fresh">Whether it has no connection yet.</param>
    /// <returns>The connections' numbers.</returns>
    private static int[] Spread(ManyConnections origin, StreamEngine engine, nint upstream, bool fresh = true)
    {
        const int many = 12;
        var later = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        origin.Later = later.Task;
        int before = origin.Count;
        StreamCall[] calls = [.. Enumerable.Range(0, many).Select(_ => engine.Message(upstream, new PinMessage { Flags = 0, Target = "/later" }))];
        if (fresh)
        {
            UpstreamPinTests.Until(() => origin.Count == before + many, "a request has no connection");
        }

        later.SetResult();
        Assert.All(calls, call => Assert.Equal((0, 200), call.Finish().Outcome));
        return [.. calls.Select(call => int.Parse(call.Text, CultureInfo.InvariantCulture))];
    }

    /// <summary>An upstream whose connections idle as long as a test lasts, unless it says otherwise.</summary>
    /// <param name="port">The origin's port.</param>
    /// <param name="keepaliveMs">How long.</param>
    /// <returns>It.</returns>
    internal static nint Upstream(int port, uint keepaliveMs = 600_000) => TestProxy.Upstream(port, o => o with { KeepaliveMs = keepaliveMs, Flags = UpstreamAbi.FailFast, MaxConnections = 1_000 });

    /// <summary>However an upstream's last connection ends, nothing of it stays in use behind that; while one is open, or a request is on its way, something does.</summary>
    /// <param name="end">How it ends.</param>
    [Theory]
    [InlineData("its answer closes it")]
    [InlineData("the server closes it")]
    [InlineData("its time is over")]
    [InlineData("its request is cancelled")]
    [InlineData("the server stops")]
    public void IsInUseWhileItHasAConnection(string end)
    {
        Platform.RequireLinuxX64();
        using var origin = new ManyConnections();
        var engine = new StreamEngine(1);
        nint upstream = Upstream(origin.Port, end == "its time is over" ? 300u : 600_000u);
        try
        {
            Assert.Equal(0, Native.UpstreamInUse(upstream));
            StreamCall waits = engine.Message(upstream, new PinMessage { Flags = 0, Target = "/never" });
            UpstreamPinTests.Until(() => origin.Count == 1, "the request never came");
            Assert.Equal(1, Native.UpstreamInUse(upstream));
            if (end == "its request is cancelled")
            {
                Assert.Equal(0, Native.UpstreamCancel(engine.Server, waits.Context));
                Assert.Equal(-125, waits.Finish().HeadError);
            }
            else
            {
                int over = Ask(engine, upstream, end == "its answer closes it" ? "/close" : "/");
                Assert.Equal(2, over);
                Assert.Equal(1, Native.UpstreamInUse(upstream));                                // (the first request waits still)
                Assert.Equal(0, Native.UpstreamCancel(engine.Server, waits.Context));
                Assert.Equal(-125, waits.Finish().HeadError);
                if (end == "the server closes it")
                {
                    origin.Close(over);
                }
                else if (end == "the server stops")
                {
                    engine.Dispose();
                }
            }

            UpstreamPinTests.Until(() => Native.UpstreamInUse(upstream) == 0, "something of it stays in use");
        }
        finally
        {
            engine.Dispose();
            Assert.Equal(0, Native.UpstreamInUse(upstream));
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A request that never gets a connection leaves nothing behind it: its dial is refused, on every worker that is asked.</summary>
    [Fact]
    public void KeepsNothingOfARefusedDial()
    {
        Platform.RequireLinuxX64();
        using var engine = new StreamEngine(3);
        nint nowhere = Upstream(ScriptedUpstream.ClosedPort());
        for (int i = 0; i < 9; i++)
        {
            Assert.NotEqual(0, engine.Message(nowhere, new PinMessage { Flags = 0 }).Finish().HeadError);
        }

        UpstreamPinTests.Until(() => Native.UpstreamInUse(nowhere) == 0, "a pool without a connection stays");
        Native.UpstreamDestroy(nowhere);
        Assert.Equal(0, Native.UpstreamInUse(0));
    }

    /// <summary>
    /// Many upstreams on one worker, each with a connection of its own: every one of them is found again, in any order, by its connection - when there are as many as the worker has slots, one more, many times as many -, and so are
    /// those that are left when a third lost its owner and another third its connections. And all of it once more behind the last one's end, when the worker has its first few slots again. (A table that stayed then would show in no answer: the
    /// leak tracker names it, under which CI runs this class too.)
    /// </summary>
    /// <param name="count">How many.</param>
    [Theory]
    [InlineData(8)]
    [InlineData(9)]
    [InlineData(17)]
    [InlineData(500)]
    public void FindsEachAmongMany(int count)
    {
        Platform.RequireLinuxX64();
        using var origin = new ManyConnections();
        using var engine = new StreamEngine(1);
        nint last = Upstream(origin.Port);
        for (int time = 0; time < 2; time++)
        {
            int before = origin.Count;
            nint[] upstreams = [.. Enumerable.Range(0, count).Select(_ => Upstream(origin.Port))];
            int[] over = [.. upstreams.Select(upstream => Ask(engine, upstream))];
            Assert.Equal(count, over.Distinct().Count());
            var random = new Random(count);
            int[] order = [.. Enumerable.Range(0, count)];
            random.Shuffle(order);
            foreach (int i in order)
            {
                Assert.Equal(over[i], Ask(engine, upstreams[i]));
            }

            int[] gone = [.. order.Where(i => i % 3 == 0)], ended = [.. order.Where(i => i % 3 == 1)], left = [.. order.Where(i => i % 3 == 2)];
            foreach (int i in gone)
            {
                Native.UpstreamDestroy(upstreams[i]);
            }

            foreach (int i in ended)
            {
                origin.Close(over[i]);
            }

            // (a worker hears of an owner's leave at its next turn: a request makes one)
            Assert.Equal(over[left[0]], Ask(engine, upstreams[left[0]]));
            UpstreamPinTests.Until(() => gone.Concat(ended).All(i => !origin.IsOpen(over[i])), "a connection that nobody can ask for any more is open");
            UpstreamPinTests.Until(() => ended.All(i => Native.UpstreamInUse(upstreams[i]) == 0), "a pool without a connection stays");
            Assert.Equal(before + count, origin.Count);
            foreach (int i in left)
            {
                Assert.Equal(1, Native.UpstreamInUse(upstreams[i]));
                Assert.Equal(over[i], Ask(engine, upstreams[i]));
            }

            foreach (int i in ended)
            {
                Assert.True(Ask(engine, upstreams[i]) > before + count);
            }

            foreach (int i in ended.Concat(left))
            {
                Native.UpstreamDestroy(upstreams[i]);
            }

            // (that turn again; and then the worker has not one pool)
            Ask(engine, last, "/close");
            UpstreamPinTests.Until(() => origin.Open == 0 && Native.UpstreamInUse(last) == 0, "a connection of nobody's is open");
        }

        Native.UpstreamDestroy(last);
    }

    /// <summary>A stop whose grace is over cuts what is still under way: its connections close as the worker ends, and what that marked goes with their pools. Started again, the worker knows nothing of them.</summary>
    [Fact]
    public void BeginsAnewWhereAStopCutItsRequests()
    {
        Platform.RequireLinuxX64();
        using var origin = new ManyConnections();
        using var engine = new StreamEngine(1);
        nint[] upstreams = [.. Enumerable.Range(0, 3).Select(_ => Upstream(origin.Port))];
        StreamCall[] calls = [.. upstreams.Select(upstream => engine.Message(upstream, new PinMessage { Flags = 0, Target = "/never" }))];
        UpstreamPinTests.Until(() => origin.Count == upstreams.Length, "a request has no connection");
        Native.ServerStop(engine.Server);                                   // (five seconds: that long they may still end)
        Assert.All(calls, call => Assert.Equal(-125, call.Finish().HeadError));     // ECANCELED
        Assert.All(upstreams, upstream => Assert.Equal(0, Native.UpstreamInUse(upstream)));
        Assert.Equal(0, Native.ServerStart(engine.Server));
        foreach (nint upstream in upstreams)
        {
            Assert.True(Ask(engine, upstream) > upstreams.Length);
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>Behind a limit that is reached, the next request goes as soon as the connection before it ended, however that did: here by a failure, forty times one after the other.</summary>
    /// <param name="how">What the server does with each request.</param>
    [Theory]
    [InlineData("answers and closes")]
    [InlineData("hangs up")]
    [InlineData("resets")]
    [InlineData("says what is no HTTP")]
    [InlineData("breaks its answer off")]
    [InlineData("says nothing")]
    public void SendsTheNextOnceAConnectionFailed(string how)
    {
        Platform.RequireLinuxX64();
        const int many = 40;
        using var origin = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            switch (how)
            {
                case "answers and closes":
                    socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"u8);
                    break;
                case "resets":
                    socket.LingerState = new LingerOption(true, 0);
                    return;
                case "says what is no HTTP":
                    socket.Send("What do you want?\r\n\r\n"u8);
                    break;
                case "breaks its answer off":
                    socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n12"u8);
                    break;
                case "says nothing":
                    RawUpstream.WaitForClose(socket);
                    return;
            }

            socket.Shutdown(SocketShutdown.Send);
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new StreamEngine(1);
        nint upstream = TestProxy.Upstream(origin.Port, o => o with { MaxConnections = 1, ResponseTimeoutMs = how == "says nothing" ? 30_000u : 60_000u, Flags = UpstreamAbi.FailFast });
        try
        {
            long began = Environment.TickCount64;
            StreamCall[] calls = [.. Enumerable.Range(0, many).Select(_ => engine.Message(upstream, new PinMessage { Flags = 0 }))];
            if (how == "says nothing")
            {
                // (given up one after the other, each once it is there: a cancel ends a connection, too)
                for (int i = 0; i < many; i++)
                {
                    int came = i + 1;
                    UpstreamPinTests.Until(() => origin.Connections == came, "the next request never came");
                    calls[i].Cancel();
                }
            }

            Assert.All(calls, call => Assert.Equal(how == "answers and closes", call.Finish().HeadError == 0));
            Assert.Equal(many, origin.Connections);
            Assert.InRange(Environment.TickCount64 - began, 0, 2_500);      // (by the pool's tick alone, one every quarter of a second, it is ten seconds)
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A request that waits is found by its cancel at whichever upstream it waits: a dozen of them on one worker, each with one connection, which is taken, and one request behind it. In whatever order these began to wait, each ends as it is cancelled, and none beside it.
    /// </summary>
    /// <param name="newestFirst">Whether the upstream that was reached last is the first where a request waits.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CancelsWhoeverWaitsInWhicheverPool(bool newestFirst)
    {
        Platform.RequireLinuxX64();
        const int Many = 12;
        using var goOn = new ManualResetEventSlim();
        using var origin = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            goOn.Wait(TestContext.Current.CancellationToken);
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"u8);
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new StreamEngine(1);
        nint[] upstreams = [.. Enumerable.Range(0, Many).Select(_ => TestProxy.Upstream(origin.Port, o => o with { MaxConnections = 1, ResponseTimeoutMs = 60_000, Flags = UpstreamAbi.FailFast }))];
        try
        {
            StreamCall[] taken = [.. upstreams.Select(upstream => engine.Message(upstream, new PinMessage { Flags = 0 }))];
            UpstreamPinTests.Until(() => origin.Connections == Many, "a request has no connection");
            StreamCall[] waiting = [.. (newestFirst ? upstreams.Reverse() : upstreams).Select(upstream => engine.Message(upstream, new PinMessage { Flags = 0 }))];
            foreach (StreamCall call in waiting)
            {
                call.Cancel();
                Assert.Equal(-125, call.Finish().HeadError);                // ECANCELED
            }

            goOn.Set();
            Assert.All(taken, call => Assert.Equal((0, 200), call.Finish().Outcome));
        }
        finally
        {
            goOn.Set();
            foreach (nint upstream in upstreams)
            {
                Native.UpstreamDestroy(upstream);
            }
        }
    }

    /// <summary>
    /// What a worker waits for is the earliest moment of all its pools that have one, whatever else is looked at beside: here a pool whose upstream's owner let go of it while a request is still under way, which has no moment of its own. A request that waits for a
    /// server which refuses its connections hears of that when its time is over.
    /// </summary>
    [Fact]
    public void TriesAgainBesideAPoolThatHasNoMoment()
    {
        Platform.RequireLinuxX64();
        using var origin = new ManyConnections();
        using var engine = new StreamEngine(1);
        var later = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        origin.Later = later.Task;
        nint left = Upstream(origin.Port), closed = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { TryDurationMs = 1_000 });
        StreamCall underWay = engine.Message(left, new PinMessage { Flags = 0, Target = "/later" });
        UpstreamPinTests.Until(() => origin.Count == 1, "the request has no connection");
        Native.UpstreamDestroy(left);
        long began = Environment.TickCount64;
        StreamCall waits = engine.Message(closed, new PinMessage { Flags = 0 });
        Assert.Equal(DialError.Of(-111), waits.Finish().HeadError);         // ECONNREFUSED
        Assert.InRange(Environment.TickCount64 - began, 900, 5_000);
        later.SetResult();
        Assert.Equal((0, 200), underWay.Finish().Outcome);
        Native.UpstreamDestroy(closed);
    }

    /// <summary>
    /// The connections of an upstream that idle when it is retired close, on every worker: at once, though all of them sleep, where the call was given the server, and at each worker's next turn where it was not. Another upstream's stay open. And requests
    /// go on, each over a new connection, which closes behind its answer.
    /// </summary>
    /// <param name="wakes">Whether the workers are woken.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ClosesWhatIdlesOnceItIsRetired(bool wakes)
    {
        Platform.RequireLinuxX64();
        using var origin = new ManyConnections();
        using var engine = new StreamEngine(3);
        nint retired = Upstream(origin.Port), other = Upstream(origin.Port);
        int[] idle = Spread(origin, engine, retired), stay = Spread(origin, engine, other);
        Assert.Equal(-22, Native.UpstreamRetire(engine.Server, 0));
        Pause.AtLeast(100);                                             // (the turns that brought the last answers end)
        Assert.Equal(0, Native.UpstreamRetire(wakes ? engine.Server : 0, retired));
        if (!wakes)
        {
            Pause.AtLeast(200);
            // (One that is late with such a turn closes its own at the end of it, and rightly: so not each of them is asked for. Seen on 2026-12-25 without the pause above.)
            Assert.True(idle.Any(origin.IsOpen), "the workers closed what idled though nobody woke them");
            Assert.All(Spread(origin, engine, other, fresh: false), number => Assert.Contains(number, stay));
        }

        UpstreamPinTests.Until(() => !idle.Any(origin.IsOpen), "a connection of an upstream that was retired idles on");
        UpstreamPinTests.Until(() => Native.UpstreamInUse(retired) == 0, "a pool without a connection stays");
        Assert.All(stay, number => Assert.True(origin.IsOpen(number), "another upstream's connection went"));
        for (int i = 1; i <= 3; i++)
        {
            int over = Ask(engine, retired);
            Assert.Equal(idle.Length + stay.Length + i, over);
            UpstreamPinTests.Until(() => !origin.IsOpen(over), "a connection was kept after all");
        }

        UpstreamPinTests.Until(() => Native.UpstreamInUse(retired) == 0, "a pool without a connection stays");
        Assert.Contains(Ask(engine, other), stay);
        Native.UpstreamDestroy(retired);
        Native.UpstreamDestroy(other);
    }

    /// <summary>A server that was made and never started has no worker to wake, and the call takes it all the same: the upstream is retired for whichever server it has.</summary>
    [Fact]
    public unsafe void IsRetiredWhereTheServerNeverRan()
    {
        Platform.RequireLinuxX64();
        using var origin = new ManyConnections();
        using var engine = new StreamEngine(1);
        var options = new ServerOptions { Handler = 1, Workers = 1 };
        int error = 0;
        nint upstream = Upstream(origin.Port), server = Native.ServerCreate(&options, &error);
        Assert.Equal(0, error);
        try
        {
            int kept = Ask(engine, upstream);
            Assert.Equal(kept, Ask(engine, upstream));
            Assert.Equal(0, Native.UpstreamRetire(server, upstream));
            int over = Ask(engine, upstream);                           // (over the one that idled, or a new one where the worker closed that first)
            UpstreamPinTests.Until(() => !origin.IsOpen(kept) && !origin.IsOpen(over), "a connection was kept after all");
            UpstreamPinTests.Until(() => Native.UpstreamInUse(upstream) == 0, "a pool without a connection stays");
        }
        finally
        {
            Native.ServerDestroy(server);
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A request that is under way when its upstream is retired is answered whenever that is, and its connection closes behind it, not before.</summary>
    [Fact]
    public void FinishesWhatIsUnderWayWhenItIsRetired()
    {
        Platform.RequireLinuxX64();
        using var origin = new ManyConnections();
        using var engine = new StreamEngine(1);
        nint upstream = Upstream(origin.Port);
        var later = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        origin.Later = later.Task;
        StreamCall slow = engine.Message(upstream, new PinMessage { Flags = 0, Target = "/later" });
        UpstreamPinTests.Until(() => origin.Count == 1, "the request never came");
        Assert.Equal(0, Native.UpstreamRetire(engine.Server, upstream));
        Assert.Equal(2, Ask(engine, upstream));
        UpstreamPinTests.Until(() => !origin.IsOpen(2), "a connection was kept after all");
        Assert.True(origin.IsOpen(1));
        Assert.Equal(1, Native.UpstreamInUse(upstream));
        later.SetResult();
        Assert.Equal((0, 200), slow.Finish().Outcome);
        Assert.Equal("1", slow.Text);
        UpstreamPinTests.Until(() => !origin.IsOpen(1), "the connection was kept behind its request");
        UpstreamPinTests.Until(() => Native.UpstreamInUse(upstream) == 0, "a pool without a connection stays");
        Native.UpstreamDestroy(upstream);
    }

    /// <summary>Lets an engine's one worker end the turn in which it hears of what it was told last: a request to another server, sent behind that, has its answer a turn later at the soonest.</summary>
    /// <param name="engine">The engine.</param>
    private static void EndsATurn(H2Engine engine)
    {
        using var elsewhere = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        nint other = Upstream(elsewhere.Port);
        H2Call call = engine.Send(other, "GET", "/");
        call.Wait();
        Native.UpstreamDestroy(other);
        Assert.Equal((0, "ok"), (call.Error, call.BodyText));
    }

    /// <summary>
    /// The same over HTTP/2: the stream that is open when the upstream is retired goes on, a request that comes meanwhile opens a connection of its own, which closes behind it, and the first one closes behind its stream. An idle one closes at once.
    /// </summary>
    /// <param name="idles">Whether the first connection idles by then.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RetiresAnHttp2Connection(bool idles)
    {
        Platform.RequireLinuxX64();
        using var held = new ManualResetEventSlim();
        using var goOn = new ManualResetEventSlim();
        using var closed = new CountdownEvent(2);
        using var origin = new RawH2Origin((peer, number) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            if (request.Pseudo(":path") == "/hold")
            {
                held.Set();
                Assert.True(goOn.Wait(20_000));
            }

            peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes($"over {number}"));
            peer.WaitForClose();
            closed.Signal();
        });
        using var engine = new H2Engine();
        nint upstream = UpstreamH2Tests.Upstream(origin.Port, o => o with { KeepaliveMs = 600_000 });
        H2Call first = engine.Send(upstream, "GET", idles ? "/" : "/hold");
        if (idles)
        {
            first.Wait();
        }
        else
        {
            Assert.True(held.Wait(20_000, TestContext.Current.CancellationToken));
        }

        Assert.Equal(1, Native.UpstreamInUse(upstream));
        Assert.Equal(0, Native.UpstreamRetire(engine.Server, upstream));
        EndsATurn(engine);                                                  // (a request that the worker took before would still go over the first connection)
        if (idles)
        {
            UpstreamPinTests.Until(() => closed.CurrentCount == 1, "a connection of an upstream that was retired idles on");
        }

        H2Call second = engine.Send(upstream, "GET", "/");
        second.Wait();
        Assert.Equal((0, "over 2"), (second.Error, second.BodyText));
        UpstreamPinTests.Until(() => closed.CurrentCount == (idles ? 0 : 1), "a connection was kept after all");
        goOn.Set();
        first.Wait();
        Assert.Equal((0, "over 1"), (first.Error, first.BodyText));
        Assert.True(closed.Wait(20_000, TestContext.Current.CancellationToken), "the connection was kept behind its stream");
        UpstreamPinTests.Until(() => Native.UpstreamInUse(upstream) == 0, "a pool without a connection stays");
        origin.AssertNoFailures();
        Native.UpstreamDestroy(upstream);
    }

    /// <summary>And over HTTP/3.</summary>
    /// <param name="idles">Whether the first connection idles by then.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RetiresAnHttp3Connection(bool idles)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path != "/hold")
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
            }
        });
        using var client = new H3UpstreamConfig();
        using var engine = new H2Engine();
        nint upstream = client.Upstream(origin.Port, o => o with { KeepaliveMs = 600_000 });
        H2Call first = engine.Send(upstream, "GET", idles ? "/" : "/hold");
        if (idles)
        {
            first.Wait();
        }
        else
        {
            UpstreamPinTests.Until(() => origin.Peers() is [{ Requests.Count: 1 }], "the request never came");
        }

        Assert.Equal(0, Native.UpstreamRetire(engine.Server, upstream));
        EndsATurn(engine);                                                  // (a request that the worker took before would still go over the first connection)
        if (idles)
        {
            Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(1));
        }

        H2Call second = engine.Send(upstream, "GET", "/");
        second.Wait();
        Assert.Equal((0, "ok"), (second.Error, second.BodyText));
        Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(2));
        if (!idles)
        {
            Assert.Equal(1, Native.UpstreamInUse(upstream));
            origin.Do(peer => peer.Answer(peer.Requests[0].Stream, "late"u8.ToArray()), peer: 1);
            first.Wait();
            Assert.Equal((0, "late"), (first.Error, first.BodyText));
            Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(1));
        }

        UpstreamPinTests.Until(() => Native.UpstreamInUse(upstream) == 0, "a pool without a connection stays");
        origin.AssertNoFailure();
        Native.UpstreamDestroy(upstream);
    }

    /// <summary>A connection that waits for the next message of a conversation waits on when its upstream is retired, for that message is a part of what is under way; it comes, and the connection closes behind it.</summary>
    [Fact]
    public void LeavesAConversationItsConnection()
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        using var origin = new ScriptedUpstream(session.Answer);
        using var engine = new StreamEngine(1);
        nint upstream = Upstream(origin.Port);
        StreamCall refused = engine.Message(upstream, new PinMessage("NTLM one-a")).Finish();
        Assert.NotEqual(0ul, refused.Connection);
        Assert.Equal(0, Native.UpstreamRetire(engine.Server, upstream));
        Assert.Equal((0, 200), engine.Message(upstream, new PinMessage { Flags = 0, Target = "/open" }).Finish().Outcome);
        UpstreamPinTests.Until(() => origin.PeerCloses == 1, "a connection was kept after all");
        StreamCall opened = engine.Message(upstream, new PinMessage("NTLM two-a", refused.Connection)).Finish();
        Assert.Equal((0, 200, "in a"), (opened.HeadError, opened.Outcome.Item2, opened.Text));
        UpstreamPinTests.Until(() => origin.PeerCloses == 2, "the connection was kept behind the conversation");
        Assert.Empty(session.Violations);
        UpstreamPinTests.Until(() => Native.UpstreamInUse(upstream) == 0, "a pool without a connection stays");
        Native.UpstreamDestroy(upstream);
    }

    /// <summary>
    /// Upstreams that come and go while others are asked, on several workers: programs that reach one server after the other, each for a request or a few. Every request is answered by the origin it was for.
    /// </summary>
    [Fact]
    public void KeepsUpWithUpstreamsThatComeAndGo()
    {
        Platform.RequireLinuxX64();
        using var origin = new ManyConnections();
        using var engine = new StreamEngine(3);
        var failures = new ConcurrentQueue<string>();
        bool over = false;
        Thread[] programs = [.. Enumerable.Range(0, 4).Select(program => new Thread(() =>
        {
            try
            {
                var random = new Random(program);
                var mine = new List<nint>();
                for (int step = 0; step < 400 && !Volatile.Read(ref over); step++)
                {
                    if (mine.Count == 0 || random.Next(3) == 0)
                    {
                        mine.Add(Upstream(origin.Port));
                    }

                    int at = random.Next(mine.Count);
                    StreamCall[] calls = [.. Enumerable.Range(0, random.Next(1, 4)).Select(_ => engine.Message(mine[at], new PinMessage { Flags = 0, Target = random.Next(4) == 0 ? "/close" : "/" }))];
                    if (random.Next(4) == 0)
                    {
                        // Its owner leaves while requests are on their way: they finish as they would.
                        Native.UpstreamDestroy(mine[at]);
                        mine.RemoveAt(at);
                    }

                    foreach (StreamCall call in calls)
                    {
                        if (call.Finish().Outcome != (0, 200))
                        {
                            failures.Enqueue($"program {program}, step {step}: {call.Outcome}");
                        }
                    }
                }

                foreach (nint upstream in mine)
                {
                    Native.UpstreamDestroy(upstream);
                }
            }
            catch (Exception e)
            {
                failures.Enqueue($"program {program}: {e}");
            }
        }))];
        foreach (Thread program in programs)
        {
            program.Start();
        }

        UpstreamPinTests.AwaitAll(programs, ref over, "the programs took too long");
        Assert.Empty(failures);
    }
}

/// <summary>(M5's client, C5) What the C ABI has for an upstream's pools.</summary>
internal static unsafe partial class Native
{
    /// <summary>httpasm_upstream_field_limit: how large a request's head a member's server takes, as its last connection heard.</summary>
    /// <param name="upstream">The upstream, or 0.</param>
    /// <param name="member">Which member.</param>
    /// <returns>The limit; <see cref="ulong.MaxValue"/>: none is known.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_field_limit")]
    internal static partial ulong UpstreamFieldLimit(nint upstream, uint member);

    /// <summary>httpasm_upstream_retire: no connection of an upstream is kept from now on.</summary>
    /// <param name="server">The server whose workers are woken, or 0.</param>
    /// <param name="upstream">The upstream, or 0.</param>
    /// <returns>0 or -EINVAL.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_retire")]
    internal static partial int UpstreamRetire(nint server, nint upstream);

    /// <summary>httpasm_upstream_in_use: whether anything but its owner's one reference holds an upstream.</summary>
    /// <param name="upstream">The upstream, or 0.</param>
    /// <returns>1 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_in_use")]
    internal static partial int UpstreamInUse(nint upstream);
}
