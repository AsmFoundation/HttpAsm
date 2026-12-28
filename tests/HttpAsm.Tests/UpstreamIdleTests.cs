using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Mode = HttpAsm.Tests.UpstreamExpectTests.Mode;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Where a posted request goes (httpasm_upstream_post and its sisters): to a worker where a connection idles that no other request
/// has gone for, the first from its turn on, else to the next worker in turn. So one request after the other keeps to one connection, however many
/// workers there are, and as many at once as connections idle dial none. That the workers' counts stay right whatever ends a request or a
/// connection, a claim that comes to nothing, a storm of all of it and a stop among them; what is never offered: a connection that closes, one that
/// waits for the request that names it, one that requests wait for. src/HttpAsm/idle.asm has the rule.
/// </summary>
public sealed unsafe class UpstreamIdleTests
{
    /// <summary>How a request is posted, and what is done with its answer (public: a theory's parameter).</summary>
    public enum How
    {
        /// <summary>httpasm_upstream_post: a GET, its answer whole.</summary>
        Whole,

        /// <summary>httpasm_upstream_post_borrowed: a content lent, the answer whole.</summary>
        Borrowed,

        /// <summary>httpasm_upstream_post_streamed: the answer's body read piece by piece.</summary>
        Pulled,

        /// <summary>... pushed as it comes.</summary>
        Pushed,

        /// <summary>... given up: the rest is dropped, and the connection kept.</summary>
        Drained,

        /// <summary>A content lent, and the answer read piece by piece.</summary>
        Lent,

        /// <summary>httpasm_upstream_post_upload: a content in pieces, its length known.</summary>
        Upload,

        /// <summary>... in chunks.</summary>
        Chunked,
    }

    /// <summary>
    /// An origin that says over which connection each request came. /N is answered with N octets, /N/chunked with as many in chunks; one whose target
    /// begins with /held/ waits until the test releases it, and one that begins with /long/ gets its head and "first" at once, and " and last" then.
    /// </summary>
    private sealed class Origin : IDisposable
    {
        /// <summary>The server.</summary>
        private readonly RawUpstream server;

        /// <summary>The connection each target came over.</summary>
        private readonly ConcurrentDictionary<string, int> came = new();

        /// <summary>What the answer to each /held/ target waits for, and what the rest of a /long/ one's does.</summary>
        private readonly ConcurrentDictionary<string, ManualResetEventSlim> gates = new();

        /// <summary>The connections, by number.</summary>
        private readonly ConcurrentDictionary<int, Socket> sockets = new();

        /// <summary>The client's port of each, by number: its name at the far end.</summary>
        private readonly ConcurrentDictionary<int, int> clients = new();

        /// <summary>Those that ended, whoever ended them.</summary>
        private readonly ConcurrentDictionary<int, bool> ended = new();

        /// <summary>Those that <see cref="Break"/> ended from this side: for the message of one that never settles.</summary>
        private readonly ConcurrentDictionary<int, bool> broken = new();

        /// <summary>The target that came last over each: for that message too.</summary>
        private readonly ConcurrentDictionary<int, string> asked = new();

        /// <summary>How often <see cref="Settle"/> was called: its requests have names of their own.</summary>
        private int settled;

        /// <summary>Listens on a port of its own.</summary>
        /// <param name="credential">A key and certificate to speak TLS with, or null: in the clear.</param>
        public Origin(TlsInteropTests.Credential? credential = null) => server = new RawUpstream((socket, number) =>
        {
            sockets[number] = socket;
            try
            {
                clients[number] = ((IPEndPoint)socket.RemoteEndPoint!).Port;
                if (credential is null)
                {
                    Serve(socket, number);
                    return;
                }

                using var tls = new TlsBridge(socket, UpstreamH2TlsTests.Engine(credential, "http/1.1"));
                Serve(tls.Inner, number);
            }
            finally
            {
                ended[number] = true;
            }
        });

        /// <summary>The port it listens on.</summary>
        public int Port => server.Port;

        /// <summary>Connections so far.</summary>
        public int Connections => server.Connections;

        /// <summary>Connections that are open.</summary>
        public int Open => server.Connections - ended.Count;

        /// <summary>
        /// Waits until the past is over: every connection that was ever made is accepted and counted, for one of this method's own comes behind them in the listener's queue; and both
        /// sides are done with each that ended.
        /// </summary>
        /// <exception cref="Xunit.Sdk.XunitException">They were not within twenty seconds; it says what is left.</exception>
        public void Settle()
        {
            string target = $"/settle/{Interlocked.Increment(ref settled)}";
            using (var last = new TcpClient("127.0.0.1", Port))
            {
                last.GetStream().Write(Encoding.ASCII.GetBytes($"GET {target} HTTP/1.1\r\nHost: a\r\n\r\n"));
                Over(target);
            }

            List<(int Number, int Client, string State)> left = [];
            if (!SpinWait.SpinUntil(() => (left = Left()).Count == 0, 20_000))
            {
                Assert.Fail($"the connections never settled: {string.Join("; ", left.Take(4).Select(one => Told(one.Number, one.Client, one.State)))}{(left.Count > 4 ? $"; and {left.Count - 4} more" : "")}");
            }
        }

        /// <summary>What is left of the past: none once both sides are done with every connection that ended here, and have every other one open.</summary>
        /// <remarks>
        /// This origin's own connections, one by one, each told by the client's port. The kernel's table has the whole machine's, and who only counts there what has this origin's number at its far end counts another one's at another address of
        /// the machine too.
        /// </remarks>
        /// <returns>Each one's number, the client's port (0: its thread has not begun), and the state of the client's end as proc(5) has it, or "none" where that is gone.</returns>
        /// <exception cref="IOException">The kernel's table cannot be read.</exception>
        private List<(int Number, int Client, string State)> Left()
        {
            var states = new Dictionary<int, string>();
            foreach (string[] socket in SocketTable.To("/proc/net/tcp", Port))
            {
                states[SocketTable.Port(socket[1])] = socket[3];
            }

            var left = new List<(int, int, string)>();
            var later = new HashSet<int>();                                 // the clients' ports of the connections seen so far: the kernel gives one out again, and then an earlier connection is gone at the client's
            for (int number = Connections; number > 0; number--)
            {
                int client = clients.GetValueOrDefault(number);
                string state = client != 0 && later.Add(client) ? states.GetValueOrDefault(client, "none") : "none";
                if (ended.ContainsKey(number) ? state is "01" or "08" : state != "01")          // (ESTABLISHED and CLOSE_WAIT: the client has not closed. Every other state is on its way out, with nothing left for a program to do)
                {
                    left.Add((number, client, state));
                }
            }

            return left;
        }

        /// <summary>One that is left, in words. What the kernel's table does not say is whether this process still has the client's end or the kernel alone keeps it, as a poll of a worker's ring that was never removed would: its descriptors do.</summary>
        /// <param name="number">The connection's number.</param>
        /// <param name="client">The client's port.</param>
        /// <param name="state">The state of the client's end.</param>
        /// <returns>What is known of it.</returns>
        private string Told(int number, int client, string state)
        {
            int descriptor = OwnSocket.Find(Port, client);
            return $"connection {number} from port {client} {(ended.ContainsKey(number) ? "ended" : "is open")} here{(broken.ContainsKey(number) ? ", broken from this side" : "")}, its last request was for {asked.GetValueOrDefault(number, "nothing")}; "
                + $"the client's end was in state {state} and {(descriptor < 0 ? "is no descriptor's of this process" : $"is descriptor {descriptor}")}";
        }

        /// <summary>Waits until a request came.</summary>
        /// <param name="target">Its target.</param>
        /// <returns>The number of the connection it came over.</returns>
        public int Over(string target)
        {
            int connection = 0;
            UpstreamPinTests.Until(() => came.TryGetValue(target, out connection), $"{target} never came");
            return connection;
        }

        /// <summary>Lets the answer to a /held/ target go, or the rest of a /long/ one's, whether the request came already or not.</summary>
        /// <param name="target">The target.</param>
        public void Release(string target) => gates.GetOrAdd(target, _ => new ManualResetEventSlim()).Set();

        /// <summary>Ends a connection from this side, and waits until the client ended it too.</summary>
        /// <param name="connection">Its number.</param>
        public void Close(int connection)
        {
            sockets[connection].Shutdown(SocketShutdown.Send);
            UpstreamPinTests.Until(() => ended.ContainsKey(connection), $"the client never closed connection {connection}");
        }

        /// <summary>Ends a connection from this side, whatever it is in the middle of; nothing, where it is gone already.</summary>
        /// <param name="connection">Its number.</param>
        public void Break(int connection)
        {
            try
            {
                if (sockets.TryGetValue(connection, out Socket? socket))
                {
                    broken[connection] = true;
                    socket.Shutdown(SocketShutdown.Send);
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                // The client was faster.
            }
        }

        /// <summary>Ends the connection that a target came over last, from this side: as a server does that closes behind an answer without having said so. Nothing, where the target never came.</summary>
        /// <param name="target">The target.</param>
        public void BreakBehind(string target)
        {
            if (came.TryGetValue(target, out int connection))
            {
                Break(connection);
            }
        }

        /// <summary>Ends every connection from this side.</summary>
        public void BreakAll()
        {
            for (int connection = Connections; connection > 0; connection--)
            {
                Break(connection);
            }
        }

        /// <summary>Closes everything: what waits for a release goes on to a socket that is gone.</summary>
        public void Dispose()
        {
            server.Dispose();
            foreach (ManualResetEventSlim gate in gates.Values)
            {
                gate.Set();
            }
        }

        /// <summary>One connection's requests, one after the other.</summary>
        /// <param name="socket">It, or a TLS bridge's inner end.</param>
        /// <param name="number">Its number.</param>
        private void Serve(Socket socket, int number)
        {
            var reader = new RequestReader(socket);
            while (reader.ReadHead())
            {
                string target = reader.Head.Split(' ')[1];
                asked[number] = target;
                byte[]? body = reader.ReadBody();
                if (body is null)
                {
                    return;                                                 // the client gave the request up
                }

                came[target] = number;
                if (target.StartsWith("/long/", StringComparison.Ordinal))
                {
                    socket.Send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nfirst\r\n"u8);
                    gates.GetOrAdd(target, _ => new ManualResetEventSlim()).Wait(60_000);
                    socket.Send("9\r\n and last\r\n0\r\n\r\n"u8);
                    continue;
                }

                if (target.StartsWith("/held/", StringComparison.Ordinal))
                {
                    gates.GetOrAdd(target, _ => new ManualResetEventSlim()).Wait(60_000);
                }

                string[] parts = target.Split('/');
                byte[] answer = int.TryParse(parts[1], out int size) ? UpstreamPinTests.Pattern(size) : [.. "ok"u8];
                if (parts[^1] == "chunked")
                {
                    socket.Send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"u8);
                    foreach (byte[] piece in answer.Chunk(70_000))
                    {
                        socket.Send(Encoding.ASCII.GetBytes($"{piece.Length:x}\r\n"));
                        socket.Send(piece);
                        socket.Send("\r\n"u8);
                    }

                    socket.Send("0\r\n\r\n"u8);
                }
                else
                {
                    socket.Send([.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {answer.Length}\r\n\r\n"), .. answer]);
                }
            }
        }
    }

    /// <summary>An upstream that keeps an idle connection for a minute, on 127.0.0.1.</summary>
    /// <param name="options">The options.</param>
    /// <returns>Them, changed.</returns>
    private static UpstreamOptions Patient(UpstreamOptions options) => options with { KeepaliveMs = 60_000, MaxConnections = 1_000 };

    /// <summary>A GET that waits at the origin until it is released.</summary>
    /// <param name="target">Its target, which begins with /held/.</param>
    /// <returns>It.</returns>
    private static PinMessage Held(string target) => new() { Flags = 0, Target = target };

    /// <summary>Takes turns that go nowhere: requests to a port that refuses them, so that the next post's turn is a worker of the test's choosing.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="count">How many.</param>
    private static void Skip(StreamEngine engine, int count)
    {
        nint nowhere = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { Flags = UpstreamAbi.FailFast });
        try
        {
            StreamCall[] calls = [.. Enumerable.Range(0, count).Select(_ => engine.Message(nowhere, new PinMessage { Flags = 0 }))];
            Assert.All(calls, call => Assert.NotEqual(0, call.Finish().HeadError));
        }
        finally
        {
            Native.UpstreamDestroy(nowhere);
        }
    }

    /// <summary>
    /// Requests one after the other, each posted once the one before is over: from inside the callback that says so, on the worker, or by the test's own thread when it goes on
    /// to the next.
    /// </summary>
    private sealed class Chain
    {
        /// <summary>The calls, each at its place from its post on.</summary>
        private readonly StreamCall?[] calls;

        /// <summary>Posts one: its place in the chain, and what runs at its end (null: nothing).</summary>
        private readonly Func<int, Action<StreamCall>?, StreamCall> post;

        /// <summary>The next comes from inside the callback.</summary>
        private readonly bool inside;

        /// <summary>A chain of which nothing is posted yet.</summary>
        /// <param name="length">How many requests.</param>
        /// <param name="inside">Each next one is posted inside the callback that ends the one before.</param>
        /// <param name="post">Posts one, given its place and what it has to run at its end.</param>
        public Chain(int length, bool inside, Func<int, Action<StreamCall>?, StreamCall> post)
        {
            calls = new StreamCall?[length];
            this.inside = inside;
            this.post = post;
        }

        /// <summary>The calls, one by one, each when it is posted: whoever takes the next one has seen this one to its end.</summary>
        /// <returns>Them.</returns>
        public IEnumerable<StreamCall> Calls()
        {
            Post(0);
            for (int i = 0; i < calls.Length; i++)
            {
                UpstreamPinTests.Until(() => Volatile.Read(ref calls[i]) is not null, $"the {i + 1}th was never posted");
                yield return calls[i]!;
                if (!inside)
                {
                    Post(i + 1);
                }
            }
        }

        /// <summary>Posts one, unless the chain is over.</summary>
        /// <param name="place">Its place.</param>
        private void Post(int place)
        {
            if (place < calls.Length)
            {
                Volatile.Write(ref calls[place], post(place, inside ? _ => Post(place + 1) : null));
            }
        }
    }

    // ---- one after the other ------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// One request after the other: one connection for all of them, on one worker, however it is posted and its answer taken - nothing, a kilobyte and 300, with its
    /// length and in chunks -, in the clear and over TLS. The next one comes from outside once the last answer's end was heard; or from inside the callback that says
    /// it, the first moment at which a program can post it: the worker tells of the connection before.
    /// </summary>
    /// <param name="workers">The engine's workers.</param>
    /// <param name="first">The worker that takes the first request.</param>
    /// <param name="tls">Over TLS.</param>
    /// <param name="inside">Each next request comes from inside the callback.</param>
    [Theory]
    [InlineData(1, 0, false, false)]
    [InlineData(1, 0, false, true)]
    [InlineData(2, 1, false, false)]
    [InlineData(2, 1, false, true)]
    [InlineData(4, 0, false, false)]
    [InlineData(4, 0, false, true)]
    [InlineData(16, 15, false, false)]
    [InlineData(16, 15, false, true)]
    [InlineData(70, 66, false, false)]
    [InlineData(70, 66, false, true)]
    [InlineData(1, 0, true, false)]
    [InlineData(2, 0, true, true)]
    [InlineData(4, 3, true, false)]
    [InlineData(4, 3, true, true)]
    [InlineData(16, 0, true, true)]
    [InlineData(70, 1, true, false)]
    public void KeepsToOneConnectionForOneAtATime(int workers, int first, bool tls, bool inside)
    {
        Platform.RequireLinuxX64();
        (How How, string Target)[] steps =
        [
            .. from size in new[] { 0, 1_000, 300_000 }
               from framing in new[] { "", "/chunked" }
               from how in Enum.GetValues<How>()
               select (how, $"/{size}{framing}"),
        ];
        using var origin = new Origin(tls ? TlsClientTests.Credential("p256") : null);
        using var config = new HttpsClientConfig(["http/1.1"]);
        using var engine = new StreamEngine((uint)workers);
        Skip(engine, first);
        nint up = TestProxy.Upstream(origin.Port, o =>
        {
            o.Members->Flags = tls ? UpstreamAbi.MemberTls : UpstreamAbi.MemberPlain;
            return Patient(o) with { Tls = tls ? config.Pointer : null };
        });
        try
        {
            var chain = new Chain(steps.Length, inside, (place, then) =>
            {
                (How how, string target) = steps[place];
                return engine.Message(up, new PinMessage(Mode: how switch
                {
                    How.Whole => Mode.Copied,
                    How.Borrowed => Mode.Borrowed,
                    How.Lent => Mode.Lent,
                    How.Upload => Mode.Upload,
                    How.Chunked => Mode.Chunked,
                    _ => Mode.Streamed,
                })
                {
                    Flags = 0, Target = target, Pull = how != How.Pushed,
                    Body = how is How.Borrowed or How.Lent or How.Upload or How.Chunked ? UpstreamPinTests.Pattern(10_000) : null,
                    OnEnd = then,
                });
            });
            var threads = new HashSet<int>();
            foreach ((int i, StreamCall call) in chain.Calls().Index())
            {
                call.WaitHead();
                if (steps[i].How == How.Drained && call.Stream != 0)
                {
                    Assert.Equal(0, call.Drain(1 << 20, 10_000));
                    Assert.Equal(1, call.WaitEnd());
                }
                else
                {
                    call.Finish();
                    Assert.Equal(Encoding.Latin1.GetString(UpstreamPinTests.Pattern(int.Parse(steps[i].Target.Split('/')[1]))), call.Text);
                }

                Assert.Equal((0, 200), call.Outcome);
                Assert.Empty(call.Failures);
                threads.UnionWith(call.Threads);
                Assert.True(origin.Connections == 1, $"{steps[i]}, the {i + 1}th, came over connection {origin.Connections}");
            }

            Assert.Single(threads);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>The same through a proxy's tunnel: its connection idles as any does once an answer came through it, and the next request finds it.</summary>
    [Fact]
    public void KeepsToOneTunnelForOneAtATime()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var proxy = new ScriptedProxy(hop =>
        {
            Assert.StartsWith("CONNECT ", hop.ReadHead(), StringComparison.Ordinal);
            hop.Send("HTTP/1.1 200 Connection established\r\n\r\n");
            hop.Relay(origin.Port);
        });
        using var engine = new StreamEngine(4);
        using TunnelUpstream upstream = new TunnelUpstream { Proxies = [proxy.Port] }.Open();
        for (int i = 0; i < 10; i++)
        {
            Assert.Equal((0, 200), engine.Message(upstream.Pointer, new PinMessage(Mode: i % 2 == 0 ? Mode.Copied : Mode.Streamed) { Flags = 0, Target = "/3000" }).Finish().Outcome);
        }

        Assert.Equal((1, 1), (proxy.Connections, origin.Connections));
        proxy.AssertNoFailures();
    }

    /// <summary>
    /// An answer that goes on for as long as it likes, as a stream of events does, has its connection for itself: what is under way is told to nobody. So a program beside it that asks one thing after the other keeps to one connection more, however many
    /// workers there are and whichever of them has the long one. Once that is over its connection idles as any does, and two requests at once dial nothing.
    /// </summary>
    /// <param name="workers">The engine's workers.</param>
    /// <param name="first">The worker with the long answer.</param>
    /// <param name="inside">Each next request comes from inside the callback.</param>
    [Theory]
    [InlineData(1, 0, false)]
    [InlineData(1, 0, true)]
    [InlineData(2, 0, true)]
    [InlineData(2, 1, false)]
    [InlineData(16, 0, false)]
    [InlineData(16, 15, true)]
    public void KeepsToOneConnectionBesideALongAnswer(int workers, int first, bool inside)
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine((uint)workers);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            Skip(engine, first);
            StreamCall stream = engine.Message(up, new PinMessage(Mode: Mode.Streamed) { Flags = 0, Target = "/long/1", Pull = false });
            stream.WaitHead();
            int connection = origin.Over("/long/1");
            string[] targets = [.. Enumerable.Range(0, 200).Select(i => $"/{i % 5 * 700}/{i}")];
            var chain = new Chain(targets.Length, inside, (place, then) => engine.Message(up, new PinMessage { Flags = 0, Target = targets[place], OnEnd = then }));
            Assert.All(chain.Calls(), call => Assert.Equal((0, 200), call.Finish().Outcome));
            Assert.DoesNotContain(connection, targets.Select(origin.Over));
            Assert.Equal(2, origin.Connections);

            origin.Release("/long/1");
            Assert.Equal((0, 200), stream.Finish().Outcome);
            Assert.Equal("first and last", stream.Text);
            Burst(engine, up, origin, "both", 2);
            Assert.Equal(2, origin.Connections);
        }, Patient);
    }

    // ---- the rule -----------------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// Every post goes where the rule says: over the connection that idled last on the first worker that has one, from the post's turn on and around the end; by
    /// its turn, over a new one, where none idles. Posts, answers, idle connections that the origin closes and turns that others take, one at a time, in an order
    /// drawn by lot, and after each post its connection compared with what the same rule says here. The counts lie sixteen to a look: fewer workers, as many, more, and
    /// more by one.
    /// </summary>
    /// <param name="workers">The engine's workers.</param>
    [Theory]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(16)]
    [InlineData(17)]
    [InlineData(33)]
    [InlineData(70)]
    public void GoesWhereTheRuleSays(int workers)
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine((uint)workers);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            var random = new Random(workers);
            List<int>[] idle = [.. Enumerable.Range(0, workers).Select(_ => new List<int>())];     // each worker's, the one used last at the end
            var owners = new Dictionary<int, int>();                        // each connection's worker
            var threads = new Dictionary<int, int>();                       // each worker's thread
            var held = new List<(StreamCall Call, string Target, int Connection)>();
            int turn = 0;
            Mode[] modes = [Mode.Copied, Mode.Borrowed, Mode.Streamed, Mode.Lent, Mode.Upload, Mode.Chunked];
            for (int step = 0; step < 600; step++)
            {
                double lot = random.NextDouble();
                bool filling = Math.Sin(step / (workers > 20 ? 60.0 : 30.0)) > 0;       // by turns more posts than answers, and fewer
                if (lot < 0.04)
                {
                    int skipped = random.Next(1, workers + 1);
                    Skip(engine, skipped);
                    turn += skipped;
                }
                else if (lot < 0.10 && idle.Any(i => i.Count > 0))
                {
                    int connection = random.GetItems([.. idle.SelectMany(i => i)], 1)[0];
                    origin.Close(connection);
                    idle[owners[connection]].Remove(connection);
                }
                else if (held.Count == 0 || lot < (filling ? 0.75 : 0.35))
                {
                    int worker = turn++ % workers;
                    worker = Enumerable.Range(0, workers).Select(i => (worker + i) % workers).FirstOrDefault(w => idle[w].Count > 0, worker);
                    int expected = idle[worker].Count > 0 ? idle[worker][^1] : origin.Connections + 1;
                    string target = $"/held/{step}";
                    StreamCall call = engine.Message(up, new PinMessage(Mode: modes[random.Next(modes.Length)]) { Flags = 0, Target = target, Body = UpstreamPinTests.Pattern(100) });
                    int over = origin.Over(target);
                    Assert.True(over == expected, $"step {step}, turn {turn - 1}: over connection {over}, not {expected} of worker {worker}");
                    idle[worker].Remove(over);
                    owners[over] = worker;
                    held.Add((call, target, over));
                }
                else
                {
                    int one = random.Next(held.Count);
                    (StreamCall call, string target, int connection) = held[one];
                    held.RemoveAt(one);
                    origin.Release(target);
                    Assert.Equal((0, 200, "ok"), (call.Finish().HeadError, call.Status, call.Text));
                    int worker = owners[connection];
                    Assert.Equal(threads.TryGetValue(worker, out int thread) ? thread : threads[worker] = call.Threads[0], Assert.Single(call.Threads));
                    idle[worker].Add(connection);
                }
            }

            Assert.Equal(threads.Count, threads.Values.Distinct().Count());
            Assert.True(origin.Connections > workers, $"{origin.Connections} connections: too few to say anything");
            foreach ((StreamCall call, string target, _) in held)
            {
                origin.Release(target);
                call.Finish();
            }
        }, Patient);
    }

    /// <summary>
    /// As many requests at once as there are connections that idle take one each, and dial none: a program that asks in bursts keeps as many connections as its
    /// largest had requests. The first uses every worker. One thread posts them, or eight, who go for the same counts at the same time.
    /// </summary>
    /// <param name="workers">The engine's workers.</param>
    /// <param name="posters">The threads that post.</param>
    [Theory]
    [InlineData(1, 1)]
    [InlineData(2, 1)]
    [InlineData(4, 1)]
    [InlineData(16, 1)]
    [InlineData(70, 1)]
    [InlineData(2, 8)]
    [InlineData(16, 8)]
    [InlineData(70, 8)]
    public void GivesEachOfABurstItsOwn(int workers, int posters)
    {
        Platform.RequireLinuxX64();
        int largest = (3 * workers) + 1;
        using var origin = new Origin();
        using var engine = new StreamEngine((uint)workers);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            int most = 0, burst = 0;
            foreach (int count in new[] { 1, largest, largest, workers, 1, largest, 2 * workers, largest })
            {
                burst++;
                StreamCall[] calls = Burst(engine, up, origin, $"{burst}", count, posters);
                most = Math.Max(most, count);
                Assert.True(origin.Connections == most, $"burst {burst}, of {count}: {origin.Connections} connections, not {most}");
                if (burst == 2)
                {
                    Assert.Equal(workers, calls.SelectMany(c => c.Threads).Distinct().Count());
                }
            }
        }, Patient);
    }

    /// <summary>
    /// Eight requests under way, each next one posted inside the callback that ends the one before, on all workers at the same time: never more connections than eight. For a post dials where nothing
    /// idles, and then each connection there is has one of the seven others. So one race that is lost and not noticed - two posts that go for one connection, or one that gives up because another took
    /// what it saw - is a ninth.
    /// </summary>
    /// <param name="workers">The engine's workers.</param>
    [Theory]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(17)]
    public void HasNoMoreConnectionsThanRequestsAtOnce(int workers)
    {
        Platform.RequireLinuxX64();
        const int loops = 8, each = 500;
        using var origin = new Origin();
        using var engine = new StreamEngine((uint)workers);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            using var running = new CountdownEvent(loops);
            int failed = 0;
            for (int i = 0; i < loops; i++)
            {
                Post(each);
            }

            Assert.True(running.Wait(60_000, TestContext.Current.CancellationToken), "the requests never ended");
            Assert.Equal(0, failed);
            Assert.True(origin.Connections <= loops, $"{origin.Connections} connections for {loops} requests at a time");

            void Post(int left) => engine.Message(up, new PinMessage
            {
                Flags = 0, Target = "/0", OnEnd = call =>
                {
                    Interlocked.Add(ref failed, call.Outcome == (0, 200) ? 0 : 1);
                    if (left > 1)
                    {
                        Post(left - 1);
                    }
                    else
                    {
                        running.Signal();
                    }
                },
            });
        }, Patient);
    }

    /// <summary>Requests that are all on their way at once: held at the origin until the last one came, then answered.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="origin">The origin.</param>
    /// <param name="name">The burst's name, no other's.</param>
    /// <param name="count">How many.</param>
    /// <param name="posters">The threads that post them.</param>
    /// <returns>The calls, over.</returns>
    private static StreamCall[] Burst(StreamEngine engine, nint upstream, Origin origin, string name, int count, int posters = 1)
    {
        var calls = new StreamCall[count];
        string[] targets = [.. Enumerable.Range(0, count).Select(i => $"/held/{name}/{i}")];
        int next = -1;
        using var together = new Barrier(posters);
        Task[] others = [.. Enumerable.Range(1, posters - 1).Select(_ => Task.Factory.StartNew(Post, TaskCreationOptions.LongRunning))];
        Post();
        Task.WaitAll(others, 60_000);
        Assert.Equal(count, targets.Select(origin.Over).Distinct().Count());
        foreach (string target in targets)
        {
            origin.Release(target);
        }

        Assert.All(calls, call => Assert.Equal((0, 200), call.Finish().Outcome));
        return calls;

        void Post()
        {
            together.SignalAndWait(20_000);
            for (int i; (i = Interlocked.Increment(ref next)) < count;)
            {
                calls[i] = engine.Message(upstream, Held(targets[i]));
            }
        }
    }

    // ---- what is not offered ------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// A connection that closes behind its answer is told to nobody, not even for the moment in which the answer's caller hears of it: a request posted right then
    /// takes its turn, and so does each after it, over a connection of its own, on the next worker.
    /// </summary>
    /// <param name="why">Why it closes.</param>
    /// <param name="mode">How the requests are posted.</param>
    [Theory]
    [InlineData("the answer says so", Mode.Copied)]
    [InlineData("the answer says so", Mode.Streamed)]
    [InlineData("the request asked for it", Mode.Copied)]
    [InlineData("the request asked for it", Mode.Upload)]
    [InlineData("HTTP/1.0", Mode.Copied)]
    [InlineData("it ends the body", Mode.Copied)]
    [InlineData("it ends the body", Mode.Streamed)]
    [InlineData("octets behind the answer", Mode.Copied)]
    [InlineData("octets behind the answer", Mode.Streamed)]
    [InlineData("its time is over", Mode.Copied)]
    [InlineData("its time is over", Mode.Streamed)]
    public void OffersNoneThatCloses(string why, Mode mode)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => why switch
        {
            "the answer says so" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"),
            "HTTP/1.0" => UpstreamReply.Raw("HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok"),
            "it ends the body" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\n\r\nok", close: true),
            "octets behind the answer" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok HTTP"),
            "its time is over" => UpstreamReply.Ok("ok", delayMs: 30),
            _ => UpstreamReply.Ok("ok"),
        });
        using var engine = new StreamEngine(4);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            var chain = new Chain(8, inside: true, (_, then) => engine.Message(up, new PinMessage(Mode: mode)
            {
                Flags = why == "the request asked for it" ? Abi.RequestClose : 0, Body = [1, 2, 3], OnEnd = then,
            }));
            var threads = new List<int>();
            foreach (StreamCall call in chain.Calls())
            {
                Assert.Equal((0, 200, "ok"), (call.Finish().HeadError, call.Status, call.Text));
                threads.Add(Assert.Single(call.Threads));
            }

            Assert.Equal(4, threads.Take(4).Distinct().Count());
            Assert.Equal(threads.Take(4), threads.Skip(4));
            Assert.Equal(8, origin.Connections);
        }, o => Patient(o) with { LifetimeMs = why == "its time is over" ? 10u : 0 });
    }

    /// <summary>A connection whose idle time is over is offered no longer: each next request takes its turn.</summary>
    [Fact]
    public void OffersNoneWhoseIdleTimeIsOver()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine(3);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            var threads = new HashSet<int>();
            for (int i = 1; i <= 3; i++)
            {
                threads.UnionWith(engine.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish().Threads);
                UpstreamPinTests.Until(() => origin.Open == 0, "the idle connection never closed");
                Assert.Equal(i, origin.Connections);
            }

            Assert.Equal(3, threads.Count);
        }, o => o with { KeepaliveMs = 100 });
    }

    /// <summary>
    /// What idles next where requests wait for a connection (max_connections) is theirs, and told to nobody: a request posted as an answer ends takes its turn, to
    /// the other worker here, and not a place behind those that wait.
    /// </summary>
    [Fact]
    public void OffersNoneThatRequestsWaitFor()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine(2);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            StreamCall? fourth = null;
            StreamCall first = engine.Message(up, Held("/held/1") with { OnEnd = _ => fourth = engine.Message(up, Held("/held/4")) });
            Assert.Equal(1, origin.Over("/held/1"));
            StreamCall second = engine.Message(up, Held("/held/2"));
            Assert.Equal(2, origin.Over("/held/2"));
            StreamCall third = engine.Message(up, Held("/held/3"));                 // the first worker's turn: it waits there
            Pause.AtLeast(100);
            origin.Release("/held/1");
            first.Finish();
            Assert.Equal(1, origin.Over("/held/3"));
            foreach (string target in new[] { "/held/2", "/held/3", "/held/4" })
            {
                origin.Release(target);
            }

            Assert.All([second, third, fourth!], call => Assert.Equal((0, 200), call.Finish().Outcome));
            Assert.Equal(first.Threads, third.Threads);
            Assert.Equal(second.Threads, fourth!.Threads);
            Assert.NotEqual(first.Threads, second.Threads);
            Assert.Equal(2, origin.Connections);
        }, o => Patient(o) with { MaxConnections = 1 });
    }

    /// <summary>
    /// A connection that waits for the request that names it is no idle one: others go elsewhere meanwhile. The request that names one goes there without taking
    /// anybody's place. Given back, by the exchange's end or by its caller, it is anybody's again, and two requests at once find two connections.
    /// </summary>
    /// <param name="unpinned">The caller gives it back; else the exchange's last message does.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OffersAPinnedOneOnceItIsGivenBack(bool unpinned)
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin();
        bool together = false;
        using var both = new Barrier(2);
        using var origin = new ScriptedUpstream(r =>
        {
            if (Volatile.Read(ref together))
            {
                both.SignalAndWait(20_000);                                         // each is answered once the other came
            }

            return session.Answer(r);
        });
        using var engine = new StreamEngine(3);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            StreamCall refused = engine.Message(up, new PinMessage { Target = "/private" }).Finish();
            Assert.NotEqual(0ul, refused.Connection);
            StreamCall Open() => engine.Message(up, new PinMessage { Flags = 0, Target = "/open" });
            for (int i = 0; i < 4; i++)
            {
                Assert.Equal((0, 200), Open().Finish().Outcome);
            }

            Assert.Equal(2, origin.Connections);
            if (unpinned)
            {
                Assert.Equal(0, engine.Unpin(refused.Connection));
                Pause.AtLeast(100);                                                 // the worker took it back
                Assert.Equal((0, 200), Open().Finish().Outcome);
            }
            else
            {
                StreamCall challenged = engine.Message(up, new PinMessage("NTLM one-alice", refused.Connection) { Target = "/private" }).Finish();
                Assert.Equal((0, 200), Open().Finish().Outcome);                    // over the other one still: nobody took its place
                Assert.Equal(2, origin.Connections);
                Assert.Equal((0, 200), engine.Message(up, new PinMessage("NTLM two-alice", challenged.Connection) { Target = "/private" }).Finish().Outcome);
            }

            // Two at once. Six turns went by: were the first worker's connection not told of, the second request's turn would be the second worker's, which is busy.
            Volatile.Write(ref together, true);
            Assert.All(new[] { Open(), Open() }, call => Assert.Equal((0, 200), call.Finish().Outcome));
            Assert.Equal(2, origin.Connections);
            Assert.Empty(session.Violations);
        }, Patient);
    }

    // ---- claims that come to nothing ----------------------------------------------------------------------------------------------------

    /// <summary>
    /// A request that went for a connection and took none - the policy sent it to the other member, where the dial fails at once - leaves it to the next one: the
    /// worker tells of it again, each time.
    /// </summary>
    [Fact]
    public void TellsAgainOfWhatAClaimLeft()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine(4);
        UpstreamMember* members = stackalloc UpstreamMember[2];
        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(origin.Port) };
        members[1] = new UpstreamMember { Address = HttpAsmAddress.FromIpv4(0xFFFFFFFF, 80) };      // the broadcast address: connect(2) itself says no
        nint up = TestProxy.Upstream(origin.Port, o => Patient(o) with
        {
            Members = members, MemberCount = 2, Policy = UpstreamAbi.RoundRobin, Flags = UpstreamAbi.FailFast,
        });
        try
        {
            StreamCall[] calls = [.. Enumerable.Range(0, 6).Select(_ => engine.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish())];
            Assert.Equal([200, -1, 200, -1, 200, -1], calls.Select(c => c.Status));
            Assert.Equal(1, origin.Connections);
            Assert.Single(calls.SelectMany(c => c.Threads).Distinct());
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// The same for a program whose next request goes out from inside the failed one's done(): the connection that this one went for is told of by then. (Told of behind it, the next request found nothing and dialled at another worker, as it did now
    /// and then where it came from another thread: <see cref="TellsAgainOfWhatAClaimLeft"/>, once in 64 runs of the whole suite.)
    /// </summary>
    [Fact]
    public void TellsOfWhatAClaimLeftBeforeItsCallerHears()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine(4);
        UpstreamMember* members = stackalloc UpstreamMember[2];
        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(origin.Port) };
        members[1] = new UpstreamMember { Address = HttpAsmAddress.FromIpv4(0xFFFFFFFF, 80) };      // the broadcast address: connect(2) itself says no
        nint up = TestProxy.Upstream(origin.Port, o => Patient(o) with
        {
            Members = members, MemberCount = 2, Policy = UpstreamAbi.RoundRobin, Flags = UpstreamAbi.FailFast,
        });
        try
        {
            StreamCall first = engine.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish();
            StreamCall? next = null;
            StreamCall fails = engine.Message(up, new PinMessage
            {
                Flags = 0, Target = "/10", OnAnswer = _ => Volatile.Write(ref next, engine.Message(up, new PinMessage { Flags = 0, Target = "/20" })),
            }).Finish();
            StreamCall last = Volatile.Read(ref next)!.Finish();
            Assert.Equal((200, -1, 200), (first.Status, fails.Status, last.Status));
            Assert.Equal(first.Threads, fails.Threads);
            Assert.Equal(first.Threads, last.Threads);
            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// The origin closed the connection a request goes for while its worker looked away: the request dials there, where the turn would have, and what comes after it
    /// keeps to that one.
    /// </summary>
    [Fact]
    public void DialsWhereTheConnectionWentMeanwhile()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine(4);
        nint nowhere = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { Flags = UpstreamAbi.FailFast });
        try
        {
            UpstreamPinTests.Against(origin.Port, up =>
            {
                StreamCall first = engine.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish();
                Skip(engine, 3);
                StreamCall? claims = null;
                engine.OnWorker(nowhere, () =>                                      // the first worker's turn: held while the origin closes and the request comes
                {
                    origin.Break(1);
                    Pause.AtLeast(100);
                    claims = engine.Message(up, new PinMessage { Flags = 0, Target = "/20" });
                }).Finish();
                Assert.Equal((0, 200), claims!.Finish().Outcome);
                Assert.Equal(first.Threads, claims.Threads);
                for (int i = 0; i < 5; i++)
                {
                    Assert.Equal(first.Threads, engine.Message(up, new PinMessage { Flags = 0, Target = "/30" }).Finish().Threads);
                }

                Assert.Equal(2, origin.Connections);
            }, Patient);
        }
        finally
        {
            Native.UpstreamDestroy(nowhere);
        }
    }

    /// <summary>
    /// A request goes for the one connection that idles, from inside a callback, and in the same turn of its worker that connection's time is over: the pool, empty now, stays for the request that is on its way to it. Another one made for it would
    /// know nothing of the claim, and the worker would say for good that one connection more idles there than does. So of two requests that come at once later on, one takes the idle connection, and the other its turn, at the other worker.
    /// And where the request that it was kept for gets no connection, it goes behind that.
    /// </summary>
    /// <param name="fails">Whether the request's own dial fails at once: the policy sends it to the other member, whose address nobody can connect to.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void KeepsThePoolThatARequestIsOnItsWayTo(bool fails)
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine(2);
        UpstreamMember* members = stackalloc UpstreamMember[2];
        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(origin.Port) };
        members[1] = new UpstreamMember { Address = HttpAsmAddress.FromIpv4(0xFFFFFFFF, 80) };      // the broadcast address: connect(2) itself says no
        nint nowhere = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { Flags = UpstreamAbi.FailFast });
        nint slow = TestProxy.Upstream(origin.Port, o => o with { ResponseTimeoutMs = 500 });
        nint up = TestProxy.Upstream(origin.Port, o => Patient(o) with
        {
            KeepaliveMs = 1_000, Members = members, MemberCount = fails ? 2u : 1u, Policy = UpstreamAbi.RoundRobin, Flags = UpstreamAbi.FailFast,
        });
        try
        {
            StreamCall first = engine.Message(up, Held("/10")).Finish();
            Skip(engine, 1);
            StreamCall? claims = null;
            StreamCall late = engine.Message(slow, Held("/held/late") with { OnEnd = _ => Volatile.Write(ref claims, engine.Message(up, Held("/20"))) });
            origin.Over("/held/late");
            Skip(engine, 1);
            engine.OnWorker(nowhere, () => Pause.AtLeast(1_300)).Finish();          // the first worker's turn: held until both times are over, the request's first
            Assert.Equal(-110, late.Finish().HeadError);                            // ETIMEDOUT
            StreamCall came = Volatile.Read(ref claims)!.Finish();
            Assert.Equal(fails ? -1 : 200, came.Status);
            Assert.Equal(first.Threads, came.Threads);
            Assert.Equal(fails ? 2 : 3, origin.Connections);
            if (fails)
            {
                UpstreamPinTests.Until(() => Native.UpstreamInUse(up) == 0, "the pool stays that was kept for a request which got no connection");
                return;
            }

            StreamCall[] two = [engine.Message(up, Held("/held/a")), engine.Message(up, Held("/held/b"))];
            Assert.Equal((3, 4), (origin.Over("/held/a"), origin.Over("/held/b")));
            origin.Release("/held/a");
            origin.Release("/held/b");
            Assert.Equal(first.Threads, two[0].Finish().Threads);
            Assert.NotEqual(first.Threads, two[1].Finish().Threads);
        }
        finally
        {
            Native.UpstreamDestroy(up);
            Native.UpstreamDestroy(slow);
            Native.UpstreamDestroy(nowhere);
        }
    }

    /// <summary>
    /// After whatever happened the counts are what idles: requests by eight threads at once, of every kind, cancelled at any moment, the origin closing idle connections and
    /// busy ones, and one right behind its answer, and then, all quiet, as many requests at once as connections are open: none dials. Behind the second storm the origin closes
    /// whatever idles, all at once, before that.
    /// </summary>
    /// <remarks>
    /// A connection that the origin closed has to be closed by the client too, and <see cref="Origin.Settle"/> says where it was not. In the storm that rarely shows: whoever asks next takes a broken connection up again and finds out. A library that asks for no events on an idle
    /// connection passed this test until the origin closed them all at the end (2026-12-28).
    /// </remarks>
    /// <param name="workers">The engine's workers.</param>
    [Theory]
    [InlineData(2)]
    [InlineData(4)]
    [InlineData(17)]
    public void StaysRightThroughAStorm(int workers)
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine((uint)workers);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            for (int round = 0; round < 2; round++)
            {
                int storm = round;
                Task[] tasks = [.. Enumerable.Range(0, 8).Select(number => Task.Factory.StartNew(() =>
                {
                    var random = new Random((storm * 100) + number);
                    Mode[] modes = [Mode.Copied, Mode.Borrowed, Mode.Streamed, Mode.Lent, Mode.Upload, Mode.Chunked];
                    for (int i = 0; i < 60; i++)
                    {
                        int what = random.Next(10);
                        string target = random.Next(3) switch { 0 => "/0", 1 => "/1000", _ => "/200000/chunked" };
                        StreamCall call = engine.Message(up, new PinMessage(Mode: modes[random.Next(modes.Length)])
                        {
                            Flags = 0, Target = target,
                            Pull = what != 0 && random.Next(2) == 0,              // (nobody reads a stream that a cancel may end between two reads)
                            Body = UpstreamPinTests.Pattern(random.Next(1, 5_000)),
                        });
                        if (what == 0)
                        {
                            Thread.SpinWait(random.Next(2_000));
                            call.Cancel();
                        }
                        else if (what == 1)
                        {
                            origin.Break(random.Next(1, origin.Connections + 1));
                        }

                        call.WaitHead();                                            // to its end, whichever it is
                        while (call.Stream != 0 && call.Pull && call.Read(1 << 16).Status == 0)
                        {
                        }

                        if (call.Stream != 0)
                        {
                            call.WaitEnd();
                        }

                        if (what == 2)
                        {
                            Thread.SpinWait(random.Next(400));
                            origin.BreakBehind(target);                             // (its own, or that of whoever asked for the same a moment later)
                        }
                    }
                }, TaskCreationOptions.LongRunning))];
                Assert.True(Task.WaitAll(tasks, 60_000), "the storm never ended");
                if (round == 1)
                {
                    origin.BreakAll();
                }

                origin.Settle();
                if (origin.Open == 0)
                {
                    Assert.Equal((0, 200), engine.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish().Outcome);      // (it broke every connection there was, as one of a hundred storms does by itself: one to say something of)
                }

                Pause.AtLeast(100);
                int before = origin.Connections, open = origin.Open;
                Assert.True(open > 0, "no connection is left to say anything of");
                Burst(engine, up, origin, $"after-{round}", open);
                Assert.True(origin.Connections == before, $"round {round}: {open} idle connections, and {origin.Connections - before} dials");
            }
        }, Patient);
    }

    // ---- the counts themselves ----------------------------------------------------------------------------------------------------------

    /// <summary>
    /// More connections idle on one worker than an octet counts: it tells of as many as it may, and of the rest as those are taken. Once the origin closed them all, nothing
    /// is left of them: one request after the other keeps to one connection.
    /// </summary>
    [Fact]
    public void CountsPastAnOctet()
    {
        Platform.RequireLinuxX64();
        const int each = 260;
        using var origin = new Origin();
        using var engine = new StreamEngine(2);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            Burst(engine, up, origin, "many", 2 * each);
            Assert.Equal(2 * each, origin.Connections);
            for (int i = 1; i <= 2 * each; i++)
            {
                origin.Close(i);
            }

            for (int i = 0; i < 6; i++)
            {
                Assert.Equal((0, 200), engine.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish().Outcome);
            }

            Assert.Equal((2 * each) + 1, origin.Connections);
        }, Patient);
    }

    /// <summary>The counts are the upstream's, made by the first worker that a request comes to: several at once, over and over, and each time one set of counts that is right.</summary>
    [Fact]
    public void MakesTheCountsOnce()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine(8);
        for (int i = 0; i < 25; i++)
        {
            int before = origin.Connections;
            UpstreamPinTests.Against(origin.Port, up =>
            {
                Burst(engine, up, origin, $"{i}-first", 8, posters: 4);
                Burst(engine, up, origin, $"{i}-second", 8);
                Assert.Equal(before + 8, origin.Connections);
            }, Patient);
        }
    }

    /// <summary>
    /// A server stopped with connections idle, in the middle of requests of four threads, and started again: nothing of what it told is left. One request after the other keeps
    /// to one connection from the first on.
    /// </summary>
    [Fact]
    public void BeginsAnewAfterAStop()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var engine = new StreamEngine(4);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            for (int i = 0; i < 5; i++)
            {
                Burst(engine, up, origin, $"{i}", 7);
                using var posting = new CountdownEvent(4);
                Task[] posters = [.. Enumerable.Range(0, 4).Select(_ => Task.Factory.StartNew(() =>
                {
                    bool first = true;
                    while (engine.TryMessage(engine.Server, up, new PinMessage { Flags = 0, Target = "/10" }, out StreamCall call) == 0)
                    {
                        call.WaitHead();
                        if (first)
                        {
                            posting.Signal();
                            first = false;
                        }
                    }
                }, TaskCreationOptions.LongRunning))];
                Assert.True(posting.Wait(20_000, TestContext.Current.CancellationToken), "a thread's first request was never answered");
                Native.ServerStop(engine.Server);
                Assert.True(Task.WaitAll(posters, 20_000), "a post was taken by a server that is stopped");
                Assert.Equal(0, Native.ServerStart(engine.Server));
                origin.Settle();
                Assert.Equal(0, origin.Open);
                int before = origin.Connections;
                for (int k = 0; k < 6; k++)
                {
                    Assert.Equal((0, 200), engine.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish().Outcome);
                }

                Assert.Equal(before + 1, origin.Connections);
            }
        }, Patient);
    }

    /// <summary>
    /// Two servers that share an upstream share its counts, whose number is the first one's workers and some more: 48 of the other's 70. Each server's requests find what
    /// idles with it, and what one says stays right when the other's request goes for it. The small one never goes to a worker that it does not have. A worker past the counts
    /// tells nobody, and a request whose turn is past them looks at them from the first on.
    /// </summary>
    [Fact]
    public void SharesTheCountsWithAnotherServer()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var small = new StreamEngine(2);
        using var large = new StreamEngine(70);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            void Ask(StreamEngine engine, int connections)
            {
                Assert.Equal((0, 200), engine.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish().Outcome);
                Assert.Equal(connections, origin.Connections);
            }

            Ask(small, 1);                                                          // makes the counts
            Ask(small, 1);
            Ask(large, 2);                                                          // goes for the small one's, and dials on its own first worker
            for (int i = 0; i < 6; i++)
            {
                Ask(small, 2);
                Ask(large, 2);
            }

            // One of each at the same time: both connections are told of, the large one's too, whose first request had gone for the small one's.
            StreamCall[] both = [small.Message(up, Held("/held/small")), large.Message(up, Held("/held/large"))];
            Assert.Equal([1, 2], new[] { "/held/small", "/held/large" }.Select(origin.Over));
            origin.Release("/held/small");
            origin.Release("/held/large");
            Assert.All(both, call => Assert.Equal((0, 200), call.Finish().Outcome));

            origin.Close(1);
            origin.Close(2);
            Skip(large, 3);                                                         // it took 8 turns and these 3: the next is worker 11's
            Ask(large, 3);
            for (int i = 0; i < 7; i++)
            {
                Ask(small, 4);                                                      // which the small one has not: it dials once, and keeps to that
            }

            origin.Close(3);
            origin.Close(4);
            Skip(large, 50 - 12);
            Ask(large, 5);                                                          // worker 50: it has no count, and tells nobody
            Ask(large, 6);                                                          // 51
            Ask(small, 7);
            Ask(large, 8);                                                          // 52's turn: from the first count on, to the small one's, and dials there
            Ask(large, 8);                                                          // 53's: there it idles
        }, Patient);
    }

    /// <summary>A server of one worker beside one of several: it looks at nobody's counts, and takes nothing off them.</summary>
    [Fact]
    public void LeavesTheCountsAloneWithOneWorker()
    {
        Platform.RequireLinuxX64();
        using var origin = new Origin();
        using var one = new StreamEngine(1);
        using var several = new StreamEngine(3);
        UpstreamPinTests.Against(origin.Port, up =>
        {
            for (int i = 0; i < 6; i++)
            {
                Assert.Equal((0, 200), several.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish().Outcome);
                Assert.Equal((0, 200), one.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish().Outcome);
                Assert.Equal((0, 200), one.Message(up, new PinMessage { Flags = 0, Target = "/10" }).Finish().Outcome);
            }

            Assert.Equal(2, origin.Connections);
        }, Patient);
    }
}
