using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Whether an HTTP/2 client is there at all (httpasm_h2_limits.ping_delay_ms and ping_timeout_ms): behind a silence of so long it is asked with a PING, and where no sign of life follows its connection ends. That is how a client is found out whose
/// machine lost its power or its network while the program has a request of its, for which nothing else is waited for. And what PINGs of the client's own do to a connection's idle time.
/// </summary>
/// <remarks>As in <see cref="TimeLimitsTests"/>, each bound from below is exact, by the workers' own clock.</remarks>
public sealed class Http2AliveTests
{
    /// <summary>What the server writes into its PINGs: so an answer to one of these is told from that to a stop's (RFC 9113 6.7: the payload is the sender's to choose).</summary>
    private static readonly byte[] Asks = "HAalive\0"u8.ToArray();

    /// <summary>A server over HTTP/2 that holds every request of "/held", and answers any other at once; but "/busy" has its one worker for a second and a half before.</summary>
    private sealed class Holder : IDisposable
    {
        /// <summary>How long "/busy" has the worker, ms.</summary>
        public const int BusyMs = 1_500;

        /// <summary>The requests that it holds.</summary>
        private readonly BlockingCollection<Exchange> _held = [];

        /// <summary>The server.</summary>
        private readonly LoanServer _server;

        /// <summary>Makes and starts it.</summary>
        /// <param name="over">HTTP/2, in the clear or over TLS.</param>
        /// <param name="limits">What it asks of its clients.</param>
        /// <param name="times">How long it waits for them; by default without any limit.</param>
        public Holder(LentOver over, H2Limits limits, ServerTimes? times = null) => _server = new LoanServer(over, LentBy.Handler, x =>
        {
            if (x.Target == "/held")
            {
                Assert.Equal(0, x.Defer());
                _held.Add(x);
                return;
            }

            Pause.AtLeast(x.Target == "/busy" ? BusyMs : 0);
            Assert.Equal(0, x.Respond(200, x.Target == "/large" ? new byte[24 << 20] : "ok"u8.ToArray()));
        }, edit: (ref ServerOptions options) =>
        {
            options.Http2 = limits;
            options.Times = times ?? new() { HandshakeMs = ServerTimes.NoLimit, KeepAliveMs = ServerTimes.NoLimit, HeadMs = ServerTimes.NoLimit, BodyRate = ServerTimes.NoLimit, AnswerRate = ServerTimes.NoLimit };
        });

        /// <summary>Its port.</summary>
        public int Port => _server.Port;

        /// <summary>A client whose request the program holds.</summary>
        /// <param name="answersPings">Whether it answers PINGs by itself, as every client has to.</param>
        /// <returns>The client, its request with the program.</returns>
        public H2Connection Held(bool answersPings = true)
        {
            H2Connection client = Connect(answersPings);
            client.SendRequest(1, path: "/held");
            return client;
        }

        /// <summary>A client.</summary>
        /// <param name="answersPings">Likewise.</param>
        /// <returns>The client, its handshake done.</returns>
        public H2Connection Connect(bool answersPings = true)
        {
            H2Connection client = _server.Connect(4, 0x7FFFFFFF);
            client.AnswerPings = answersPings;
            return client;
        }

        /// <summary>Answers the next request that it holds.</summary>
        /// <param name="client">Whose that is: it gets the answer.</param>
        public void Release(H2Connection client)
        {
            Assert.Equal(0, _held.TakeSoon("the request").Respond(200, "late"));
            Assert.Equal("late", Encoding.ASCII.GetString(client.ReadResponse(1).Body));
        }

        /// <summary>Ends the server.</summary>
        public void Dispose()
        {
            // (What it still holds was a connection's that is gone: the answer goes nowhere, and the record is the library's again.)
            while (_held.TryTake(out Exchange? x))
            {
                x.Respond(200, "");
            }

            _server.Dispose();
        }
    }

    /// <summary>Waits for the server's question.</summary>
    /// <param name="client">The client, which answers by itself or does not (<see cref="H2Connection.AnswerPings"/>).</param>
    /// <exception cref="IOException">The connection ended first.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">Nothing came for five seconds.</exception>
    private static void IsAsked(H2Connection client)
    {
        H2Frame ping;
        do
        {
            ping = client.Expect(H2Connection.Ping);
        }
        while (ping.Flags == H2Connection.Ack);                            // (the answer to one of the client's own)
        Assert.Equal((0, 0), (ping.Flags, ping.Stream));
        Assert.Equal(Asks, ping.Payload);
    }

    /// <summary>
    /// A client that waits for its answer in silence is asked whenever it has said nothing for so long, and never before; and as it answers each time, its answer reaches it. Its next silence begins with its answer, however long it took for that:
    /// it has thirty seconds here, and is asked again long before they are over.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="hesitates">How long it takes for each answer, ms: for longer than a tick of the worker's wheel, or not at all.</param>
    [Theory]
    [InlineData(LentOver.Http2, 0)]
    [InlineData(LentOver.Http2, 250)]
    [InlineData(LentOver.Http2Tls, 0)]
    [InlineData(LentOver.Http2Tls, 250)]
    public void ASilentClientIsAsked(LentOver over, int hesitates)
    {
        Platform.RequireLinuxX64();
        const int delay = 300;
        using var server = new Holder(over, new() { PingDelayMs = delay, PingTimeoutMs = 30_000 });
        long said = Environment.TickCount64;
        using H2Connection client = server.Held(answersPings: false);
        for (int i = 0; i < 4; i++)
        {
            IsAsked(client);
            Assert.True(Environment.TickCount64 - said >= delay, $"asked again after {Environment.TickCount64 - said} ms");
            Pause.AtLeast(hesitates);
            said = Environment.TickCount64;
            client.SendFrame(H2Connection.Ping, H2Connection.Ack, 0, Asks);
        }

        server.Release(client);
    }

    /// <summary>A client that does not answer is given up when its time for that is over, and not before: the connection ends, whatever the program still has of its.</summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="idle">Whether the program has no request of its, and there is no limit to that.</param>
    [Theory]
    [InlineData(LentOver.Http2, false)]
    [InlineData(LentOver.Http2, true)]
    [InlineData(LentOver.Http2Tls, false)]
    [InlineData(LentOver.Http2Tls, true)]
    public void WhoDoesNotAnswerIsGivenUp(LentOver over, bool idle)
    {
        Platform.RequireLinuxX64();
        const int delay = 200, timeout = 400;
        using var server = new Holder(over, new() { PingDelayMs = delay, PingTimeoutMs = timeout });
        long began = Environment.TickCount64;
        using H2Connection client = idle ? server.Connect(answersPings: false) : server.Held(answersPings: false);
        IsAsked(client);
        Assert.True(Environment.TickCount64 - began >= delay);
        Assert.Equal(H2Connection.InternalError, client.ExpectGoAway());
        Assert.True(Environment.TickCount64 - began >= delay + timeout);
        Assert.Equal(1, client.PingsReceived);
    }

    /// <summary>
    /// A worker that the program held up before asks no later for that, and no earlier, and gives up no earlier and no later: a second and a half that were nobody's time make no difference to a silence that begins behind them, be it a new client's, one's that gave a sign of life when it was asked, or that of
    /// one which has sent HTTP/2's preface and not a frame behind it. (Before its preface, over TLS too, nobody is asked: that one idles.)
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    [Theory]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    public void AWorkerThatWasHeldUpAsksInTime(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int delay = 300, timeout = 400, late = Holder.BusyMs / 2;
        using var server = new Holder(over, new() { PingDelayMs = delay, PingTimeoutMs = timeout });
        using (H2Connection other = server.Connect())
        {
            other.SendRequest(1, path: "/busy");
            Assert.Equal("ok", Encoding.ASCII.GetString(other.ReadResponse(1).Body));
        }

        for (int attempt = 1; ; attempt++)
        {
            var took = new List<long>();
            long silent = Environment.TickCount64;
            void Took(int has)
            {
                long ms = Environment.TickCount64 - silent;
                Assert.True(ms >= has, $"{ms} ms, and it had {has}");
                took.Add(ms - has);
            }

            using (TlsVisitor? tls = over == LentOver.Http2Tls ? TlsVisitor.Connect(server.Port) : null)
            using (TcpClient? tcp = tls is null ? new TcpClient("127.0.0.1", server.Port) : null)
            {
                Stream wire = tls is not null ? tls.Tls : tcp!.GetStream();
                wire.ReadTimeout = 20_000;
                silent = Environment.TickCount64;
                wire.Write(H2Connection.Preface);
                var head = new byte[9];
                do
                {
                    wire.ReadExactly(head);                                 // (the server's SETTINGS first, and a window's update)
                    wire.ReadExactly(new byte[head[2]]);
                }
                while (head[3] != H2Connection.Ping);
                Took(delay);
            }

            silent = Environment.TickCount64;
            using H2Connection client = server.Held(answersPings: false);
            IsAsked(client);
            Took(delay);
            silent = Environment.TickCount64;
            client.SendU32(H2Connection.WindowUpdate, 0, 1);
            IsAsked(client);
            Took(delay);
            Assert.Equal(H2Connection.InternalError, client.ExpectGoAway());
            Took(delay + timeout);
            if (took.Max() < late)
            {
                return;
            }

            Assert.True(attempt < 6, $"{string.Join(", ", took)} ms late, and {attempt} times as late");   // (what a busy machine adds goes by)
        }
    }

    /// <summary>
    /// A clock that starts in a worker's turn starts with that turn, though a handler may have taken most of a tick by then. So each has a tick more than it was given, and a long turn takes nothing of a client's time: neither is one asked too soon that said something while the handler ran, nor is one given up
    /// too soon whose question went out behind it.
    /// </summary>
    /// <returns>The test's end.</returns>
    [Fact]
    public async Task ALongTurnTakesNothingOfAClientsTime()
    {
        Platform.RequireLinuxX64();
        const int delay = 300, timeout = 400, turn = 45;                    // (of a turn that is longer than a tick no more than that would count)
        CancellationToken cancel = TestContext.Current.CancellationToken;
        using var held = new BlockingCollection<Exchange>();
        using var begun = new SemaphoreSlim(0);
        using var goOn = new SemaphoreSlim(0);
        using var server = new LoanServer(LentOver.Http2, LentBy.Handler, x =>
        {
            if (x.Target == "/held")
            {
                Assert.Equal(0, x.Defer());
                held.Add(x);
                return;
            }

            begun.Release();
            if (x.Target == "/waits")
            {
                Assert.True(goOn.Wait(20_000, cancel));
            }
            else
            {
                Pause.AtLeast(turn);
            }

            Assert.Equal(0, x.Respond(200, "ok"));
        }, edit: static (ref ServerOptions options) =>
        {
            options.Http2 = new() { PingDelayMs = delay, PingTimeoutMs = timeout };
            options.Times = new() { HandshakeMs = ServerTimes.NoLimit, KeepAliveMs = ServerTimes.NoLimit, HeadMs = ServerTimes.NoLimit, BodyRate = ServerTimes.NoLimit, AnswerRate = ServerTimes.NoLimit };
        });
        for (int i = 0; i < 6; i++)                                         // (how late a clock is looked at differs, and that may hide it)
        {
            using var client = new H2Connection(server.Port) { AnswerPings = false };
            using var first = new H2Connection(server.Port);
            using var second = new H2Connection(server.Port);
            client.SendRequest(1, path: "/held");
            Exchange its = held.TakeSoon("the client's request");
            first.SendRequest(1, path: "/waits");
            Assert.True(begun.Wait(20_000, cancel), "the worker was not held up");
            second.SendRequest(1, path: "/long");                           // (both of them wait for the next turn, in this order)
            client.SendU32(H2Connection.WindowUpdate, 0, 1);
            goOn.Release();
            Assert.True(begun.Wait(20_000, cancel), "no long turn");
            Pause.AtLeast(turn - 10);
            long said = Environment.TickCount64;
            client.SendU32(H2Connection.WindowUpdate, 0, 1);                // (read in that turn as well)
            IsAsked(client);
            long took = Environment.TickCount64 - said;
            Assert.True(took >= delay, $"asked after {took} ms of silence, and it had {delay}");

            // And the question goes out at the end of such a turn, for now there is nothing but these.
            bool isAsked = false;
            Assert.Equal("ok", Encoding.ASCII.GetString(second.ReadResponse(1).Body));
            Task turns = OwnThread.Run(() =>
            {
                for (int id = 3; !Volatile.Read(ref isAsked); id += 2)
                {
                    second.SendRequest(id, path: "/long");
                    Assert.Equal("ok", Encoding.ASCII.GetString(second.ReadResponse(id).Body));
                }
            });
            client.SendU32(H2Connection.WindowUpdate, 0, 1);
            IsAsked(client);
            long asked = Environment.TickCount64;
            Volatile.Write(ref isAsked, true);
            Assert.Equal(H2Connection.InternalError, client.ExpectGoAway());
            took = Environment.TickCount64 - asked;
            Assert.True(took >= timeout, $"given up {took} ms behind the question, and it had {timeout}");
            await turns;
            its.Respond(200, "");                                           // (nobody is there for it any more)
            while (begun.Wait(0, cancel))
            {
                // (the long turns' own)
            }
        }
    }

    /// <summary>Without an end to its patience the server asks once, and nothing comes of it that no answer follows; whatever the client says later is a sign of life, and behind that it may ask again.</summary>
    [Fact]
    public void ItMayAskWithoutAnEnd()
    {
        Platform.RequireLinuxX64();
        using var server = new Holder(LentOver.Http2, new() { PingDelayMs = 100, PingTimeoutMs = ServerTimes.NoLimit });
        using H2Connection client = server.Held(answersPings: false);
        IsAsked(client);
        Assert.Empty(client.FramesWithin(900));
        client.SendU32(H2Connection.WindowUpdate, 0, 1);
        IsAsked(client);
        server.Release(client);
    }

    /// <summary>
    /// Who says something often enough is not asked at all: each frame begins the silence anew, whether the server has ever asked or not.
    /// </summary>
    [Fact]
    public void WhoSpeaksIsNotAsked()
    {
        Platform.RequireLinuxX64();
        const int delay = 700, each = 100;
        using var server = new Holder(LentOver.Http2, new() { PingDelayMs = delay, PingTimeoutMs = delay });
        for (int attempt = 0; ; attempt++)
        {
            using H2Connection client = server.Held();
            long last = Environment.TickCount64, longest = 0;
            for (int i = 0; i < 4 * delay / each; i++)
            {
                client.SendU32(H2Connection.WindowUpdate, 0, 1);
                long now = Environment.TickCount64;
                longest = Math.Max(longest, now - last);
                last = now;
                _ = client.FramesWithin(each);
            }

            server.Release(client);
            if (longest > delay - 200 && attempt < 7)
            {
                continue;                                                   // (this machine held the client up, and it may have been silent for so long)
            }

            Assert.Equal(0, client.PingsReceived);
            return;
        }
    }

    /// <summary>
    /// Any frame is a sign of life, not only the PING's answer: a client that does not answer, but says something else each time, keeps its connection.
    /// </summary>
    /// <param name="what">What it says.</param>
    [Theory]
    [InlineData("update")]
    [InlineData("ping")]
    [InlineData("settings")]
    [InlineData("priority")]
    [InlineData("unknown")]
    [InlineData("request")]
    public void AnyFrameIsASignOfLife(string what)
    {
        Platform.RequireLinuxX64();
        const int timeout = 1_500, rounds = 4;
        using var server = new Holder(LentOver.Http2, new() { PingDelayMs = 400, PingTimeoutMs = timeout });
        using H2Connection client = server.Held(answersPings: false);
        var clock = Stopwatch.StartNew();
        for (int round = 0; round < rounds; round++)
        {
            IsAsked(client);
            switch (what)
            {
                case "update": client.SendU32(H2Connection.WindowUpdate, 0, 1); break;
                case "ping": client.SendFrame(H2Connection.Ping, 0, 0, new byte[8]); break;
                case "settings": client.SendSettings((4, 70_000)); break;
                case "priority": client.SendFrame(H2Connection.Priority, 0, 1, [0, 0, 0, 0, 1]); break;
                case "unknown": client.SendFrame(0xEE, 0, 0, [1, 2, 3]); break;
                default: client.SendRequest(3 + (2 * round)); break;
            }
        }

        // (So many rounds take longer than a client has that says nothing.)
        Assert.True(clock.ElapsedMilliseconds >= rounds * 400 - 50);
        IsAsked(client);
        Assert.Equal(rounds + 1, client.PingsReceived);
        client.SendU32(H2Connection.WindowUpdate, 0, 1);
        server.Release(client);
    }

    /// <summary>
    /// A connection that idles is asked as well, and for as long as it answers that is no request: its idle time goes on. Unless a PING is to count for it (HTTPASM_H2_PING_IS_ACTIVITY), as on Kestrel: then the ACKs alone keep it.
    /// </summary>
    /// <param name="activity">Whether it does.</param>
    /// <param name="own">Whether the PINGs are the client's own; else it answers the server's.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void APingMayKeepAnIdleConnection(bool activity, bool own)
    {
        Platform.RequireLinuxX64();
        const int idle = 1_000;
        using var server = new Holder(LentOver.Http2, new() { Flags = activity ? H2Limits.PingIsActivity : 0, PingDelayMs = own ? 0u : 200, PingTimeoutMs = own ? 0u : 10_000 },
            new() { KeepAliveMs = idle });
        long began = Environment.TickCount64;
        using H2Connection client = server.Connect();
        bool ended = false;
        while (!ended && Environment.TickCount64 - began < 5 * idle / 2)
        {
            if (own)
            {
                client.SendFrame(H2Connection.Ping, 0, 0, new byte[8]);
            }

            ended = client.FramesWithin(100).Any(static frame => frame.Type == H2Connection.GoAway);
        }

        long took = Environment.TickCount64 - began;
        Assert.Equal(!activity, ended);
        Assert.InRange(took, idle, int.MaxValue);
        if (activity)
        {
            client.SendRequest(1);
            Assert.Equal("ok", Encoding.ASCII.GetString(client.ReadResponse(1).Body));
        }
    }

    /// <summary>An idle connection's state is folded after a second or two (fold.asm), and it is asked all the same: the question needs none of what was put away, and its answer is understood.</summary>
    /// <param name="answers">Whether the client answers; if not it is given up, folded as it is.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AFoldedConnectionIsAsked(bool answers)
    {
        Platform.RequireLinuxX64();
        using var server = new Holder(LentOver.Http2, new() { PingDelayMs = 2_600, PingTimeoutMs = 600 });
        using H2Connection client = server.Connect(answers);
        client.SendRequest(1);
        Assert.Equal("ok", Encoding.ASCII.GetString(client.ReadResponse(1).Body));
        IsAsked(client);
        if (!answers)
        {
            Assert.Equal(H2Connection.InternalError, client.ExpectGoAway());
            return;
        }

        Assert.Empty(client.FramesWithin(1_000));
        client.SendRequest(3);
        Assert.Equal("ok", Encoding.ASCII.GetString(client.ReadResponse(3).Body));
    }

    /// <summary>And a folded connection closes as any other that idles, when its time is over: it is told, and by a frame that needs nothing of what was put away.</summary>
    [Fact]
    public void AFoldedConnectionIdlesOut()
    {
        Platform.RequireLinuxX64();
        const int keepAlive = 2_600;
        using var server = new Holder(LentOver.Http2, default, new() { KeepAliveMs = keepAlive });
        using H2Connection client = server.Connect();
        client.SendRequest(1);
        long began = Environment.TickCount64;
        Assert.Equal("ok", Encoding.ASCII.GetString(client.ReadResponse(1).Body));
        Assert.Empty(client.FramesWithin(keepAlive - 400));
        Assert.Equal(H2Connection.NoError, client.ExpectGoAway());
        Assert.InRange(Environment.TickCount64 - began, keepAlive, keepAlive + 5_000);
    }

    /// <summary>
    /// While an answer waits for its client nobody asks: nothing is read from it then, so it could not answer. Once the answer is out its silence is counted from there.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    [Theory]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    public void NobodyIsAskedWhileAnAnswerWaitsForIt(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int delay = 500;
        using var server = new Holder(over, new() { PingDelayMs = delay, PingTimeoutMs = delay });
        using H2Connection client = server.Held();
        client.SendU32(H2Connection.WindowUpdate, 0, 0x7FFFFFFF - 65_535);
        client.SendRequest(3, path: "/large");
        Pause.AtLeast(5 * delay);
        Assert.Equal(24 << 20, client.ReadResponse(3).Body.Length);
        long read = Environment.TickCount64;
        int before = client.PingsReceived;
        IsAsked(client);
        Assert.Equal((0, 1), (before, client.PingsReceived));
        Assert.InRange(Environment.TickCount64 - read, 0, 10_000);
        server.Release(client);
    }

    /// <summary>
    /// The server has asked, and before the client said anything the program answers with more than the socket takes: what was asked is forgotten, for the client could not be heard any more. Behind the answer it is asked anew, at the end of its next
    /// silence and not when the first question's half a minute is over.
    /// </summary>
    [Fact]
    public void AQuestionIsForgottenWhereAnAnswerComesBetween()
    {
        Platform.RequireLinuxX64();
        using var held = new BlockingCollection<Exchange>();
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            held.Add(x);
        }, workers: 1, edit: static (ref ServerOptions options) => options.Http2 = new() { PingDelayMs = 300, PingTimeoutMs = 30_000 });
        using var client = new H2Connection(server.Port, true, (4, 0x7FFFFFFF)) { AnswerPings = false };
        client.SendU32(H2Connection.WindowUpdate, 0, 0x7FFFFFFF - 65_535);
        client.SendRequest(1);
        client.SendRequest(3);
        Exchange large = held.TakeSoon("the first request"), last = held.TakeSoon("the second request");
        IsAsked(client);
        Assert.Equal(0, large.Respond(200, new byte[24 << 20]));
        Pause.AtLeast(700);
        Assert.Equal(24 << 20, client.ReadResponse(1).Body.Length);
        Assert.Equal(1, client.PingsReceived);
        IsAsked(client);
        Assert.Equal(0, last.Respond(200, "late"));
        Assert.Equal("late", Encoding.ASCII.GetString(client.ReadResponse(3).Body));
    }

    /// <summary>The server's question and a stop's last words keep out of each other's way: a stop sends a PING of its own, whose answer lets it close, and the answer to this one does not.</summary>
    /// <returns>The test's end.</returns>
    /// <exception cref="IOException">The connection ended before the stop asked.</exception>
    [Fact]
    public async Task AStopKnowsItsOwnPing()
    {
        Platform.RequireLinuxX64();
        using var held = new BlockingCollection<Exchange>();
        using var server = new TestServer(x =>
        {
            Assert.Equal(0, x.Defer());
            held.Add(x);
        }, workers: 1, edit: static (ref ServerOptions options) => options.Http2 = new() { PingDelayMs = 200, PingTimeoutMs = 10_000 });
        using var client = new H2Connection(server.Port) { AnswerPings = false };
        client.SendRequest(1);
        Exchange x = held.TakeSoon("the request");
        IsAsked(client);
        Task stop = server.StopInBackground(TestContext.Current.CancellationToken);
        H2Frame theirs;
        uint last = 0;
        do
        {
            theirs = client.ReadFrame() ?? throw new IOException("the connection ended");
            last = theirs.Type == H2Connection.GoAway ? BinaryPrimitives.ReadUInt32BigEndian(theirs.Payload) : last;
        }
        while (theirs.Type != H2Connection.Ping || theirs.Payload.AsSpan().SequenceEqual(Asks));
        Assert.Equal(0x7FFFFFFFu, last);                                   // (the stop's first word: requests on their way are still served)
        client.SendFrame(H2Connection.Ping, H2Connection.Ack, 0, Asks);     // the answer to the other question: it says nothing of what was sent before the stop's
        client.SendRequest(3);
        Exchange y = held.TakeSoon("a request that was on its way");
        client.SendFrame(H2Connection.Ping, H2Connection.Ack, 0, theirs.Payload);
        Assert.Equal(0, x.Respond(200, "one"));
        Assert.Equal(0, y.Respond(200, "two"));
        Assert.Equal("one", Encoding.ASCII.GetString(client.ReadResponse(1).Body));
        Assert.Equal("two", Encoding.ASCII.GetString(client.ReadResponse(3).Body));
        Assert.Equal(H2Connection.NoError, client.ExpectGoAway());
        await stop;
    }
}
