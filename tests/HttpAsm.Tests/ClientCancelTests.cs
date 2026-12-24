using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The blocking client in two steps, made and then opened (httpasm_client_create, httpasm_client_open), and what these are for: another thread ends whatever the client's own thread
/// waits for (httpasm_client_cancel). The servers are sockets of .NET's, and over TLS its SslStream. What happens where the two threads meet within nanoseconds is tests/native/cancel.c's, which holds one of
/// them in a system call.
/// </summary>
public sealed class ClientCancelTests
{
    /// <summary>-ECANCELED: what every call ended by a cancel answers.</summary>
    private const int Ecanceled = -125;

    /// <summary>-EISCONN: opened a second time.</summary>
    private const int Eisconn = -106;

    /// <summary>-ENOTCONN: a request on a client that has no connection.</summary>
    private const int Enotconn = -107;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>The clients' timeout in milliseconds: what a wait that no cancel ends would take.</summary>
    private const uint Patient = 30_000;

    /// <summary>How soon a cancelled call must be back, in milliseconds: far under <see cref="Patient"/>, far over what a busy machine makes of an instant.</summary>
    private const int Prompt = 5_000;

    /// <summary>A server that speaks HTTP by hand over one stream a connection, in the clear or over TLS.</summary>
    private sealed class Server : IDisposable
    {
        /// <summary>The certificate over TLS, or null.</summary>
        private readonly TlsTestPki? pki;

        /// <summary>The server in the clear, or null.</summary>
        private readonly RawUpstream? clear;

        /// <summary>The server over TLS, or null.</summary>
        private readonly TlsOrigin? secure;

        /// <summary>Starts it.</summary>
        /// <param name="tls">Whether over TLS.</param>
        /// <param name="serve">Serves one connection, on a thread of its own; its end closes the connection.</param>
        public Server(bool tls, Action<Stream> serve)
        {
            Action<Stream> script = serve;
            serve = stream =>
            {
                try
                {
                    script(stream);
                }
                catch (IOException)
                {
                    // the client is gone: a cancel resets, or ends TLS without its close_notify
                }
            };
            if (tls)
            {
                pki = new TlsTestPki();
                secure = new TlsOrigin(pki.Server, connection => serve(connection.Stream));
                Config = new HttpsClientConfig(["http/1.1"]);
            }
            else
            {
                clear = new RawUpstream((socket, _) =>
                {
                    using var stream = new NetworkStream(socket, ownsSocket: false);
                    serve(stream);
                });
            }
        }

        /// <summary>Its port.</summary>
        public int Port => clear?.Port ?? secure!.Port;

        /// <summary>The connections it took.</summary>
        public int Connections => clear?.Connections ?? secure!.Connections;

        /// <summary>A client's configuration for it: null in the clear. It judges no certificate: whom it speaks to is not asked here.</summary>
        public HttpsClientConfig? Config { get; }

        /// <summary>Reads one request's head.</summary>
        /// <param name="stream">The connection.</param>
        /// <returns>The head, or null at the connection's end.</returns>
        public static string? ReadHead(Stream stream) => TlsOrigin.ReadHead(stream);

        /// <summary>Waits until the other side is gone, reading what still comes.</summary>
        /// <param name="stream">The connection.</param>
        public static void WaitForEnd(Stream stream)
        {
            try
            {
                byte[] buffer = new byte[65536];
                while (stream.Read(buffer) > 0)
                {
                }
            }
            catch (IOException)
            {
                // a reset, or over TLS an end without close_notify: gone as well
            }
        }

        /// <summary>Stops it. Every client of <see cref="Config"/>'s must be closed.</summary>
        public void Dispose()
        {
            clear?.Dispose();
            secure?.Dispose();
            Config?.Dispose();
            pki?.Dispose();
        }
    }

    /// <summary>
    /// A client is made without a connection: a request on it has nowhere to go. Opened, it is as one of the connects': requests one after another, over TLS with the handshake done. It is opened once: not
    /// again while its connection stands, and not after that was closed.
    /// </summary>
    /// <param name="tls">Whether over TLS.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OpensWhatWasMadeOnce(bool tls)
    {
        Platform.RequireLinuxX64();
        using var server = new Server(tls, stream =>
        {
            while (Server.ReadHead(stream) is { } head)
            {
                bool last = head.StartsWith("GET /last ", StringComparison.Ordinal);
                stream.Write(last ? "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\nlast"u8 : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
            }
        });
        using AsmClient client = AsmClient.Make();
        Assert.Equal(Enotconn, client.Send("GET", "/early").Result);
        Assert.Equal(0, server.Connections);
        Assert.Equal(0, client.Open(server.Port, server.Config, Patient));
        Assert.Equal((0, "ok"), Answer(client.Send("GET", "/")));
        Assert.Equal(Eisconn, client.Open(server.Port, server.Config, Patient));
        Assert.Equal((0, "ok"), Answer(client.Send("GET", "/again")));
        Assert.Equal((0, "last"), Answer(client.Send("GET", "/last")));
        Assert.Equal(Enotconn, client.Send("GET", "/late").Result);
        Assert.Equal(Eisconn, client.Open(server.Port, server.Config, Patient));
        Assert.Equal(1, server.Connections);
        using AsmClient unused = AsmClient.Make();                              // (closed without having been opened)
    }

    /// <summary>
    /// What the connects report the opening answers: no address, a family nobody knows, nobody listening - each the client's one opening. A configuration that init never filled is refused before anything is
    /// tried, so the same client is opened with a good one afterwards. And the connect that is over TLS by its name does not connect in the clear where its caller has no configuration for it.
    /// </summary>
    [Fact]
    public unsafe void AnswersWhatTheConnectsReport()
    {
        Platform.RequireLinuxX64();
        using var server = new Server(tls: true, stream =>
        {
            Server.ReadHead(stream);
            stream.Write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
            Server.WaitForEnd(stream);
        });
        var unknown = new HttpAsmAddress { Family = 1, Port = 80 };
        var closed = HttpAsmAddress.Loopback(ScriptedUpstream.ClosedPort());
        nint client = Native.ClientCreate();
        Assert.Equal(Einval, Native.ClientOpen(client, null, Patient, null, null));
        Assert.Equal(Eisconn, Native.ClientOpen(client, &closed, Patient, null, null));
        Native.ClientClose(client);
        client = Native.ClientCreate();
        Assert.Equal(-97, Native.ClientOpen(client, &unknown, Patient, null, null));    // EAFNOSUPPORT
        Native.ClientClose(client);
        client = Native.ClientCreate();
        Assert.Equal(-111, Native.ClientOpen(client, &closed, Patient, null, null));    // ECONNREFUSED
        Native.ClientClose(client);

        client = Native.ClientCreate();
        var address = HttpAsmAddress.Loopback(server.Port);
        TlsClientConfig empty = default;
        var early = new TlsClientOptions { Flags = 1 };                                 // HTTPASM_TLS_RESUME_EARLY_DATA: a request before the handshake ends, which this client has none of
        Assert.Equal(Einval, Native.ClientOpen(client, &address, Patient, &empty, null));
        Assert.Equal(Einval, Native.ClientOpen(client, &address, Patient, server.Config!.Pointer, &early));
        int error = 0;
        Assert.Equal(0, Native.ClientConnectTls(&address, Patient, null, null, &error));
        Assert.Equal((Einval, 0), (error, server.Connections));
        Assert.Equal(0, Native.ClientConnectTls(&address, Patient, null, null, null));  // (nobody asks why)
        Assert.Equal(0, server.Connections);
        Assert.Equal(0, Native.ClientOpen(client, &address, Patient, server.Config.Pointer, null));
        Assert.True(Native.ClientTls(client) is not null);
        Native.ClientClose(client);
    }

    /// <summary>An opening that fails in its handshake leaves no connection: the server hears the end of it while the client is still there, which may be for long, since only its owner frees it.</summary>
    [Fact]
    public void LeavesNoConnectionBehindAFailedHandshake()
    {
        Platform.RequireLinuxX64();
        const int UnexpectedMessage = -(0x1000 + 10);                           // -(HTTPASM_ERROR_TLS_ALERT + the alert that we send)
        using var ended = new ManualResetEventSlim();
        using var server = new RawUpstream((socket, _) =>
        {
            try
            {
                socket.Receive(new byte[4096]);
                socket.Send("HTTP/1.1 400 Bad Request\r\n\r\n"u8.ToArray());      // (what speaks HTTP in the clear at that port says to a ClientHello)
                RawUpstream.WaitForClose(socket);
            }
            finally
            {
                ended.Set();
            }
        });
        using var config = new HttpsClientConfig(["http/1.1"]);
        using AsmClient client = AsmClient.Make();
        Assert.Equal(UnexpectedMessage, client.Open(server.Port, config, Patient));
        Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the connection stayed open");
        Assert.Equal(Enotconn, client.Send("GET", "/").Result);
        Assert.Equal(Eisconn, client.Open(server.Port, config, Patient));
    }

    /// <summary>
    /// A cancel comes back at once from a connection that is gone. The kernel says ENOTCONN to a shutdown both of a connection that was reset and of one whose connect has not begun, and only the second is
    /// worth another try.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ComesBackFromAConnectionThatIsGone()
    {
        Platform.RequireLinuxX64();
        using var server = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
            socket.LingerState = new LingerOption(true, 0);                     // (its close, when this returns, is a reset)
        });
        using AsmClient client = AsmClient.Make();
        Assert.Equal(0, client.Open(server.Port, null, Patient));
        Assert.Equal((0, "ok"), Answer(client.Send("GET", "/")));
        Pause.AtLeast(200);                                                     // (so that the reset is there; where it is not yet, the same must hold)
        Assert.Equal(0, await OnAThread(client.Cancel).WaitAsync(TimeSpan.FromMilliseconds(Prompt), TestContext.Current.CancellationToken));
        Assert.Equal(Ecanceled, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// A request that waits is ended wherever it waits: for room to send (the server reads nothing), for the answer's head, in a body of a length, in a chunk, and in a body that ends where the connection
    /// does - which a cancel ends too, and which must not pass for a whole answer then. In the clear and over TLS; waiting in the call itself or, under a total of its own (httpasm_client_limit), in a poll. The
    /// server reads the connection's end; every later call answers the same, and a second cancel does nothing more.
    /// </summary>
    /// <param name="where">Where it waits.</param>
    /// <param name="tls">Whether over TLS.</param>
    /// <param name="bounded">Whether under a total.</param>
    [Theory]
    [InlineData("room", false, false)]
    [InlineData("room", false, true)]
    [InlineData("room", true, false)]
    [InlineData("room", true, true)]
    [InlineData("head", false, false)]
    [InlineData("head", false, true)]
    [InlineData("head", true, false)]
    [InlineData("head", true, true)]
    [InlineData("length", false, false)]
    [InlineData("length", true, false)]
    [InlineData("chunk", false, false)]
    [InlineData("chunk", true, false)]
    [InlineData("close", false, false)]
    [InlineData("close", false, true)]
    [InlineData("close", true, false)]
    public void EndsARequestWhereverItWaits(string where, bool tls, bool bounded)
    {
        Platform.RequireLinuxX64();
        using var there = new ManualResetEventSlim();
        using var over = new ManualResetEventSlim();
        using var ended = new ManualResetEventSlim();
        using var server = new Server(tls, stream =>
        {
            if (where == "room")
            {
                there.Set();
                over.Wait(TimeSpan.FromSeconds(60));                            // (reads nothing before the client is back)
            }
            else
            {
                Server.ReadHead(stream);
                string part = where switch
                {
                    "length" => "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort",
                    "chunk" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nA\r\nhalf",
                    "close" => "HTTP/1.1 200 OK\r\n\r\nnot all of it",
                    _ => "",
                };
                if (part.Length > 0)
                {
                    stream.Write(Encoding.Latin1.GetBytes(part));
                }

                there.Set();
            }

            Server.WaitForEnd(stream);
            ended.Set();
        });
        using AsmClient client = AsmClient.Make();
        Assert.Equal(0, client.Open(server.Port, server.Config, Patient));
        if (bounded)
        {
            client.Limit(0, Patient);
        }

        byte[] body = where == "room" ? new byte[64 << 20] : [];
        Task<int> request = OnAThread(() => client.Send("PUT", "/", body).Result);
        Assert.True(there.Wait(10_000, TestContext.Current.CancellationToken), "the server has no connection");
        Pause.AtLeast(100);                                                     // (so that it waits; where it does not yet, the same must hold)
        Assert.False(request.IsCompleted, "the request ended by itself");
        CancelAndJoin(client, request);
        over.Set();
        Assert.Equal(Ecanceled, client.Send("GET", "/later").Result);
        Assert.Equal(0, client.Cancel());
        Assert.Equal(Eisconn, client.Open(server.Port, server.Config, Patient));
        Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the server heard no end of the connection");
    }

    /// <summary>An opening that waits: a connect nobody answers (a listener whose queue is full), a TLS handshake whose server says nothing.</summary>
    /// <param name="tls">Whether it waits in the handshake.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EndsAnOpening(bool tls)
    {
        Platform.RequireLinuxX64();
        using var full = new FullListener();
        using var mute = new RawUpstream((socket, _) => RawUpstream.WaitForClose(socket));
        using var config = new HttpsClientConfig(["http/1.1"]);
        using AsmClient client = AsmClient.Make();
        Task<int> opening = OnAThread(() => client.Open(tls ? mute.Port : full.Port, tls ? config : null, Patient));
        Pause.AtLeast(200);
        Assert.False(opening.IsCompleted, "the opening ended by itself");
        CancelAndJoin(client, opening);
        Assert.Equal(Ecanceled, client.Send("GET", "/").Result);
    }

    /// <summary>A cancel before the opening: that answers it, and the server hears of nobody. One between two requests: the next is not sent.</summary>
    /// <param name="tls">Whether over TLS.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EndsWhatHasNotBegun(bool tls)
    {
        Platform.RequireLinuxX64();
        int requests = 0;
        using var ended = new ManualResetEventSlim();
        using var server = new Server(tls, stream =>
        {
            try
            {
                while (Server.ReadHead(stream) is not null)
                {
                    Interlocked.Increment(ref requests);
                    stream.Write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
                }
            }
            finally
            {
                ended.Set();
            }
        });
        using (AsmClient early = AsmClient.Make())
        {
            Assert.Equal(0, early.Cancel());
            Assert.Equal(Ecanceled, early.Open(server.Port, server.Config, Patient));
            Assert.Equal(Ecanceled, early.Send("GET", "/").Result);
        }

        using AsmClient client = AsmClient.Make();
        Assert.Equal(0, client.Open(server.Port, server.Config, Patient));
        Assert.Equal((0, "ok"), Answer(client.Send("GET", "/one")));
        Assert.Equal(0, client.Cancel());
        Assert.Equal(Ecanceled, client.Send("GET", "/two").Result);
        Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the server heard no end of the connection");
        Assert.Equal((1, 1), (requests, server.Connections));                   // (the early one never dialled: a connection of its own would have come before this one)
    }

    /// <summary>
    /// Many cancels at once from many threads, while the client's own thread sends one request after another and closes its connection under them; and beside them connections of nobody's client, made and given
    /// back as fast as they go, so that a socket's number is another one's the moment it is free. No cancel may touch one of those: each carries an octet both ways before it goes.
    /// </summary>
    /// <remarks>What it looks for is a client_socket_close that does not wait for the cancels. It needs luck for that: with such a one, one run in three failed on the lab. tests/native/cancel.c brings the same about in one try.</remarks>
    [Fact]
    public void TouchesNoOtherSocket()
    {
        Platform.RequireLinuxX64();
        using var server = new Server(tls: false, stream =>
        {
            for (int left = 3; Server.ReadHead(stream) is not null; left--)
            {
                stream.Write(left > 1 ? "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8 : "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"u8);
            }
        });
        using var stop = new CancellationTokenSource();
        Task<int>[] others = [.. Enumerable.Range(0, 2).Select(_ => OnAThread(() =>
        {
            int pairs = 0;
            using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(16);
            byte[] octet = new byte[1];
            for (; !stop.IsCancellationRequested; pairs++)
            {
                using var one = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                one.Connect(listener.LocalEndPoint!);
                using Socket two = listener.Accept();
                Assert.Equal((1, 1), (one.Send("a"u8), two.Receive(octet)));    // (a socket that was shut down throws, or reads its end: 0)
                Assert.Equal((1, 1), (two.Send("b"u8), one.Receive(octet)));
            }

            return pairs;
        }))];
        // The cancelling threads stay for all rounds: each waits for the round's client, then for a moment of its own in it. (Nobody disposes the barriers: one of them may be leaving one still.)
        const int Cancels = 4, Rounds = 200;
        CancellationToken test = TestContext.Current.CancellationToken;
        AsmClient? client = null;
        bool over = false;
        int refused = 0;
        var begin = new Barrier(Cancels + 1);
        var done = new Barrier(Cancels + 1);
        Task<int>[] cancels = [.. Enumerable.Range(0, Cancels).Select(i => OnAThread(() =>
        {
            for (int round = 0; ; round++)
            {
                begin.SignalAndWait(test);
                if (Volatile.Read(ref over))
                {
                    return round;
                }

                Thread.SpinWait((round * 37 + i * 101) % 4_000);
                Interlocked.Add(ref refused, client!.Cancel());
                done.SignalAndWait(test);
            }
        }))];
        var clock = Stopwatch.StartNew();
        int rounds = 0;
        string? wrong = null;
        for (; wrong is null && (rounds < Rounds || clock.Elapsed < TimeSpan.FromSeconds(3)) && clock.Elapsed < TimeSpan.FromSeconds(60) && others.All(o => !o.IsCompleted); rounds++)
        {
            using (client = AsmClient.Make())
            {
                begin.SignalAndWait(test);
                int result = client.Open(server.Port, null, Patient);
                for (int i = 0; i < 4 && result == 0; i++)
                {
                    result = client.Send("GET", "/").Result;
                }

                done.SignalAndWait(test);
                int after = client.Send("GET", "/").Result;
                if (result is not (Ecanceled or Enotconn) || after != Ecanceled)    // (the third answer closes the connection: a round that no cancel met answers -ENOTCONN)
                {
                    wrong = $"round {rounds}: {result}, and once cancelled {after}";
                }
            }
        }

        Volatile.Write(ref over, true);
        begin.SignalAndWait(test);
        stop.Cancel();
        Assert.Null(wrong);
        Assert.Equal(0, refused);
        int[] made = [.. others.Select(o => o.GetAwaiter().GetResult())];       // (one that a cancel touched failed in there)
        Assert.All(cancels, c => Assert.Equal(rounds, c.GetAwaiter().GetResult()));
        Assert.True(rounds >= Rounds && made.All(n => n > 50), $"{rounds} rounds beside {string.Join(" and ", made)} pairs: too few to say anything");
    }

    /// <summary>What a call gave, and the content of its answer.</summary>
    /// <param name="result">The call's outcome.</param>
    /// <returns>Both.</returns>
    private static (int Result, string Text) Answer(ClientResult result) => (result.Result, result.Text);

    /// <summary>Runs a call that blocks on a thread of its own: the pool's are the servers'.</summary>
    /// <param name="call">The call.</param>
    /// <returns>Its end.</returns>
    private static Task<int> OnAThread(Func<int> call) => Task.Factory.StartNew(call, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    /// <summary>Cancels a client whose thread is in a call, and holds the call's end to it.</summary>
    /// <param name="client">The client.</param>
    /// <param name="call">The call.</param>
    private static void CancelAndJoin(AsmClient client, Task<int> call)
    {
        var clock = Stopwatch.StartNew();
        Assert.Equal(0, client.Cancel());
        Assert.True(call.Wait(Prompt, TestContext.Current.CancellationToken), "the call goes on");
        Assert.Equal(Ecanceled, call.Result);
        Assert.True(clock.ElapsedMilliseconds < Prompt, $"the call ended after {clock.ElapsedMilliseconds} ms");
    }
}
