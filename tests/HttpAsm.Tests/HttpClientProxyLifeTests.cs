using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What is left of a handler's ways through proxies when they are over, however they ended: no memory of the C library's (<see cref="Native.HeapInUse"/>), no descriptor, no connection, and no handler that its program
/// forgot. And many ways at once, given up at any moment, whose requests never get into one another's. In the serial collection, for the heap and the descriptors are the whole process's.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientProxyLifeTests
{
    /// <summary>
    /// A proxy that serves its connections one after another, on one thread of its own: what the heap shows of a round is then the handler's, not the C library's part of a thread for each connection.
    /// </summary>
    private sealed class PlainProxy : IDisposable
    {
        /// <summary>The listener.</summary>
        private readonly Socket listener = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

        /// <summary>The connection that is being served, for <see cref="Dispose"/>.</summary>
        private Socket? current;

        /// <summary>Set by <see cref="Dispose"/>: the thread ends.</summary>
        private volatile bool gone;

        /// <summary>Starts it.</summary>
        /// <param name="serve">Serves one connection, which is closed when this returns; a connection that ends meanwhile ends it quietly.</param>
        internal PlainProxy(Action<Socket> serve)
        {
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(128);
            Port = ((IPEndPoint)listener.LocalEndPoint!).Port;
            new Thread(() => Run(serve)) { IsBackground = true, Name = "PlainProxy" }.Start();
        }

        /// <summary>The port it listens on.</summary>
        internal int Port { get; }

        /// <summary>Accepts and serves until it is disposed.</summary>
        /// <param name="serve">Serves one connection.</param>
        private void Run(Action<Socket> serve)
        {
            while (!gone)
            {
                try
                {
                    using Socket socket = listener.Accept();
                    current = socket;
                    socket.ReceiveTimeout = 10_000;
                    serve(socket);
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException or IOException)
                {
                    // the client went, or the test ended
                }
            }
        }

        /// <summary>Reads what comes until a request's head has come whole, or a given number of octets.</summary>
        /// <param name="socket">The connection.</param>
        /// <param name="buffer">Where to.</param>
        /// <param name="count">How many octets are due, or 0: a head.</param>
        /// <returns>How many came.</returns>
        /// <exception cref="IOException">The connection ended first.</exception>
        internal static int Take(Socket socket, byte[] buffer, int count = 0)
        {
            int at = 0;
            while (count > 0 ? at < count : !buffer.AsSpan(0, at).EndsWith("\r\n\r\n"u8))
            {
                int n = socket.Receive(buffer, at, count > 0 ? count - at : buffer.Length - at, SocketFlags.None);
                at += n > 0 ? n : throw new IOException("the connection ended first");
            }

            return at;
        }

        /// <summary>Reads HTTP/2's preface and its frames until a request's fields have come.</summary>
        /// <param name="socket">The connection.</param>
        /// <param name="buffer">Where to.</param>
        /// <exception cref="IOException">The connection ended first.</exception>
        internal static void TakeHttp2Request(Socket socket, byte[] buffer)
        {
            Take(socket, buffer, 24);
            int type;
            do
            {
                Take(socket, buffer, 9);
                type = buffer[3];
                int length = (buffer[0] << 16) | (buffer[1] << 8) | buffer[2];
                if (length > 0)
                {
                    Take(socket, buffer, length);
                }
            }
            while (type != 1);
        }

        /// <summary>Stops it.</summary>
        public void Dispose()
        {
            gone = true;
            listener.Dispose();
            current?.Dispose();
        }
    }

    /// <summary>How many sockets the process has open. (Its other descriptors are .NET's: it opens and closes some by itself.)</summary>
    /// <returns>Their number.</returns>
    private static int Sockets()
    {
        int count = 0;
        foreach (string descriptor in Directory.GetFileSystemEntries("/proc/self/fd"))
        {
            try
            {
                count += new FileInfo(descriptor).LinkTarget?.StartsWith("socket:", StringComparison.Ordinal) == true ? 1 : 0;
            }
            catch (IOException)
            {
                // it closed meanwhile (the look's own, for one)
            }
        }

        return count;
    }

    /// <summary>
    /// Whatever became of a dial through a proxy, it leaves nothing behind: a tunnel that carried a request and closed, one that the proxy refused, one that nobody answered for though the proxy has credentials, one that the proxy closed or
    /// broke, one whose request was given up or ran out of time while it was asked for. The heap grows by nothing for a hundred of them, and no descriptor stays open though the handler lives on.
    /// </summary>
    /// <param name="how">What becomes of the dials.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("carries a request over SOCKS")]
    [InlineData("carries a request over CONNECT")]
    [InlineData("refused")]
    [InlineData("refused, with credentials")]
    [InlineData("refused by SOCKS")]
    [InlineData("closed")]
    [InlineData("answered in no HTTP")]
    [InlineData("given up")]
    [InlineData("out of time")]
    public async Task KeepsNothingOfADial(string how)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var asked = new SemaphoreSlim(0);
        byte[] room = new byte[4096];
        using var through = new PlainProxy(socket =>
        {
            switch (how)
            {
                case "carries a request over SOCKS" or "refused by SOCKS":
                    PlainProxy.Take(socket, room, 4);                                          // 5, two methods: none, or a user name and a password
                    socket.Send([5, 2]);
                    PlainProxy.Take(socket, room, 1 + 1 + 2 + 1 + 6);                          // 1, "me", "secret"
                    socket.Send([1, 0]);
                    PlainProxy.Take(socket, room, 4 + 1 + 11 + 2);                             // 5 1 0 3, "origin.test", the port
                    socket.Send(how == "refused by SOCKS" ? [5, 2, 0, 1, 0, 0, 0, 0, 0, 0] : [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                    if (how == "refused by SOCKS")
                    {
                        return;
                    }

                    PlainProxy.Take(socket, room);
                    socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
                    return;
                case "carries a request over CONNECT":
                    // (the "server" behind the tunnel is one of HTTP/2 in the clear, which answers one request with a 204 and ends: over TLS there would be OpenSSL's memory to tell apart)
                    PlainProxy.Take(socket, room);
                    socket.Send("HTTP/1.1 200 OK\r\n\r\n"u8);
                    PlainProxy.TakeHttp2Request(socket, room);
                    socket.Send([0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]);
                    socket.Shutdown(SocketShutdown.Send);
                    while (socket.Receive(room) > 0)
                    {
                        // until the client closes
                    }

                    return;
                case "refused" or "refused, with credentials":
                    PlainProxy.Take(socket, room);
                    socket.Send("HTTP/1.1 407 Who?\r\nProxy-Authenticate: Basic realm=\"a\"\r\nContent-Length: 5\r\n\r\nwho?\n"u8);
                    while (socket.Receive(room) > 0)
                    {
                        // until the client closes
                    }

                    return;
                case "closed":
                    PlainProxy.Take(socket, room);
                    return;
                case "answered in no HTTP":
                    PlainProxy.Take(socket, room);
                    socket.Send("WHO ARE YOU?\r\n\r\n"u8);
                    return;
                default:
                    PlainProxy.Take(socket, room);
                    asked.Release();
                    while (socket.Receive(room) > 0)
                    {
                        // until the client closes
                    }

                    return;
            }
        });
        bool socks = how.Contains("SOCKS", StringComparison.Ordinal);
        WebProxy proxy = ProxyCases.At(through.Port, socks ? "socks5" : "http", how == "refused" ? null : new NetworkCredential("me", "secret"));
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, proxy, settings: handler => handler.ConnectTimeout = how == "out of time" ? TimeSpan.FromMilliseconds(5) : TimeSpan.FromSeconds(10));
        var said = new ConcurrentDictionary<string, int>();

        async Task Round(int count)
        {
            for (int i = 0; i < count; i++)
            {
                using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
                using var request = new HttpRequestMessage(HttpMethod.Get, socks || how == "carries a request over CONNECT" ? "http://origin.test/" : "https://origin.test/") { Headers = { ConnectionClose = true } };
                if (how == "carries a request over CONNECT")
                {
                    (request.Version, request.VersionPolicy) = (HttpVersion.Version20, HttpVersionPolicy.RequestVersionExact);
                }

                Task<HttpResponseMessage> sending = client.SendAsync(request, cancel.Token);
                if (how == "given up")
                {
                    Assert.True(await asked.WaitAsync(10_000, ct), "no CONNECT came");
                    await cancel.CancelAsync();
                }

                string outcome = await ProxyCases.OutcomeAsync(ReadAsync(sending));
                said.AddOrUpdate(outcome, 1, (_, times) => times + 1);
            }
        }

        static async Task<string> ReadAsync(Task<HttpResponseMessage> sending)
        {
            using HttpResponseMessage response = await sending;
            return await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        }

        static ulong Heap()
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            return Native.HeapInUse();
        }

        await Round(100);
        int sockets = Sockets();
        long smallest = long.MaxValue;
        for (int i = 0; i < 5; i++)
        {
            ulong before = Heap();
            await Round(100);
            smallest = Math.Min(smallest, (long)Heap() - (long)before);
        }

        string due = how switch
        {
            "carries a request over SOCKS" => "ok",
            "carries a request over CONNECT" => "",
            "refused" or "refused, with credentials" => "HttpRequestException: ProxyTunnelError, status 407",
            "refused by SOCKS" => "HttpRequestException: ProxyTunnelError",
            "closed" => "HttpRequestException: ResponseEnded",
            "answered in no HTTP" => "HttpRequestException: InvalidResponse",
            "given up" => nameof(TaskCanceledException),
            _ => "HttpRequestException: ConnectionError",
        };
        Assert.Equal([$"{due}: 600"], said.Select(entry => $"{entry.Key}: {entry.Value}"));
        Assert.True(smallest < 2_000, $"the heap grew by {smallest} octets at least in each round of 100 dials");
        long end = Environment.TickCount64 + 10_000;
        int left;
        while ((left = Sockets()) > sockets && Environment.TickCount64 < end)
        {
            await Task.Delay(20, ct);
        }

        Assert.True(left <= sockets, $"{left} sockets after 500 dials more, {sockets} after the first hundred");
    }

    /// <summary>Sends one request through a proxy with credentials, with a client and a handler that nobody holds once it is on its way.</summary>
    /// <param name="proxy">The proxy.</param>
    /// <param name="url">The URL.</param>
    /// <param name="root">The root to trust.</param>
    /// <returns>The request under way.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Task<string> Send(WebProxy proxy, string url, System.Security.Cryptography.X509Certificates.X509Certificate2 root) =>
        ProxyCases.Client(SideBySideHandler.Workers, proxy, root).GetStringAsync(url, TestContext.Current.CancellationToken);

    /// <summary>A handler that nobody disposed, and whose proxy's credentials were asked, is held by nothing: not by the proxy, nor by the library's way to ask again. Once its request is answered - or was refused - the collector ends it, and
    /// its connection to the proxy closes.</summary>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="opens">Whether the tunnel opens.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http", true)]
    [InlineData("http", false)]
    [InlineData("socks5", true)]
    public async Task EndsAHandlerNobodyDisposed(string scheme, bool opens)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        int open = 0;
        using var through = new ScriptedProxy(hop =>
        {
            Interlocked.Increment(ref open);
            try
            {
                if (scheme == "socks5")
                {
                    hop.GrantSocks(hop.ReadSocks());
                }
                else
                {
                    hop.ReadHead();
                    if (!opens)
                    {
                        hop.Send("HTTP/1.1 407 Who?\r\nProxy-Authenticate: Basic realm=\"a\"\r\nContent-Length: 0\r\n\r\n");
                        hop.ReadToEnd();
                        return;
                    }

                    hop.Send("HTTP/1.1 200 OK\r\n\r\n");
                }

                hop.Relay(origin.Port);
            }
            finally
            {
                Interlocked.Decrement(ref open);
            }
        });
        WebProxy proxy = ProxyCases.At(through, scheme, new NetworkCredential("me", "secret"));
        Task<string> sending = Send(proxy, "https://origin.test/", pki.Root);
        string outcome = await ProxyCases.OutcomeAsync(sending);
        Assert.Equal(opens ? "GET / origin.test " : "HttpRequestException: ProxyTunnelError, status 407", outcome);
        Assert.Equal(1, through.Connections);
        var clock = Stopwatch.StartNew();
        while (Volatile.Read(ref open) != 0 && clock.ElapsedMilliseconds < 10_000)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }

        Assert.Equal(0, Volatile.Read(ref open));
        GC.KeepAlive(proxy);                                                // (a program keeps its proxy; the handler goes all the same)
        through.AssertNoFailures();
    }

    /// <summary>
    /// Requests by the hundred at once, to several servers, as several users, over every kind of way, many given up at any moment: each one that is answered was answered by its own server, over a way of its own user's, and when the handler is
    /// gone no connection is left. Four workers, so that a way's requests, its dials and their questions meet on several threads.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsManyWaysApart()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        string[] names = ["one.test", "two.test", "three.test"];
        using var pki = new TlsTestPki(names);
        int open = 0;
        void Counted(Action serve)
        {
            Interlocked.Increment(ref open);
            try
            {
                serve();
            }
            finally
            {
                Interlocked.Decrement(ref open);
            }
        }

        // A server for each name and for each user; each says which it is.
        var servers = new Dictionary<string, TlsOrigin>();
        var clear = new Dictionary<string, ScriptedUpstream>();
        foreach (string name in names)
        {
            servers[name] = new TlsOrigin(pki.Server, connection =>
            {
                while (TlsOrigin.ReadHead(connection.Stream) is { } head)
                {
                    TlsOrigin.Answer(connection.Stream, Encoding.Latin1.GetBytes($"{name} {head.Split(' ')[1]}"));
                }
            });
            foreach (string user in new[] { "ann", "bob" })
            {
                clear[$"{name} {user}"] = new ScriptedUpstream(request => UpstreamReply.Ok($"{name} {request.Target} {user}"));
            }
        }

        using var http = new ScriptedProxy(hop => Counted(() =>
        {
            while (hop.ReadHead() is { } head)
            {
                string target = head.Split(' ')[1];
                if (head.StartsWith("CONNECT", StringComparison.Ordinal))
                {
                    hop.Send("HTTP/1.1 200 OK\r\n\r\n");
                    hop.Relay(servers[target.Split(':')[0]].Port);
                    return;
                }

                var uri = new Uri(target);
                hop.Send(ProxyCases.Ok($"{uri.Host} {uri.PathAndQuery}"));
            }
        }));
        using var socks = new ScriptedProxy(hop => Counted(() =>
        {
            ProxyHop.SocksHeard asked = hop.ReadSocks(wantsUser: true);
            hop.GrantSocks(asked);
            hop.Relay(clear[$"{asked.Host} {asked.User}"].Port);
        }));
        var asking = new AsyncLocal<string>();
        var credentials = new AskedCredentials((_, scheme) => scheme == "socks5" ? new NetworkCredential(asking.Value, "secret") : null);
        var proxy = new AskedProxy(uri => new Uri(uri.Query.Contains("socks", StringComparison.Ordinal) ? $"socks5://127.0.0.1:{socks.Port}" : $"http://127.0.0.1:{http.Port}")) { Own = credentials };
        int answered = 0, givenUp = 0;
        using (HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, proxy, pki.Root, ours: options => options.Workers = 4))
        {
            await Task.WhenAll(Enumerable.Range(0, 64).Select(lane => Task.Run(async () =>
            {
                var random = new Random(lane);
                for (int i = 0; i < 40; i++)
                {
                    string name = names[random.Next(names.Length)], who = random.Next(2) == 0 ? "ann" : "bob";
                    asking.Value = who;
                    (string url, string due) = random.Next(3) switch
                    {
                        0 => ($"http://{name}/{lane}/{i}?read", $"{name} /{lane}/{i}?read"),
                        1 => ($"https://{name}/{lane}/{i}?tunnel", $"{name} /{lane}/{i}?tunnel"),
                        _ => ($"http://{name}/{lane}/{i}?socks", $"{name} /{lane}/{i}?socks {who}"),
                    };
                    using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    using var request = new HttpRequestMessage(HttpMethod.Get, url) { Headers = { ConnectionClose = random.Next(4) == 0 } };
                    if (random.Next(4) == 0)
                    {
                        cancel.CancelAfter(TimeSpan.FromMicroseconds(random.Next(5_000)));
                    }

                    try
                    {
                        using HttpResponseMessage response = await client.SendAsync(request, cancel.Token);
                        Assert.Equal(due, await response.Content.ReadAsStringAsync(cancel.Token));
                        Interlocked.Increment(ref answered);
                    }
                    catch (OperationCanceledException) when (cancel.IsCancellationRequested && !ct.IsCancellationRequested)
                    {
                        Interlocked.Increment(ref givenUp);
                    }
                }
            }, ct)));
        }

        Assert.Equal(64 * 40, answered + givenUp);
        Assert.True(answered > 1_000 && givenUp > 50, $"{answered} answered, {givenUp} given up: this proves little");
        await ProxyCases.UntilAsync(() => Volatile.Read(ref open) == 0, "every connection to a proxy closed");
        http.AssertNoFailures();
        socks.AssertNoFailures();
        foreach (TlsOrigin server in servers.Values)
        {
            Assert.Empty(server.Failures);
            server.Dispose();
        }

        foreach (ScriptedUpstream server in clear.Values)
        {
            server.Dispose();
        }
    }

    /// <summary>
    /// A handler whose program set no proxy takes the process' own (<see cref="HttpClient.DefaultProxy"/>) as it is at the handler's first request, and keeps it, as .NET's does: a program that sets another one later reaches it with its next
    /// handler. In a process of its own, for the property is the whole process's.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TakesTheProcessProxyAtItsFirstRequest()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        if (await ProxyChild.RunsElsewhereAsync(typeof(HttpClientProxyLifeTests), nameof(TakesTheProcessProxyAtItsFirstRequest)))
        {
            return;
        }

        using var one = new ScriptedProxy(ProxyCases.Reading((_, _) => ProxyCases.Ok("one")));
        using var two = new ScriptedProxy(ProxyCases.Reading((_, _) => ProxyCases.Ok("two")));
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using HttpClient client = SideBySide.Client(which), next = SideBySide.Client(which);
            HttpClient.DefaultProxy = ProxyCases.At(one);                   // (after the handlers were made: they look at their first request)
            Assert.Equal("one", await client.GetStringAsync("http://origin.test/", ct));
            HttpClient.DefaultProxy = ProxyCases.At(two);
            Assert.Equal("one", await client.GetStringAsync("http://origin.test/", ct));
            Assert.Equal("two", await next.GetStringAsync("http://origin.test/", ct));
        }
    }
}
