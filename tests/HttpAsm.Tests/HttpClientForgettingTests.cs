using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A handler forgets the servers that nobody asks for any more, whichever way led to them, and no request notices: a place whose connections closed, and that none came for between two looks, costs no memory from then on, and
/// the next one to it begins anew (<see cref="OriginPools.Look"/>). The rule and its times are those of .NET's handler (HttpConnectionPoolManager.RemoveStalePools). In the serial collection, for the heap is the whole process's.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientForgettingTests
{
    /// <summary>NTLM's messages are .NET's own here, for the machine need not have GSS-API's library.</summary>
    static HttpClientForgettingTests() => HttpClientNegotiateTests.UseManagedNtlm();

    /// <summary>The test's own end.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>What a request's flow carries in <see cref="KeepsNothingOfTheFirstRequestsFlow"/>.</summary>
    private static readonly AsyncLocal<object?> Flow = new();

    /// <summary>Every way to a server, over each engine that knows it.</summary>
    public static TheoryData<string, HttpAsmClientEngine> Ways => new()
    {
        { "directly", HttpAsmClientEngine.Workers },
        { "directly", HttpAsmClientEngine.Blocking },
        { "over TLS", HttpAsmClientEngine.Workers },
        { "over TLS", HttpAsmClientEngine.Blocking },
        { "read by a proxy", HttpAsmClientEngine.Workers },
        { "read by an https proxy", HttpAsmClientEngine.Workers },
        { "through a tunnel", HttpAsmClientEngine.Workers },
        { "through an https proxy's tunnel", HttpAsmClientEngine.Workers },
        { "over SOCKS", HttpAsmClientEngine.Workers },
    };

    /// <summary>One look at all of an engine's places, as its timer makes it look every few seconds.</summary>
    /// <param name="engine">The engine.</param>
    /// <returns>How many places are left.</returns>
    private static int Look(IClientEngine engine)
    {
        engine.Pools.Look();
        return engine.Pools.Count;
    }

    /// <summary>
    /// A server that is every origin, and every proxy before one: it answers each request with the number of the connection that it came by, a CONNECT and a SOCKS 5 handshake with a tunnel to itself, and closes where a request asks it to.
    /// Everything on .NET's pool, and nothing kept of a connection that ended.
    /// </summary>
    private sealed class Anywhere : IDisposable
    {
        /// <summary>The listener.</summary>
        private readonly Socket listener = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

        /// <summary>What it shows in a TLS handshake.</summary>
        private readonly SslStreamCertificateContext certificate;

        /// <summary>Which way it stands at the end of (<see cref="Ways"/>).</summary>
        private readonly string way;

        /// <summary>Connections so far.</summary>
        private int connections;

        /// <summary>Starts it.</summary>
        /// <param name="way">Which way it stands at the end of.</param>
        /// <param name="pki">Whose certificate it shows.</param>
        internal Anywhere(string way, TlsTestPki pki)
        {
            this.way = way;
            certificate = SslStreamCertificateContext.Create(pki.Server, null, offline: true);
            listener.Bind(new IPEndPoint(IPAddress.Any, 0));
            listener.Listen(512);
            Port = ((IPEndPoint)listener.LocalEndPoint!).Port;
            _ = AcceptAsync();
        }

        /// <summary>Its port, on every address of the loopback.</summary>
        internal int Port { get; }

        /// <summary>What its TLS takes over ALPN; null: it is not asked.</summary>
        internal List<SslApplicationProtocol>? Alpn { get; set; }

        /// <summary>The protocol that each TLS handshake chose, in order.</summary>
        internal ConcurrentQueue<string> Protocols { get; } = new();

        /// <summary>A field that every answer has, "" for none.</summary>
        internal string Field { get; set; } = "";

        /// <summary>What the content of an answer waits for whose head goes out while this is set; null: nothing.</summary>
        internal Task? Holds { get; set; }

        /// <summary>Accepts until it is disposed.</summary>
        /// <returns>Its end.</returns>
        private async Task AcceptAsync()
        {
            try
            {
                while (true)
                {
                    Socket socket = await listener.AcceptAsync();
                    _ = ServeAsync(socket, Interlocked.Increment(ref connections).ToString(CultureInfo.InvariantCulture));
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                // the test is over
            }
        }

        /// <summary>Serves one connection until its client ends it or asks for its end.</summary>
        /// <param name="socket">It.</param>
        /// <param name="number">Its number.</param>
        /// <returns>Its end.</returns>
        private async Task ServeAsync(Socket socket, string number)
        {
            using var clear = new NetworkStream(socket, ownsSocket: true);
            byte[] buffer = new byte[4096];
            try
            {
                socket.NoDelay = true;
                Stream stream = way == "over TLS" || way.Contains("https", StringComparison.Ordinal) ? await SecureAsync(clear) : clear;
                if (way == "over SOCKS")
                {
                    await stream.ReadExactlyAsync(buffer.AsMemory(0, 3));
                    await stream.WriteAsync(new byte[] { 5, 0 });
                    await stream.ReadExactlyAsync(buffer.AsMemory(0, 5));
                    await stream.ReadExactlyAsync(buffer.AsMemory(5, buffer[4] + 2));
                    await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, 0, 80 });
                    stream = await SecureAsync(stream);
                }

                while (await HeadAsync(stream, buffer) is { } head)
                {
                    bool connects = head.StartsWith("CONNECT ", StringComparison.Ordinal), closes = ProxyCases.Field(head, "Connection") == "close";
                    if ((connects || head.StartsWith("GET http", StringComparison.Ordinal)) && ProxyCases.Field(head, "Proxy-Authorization") != ProxyCases.Basic)
                    {
                        await stream.WriteAsync("HTTP/1.1 407 Who?\r\nProxy-Authenticate: Basic realm=\"guarded\"\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
                    }
                    else if (connects)
                    {
                        await stream.WriteAsync("HTTP/1.1 200 Go\r\n\r\n"u8.ToArray());
                        stream = await SecureAsync(stream);
                    }
                    else
                    {
                        string answer = $"HTTP/1.1 200 OK\r\nContent-Length: {number.Length}\r\n{Field}{(closes ? "Connection: close\r\n" : "")}\r\n";
                        if (Holds is { } holds)
                        {
                            await stream.WriteAsync(Encoding.ASCII.GetBytes(answer));
                            answer = "";
                            await holds;
                        }

                        await stream.WriteAsync(Encoding.ASCII.GetBytes(answer + number));
                        if (closes)
                        {
                            break;
                        }
                    }
                }

                socket.Shutdown(SocketShutdown.Send);
                while (await clear.ReadAsync(buffer) > 0)
                {
                    // (TLS's goodbye, say: a close before it is read would reset the connection, and the answer with it)
                }
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException or IOException or AuthenticationException)
            {
                // the client went
            }
        }

        /// <summary>TLS over a stream.</summary>
        /// <param name="under">The stream.</param>
        /// <returns>The stream above it, its handshake done.</returns>
        /// <exception cref="IOException">HTTP/2 was chosen, which nobody speaks here: the handshake is all that the test wants to see then.</exception>
        private async Task<Stream> SecureAsync(Stream under)
        {
            var stream = new SslStream(under);
            await stream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificateContext = certificate, ApplicationProtocols = Alpn });
            Protocols.Enqueue(stream.NegotiatedApplicationProtocol.ToString());
            return stream.NegotiatedApplicationProtocol == SslApplicationProtocol.Http2 ? throw new IOException("no HTTP/2 here") : stream;
        }

        /// <summary>Reads one head.</summary>
        /// <param name="stream">From where.</param>
        /// <param name="buffer">Room for it.</param>
        /// <returns>The head without its blank line; null at the connection's end.</returns>
        private static async Task<string?> HeadAsync(Stream stream, byte[] buffer)
        {
            int at = 0;
            while (!buffer.AsSpan(0, at).EndsWith("\r\n\r\n"u8))
            {
                int n = await stream.ReadAsync(buffer.AsMemory(at));
                if (n == 0)
                {
                    return null;
                }

                at += n;
            }

            return Encoding.ASCII.GetString(buffer, 0, at - 4);
        }

        /// <summary>Stops it.</summary>
        public void Dispose() => listener.Dispose();
    }

    /// <summary>A client whose requests go one way, to as many places as a test wants, and the server that stands at the end of them all.</summary>
    private sealed class Walk : IDisposable
    {
        /// <summary>The client's handler.</summary>
        private readonly HttpAsmHandler handler;

        /// <summary>The client.</summary>
        private readonly HttpClient client;

        /// <summary>The way (<see cref="Ways"/>).</summary>
        private readonly string way;

        /// <summary>Whose certificates.</summary>
        private readonly TlsTestPki pki = new(["*.many.test"]);

        /// <summary>A client and its server.</summary>
        /// <param name="way">The way.</param>
        /// <param name="engine">The engine.</param>
        /// <param name="change">Changes the client's options.</param>
        internal Walk(string way, HttpAsmClientEngine engine, Action<HttpAsmClientOptions>? change = null)
        {
            this.way = way;
            Server = new Anywhere(way, pki);
            var options = new HttpAsmClientOptions
            {
                Engine = engine,
                Workers = 2,
                Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] },
                Proxy = way switch
                {
                    "directly" or "over TLS" => null,
                    "over SOCKS" => ProxyCases.At(Server.Port, "socks5"),
                    _ => ProxyCases.At(Server.Port, way.Contains("https", StringComparison.Ordinal) ? "https" : "http", new NetworkCredential("testusername", "testpassword")),
                },
            };
            change?.Invoke(options);
            handler = new HttpAsmHandler(options);
            client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        }

        /// <summary>The server.</summary>
        internal Anywhere Server { get; }

        /// <summary>The engine, once a request was sent.</summary>
        internal IClientEngine Engine => handler.Engine!;

        /// <summary>Asks for a place.</summary>
        /// <param name="place">Its number, 0 to 65,535: to the handler each is a server of its own - but behind a proxy that reads the requests, where all of them are the proxy's.</param>
        /// <param name="close">Whether the connection closes behind the answer.</param>
        /// <param name="version">The version that is asked for.</param>
        /// <returns>The number of the connection that it went over.</returns>
        internal async Task<string> AskAsync(int place, bool close, string version = "1.1")
        {
            using HttpResponseMessage response = await HeadAsync(place, close, version);
            return await response.Content.ReadAsStringAsync(Ends);
        }

        /// <summary>Asks for a place, and has its answer's head: the number is its content's.</summary>
        /// <param name="place">Its number, as in <see cref="AskAsync"/>.</param>
        /// <param name="close">Whether the connection closes behind the answer.</param>
        /// <param name="version">The version that is asked for.</param>
        /// <returns>The answer.</returns>
        internal async Task<HttpResponseMessage> HeadAsync(int place, bool close, string version = "1.1")
        {
            string name = $"n{place.ToString(CultureInfo.InvariantCulture)}.many.test";
            using var request = new HttpRequestMessage(HttpMethod.Get, way switch
            {
                "directly" => $"http://127.1.{place >> 8}.{place & 255}:{Server.Port}/",
                "over TLS" => $"https://127.0.0.1:{Server.Port}/",
                "read by a proxy" or "read by an https proxy" => $"http://{name}/",
                _ => $"https://{name}/",
            }) { Version = Version.Parse(version) };
            // (over TLS a request's own Host is the server that its connection is made for)
            request.Headers.Host = way == "over TLS" ? name : null;
            request.Headers.ConnectionClose = close ? true : null;
            HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Ends);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return response;
        }

        /// <summary>Looks until nothing is left of any place: a worker hears a little later than the program that a connection closed.</summary>
        /// <returns>When it is so.</returns>
        internal Task ForgetAsync() => ProxyCases.UntilAsync(() => Look(Engine) == 0, "every place forgotten");

        /// <summary>Disposes all of it, the client first.</summary>
        public void Dispose()
        {
            client.Dispose();
            Server.Dispose();
            pki.Dispose();
        }
    }

    /// <summary>
    /// A place stays as long as a connection to it is open, however long nobody asks for it: the next request goes over that one. Once it closed, the second look behind the last request forgets the place, and the next request begins anew.
    /// </summary>
    /// <param name="way">The way.</param>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task ForgetsAPlaceWhoseConnectionsClosed(string way, HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var walk = new Walk(way, engine);
        Assert.Equal("1", await walk.AskAsync(1, close: false));
        for (int look = 0; look < 5; look++)
        {
            Assert.Equal(1, Look(walk.Engine));
        }

        Assert.Equal("1", await walk.AskAsync(1, close: true));
        // (one look behind a request that came for it forgets nothing, whatever closed)
        Assert.Equal(1, Look(walk.Engine));
        await walk.ForgetAsync();
        Assert.Equal("2", await walk.AskAsync(1, close: false));
        Assert.Equal(1, walk.Engine.Pools.Count);
        Assert.Equal("2", await walk.AskAsync(1, close: false));
    }

    /// <summary>
    /// What a server chose of HTTP's versions is forgotten with it, and not before: as long as requests come for it they are HTTP/1.1's, though the connection over which it chose that has closed long since; behind the last one's end it is asked
    /// again, and may have learned HTTP/2 meanwhile.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ForgetsWhatAServerChose()
    {
        Platform.RequireLinuxX64();
        using var walk = new Walk("over TLS", HttpAsmClientEngine.Workers);
        walk.Server.Alpn = [SslApplicationProtocol.Http11];
        Assert.Equal("1", await walk.AskAsync(1, close: true, "2.0"));
        walk.Server.Alpn = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];
        Assert.Equal("2", await walk.AskAsync(1, close: false, "2.0"));
        // The place that asked goes, the one that was chosen stays.
        Assert.Equal(2, walk.Engine.Pools.Count);
        await ProxyCases.UntilAsync(() => Look(walk.Engine) == 1, "the first connection's place forgotten");
        Assert.Equal("2", await walk.AskAsync(1, close: true, "2.0"));
        Assert.Equal("3", await walk.AskAsync(1, close: true, "2.0"));
        await walk.ForgetAsync();
        await Assert.ThrowsAsync<HttpRequestException>(() => walk.AskAsync(1, close: false, "2.0"));
        Assert.Equal(["http/1.1", "http/1.1", "http/1.1", "h2"], walk.Server.Protocols);

        // And where only the first was ever asked for, the choice goes with that one.
        walk.Server.Protocols.Clear();
        walk.Server.Alpn = [SslApplicationProtocol.Http11];
        Assert.Equal("5", await walk.AskAsync(2, close: true, "2.0"));
        await walk.ForgetAsync();
        walk.Server.Alpn = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];
        await Assert.ThrowsAsync<HttpRequestException>(() => walk.AskAsync(2, close: false, "2.0"));
        Assert.Equal(["http/1.1", "h2"], walk.Server.Protocols);
    }

    /// <summary>
    /// What a server chose is known for as long as the answer lasts by which it said so, though the place that its later requests went to was forgotten meanwhile: the next one offers it HTTP/1.1 alone, and nothing that it has just turned down.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KnowsWhatAServerChoseWhileItsAnswerLasts()
    {
        Platform.RequireLinuxX64();
        using var walk = new Walk("over TLS", HttpAsmClientEngine.Workers);
        var holds = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        walk.Server.Alpn = [SslApplicationProtocol.Http11];
        walk.Server.Holds = holds.Task;
        using HttpResponseMessage lasts = await walk.HeadAsync(1, close: false, "2.0");
        walk.Server.Holds = null;
        Assert.Equal("2", await walk.AskAsync(1, close: true, "2.0"));
        Assert.Equal(2, walk.Engine.Pools.Count);
        await ProxyCases.UntilAsync(() => Look(walk.Engine) == 1, "the place forgotten that its later requests went to");

        walk.Server.Alpn = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];
        Assert.Equal("3", await walk.AskAsync(1, close: true, "2.0"));
        holds.SetResult();
        Assert.Equal("1", await lasts.Content.ReadAsStringAsync(Ends));

        // Behind both it is asked again.
        await walk.ForgetAsync();
        await Assert.ThrowsAsync<HttpRequestException>(() => walk.AskAsync(1, close: false, "2.0"));
        Assert.Equal(["http/1.1", "http/1.1", "http/1.1", "h2"], walk.Server.Protocols);
    }

    /// <summary>
    /// Requests that come while the engine looks lose nothing: three places, whose connections close behind most requests, and somebody who looks all the time. Each request has its answer, and each place is forgotten many times over.
    /// </summary>
    /// <param name="way">The way.</param>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    [Trait("Heap", "checked")]                                              // again under glibc's checked allocator (run_heap)
    public async Task LosesNoRequestWhileItForgets(string way, HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var walk = new Walk(way, engine);
        await walk.AskAsync(0, close: true);
        await RaceAsync(walk.Engine, random => walk.AskAsync(random.Next(3), close: random.Next(4) != 0));
    }

    /// <summary>The same with a server that wants NTLM: each request takes three messages over one connection, which has to be found where it waits, whatever is forgotten meanwhile.</summary>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task LosesNoConversationWhileItForgets(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        ProxyCases.Guard[] guards = [.. Enumerable.Range(0, 3).Select(_ => ProxyCases.Asks("NTLM", isProxy: false))];
        ScriptedUpstream[] servers = [.. guards.Select(guard => new ScriptedUpstream(request =>
        {
            UpstreamReply said = guard.Answer(request);
            return said.Bytes.AsSpan().StartsWith("HTTP/1.1 200"u8) ? ProxyCases.Closing(said) : said;
        }))];
        try
        {
            var options = new HttpAsmClientOptions { Engine = engine, Workers = 2, Credentials = guards[0].Right };
            using var handler = new HttpAsmHandler(options);
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
            Assert.Equal("in", await client.GetStringAsync($"http://127.0.0.1:{servers[0].Port}/", Ends));
            await RaceAsync(handler.Engine!, async random => Assert.Equal("in", await client.GetStringAsync($"http://127.0.0.1:{servers[random.Next(3)].Port}/", Ends)));
            Assert.All(guards, guard => Assert.Empty(guard.Violations));
        }
        finally
        {
            Array.ForEach(servers, server => server.Dispose());
        }
    }

    /// <summary>Sends requests from several tasks for a while, and looks all the time meanwhile: for two seconds, and on a slow machine until enough was forgotten. They all pause together again and again, for a few milliseconds: where one place carries every request, no two looks
    /// would ever find it unasked for else.</summary>
    /// <param name="engine">The engine that looks.</param>
    /// <param name="ask">One request.</param>
    /// <returns>When every request had its answer.</returns>
    private static async Task RaceAsync(IClientEngine engine, Func<Random, Task> ask)
    {
        const int Enough = 10;
        int forgotten = 0;
        bool over = false;
        var looks = new Thread(() =>
        {
            while (!Volatile.Read(ref over))
            {
                Interlocked.Add(ref forgotten, engine.Pools.Look());
            }
        }) { IsBackground = true, Name = "looks" };
        looks.Start();
        try
        {
            long end = Environment.TickCount64 + 2000;
            await Task.WhenAll(Enumerable.Range(0, 4).Select(async seed =>
            {
                var random = new Random(seed);
                for (int request = 0; Environment.TickCount64 < end || request < 20 || (Volatile.Read(ref forgotten) < Enough && Environment.TickCount64 < end + 18_000); request++)
                {
                    while (Environment.TickCount64 / 16 % 2 == 1)
                    {
                        await Task.Delay(1);
                    }

                    await ask(random);
                }
            }));
        }
        finally
        {
            Volatile.Write(ref over, true);
            looks.Join();
        }

        Assert.True(forgotten >= Enough, $"only {forgotten} places were forgotten meanwhile: the race hardly took place");
    }

    /// <summary>A handler that ends while it looks: whoever comes first frees what is there, and nobody frees it twice.</summary>
    /// <param name="way">The way.</param>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("directly", HttpAsmClientEngine.Workers)]
    [InlineData("directly", HttpAsmClientEngine.Blocking)]
    [InlineData("over TLS", HttpAsmClientEngine.Workers)]
    [InlineData("over TLS", HttpAsmClientEngine.Blocking)]
    [Trait("Heap", "checked")]                                              // again under glibc's checked allocator (run_heap)
    public async Task EndsWhileItLooks(string way, HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        for (int round = 0; round < 10; round++)
        {
            var walk = new Walk(way, engine);
            for (int place = 0; place < 10; place++)
            {
                await walk.AskAsync(place, close: place % 3 != 0);
            }

            IClientEngine its = walk.Engine;
            using var both = new Barrier(2);
            Task looks = Task.Run(() =>
            {
                both.SignalAndWait(Ends);
                for (int look = 0; look < 100; look++)
                {
                    Look(its);
                }
            }, Ends);
            both.SignalAndWait(Ends);
            walk.Dispose();
            await looks;
            await ProxyCases.UntilAsync(() => !its.Pools.TryHold(), "the engine's end");
            Assert.Equal(0, its.Pools.Count);
        }
    }

    /// <summary>
    /// A place that was forgotten costs nothing: each of many left nothing behind of the library's memory (<see cref="OwnHeap"/>), and of .NET's (<see cref="ManagedHeap"/>) a small part of the 500 octets and more that one of them takes as long as it is known. Judged by the middle one of the
    /// differences between a round and the one before, in the last ten rounds, for what leaks is in each of them, and what else moves .NET's heap in a few. (Until 2026-12-27 the least of the last three rounds was held against the least of the first three, and the shared pool's arrays counted: eight of them failed a run of CI's. Until 2026-12-30 all the
    /// rounds were judged together: on a slow machine the heap had grown by 70 octets a place through the first half of the forty, and hardly at all from there on, and the middle one of them all still said 71 at the end.)
    /// </summary>
    /// <param name="way">The way.</param>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task KeepsNothingOfAPlace(string way, HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        int many = way is "directly" or "read by a proxy" ? 500 : 150;
        using var heap = new OwnHeap();
        using var walk = new Walk(way, engine);
        var native = new List<long>();
        var managed = new List<long>();
        for (int round = 0; round < 40; round++)
        {
            for (int place = round * many; place < (round + 1) * many; place++)
            {
                await walk.AskAsync(place, close: true);
            }

            await walk.ForgetAsync();
            for (int i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }

            // (The first round is .NET's, which compiles what it runs.)
            if (round == 0)
            {
                continue;
            }

            native.Add(heap.InUse);
            managed.Add(ManagedHeap.InUse());
            if (native.Count >= 8 && LeftOfEach(native) < 10 && LeftOfEach(managed) < 50)
            {
                return;
            }
        }

        double LeftOfEach(List<long> rounds)
        {
            long[] last = [.. rounds.TakeLast(10)];
            return last.Skip(1).Zip(last, (now, before) => now - before).Order().ElementAt((last.Length - 1) / 2) / (double)many;
        }

        Assert.Fail(string.Create(CultureInfo.InvariantCulture, $"left of each place: {LeftOfEach(native):0} octets of the library's and {LeftOfEach(managed):0} of .NET's. In use behind each round of {many}: {string.Join(' ', native.Zip(managed, (c, net) => $"{c}+{net}"))}"));
    }

    /// <summary>Nobody has to make a handler look: it does so by itself, as often as .NET's does, and begins again with the next place when it had nothing left to look at.</summary>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task LooksByItself(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var walk = new Walk("directly", engine, options => options.IdleTimeout = TimeSpan.FromSeconds(1));
        for (int time = 0; time < 2; time++)
        {
            // (the connection stays open, and closes by itself after a second)
            await walk.AskAsync(time, close: false);
            Assert.Equal(1, walk.Engine.Pools.Count);
            await ProxyCases.UntilAsync(() => walk.Engine.Pools.Count == 0, "the place forgotten");
        }
    }

    /// <summary>How often a handler looks: a quarter of the time that a connection may idle, a second at least; every half a minute where that time has no end. The blocking engine closes its idle connections itself, by the same look, and so
    /// looks more often: every half of the shorter one of their two times, between a quarter second and half a minute.</summary>
    [Fact]
    public void LooksAsOftenAsDotNets()
    {
        Assert.Equal(30_000, OriginPools.Period(uint.MaxValue));
        Assert.Equal(1_000, OriginPools.Period(1));
        Assert.Equal(1_000, OriginPools.Period(4_003));
        Assert.Equal(1_001, OriginPools.Period(4_004));
        Assert.Equal(15_000, OriginPools.Period(60_000));
        Assert.Equal(1_073_741_823, OriginPools.Period(uint.MaxValue - 1));

        static int Blocking(TimeSpan idle, TimeSpan lifetime) => BlockingEngine.LookPeriod(new HttpAsmClientOptions { IdleTimeout = idle, ConnectionLifetime = lifetime });
        Assert.Equal(30_000, Blocking(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan));
        Assert.Equal(30_000, Blocking(TimeSpan.FromHours(1), Timeout.InfiniteTimeSpan));
        Assert.Equal(1_000, Blocking(TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(2)));
        Assert.Equal(2_000, Blocking(TimeSpan.FromSeconds(4), TimeSpan.FromSeconds(60)));
        Assert.Equal(250, Blocking(TimeSpan.FromMilliseconds(100), Timeout.InfiniteTimeSpan));
        Assert.Equal(30_000, Blocking(TimeSpan.Zero, TimeSpan.FromSeconds(1)));             // (nothing idles, for nothing is kept)
    }

    /// <summary>The first request makes what looks later, and leaves nothing of its flow there: a value of the program's that only that flow had can go while the handler lives.</summary>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task KeepsNothingOfTheFirstRequestsFlow(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var walk = new Walk("directly", engine);
        WeakReference value = await FirstAsync(walk);
        for (int i = 0; i < 100 && value.IsAlive; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(5, Ends);
        }

        Assert.False(value.IsAlive, "the first request's flow is held somewhere");
        Assert.Equal(1, walk.Engine.Pools.Count);

        static async Task<WeakReference> FirstAsync(Walk walk)
        {
            await Task.Yield();
            Flow.Value = new object();
            await walk.AskAsync(0, close: false);
            return new WeakReference(Flow.Value);
        }
    }

    /// <summary>What an engine without any place says of its addresses.</summary>
    /// <returns>None.</returns>
    private static IReadOnlySet<IPAddress> Nowhere() => new HashSet<IPAddress>();

    /// <summary>
    /// An address goes that nobody needs any more: its time was over, or it was forgotten, for another minute, and the engine has nothing at it. Until then it stays known, so that a request goes on by it though the name server is out; and where the engine has something, for as long as
    /// that. Nobody asks the engine what it has where no address depends on it.
    /// </summary>
    /// <param name="forgotten">Whether a request to it failed, rather than that its minute is over.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LetsGoOfAddressesThatNobodyNeeds(bool forgotten)
    {
        IPAddress[] address = [IPAddress.Parse("10.0.0.1")];
        long now = 1_000;
        bool isOut = false;
        int asked = 0;
        var names = new HostResolver((_, _) => isOut ? Task.FromException<IPAddress[]>(new SocketException((int)SocketError.TryAgain)) : Task.FromResult(address), () => now);
        IReadOnlySet<IPAddress> Somewhere()
        {
            asked++;
            return new HashSet<IPAddress>(address);
        }

        // Ends the address's time, and has the engine look once.
        async Task OverAsync()
        {
            isOut = false;
            await names.ResolveAsync("a.test", Ends);
            isOut = true;
            Assert.True(names.Sweep(Somewhere));
            if (forgotten)
            {
                names.Forget("a.test");
            }
            else
            {
                now += 60_000;
            }

            Assert.True(names.Sweep(Nowhere));
        }

        Assert.False(names.Sweep(Nowhere));
        await OverAsync();
        now += 59_999;
        Assert.True(names.Sweep(Nowhere));
        Assert.Equal(0, asked);
        Assert.Equal(address[0], await names.ResolveAsync("a.test", Ends)); // (known still, and with that for another minute)

        now += 60_000;
        Assert.True(names.Sweep(Nowhere));
        now += 600_000;
        Assert.True(names.Sweep(Somewhere));
        Assert.Equal(1, asked);
        Assert.Equal(address[0], await names.ResolveAsync("a.test", Ends));

        now += 60_000;
        await OverAsync();
        now += 60_000;
        Assert.False(names.Sweep(Nowhere));
        HttpRequestException unknown = await Assert.ThrowsAsync<HttpRequestException>(() => names.ResolveAsync("a.test", Ends).AsTask());
        Assert.Equal(HttpRequestError.NameResolutionError, unknown.HttpRequestError);
    }

    /// <summary>
    /// The address of a name whose connection stands stays known for as long as that does, however often the engine looks: the next request goes over it though the name server has been out for many minutes. That of a name whose place was forgotten goes behind it, and
    /// the next request there fails, as over .NET's handler, which would have to ask the name server too.
    /// </summary>
    /// <param name="which">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task KnowsTheAddressOfWhatStands(HttpAsmClientEngine which)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["*.many.test"]);
        using var server = new Anywhere("directly", pki);
        long now = 1_000;
        bool isOut = false;
        var names = new HostResolver((name, _) => isOut
            ? Task.FromException<IPAddress[]>(new SocketException((int)SocketError.TryAgain))
            : Task.FromResult<IPAddress[]>([IPAddress.Parse(name == "stands.test" ? "127.0.0.2" : "127.0.0.3")]), () => now);
        HttpAsmClientOptions options = new HttpAsmClientOptions { Workers = 1 }.Clone();
        using IClientEngine engine = which == HttpAsmClientEngine.Blocking ? new BlockingEngine(options, names) : new WorkersEngine(options, names);
        using var stage = new HttpConnectionHandler(engine, names, proxy: null, proxyCredentials: null);
        async Task<string> AskAsync(string name, bool close)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://{name}:{server.Port}/");
            request.Headers.ConnectionClose = close ? true : null;
            using HttpResponseMessage response = await stage.SendAsync(request, async: true, Ends);
            return await response.Content.ReadAsStringAsync(Ends);
        }

        string connection = await AskAsync("stands.test", close: false);
        await AskAsync("gone.test", close: true);
        isOut = true;
        await ProxyCases.UntilAsync(() => Look(engine) == 1, "the place forgotten whose connection closed");
        for (int minute = 1; minute <= 5; minute++)
        {
            now += 60_000;
            Assert.Equal(1, Look(engine));
        }

        Assert.Equal(connection, await AskAsync("stands.test", close: false));
        HttpRequestException unknown = await Assert.ThrowsAsync<HttpRequestException>(() => AskAsync("gone.test", close: true));
        Assert.Equal(HttpRequestError.NameResolutionError, unknown.HttpRequestError);
    }

    /// <summary>
    /// A look takes nobody out of their place who may stay there: whoever asks in the middle of one whether a connection is open hears yes, and a request finds it. (Until 2026-12-26 the blocking engine took every idle connection out to
    /// look at it, and put it back.)
    /// </summary>
    /// <param name="which">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task LeavesWhoeverMayStayInTheirPlace(HttpAsmClientEngine which)
    {
        Platform.RequireLinuxX64();
        using var server = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        HttpAsmClientOptions options = new HttpAsmClientOptions { Workers = 1 }.Clone();
        var names = new HostResolver();
        using IClientEngine engine = which == HttpAsmClientEngine.Blocking ? new BlockingEngine(options, names) : new WorkersEngine(options, names);
        var origin = new Origin(IPAddress.Loopback, (ushort)server.Port, $"127.0.0.1:{server.Port}");
        using (var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{server.Port}/"))
        using (HttpResponseMessage response = await engine.SendAsync(request, origin, null, Ends))
        {
            Assert.Equal("ok", await response.Content.ReadAsStringAsync(Ends));
        }

        await ProxyCases.UntilAsync(() => engine.IsOpen(origin), "the connection back in its place");
        int nobody = 0;
        bool over = false;
        Task<int> asks = Task.Run(() =>
        {
            int asked = 0;
            for (; !Volatile.Read(ref over); asked++)
            {
                nobody += engine.IsOpen(origin) ? 0 : 1;
            }

            return asked;
        }, Ends);
        for (int i = 0; i < 20_000; i++)
        {
            engine.Pools.Look();
        }

        Volatile.Write(ref over, true);
        int times = await asks;
        Assert.True(nobody == 0, $"nobody was there {nobody} times of {times}");
    }

    /// <summary>
    /// A place whose server named another host for its HTTP/3 is forgotten though that host's address is still looked up: when it comes there is nobody left to give it to, and a place that came there meanwhile knows nothing of it. And the engine
    /// looks through the handler's addresses as well.
    /// </summary>
    /// <param name="found">Whether the host has an address.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ForgetsAPlaceWhoseOtherHostIsLookedUp(bool found)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["*.many.test"]);
        using var server = new Anywhere("over TLS", pki) { Alpn = [SslApplicationProtocol.Http11], Field = "Alt-Svc: h3=\"other.many.test:9\"\r\n" };
        long now = 1_000;
        var address = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        int lookups = 0;
        var names = new HostResolver((_, _) =>
        {
            Interlocked.Increment(ref lookups);
            return address.Task;
        }, () => now);
        using var engine = new WorkersEngine(new HttpAsmClientOptions { Workers = 1, Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] } }.Clone(), names);
        async Task AskAsync()
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "https://n1.many.test/") { Version = HttpVersion.Version30 };
            request.Headers.ConnectionClose = true;
            using HttpResponseMessage response = await engine.SendAsync(request, new Origin(IPAddress.Loopback, (ushort)server.Port, "n1.many.test", true, "n1.many.test", Kind: ProtocolKind.Any), null, Ends);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        await AskAsync();
        await ProxyCases.UntilAsync(() => Volatile.Read(ref lookups) == 1, "the other host looked up");
        await ProxyCases.UntilAsync(() => Look(engine) == 0, "the place forgotten");

        // The next one there asks for itself, though it waits for the same lookup: what the first one asked is not its own.
        await AskAsync();
        await ProxyCases.UntilAsync(() => engine.LookingUp == 2, "the other host asked for again");
        Assert.Equal(1, Volatile.Read(ref lookups));
        if (found)
        {
            address.SetResult([IPAddress.Loopback]);
        }
        else
        {
            address.SetException(new SocketException((int)SocketError.HostNotFound));
        }

        await ProxyCases.UntilAsync(() => Look(engine) == 0 && engine.LookingUp == 0, "the place forgotten, and nobody asking");
        for (int minute = 1; minute <= 2; minute++)
        {
            now += 60_000;
            engine.Pools.Look();
        }

        Assert.False(names.Sweep(Nowhere));
    }
}
