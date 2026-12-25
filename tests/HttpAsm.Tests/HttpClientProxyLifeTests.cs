using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using Interop = HttpAsm.Net.Http.Interop;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What is left of a handler's ways through proxies when they are over, however they ended: no memory of the C library's (<see cref="Native.HeapInUse"/>), no descriptor, no connection, and no handler that its program
/// forgot. And many ways at once, given up at any moment, whose requests never get into one another's. In the serial collection, for the heap and the descriptors are the whole process's.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientProxyLifeTests
{
    /// <summary>NTLM's messages are .NET's own here, for the machine need not have GSS-API's library.</summary>
    static HttpClientProxyLifeTests() => HttpClientNegotiateTests.UseManagedNtlm();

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
    /// <see cref="KeepsNothingOfADial"/>'s rows, all of them once, in a process whose compiler is quiet (DOTNET_TieredCompilation=0: every method compiled whole at its first call). .NET compiles a running program anew in the background, in the C library's
    /// memory: a hundred dials moved the heap by thousands of octets for as long as that went on. Without it they move it by none at all, and a leak of a few octets a dial shows.
    /// </summary>
    private static readonly Lazy<Task<bool>> quiet = new(() =>
        ProxyChild.RunsElsewhereAsync(typeof(HttpClientProxyLifeTests), nameof(KeepsNothingOfADial), tests: typeof(HttpClientProxyLifeTests).GetMethod(nameof(KeepsNothingOfADial))!.GetCustomAttributes(typeof(InlineDataAttribute), false).Length, runtime: "DOTNET_TieredCompilation=0"));

    /// <summary>
    /// Whatever became of a dial through a proxy, it leaves nothing behind: a tunnel that carried a request and closed, one that the proxy opened once it knew who asks, one that it refused, whoever asked, one that it closed or
    /// broke, one whose request was given up or ran out of time while it was asked for; and a request that the proxy read itself. The heap grows by nothing for a hundred of them, and no descriptor stays open though the handler lives on.
    /// </summary>
    /// <param name="how">What becomes of the dials.</param>
    /// <returns>The test.</returns>
    /// <remarks>It runs in a process of its own (<see cref="quiet"/>), whose failures each row tells.</remarks>
    [Theory]
    [InlineData("carries a request over SOCKS")]
    [InlineData("carries a request over CONNECT")]
    [InlineData("carries a request over CONNECT, let in by Basic")]
    [InlineData("carries a request over CONNECT, let in by Digest")]
    [InlineData("carries a request over CONNECT, let in by NTLM")]
    [InlineData("reads a request, let in by Digest")]
    [InlineData("reads a request, let in by NTLM")]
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
        if (ProxyChild.Case is null)
        {
            Assert.True(await quiet.Value);
            return;
        }

        CancellationToken ct = TestContext.Current.CancellationToken;
        using var asked = new SemaphoreSlim(0);
        byte[] room = new byte[4096];
        int connections = 0;
        string[] scheme = how.Split(", let in by ");
        ProxyCases.Guard? guard = scheme.Length > 1 ? ProxyCases.Asks(scheme[1]) : null;
        using var through = new PlainProxy(socket =>
        {
            connections++;
            switch (scheme[0])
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
                    LetIn(socket);
                    socket.Send("HTTP/1.1 200 OK\r\n\r\n"u8);
                    PlainProxy.TakeHttp2Request(socket, room);
                    socket.Send([0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]);
                    socket.Shutdown(SocketShutdown.Send);
                    while (socket.Receive(room) > 0)
                    {
                        // until the client closes
                    }

                    return;
                case "reads a request":
                    LetIn(socket);
                    socket.Send("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"u8);
                    return;
                case "refused" or "refused, with credentials":
                    while (true)
                    {
                        PlainProxy.Take(socket, room);                                         // (each CONNECT, until the client closes: that ends this)
                        socket.Send("HTTP/1.1 407 Who?\r\nProxy-Authenticate: Basic realm=\"a\"\r\nContent-Length: 5\r\n\r\nwho?\n"u8);
                    }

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

        // Reads requests until the proxy knows who asks, where it wants to know.
        void LetIn(Socket socket)
        {
            for (int index = 1; ; index++)
            {
                string head = Encoding.Latin1.GetString(room, 0, PlainProxy.Take(socket, room) - 4);
                UpstreamRequest request = ProxyCases.Request(head, connections, index, []);
                if (guard is null || guard.Answer(request with { Target = request.Method == "CONNECT" ? request.Target : "/" }) is not { } said || !said.Bytes.AsSpan().StartsWith("HTTP/1.1 407"u8))
                {
                    return;
                }

                socket.Send(said.Bytes!);
            }
        }

        bool socks = how.Contains("SOCKS", StringComparison.Ordinal), carries = how.StartsWith("carries a request over CONNECT", StringComparison.Ordinal), reads = how.StartsWith("reads", StringComparison.Ordinal);
        WebProxy proxy = ProxyCases.At(through.Port, socks ? "socks5" : "http", how == "refused" ? null : guard?.Right ?? new NetworkCredential("me", "secret"));
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, proxy, settings: handler => handler.ConnectTimeout = how == "out of time" ? TimeSpan.FromMilliseconds(5) : TimeSpan.FromSeconds(10));
        var said = new ConcurrentDictionary<string, int>();

        async Task Round(int count)
        {
            for (int i = 0; i < count; i++)
            {
                using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
                // (a request that asks to close says so with each message of NTLM's, and would close the connection that they need)
                using var request = new HttpRequestMessage(HttpMethod.Get, socks || carries || reads ? "http://origin.test/" : "https://origin.test/") { Headers = { ConnectionClose = !reads } };
                if (carries)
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
        long[] grown = new long[5];
        for (int i = 0; i < grown.Length; i++)
        {
            ulong before = Heap();
            await Round(100);
            grown[i] = (long)Heap() - (long)before;
        }

        string due = scheme[0] switch
        {
            "carries a request over SOCKS" or "reads a request" => "ok",
            "carries a request over CONNECT" => "",
            "refused" or "refused, with credentials" => "HttpRequestException: ProxyTunnelError, status 407",
            "refused by SOCKS" => "HttpRequestException: ProxyTunnelError",
            "closed" => "HttpRequestException: ResponseEnded",
            "answered in no HTTP" => "HttpRequestException: InvalidResponse",
            _ => nameof(TaskCanceledException),                             // given up, out of time
        };
        Assert.Equal([$"{due}: 600"], said.Select(entry => $"{entry.Key}: {entry.Value}"));
        Assert.Empty(guard?.Violations ?? []);
        // (The smallest piece of the C library's memory has 32 octets: kept by each dial, a hundred of them are twice this, in every round. A thread that .NET's pool starts because the machine is busy takes 8 to 12 KB of it for as long as it lives, but
        // in the one round where it begins.)
        Assert.True(grown.Order().ElementAt(1) < 1_600, $"the heap grew by {string.Join(", ", grown)} octets in rounds of 100 dials");
        long end = Environment.TickCount64 + 10_000;
        int left;
        while ((left = Sockets()) > sockets && Environment.TickCount64 < end)
        {
            await Task.Delay(20, ct);
        }

        Assert.True(left <= sockets, $"{left} sockets after 500 dials more, {sockets} after the first hundred");
    }

    /// <summary>
    /// Nothing that is made of a proxy's password lies anywhere in the process once a request was answered, one that the proxy read or one through a tunnel: the garbage collector moves all it can while each waits, and what it moved stays behind where it
    /// lay. What is kept on purpose - a Digest session, for the next request and the next tunnel, and a SOCKS user's password, which the library tells the proxy at each dial - goes with its handler.
    /// </summary>
    /// <param name="scheme">What the proxy asks for: "Basic", "Digest", or "SOCKS", a user name and a password.</param>
    /// <param name="tunnel">Whether the requests go through tunnels, a new one each.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic", false)]
    [InlineData("Basic", true)]
    [InlineData("Digest", false)]
    [InlineData("Digest", true)]
    [InlineData("SOCKS", true)]
    public async Task LeavesNoPasswordBehind(string scheme, bool tunnel)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        string user = $"user{Random.Shared.Next()}", password = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        using var forms = new HttpClientCredentialsMemoryTests.Forms(user, password, "r");
        byte[] refusal = Encoding.ASCII.GetBytes($"HTTP/1.1 407 Who?\r\nProxy-Authenticate: {(scheme == "Basic" ? "Basic realm=\"r\"" : "Digest realm=\"r\", nonce=\"n\", qop=\"auth\"")}\r\nContent-Length: 0\r\n\r\n");
        // (the proxy keeps nothing of what it reads: its room is never moved, and wiped after each look)
        byte[] room = GC.AllocateArray<byte>(4096, pinned: true);
        using var through = new PlainProxy(socket =>
        {
            try
            {
                if (scheme == "SOCKS")
                {
                    PlainProxy.Take(socket, room, 4);
                    socket.Send([5, 2]);
                    PlainProxy.Take(socket, room, 1 + 1 + user.Length + 1 + password.Length);
                    CryptographicOperations.ZeroMemory(room);
                    Thread.Sleep(15);
                    socket.Send([1, 0]);
                    PlainProxy.Take(socket, room, 4 + 1 + 11 + 2);                              // 5 1 0 3, "origin.test", the port
                    socket.Send([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                    PlainProxy.Take(socket, room);
                    socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nin"u8);
                    return;
                }

                while (true)
                {
                    bool knows = room.AsSpan(0, PlainProxy.Take(socket, room)).IndexOf("\r\nProxy-Authorization: "u8) >= 0;
                    CryptographicOperations.ZeroMemory(room);
                    if (knows)
                    {
                        break;
                    }

                    socket.Send(refusal);
                }

                Thread.Sleep(15);
                if (!tunnel)
                {
                    socket.Send("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nin"u8);
                    return;
                }

                // (the server behind the tunnel is one of HTTP/2 in the clear, as KeepsNothingOfADial has it)
                socket.Send("HTTP/1.1 200 OK\r\n\r\n"u8);
                PlainProxy.TakeHttp2Request(socket, room);
                socket.Send([0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]);
                socket.Shutdown(SocketShutdown.Send);
                while (socket.Receive(room) > 0)
                {
                    // until the client closes
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(room);
            }
        });
        bool socks = scheme == "SOCKS";
        using (HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(through.Port, socks ? "socks5" : "http", new NetworkCredential(user, password))))
        {
            for (int i = 0; i < 24; i++)
            {
                Task<string> sending = ProxyCases.AskAsync(client, "http://origin.test/", socks || !tunnel ? "1.1" : "2.0", HttpVersionPolicy.RequestVersionExact);
                while (!sending.IsCompleted)
                {
                    // (holes between what lives, so that moving it is worth the collector's while)
                    for (int hole = 0; hole < 2_000; hole++)
                    {
                        _ = new byte[100];
                    }

                    GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
                    await Task.Delay(1, ct);
                }

                Assert.Equal(socks || !tunnel ? "1.1 200 in" : "2.0 204 ", await sending);
            }

            string[] found = forms.Search();
            if (scheme == "Basic")
            {
                Assert.Equal([], found);
            }
            else
            {
                // (one of them, where it is kept)
                Assert.All(found, place => Assert.StartsWith(socks ? "the password at " : "its hash", place, StringComparison.Ordinal));
                Assert.NotEmpty(found);
            }
        }

        Assert.Equal([], forms.Search());
    }

    /// <summary>What the engine does for an upstream behind a proxy, and nothing of what comes before and behind it in a request.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="way">The way.</param>
    /// <param name="request">The request that it is made for.</param>
    /// <param name="kept">Where its options go.</param>
    /// <param name="options">The upstream's options, whole but for the proxy.</param>
    /// <param name="error">The library's refusal.</param>
    /// <returns>The upstream.</returns>
    [UnsafeAccessor(UnsafeAccessorKind.Method, Name = "CreateBehind")]
    private static extern unsafe nint CreateBehind(WorkersEngine engine, ProxyWay way, HttpRequestMessage request, WorkersEngine.KeptUpstream kept, Interop.HttpAsmUpstreamOptions* options, int* error);

    /// <summary>Makes an upstream behind a proxy, in a frame of its own.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="way">The way.</param>
    /// <param name="request">A request.</param>
    /// <param name="kept">Where its options go.</param>
    /// <returns>The upstream.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static unsafe nint Behind(WorkersEngine engine, ProxyWay way, HttpRequestMessage request, WorkersEngine.KeptUpstream kept)
    {
        var member = new Interop.HttpAsmUpstreamMember { Address = Interop.HttpAsmAddress.From(IPAddress.Loopback, way.Proxy.Port) };
        var options = new Interop.HttpAsmUpstreamOptions { Members = &member, MemberCount = 1 };
        int error;
        return CreateBehind(engine, way, request, kept, &options, &error);
    }

    /// <summary>
    /// A SOCKS user's password becomes octets on the stack of the thread whose request is the first to go that way, and the library takes a copy, which each dial sends. What a call leaves on its stack may be written over by the next one, or by none for hours: so the thread that
    /// made the upstream stands still and calls nothing while the process's memory is searched. The library's copy is all that is there, and goes with the upstream.
    /// </summary>
    [Fact]
    public void LeavesNoSocksPasswordOnTheStack()
    {
        Platform.RequireLinuxX64();
        string user = $"user{Random.Shared.Next()}", password = Convert.ToHexString(RandomNumberGenerator.GetBytes(100));
        using var forms = new HttpClientCredentialsMemoryTests.Forms(user, password, "r");
        using var engine = new WorkersEngine(new HttpAsmClientOptions { Workers = 1 }.Clone());
        var way = new ProxyWay(new ProxyServer(new Uri("socks5://127.0.0.1:9"), null), "origin.test", 80, user, password);
        using var request = new HttpRequestMessage(HttpMethod.Get, "http://origin.test/");
        var kept = new WorkersEngine.KeptUpstream(engine, new Origin(IPAddress.Loopback, 80, "origin.test"));        // (nobody ends it: it only takes what is made)
        nint made = 0;
        bool searched = false;
        var thread = new Thread(() =>
        {
            Volatile.Write(ref made, Behind(engine, way, request, kept));
            while (!Volatile.Read(ref searched))
            {
                // (no call: it would write over what this is about)
            }
        }) { IsBackground = true };
        thread.Start();
        try
        {
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref made) != 0, 20_000));
            Assert.StartsWith("the password at ", Assert.Single(forms.Search()), StringComparison.Ordinal);
            Native.UpstreamDestroy(made);
            Assert.Equal([], forms.Search());
        }
        finally
        {
            Volatile.Write(ref searched, true);
            thread.Join();
        }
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
    /// <param name="wants">What the proxy wants of a CONNECT: nothing, the right credentials, or more than anybody has.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http", "nothing")]
    [InlineData("http", "credentials")]
    [InlineData("http", "more")]
    [InlineData("socks5", "nothing")]
    public async Task EndsAHandlerNobodyDisposed(string scheme, string wants)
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
                    while (hop.ReadHead() is { } head && (wants == "more" || (wants == "credentials" && ProxyCases.Field(head, "Proxy-Authorization") != ProxyCases.Basic)))
                    {
                        hop.Send("HTTP/1.1 407 Who?\r\nProxy-Authenticate: Basic realm=\"a\"\r\nContent-Length: 0\r\n\r\n");
                    }

                    if (wants == "more")
                    {
                        return;                                             // the client closed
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
        WebProxy proxy = ProxyCases.At(through, scheme, new NetworkCredential("testusername", "testpassword"));
        Task<string> sending = Send(proxy, "https://origin.test/", pki.Root);
        string outcome = await ProxyCases.OutcomeAsync(sending);
        Assert.Equal(wants == "more" ? "HttpRequestException: ProxyTunnelError, status 407" : "GET / origin.test ", outcome);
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
