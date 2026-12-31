using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// The two addresses that a request came between: the client's (httpasm_exchange_peer; <see cref="PeerTests"/> has what TCP's alone is asked) and the server's own (httpasm_exchange_local), over every version of HTTP and either family.
/// Over QUIC a connection may move, so a request has the addresses of the moment at which it went to the program; over TCP the kernel is asked for the server's, and a connection that is closed has none.
/// </summary>
public sealed class AddressTests
{
    /// <summary>-EINVAL and -ENOTCONN.</summary>
    private const int Einval = -22, Enotconn = -107;

    /// <summary>What an exchange tells of its two ends.</summary>
    /// <param name="Peer">The client.</param>
    /// <param name="Local">The server's address that the client speaks to.</param>
    private sealed record Ends(IPEndPoint? Peer, IPEndPoint? Local);

    /// <summary>Every version of HTTP, each with addresses of either family; 127.0.0.2 is one that a server on every address is asked at and has not chosen itself.</summary>
    public static TheoryData<string, string> Ways
    {
        get
        {
            var ways = new TheoryData<string, string>();
            foreach (string over in new[] { "http/1.1", "h2c", "https/1.1", "https/2", "h3", "hq-interop" })
            {
                foreach (string address in new[] { "127.0.0.1", "127.0.0.2", "::1" })
                {
                    ways.Add(over, address);
                }
            }

            return ways;
        }
    }

    /// <summary>
    /// Every request of a connection has the client's address and port as the client's own socket says them, and the server's address that the client called, on a server that listens on all of them: the port is the server's, and ::1 comes
    /// without a scope, over QUIC as over TCP.
    /// </summary>
    /// <param name="over">The version of HTTP, and what is under it.</param>
    /// <param name="address">The address that the client calls.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task TellsBothEndsOfARequest(string over, string address)
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<Ends>();
        using var configs = new Configs(over);
        using var server = new TestServer(x =>
        {
            seen.Enqueue(Told(x));
            x.Respond(200, "ok");
        }, workers: 2, tls: configs.Tls, edit: configs.Everywhere);
        var called = new IPEndPoint(IPAddress.Parse(address), server.Port);
        IPEndPoint mine = over is "h3" or "hq-interop" ? OverQuic(over, called) : await OverTcp(over, called);
        Assert.Equal([new Ends(mine, called), new Ends(mine, called), new Ends(mine, called)], seen);
    }

    /// <summary>A link-local address belongs to an interface, whose number is its scope: both ends of a connection within this machine have it, over TCP and over QUIC.</summary>
    /// <param name="over">The version of HTTP.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http/1.1")]
    [InlineData("h3")]
    [InlineData("hq-interop")]
    public async Task TellsTheInterfaceOfALinkLocalAddress(string over)
    {
        Platform.RequireLinuxX64();
        IPAddress? address = NetworkInterface.GetAllNetworkInterfaces().Where(n => n.OperationalStatus == OperationalStatus.Up).SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Select(a => a.Address).FirstOrDefault(a => a.IsIPv6LinkLocal && a.ScopeId != 0);
        Assert.SkipWhen(address is null, "no interface of this machine has a link-local address");
        var seen = new ConcurrentQueue<Ends>();
        using var configs = new Configs(over);
        using var server = new TestServer(x =>
        {
            seen.Enqueue(Told(x));
            x.Respond(200, "ok");
        }, workers: 1, edit: configs.Everywhere);
        var called = new IPEndPoint(address, server.Port);
        IPEndPoint mine = over == "http/1.1" ? await OverTcp(over, called) : OverQuic(over, called);
        Assert.Equal((address, address), (mine.Address, called.Address));
        Assert.Equal([new Ends(mine, called), new Ends(mine, called), new Ends(mine, called)], seen);
    }

    /// <summary>
    /// A client over QUIC that goes on from another port is there from its next request on. A request that came before has the port that it came from, for as long as the program has it: the answer's thread may ask when it likes.
    /// </summary>
    [Fact]
    public void FollowsAClientThatMoves()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn);
        var held = new ConcurrentQueue<Exchange>();
        var seen = new ConcurrentQueue<Ends>();
        using var server = new TestServer(x =>
        {
            seen.Enqueue(Told(x));
            if (x.Target == "/held")
            {
                x.Defer();
                held.Enqueue(x);
                return;
            }

            x.Respond(200, x.Target);
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        IPEndPoint before = Of(client);
        ulong first = client.Send(H3Client.Request("GET", "/held"));
        client.Quic.Pump(() => !held.IsEmpty, what: "the held request");
        Assert.Equal("/here", client.Exchange(H3Client.Request("GET", "/here")).Text);

        client.Quic.Move();
        IPEndPoint behind = Of(client);
        Assert.NotEqual(before, behind);
        Assert.Equal("/there", client.Exchange(H3Client.Request("GET", "/there")).Text);

        var called = new IPEndPoint(IPAddress.Loopback, server.Port);
        Assert.Equal([new Ends(before, called), new Ends(before, called), new Ends(behind, called)], seen);
        Exchange waiting = held.Single();
        Assert.Equal(new Ends(before, called), Told(waiting));
        Assert.Equal(0, waiting.Respond(200, "late"));
        Assert.Equal("late", client.Await(first).Text);
    }

    /// <summary>
    /// A client over TCP that is gone, whose request the program has still: the connection is closed, and nobody can say at which address it was. The call says so and writes nothing; the client's own address was kept when it came, and is there still.
    /// </summary>
    /// <param name="h2">Over HTTP/2.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void KnowsNoAddressOfItsOwnOnceTheConnectionIsClosed(bool h2)
    {
        Platform.RequireLinuxX64();
        var held = new BlockingCollection<Exchange>();
        using var server = new TestServer(x =>
        {
            x.Defer();
            held.Add(x);
        }, workers: 1);
        IPEndPoint mine;
        Exchange waiting;
        var called = new IPEndPoint(IPAddress.Loopback, server.Port);
        if (h2)
        {
            using var client = new H2Connection(server.Port);
            client.SendRequest(1);
            waiting = held.TakeSoon("the request");
            mine = new IPEndPoint(IPAddress.Loopback, client.LocalPort);
            Assert.Equal(new Ends(mine, called), Told(waiting));
            client.Abort();
        }
        else
        {
            using var client = new RawConnection(server.Port);
            client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            waiting = held.TakeSoon("the request");
            mine = new IPEndPoint(IPAddress.Loopback, client.LocalPort);
            Assert.Equal(new Ends(mine, called), Told(waiting));
            client.Abort();
        }

        // (The worker hears of it in its own time.)
        Assert.True(SpinWait.SpinUntil(() => Told(waiting).Local is null, 20_000), "the closed connection has an address still");
        Assert.Equal((Enotconn, true), Refused(waiting.Pointer));
        Assert.Equal(new Ends(mine, null), Told(waiting));
        waiting.Respond(200, "to nobody");
    }

    /// <summary>
    /// Threads of the program ask at any time, while connections close and others take their descriptors' numbers: each client calls an address of its own, and no request is ever told another's.
    /// </summary>
    [Fact]
    public void NeverTellsAnotherConnectionsAddress()
    {
        Platform.RequireLinuxX64();
        const int Rounds = 4_000, Askers = 3;
        var held = new BlockingCollection<Exchange>();
        using var server = new TestServer(x =>
        {
            x.Defer();
            held.Add(x);
        }, workers: 1, edit: (ref ServerOptions o) => o.Address4 = 0);
        Exchange? asked = null;
        IPAddress? called = null;
        long answers = 0, closed = 0;
        var wrong = new ConcurrentQueue<string>();
        using var begin = new Barrier(Askers + 1);
        using var end = new Barrier(Askers + 1);
        bool over = false;
        Thread[] askers = [.. Enumerable.Range(0, Askers).Select(_ => new Thread(() =>
        {
            while (true)
            {
                begin.SignalAndWait(CancellationToken.None);
                if (over)
                {
                    return;
                }

                while (true)
                {
                    IPEndPoint? told = Told(asked!).Local;
                    if (told is null)
                    {
                        Interlocked.Increment(ref closed);
                        break;
                    }

                    Interlocked.Increment(ref answers);
                    if (!told.Address.Equals(called))
                    {
                        wrong.Enqueue($"{told.Address} for {called}");
                    }
                }

                end.SignalAndWait(CancellationToken.None);
            }
        }))];
        Array.ForEach(askers, t => t.Start());
        for (int i = 0; i < Rounds; i++)
        {
            // One client goes while the next comes: the worker takes the one's request and closes the other's descriptor in the same moments.
            called = new IPAddress([127, 1, (byte)(i >> 8), (byte)i]);
            var client = new RawConnection(server.Port, remote: called);
            client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            asked = held.TakeSoon("a request");
            begin.SignalAndWait(CancellationToken.None);
            client.Abort();
            client.Dispose();
            using var next = new RawConnection(server.Port, remote: IPAddress.Parse("127.2.0.1"));
            next.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Exchange another = held.TakeSoon("the next client's request");
            end.SignalAndWait(CancellationToken.None);
            asked.Respond(200, "to nobody");
            another.Respond(200, "ok");
            Assert.Equal(200, next.ReadResponse().Status);
        }

        over = true;
        begin.SignalAndWait(CancellationToken.None);
        Array.ForEach(askers, t => t.Join());
        Assert.Empty(wrong);
        Assert.Equal(Rounds * Askers, closed);
        Assert.True(answers > 0);
    }

    /// <summary>A request that the server promised (server push) has the addresses of the one that it was promised on, whichever thread promised it.</summary>
    /// <param name="h3">Over HTTP/3, or HTTP/2.</param>
    /// <param name="later">Promised from a thread of the program's own, behind the handler.</param>
    [Theory]
    [Trait("Heap", "checked")]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public unsafe void APromisedRequestHasTheAddressesOfItsPage(bool h3, bool later)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn);
        var seen = new ConcurrentQueue<Ends>();
        using var server = new TestServer(x =>
        {
            if (!later)
            {
                Promise(x);
                return;
            }

            x.Defer();
            new Thread(() => Promise(x)).Start();
        }, workers: 1, edit: h3 ? quic.Options() : null);
        IPEndPoint mine;
        if (h3)
        {
            using var client = new H3Client(server.Port, configure: Pushes);
            mine = Of(client);
            Assert.True(client.Connect());
            client.AllowPushes(9);
            client.AwaitControlTaken();
            Assert.Equal("page", client.Exchange(H3Client.Request("GET", "/")).Text);
            Assert.Equal("promised", client.AwaitPush(0).Text);
        }
        else
        {
            using var client = new H2Connection(server.Port);
            mine = new IPEndPoint(IPAddress.Loopback, client.LocalPort);
            client.SendRequest(1);
            Assert.Equal(200, client.ReadResponse(1).Status);
            Assert.Equal(200, client.ReadResponse(2).Status);
        }

        var called = new IPEndPoint(IPAddress.Loopback, server.Port);
        Assert.Equal([new Ends(mine, called), new Ends(mine, called)], seen);

        void Promise(Exchange page)
        {
            Exchange? promised = page.Push("GET", "/promised");
            Assert.NotNull(promised);
            seen.Enqueue(Told(page));
            seen.Enqueue(Told(promised));
            promised.Respond(200, "promised");
            page.Respond(200, "page");
        }
    }

    /// <summary>No exchange, or nowhere to write: refused, with nothing written. The kinds of connection are asked for behind that.</summary>
    /// <param name="h3">Over HTTP/3, or HTTP/1.1.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusesNothingToAskOfOrToWriteTo(bool h3)
    {
        Platform.RequireLinuxX64();
        using var configs = new Configs(h3 ? "h3" : "http/1.1");
        var seen = new ConcurrentQueue<(int Local, int Peer)>();
        using var server = new TestServer(x =>
        {
            seen.Enqueue(IntoNothing(x.Pointer));
            x.Respond(200, "ok");
        }, workers: 1, edit: configs.Everywhere);
        var called = new IPEndPoint(IPAddress.Loopback, server.Port);
        _ = h3 ? OverQuic("h3", called) : await OverTcp("http/1.1", called);
        Assert.Equal([(Einval, Einval), (Einval, Einval), (Einval, Einval)], seen);
        Assert.Equal((Einval, true), Refused(0));
        Assert.Equal((Einval, Einval), IntoNothing(0));
    }

    /// <summary>What an exchange tells of its two ends; null for an end that it does not tell.</summary>
    /// <param name="x">The exchange.</param>
    /// <returns>The ends.</returns>
    private static unsafe Ends Told(Exchange x)
    {
        HttpAsmAddress peer = PeerTests.Sentinel(), local = PeerTests.Sentinel();
        int ofPeer = Native.ExchangePeer(x.Pointer, &peer), ofLocal = Native.ExchangeLocal(x.Pointer, &local);
        return new Ends(ofPeer == 0 ? peer.ToEndPoint() : null, ofLocal == 0 ? local.ToEndPoint() : null);
    }

    /// <summary>An exchange that tells no address of the server's.</summary>
    /// <param name="exchange">The exchange, or 0.</param>
    /// <returns>The library's answer, and whether nothing was written.</returns>
    private static unsafe (int Answer, bool Untouched) Refused(nint exchange)
    {
        HttpAsmAddress local = PeerTests.Sentinel();
        int answer = Native.ExchangeLocal(exchange, &local);
        return (answer, PeerTests.IsSentinel(local));
    }

    /// <summary>Both calls with nowhere to write.</summary>
    /// <param name="exchange">The exchange, or 0.</param>
    /// <returns>Their answers.</returns>
    private static unsafe (int Local, int Peer) IntoNothing(nint exchange) => (Native.ExchangeLocal(exchange, null), Native.ExchangePeer(exchange, null));

    /// <summary>A client's own address, as its socket has it.</summary>
    /// <param name="client">The client.</param>
    /// <returns>The address.</returns>
    private static IPEndPoint Of(H3Client client) => (IPEndPoint)client.Quic.Socket.LocalEndPoint!;

    /// <summary>A client's QUIC configuration that lets the server open streams for its pushes.</summary>
    /// <param name="config">The configuration.</param>
    private static unsafe void Pushes(QuicConfig* config) => config->Params.InitialMaxStreamsUni = 10;

    /// <summary>Asks three times over one connection of TCP.</summary>
    /// <param name="over">The version of HTTP, and whether TLS is under it.</param>
    /// <param name="server">Where to.</param>
    /// <returns>The client's own address, as its socket had it.</returns>
    private static async Task<IPEndPoint> OverTcp(string over, IPEndPoint server)
    {
        var mine = new ConcurrentQueue<IPEndPoint>();
        using var handler = new SocketsHttpHandler
        {
            SslOptions = { RemoteCertificateValidationCallback = static (_, _, _, _) => true },
            ConnectCallback = async (_, cancelled) =>
            {
                var socket = new Socket(server.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await socket.ConnectAsync(server, cancelled);
                mine.Enqueue((IPEndPoint)socket.LocalEndPoint!);
                return new NetworkStream(socket, ownsSocket: true);
            },
        };
        using var client = new HttpClient(handler)
        {
            DefaultRequestVersion = over is "h2c" or "https/2" ? HttpVersion.Version20 : HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        for (int i = 0; i < 3; i++)
        {
            string answer = await client.GetStringAsync(new Uri($"{(over.StartsWith("https", StringComparison.Ordinal) ? "https" : "http")}://localhost:{server.Port}/"), TestContext.Current.CancellationToken);
            Assert.Equal("ok", answer);
        }

        return Assert.Single(mine);
    }

    /// <summary>Asks three times over one connection of QUIC.</summary>
    /// <param name="over">"h3" or "hq-interop".</param>
    /// <param name="server">Where to.</param>
    /// <returns>The client's own address, as its socket has it.</returns>
    private static IPEndPoint OverQuic(string over, IPEndPoint server)
    {
        if (over == "h3")
        {
            using var client = new H3Client(server.Port, at: server.Address);
            Assert.True(client.Connect());
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal("ok", client.Exchange(H3Client.Request("GET", "/")).Text);
            }

            return Of(client);
        }

        using var world = new QuicWorld(Protocols.List(QuicServerConfig.HqInterop));
        using var old = new QuicUdpClient(world, server.Port, ipv6: server.AddressFamily == AddressFamily.InterNetworkV6, at: server.Address);
        Assert.True(old.Connect());
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal("ok"u8.ToArray(), old.Get("/").Body);
        }

        return (IPEndPoint)old.Socket.LocalEndPoint!;
    }

    /// <summary>What a server needs for a version of HTTP.</summary>
    private sealed class Configs : IDisposable
    {
        /// <summary>QUIC's configuration, or null.</summary>
        private readonly QuicServerConfig? quic;

        /// <summary>Makes them.</summary>
        /// <param name="over">The version, as <see cref="Ways"/> names it.</param>
        public Configs(string over)
        {
            Tls = over.StartsWith("https", StringComparison.Ordinal) ? HttpsServerTests.Config() : null;
            quic = over is "h3" or "hq-interop" ? new QuicServerConfig(protocols: [over]) : null;
        }

        /// <summary>TLS over TCP, or null.</summary>
        public HttpsConfig? Tls { get; }

        /// <summary>A server on every address of both families, with QUIC where it is asked for.</summary>
        /// <param name="options">The options.</param>
        public void Everywhere(ref ServerOptions options)
        {
            quic?.Options()(ref options);
            options.Address4 = 0;
            options.Flags |= ServerIo.Ipv4 | ServerIo.Ipv6;
        }

        /// <summary>Frees them. The server has to be gone.</summary>
        public void Dispose()
        {
            Tls?.Dispose();
            quic?.Dispose();
        }
    }
}
