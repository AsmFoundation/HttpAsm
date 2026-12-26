using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Where the handler's requests go, as <see cref="HttpConnectionHandler"/> tells its engine: an origin is found once and kept for the next requests to the same place, and what is kept is never another place's, nor an address
/// whose time is over, nor what a request's own Host header or a proxy made of it. The engine here is a list of what it was told; that the engines find their connections by it is every other test's.
/// </summary>
public sealed class HttpClientPlacesTests
{
    /// <summary>The run's token.</summary>
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>An engine that carries nothing: it keeps the origins it is told of, and answers 200, or whatever a test wants of a request.</summary>
    /// <param name="answer">Says how a request ends that may throw; null: with a 200.</param>
    /// <param name="speaksHttp2">Whether it speaks more than HTTP/1.1.</param>
    private sealed class ToldEngine(Func<HttpRequestMessage, HttpResponseMessage>? answer = null, bool speaksHttp2 = true) : EngineOfATest
    {
        /// <summary>The origins, in the order of the requests.</summary>
        public ConcurrentQueue<Origin> Told { get; } = new();

        /// <summary>The last one.</summary>
        public Origin Last => Told.Last();

        /// <inheritdoc/>
        public override bool SpeaksHttp2 => speaksHttp2;

        /// <summary>Whether connections are open to every origin that it was told of.</summary>
        public bool IsOpenWhereItWas { get; set; }

        /// <inheritdoc/>
        public override bool IsOpen(Origin origin) => IsOpenWhereItWas && Told.Contains(origin);

        /// <summary>Notes the origin and answers.</summary>
        /// <param name="request">The request.</param>
        /// <param name="origin">Where it goes.</param>
        /// <param name="pool">Unused.</param>
        /// <param name="hop">Unused.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>The answer, or its failure.</returns>
        public override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, OriginPool pool, RequestHop? hop, CancellationToken cancellationToken)
        {
            Told.Enqueue(origin);
            await Task.Yield();                                             // (as an engine's answer comes: later, on another thread)
            return answer?.Invoke(request) ?? new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request };
        }
    }

    /// <summary>A resolver that knows every name, counts how often each is asked for, and has a clock of its own.</summary>
    private sealed class Names
    {
        /// <summary>The names asked for, in their order.</summary>
        public ConcurrentQueue<string> Asked { get; } = new();

        /// <summary>What a name's address is made of besides the name: another number is another address for all of them.</summary>
        public byte Moved { get; set; }

        /// <summary>The time, in milliseconds.</summary>
        public long Now { get; set; } = 1_000;

        /// <summary>The resolver, for one handler.</summary>
        public HostResolver Resolver { get; }

        /// <summary>A resolver that has been asked nothing.</summary>
        public Names() => Resolver = new HostResolver((name, _) =>
        {
            Asked.Enqueue(name);
            return Task.FromResult<IPAddress[]>([AddressOf(name)]);
        }, () => Now) { Patience = Timeout.InfiniteTimeSpan };

        /// <summary>The address that it gives a name.</summary>
        /// <param name="name">The name.</param>
        /// <returns>The address: always the same one for a name, and different ones for the names of these tests, until <see cref="Moved"/> says another number.</returns>
        public IPAddress AddressOf(string name)
        {
            int sum = 0;
            foreach (char letter in name)
            {
                sum = (sum * 31 + letter) & 0xFFFF;
            }

            return new IPAddress([10, Moved, (byte)(sum >> 8), (byte)sum]);
        }
    }

    /// <summary>What an engine throws whose dial nobody took.</summary>
    /// <returns>The exception, for a test's engine to throw.</returns>
    private static HttpRequestException NobodyThere() => new(HttpRequestError.ConnectionError, "nobody is there");

    /// <summary>Sends a GET through a stage.</summary>
    /// <param name="stage">The stage.</param>
    /// <param name="uri">Its URI, made into a new <see cref="Uri"/> each time, as most programs do.</param>
    /// <param name="host">Its own Host header, or null.</param>
    /// <param name="version">Its version.</param>
    /// <param name="policy">What other versions it allows.</param>
    /// <returns>When it was answered.</returns>
    private static async Task SendAsync(HttpMessageHandlerStage stage, string uri, string? host = null, string version = "1.1", HttpVersionPolicy policy = HttpVersionPolicy.RequestVersionOrLower)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(uri)) { Version = Version.Parse(version), VersionPolicy = policy };
        request.Headers.Host = host;
        using HttpResponseMessage answer = await stage.SendAsync(request, async: true, Token);
    }

    // ------------------------------------------------------------------------------------------------- one place

    /// <summary>
    /// The second request to a place is told the very origin that the first one was, though its URI is another object; and the origin says what the URI says, whatever form its host has: a name, one that is not ASCII, an address of either family.
    /// </summary>
    /// <param name="uri">The URI.</param>
    /// <param name="address">What is dialled; null for the address of <paramref name="host"/>.</param>
    /// <param name="port">The port.</param>
    /// <param name="authority">The Host field's value.</param>
    /// <param name="host">The host that a certificate must name.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http://a.example/x", null, 80, "a.example", "a.example")]
    [InlineData("https://a.example/x", null, 443, "a.example", "a.example")]
    [InlineData("https://A.Example:8443/x", null, 8443, "a.example:8443", "a.example")]
    [InlineData("http://bücher.example:81/x", null, 81, "xn--bcher-kva.example:81", "xn--bcher-kva.example")]
    [InlineData("http://127.0.0.1:8080/x", "127.0.0.1", 8080, "127.0.0.1:8080", "127.0.0.1")]
    [InlineData("https://[2001:DB8::1]/x", "2001:db8::1", 443, "[2001:db8::1]", "[2001:db8::1]")]
    [InlineData("http://[::1]:8080/x", "::1", 8080, "[::1]:8080", "[::1]")]
    public async Task TellsTheNextRequestTheSameOrigin(string uri, string? address, int port, string authority, string host)
    {
        var names = new Names();
        using var engine = new ToldEngine();
        using var stage = new HttpConnectionHandler(engine, names.Resolver, proxy: null, proxyCredentials: null);
        for (int i = 0; i < 3; i++)
        {
            await SendAsync(stage, uri);
        }

        bool tls = uri.StartsWith("https", StringComparison.Ordinal);
        Origin first = engine.Told.First();
        Assert.Equal(new Origin(address is null ? names.AddressOf(host) : IPAddress.Parse(address), (ushort)port, authority, tls, host, HostIsAddress: address is not null), first);
        Assert.All(engine.Told, origin => Assert.Same(first, origin));
        Assert.Equal(3, engine.Told.Count);
        Assert.Equal(address is null ? [host] : [], names.Asked);
    }

    /// <summary>
    /// Places that differ in one thing alone - the scheme, the port, the host, the versions that the request allows - are apart, however their requests come one after the other; and the blocking engine, which speaks HTTP/1.1 alone, is told that of
    /// a request that asks for more and allows it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsPlacesApart()
    {
        var names = new Names();
        using var engine = new ToldEngine();
        using var stage = new HttpConnectionHandler(engine, names.Resolver, proxy: null, proxyCredentials: null);
        (string Uri, string Version, HttpVersionPolicy Policy, ProtocolKind Kind)[] places =
        [
            ("http://a.example:8080/", "1.1", HttpVersionPolicy.RequestVersionOrLower, ProtocolKind.Http11),
            ("https://a.example:8080/", "1.1", HttpVersionPolicy.RequestVersionOrLower, ProtocolKind.Http11),
            ("https://a.example:8081/", "1.1", HttpVersionPolicy.RequestVersionOrLower, ProtocolKind.Http11),
            ("https://a.example:8144/", "1.1", HttpVersionPolicy.RequestVersionOrLower, ProtocolKind.Http11),              // (64 past 8080: in the same slot)
            ("https://b.example:8080/", "1.1", HttpVersionPolicy.RequestVersionOrLower, ProtocolKind.Http11),
            ("https://10.0.0.1:8080/", "1.1", HttpVersionPolicy.RequestVersionOrLower, ProtocolKind.Http11),
            ("https://a.example:8080/", "2.0", HttpVersionPolicy.RequestVersionOrLower, ProtocolKind.Either),
            ("https://a.example:8080/", "2.0", HttpVersionPolicy.RequestVersionExact, ProtocolKind.Http2),
            ("https://a.example:8080/", "2.0", HttpVersionPolicy.RequestVersionOrHigher, ProtocolKind.Http3Or2),
            ("https://a.example:8080/", "3.0", HttpVersionPolicy.RequestVersionExact, ProtocolKind.Http3),
            ("https://a.example:8080/", "3.0", HttpVersionPolicy.RequestVersionOrLower, ProtocolKind.Any),
            ("http://a.example:8080/", "2.0", HttpVersionPolicy.RequestVersionExact, ProtocolKind.Http2),
        ];
        for (int round = 0; round < 3; round++)
        {
            foreach ((string uri, string version, HttpVersionPolicy policy, ProtocolKind kind) in places)
            {
                await SendAsync(stage, uri, version: version, policy: policy);
                var asked = new Uri(uri);
                bool literal = asked.HostNameType == UriHostNameType.IPv4;
                Assert.Equal(new Origin(literal ? IPAddress.Parse(asked.Host) : names.AddressOf(asked.Host), (ushort)asked.Port, asked.Authority, asked.Scheme == "https", asked.Host, literal, kind), engine.Last);
            }
        }

        Assert.Equal(places.Length, engine.Told.Distinct().Count());
        Assert.Equal(["a.example", "b.example"], names.Asked);

        using var blocking = new ToldEngine(speaksHttp2: false);
        using var over = new HttpConnectionHandler(blocking, names.Resolver, proxy: null, proxyCredentials: null);
        await SendAsync(over, "https://a.example/", version: "3.0");
        await SendAsync(over, "https://a.example/");
        Assert.Equal(ProtocolKind.Http11, blocking.Told.First().Kind);
        Assert.Same(blocking.Told.First(), blocking.Last);
        await Assert.ThrowsAsync<NotSupportedException>(() => SendAsync(over, "https://a.example/", version: "2.0", policy: HttpVersionPolicy.RequestVersionExact));
    }

    /// <summary>
    /// A program that goes to more places than are kept is told the right one each time, one request after the other and many at once: a place that takes over another one's slot never lends it its origin.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task IsRightAboutMorePlacesThanItKeeps()
    {
        var names = new Names();
        using var engine = new ToldEngine();
        using var stage = new HttpConnectionHandler(engine, names.Resolver, proxy: null, proxyCredentials: null);
        string[] hosts = [.. Enumerable.Range(0, 300).Select(i => string.Create(CultureInfo.InvariantCulture, $"service-{i}.example"))];
        for (int round = 0; round < 2; round++)
        {
            foreach (string host in hosts)
            {
                await SendAsync(stage, $"http://{host}/");
                Assert.Equal((host, names.AddressOf(host)), (engine.Last.Host, engine.Last.Address));
            }
        }

        // (each name was looked up once: a place that lost its slot finds the address that its name has still)
        Assert.Equal(hosts, names.Asked);

        // Each answer brings its request: what the engine is told with it must be that request's.
        var wrong = new ConcurrentQueue<string>();
        using var crowded = new CheckingEngine((request, origin) =>
        {
            if (origin.Host != request.RequestUri!.Host || !origin.Address.Equals(names.AddressOf(origin.Host)) || origin.Port != request.RequestUri.Port)
            {
                wrong.Enqueue($"{request.RequestUri} was sent to {origin}");
            }
        });
        using var shared = new HttpConnectionHandler(crowded, names.Resolver, proxy: null, proxyCredentials: null);
        await Task.WhenAll(Enumerable.Range(0, 8).Select(task => Task.Run(async () =>
        {
            for (int i = 0; i < 3_000; i++)
            {
                await SendAsync(shared, $"http://{hosts[(i * (task + 1)) % 150]}:{80 + (i % 3)}/");
            }
        }, Token)));
        Assert.Empty(wrong);
    }

    /// <summary>An engine that looks at each request beside the origin it came with.</summary>
    /// <param name="check">The look.</param>
    private sealed class CheckingEngine(Action<HttpRequestMessage, Origin> check) : EngineOfATest
    {
        /// <summary>Looks, and answers 200.</summary>
        /// <param name="request">The request.</param>
        /// <param name="origin">Where it goes.</param>
        /// <param name="pool">Unused.</param>
        /// <param name="hop">Unused.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>The answer.</returns>
        public override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, OriginPool pool, RequestHop? hop, CancellationToken cancellationToken)
        {
            check(request, origin);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request });
        }
    }

    // ------------------------------------------------------------------------------------------------- and its address

    /// <summary>
    /// A name's address holds for a minute (<see cref="HostResolver.Lifetime"/>), counted from its lookup and not from the request that kept its place: then it is looked up again. Where that brings the same address, the origin is the same object
    /// still, by which its engine finds the connections; where it brings another one, the next request goes there.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LooksANameUpAgainAfterItsMinute()
    {
        var names = new Names();
        using var engine = new ToldEngine();
        using var stage = new HttpConnectionHandler(engine, names.Resolver, proxy: null, proxyCredentials: null);
        await SendAsync(stage, "http://a.example/");
        Origin first = engine.Last;

        // Another port of the same name, half a minute later: its place is new, its address is half a minute old.
        names.Now += 30_000;
        await SendAsync(stage, "http://a.example:81/");
        names.Now += 29_999;
        await SendAsync(stage, "http://a.example/");
        await SendAsync(stage, "http://a.example:81/");
        Assert.Single(names.Asked);

        names.Now += 1;                                                     // the minute is over
        await SendAsync(stage, "http://a.example/");
        Assert.Equal(2, names.Asked.Count);
        Assert.Same(first, engine.Last);
        await SendAsync(stage, "http://a.example:81/");
        Assert.Equal(2, names.Asked.Count);

        names.Now += 60_000;
        names.Moved = 1;
        await SendAsync(stage, "http://a.example/");
        await SendAsync(stage, "http://a.example:81/");
        Assert.Equal(3, names.Asked.Count);
        Assert.All(engine.Told.TakeLast(2), origin => Assert.Equal(names.AddressOf("a.example"), origin.Address));
        Assert.NotEqual(first, engine.Told.SkipLast(1).Last());
    }

    /// <summary>
    /// A request whose connections are open goes over them when its name's minute is over, and waits for no name server: the name is looked up beside it, and the next request goes where that leads. One that would have to open a connection waits for the answer. So it is without a proxy, behind
    /// one, whose own name it is, and behind one of SOCKS 4, which is told the server's address too.
    /// </summary>
    /// <param name="scheme">The proxy's scheme; "" for none.</param>
    /// <param name="looked">The names that are looked up.</param>
    /// <param name="host">The Host header that the requests have, over https, where it says whose certificate is asked for: their connections are found by that name too. Null for none, over http.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("", "a.example", null)]
    [InlineData("", "a.example", "b.example")]
    [InlineData("http", "proxy.example", null)]
    [InlineData("http", "proxy.example", "b.example")]
    [InlineData("socks5", "proxy.example", null)]
    [InlineData("socks4", "proxy.example a.example", null)]
    [InlineData("socks4", "proxy.example a.example", "b.example")]
    public async Task WaitsForNoNameWhereConnectionsAreOpen(string scheme, string looked, string? host)
    {
        TimeSpan soon = TimeSpan.FromSeconds(20);
        long now = 0;
        byte moved = 0;
        Task speaks = Task.CompletedTask;
        var asked = new ConcurrentQueue<string>();
        var names = new HostResolver(async (name, _) =>
        {
            asked.Enqueue(name);
            await Volatile.Read(ref speaks);
            return [new IPAddress([10, moved, 0, (byte)name.Length])];
        }, () => Volatile.Read(ref now)) { Patience = soon };
        using var engine = new ToldEngine();
        using var stage = new HttpConnectionHandler(engine, names, scheme.Length == 0 ? null : new WebProxy(new Uri($"{scheme}://proxy.example:1080")), proxyCredentials: null);
        Task AskAsync() => SendAsync(stage, host is null ? "http://a.example/" : "https://a.example/", host);
        await AskAsync();
        Origin first = engine.Last;
        Assert.Equal(looked, string.Join(' ', asked));

        // The names lead elsewhere now, but the name server takes its time.
        var silence = new TaskCompletionSource();
        Volatile.Write(ref speaks, silence.Task);
        moved = 1;
        Interlocked.Add(ref now, 60_000);
        engine.IsOpenWhereItWas = true;
        for (int second = 0; second < 3; second++)
        {
            await AskAsync().WaitAsync(soon, Token);
            await AskAsync().WaitAsync(soon, Token);
            Interlocked.Add(ref now, 1_000);
        }

        Assert.All(engine.Told, origin => Assert.Equal(first, origin));
        HttpClientDisposeTests.Until(() => asked.Count == 2 * looked.Split(' ').Length, "not every name that leads there was asked for beside the requests, once");
        engine.IsOpenWhereItWas = false;
        Task waits = AskAsync();
        await Task.Delay(50, Token);
        Assert.False(waits.IsCompleted);
        silence.SetResult();
        await waits.WaitAsync(soon, Token);
        Assert.Equal(first with { Address = new IPAddress([10, 1, .. first.Address.GetAddressBytes()[2..]]), Way = first.Way is { Host: "10.0.0.9" } way ? way with { Host = "10.1.0.9" } : first.Way }, engine.Last);
        Assert.Equal([.. looked.Split(' ').SelectMany(name => new[] { name, name }).Order()], asked.Order());      // (each twice; two that run beside a request have no order)
    }

    /// <summary>
    /// A server that moved: its name leads to another address, and its name server takes a while to say so. A request that has to open a connection waits for that, over every handler, and does not go where the server was. One whose connection is open goes over it, as long as that is; ours leaves
    /// it with the next request behind the lookup, where .NET's stays until the connection ends.
    /// </summary>
    /// <param name="which">.NET's handler, or one of our engines.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task FollowsAServerThatMoved(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        // (one listener is both servers: it says at which address of the loopback it was reached)
        using var server = new RawUpstream((socket, _) =>
        {
            byte[] address = Encoding.ASCII.GetBytes(((IPEndPoint)socket.LocalEndPoint!).Address.ToString());
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> _rest))
            {
                // (It says in its answer that it closes: .NET's handler goes by that alone, whatever its request asked for, and its next request met the close itself, once in twenty runs of all tests.)
                bool closes = head.Contains("Connection: close", StringComparison.OrdinalIgnoreCase);
                socket.Send([.. "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n"u8, .. closes ? "Connection: close\r\n\r\n"u8 : "\r\n"u8, .. address]);
                if (closes)
                {
                    break;
                }
            }
        }, IPAddress.Any);
        long now = 0;
        IPAddress at = IPAddress.Parse("127.0.0.2");
        int lookups = 0;
        async Task<IPAddress[]> LookUpAsync(string name, CancellationToken token)
        {
            if (Interlocked.Increment(ref lookups) > 1)
            {
                await Task.Delay(300, token);
            }

            return [Volatile.Read(ref at)];
        }

        var names = new HostResolver(LookUpAsync, () => Volatile.Read(ref now));
        HttpAsmClientOptions options = new HttpAsmClientOptions { Workers = 1 }.Clone();
        using IClientEngine engine = which == SideBySideHandler.Blocking ? new BlockingEngine(options, names) : new WorkersEngine(options, names);
        using var stage = new HttpConnectionHandler(engine, names, proxy: null, proxyCredentials: null);
        using var dotNet = new HttpMessageInvoker(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (context, token) =>
            {
                IPAddress address = (await LookUpAsync(context.DnsEndPoint.Host, token))[0];
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(address, context.DnsEndPoint.Port, token);
                return new NetworkStream(socket, ownsSocket: true);
            },
        });
        async Task<string> AskAsync(bool close)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://a.example:{server.Port}/");
            request.Headers.ConnectionClose = close ? true : null;
            Task<HttpResponseMessage> sending = which == SideBySideHandler.DotNet ? dotNet.SendAsync(request, Token) : stage.SendAsync(request, async: true, Token).AsTask();
            using HttpResponseMessage answer = await sending.WaitAsync(TimeSpan.FromSeconds(20), Token);
            return await answer.Content.ReadAsStringAsync(Token);
        }

        void Moves(string to)
        {
            Volatile.Write(ref at, IPAddress.Parse(to));
            Interlocked.Add(ref now, 60_000);
        }

        Assert.Equal("127.0.0.2", await AskAsync(close: true));
        Moves("127.0.0.3");
        if (which != SideBySideHandler.DotNet)
        {
            await ProxyCases.UntilAsync(() => !engine.IsOpen(new Origin(IPAddress.Parse("127.0.0.2"), (ushort)server.Port, $"a.example:{server.Port}", Host: "a.example")), "the connection closed on this side too");
        }

        Assert.Equal("127.0.0.3", await AskAsync(close: false));
        Moves("127.0.0.4");
        Assert.Equal("127.0.0.3", await AskAsync(close: false));
        if (which == SideBySideHandler.DotNet)
        {
            Assert.Equal("127.0.0.3", await AskAsync(close: false));
            return;
        }

        await ProxyCases.UntilAsync(() => names.Known("a.example") is { } known && known.Address.Equals(IPAddress.Parse("127.0.0.4")), "the lookup beside the last request");
        Assert.Equal("127.0.0.4", await AskAsync(close: false));
        Assert.Equal((3, 3), (lookups, server.Connections));
    }

    /// <summary>
    /// A name of three servers whose answer has another one first each time it is asked, as balanced services have it: a program whose connection stands goes on over that, over every handler. (Until 2026-12-25 ours opened a new one each minute, to the first address of each answer.)
    /// </summary>
    /// <param name="which">.NET's handler, or one of our engines.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task KeepsItsConnectionWhileItsNameTurns(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var server = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string _head, out List<byte> _rest))
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
            }
        }, IPAddress.Any);
        long now = 0;
        int lookups = 0;
        Task<IPAddress[]> LookUpAsync(string name, CancellationToken token)
        {
            int first = Interlocked.Increment(ref lookups);
            return Task.FromResult<IPAddress[]>([.. Enumerable.Range(first, 3).Select(n => new IPAddress([127, 0, 0, (byte)(2 + n % 3)]))]);
        }

        var names = new HostResolver(LookUpAsync, () => Volatile.Read(ref now));
        HttpAsmClientOptions options = new HttpAsmClientOptions { Workers = 1 }.Clone();
        using IClientEngine engine = which == SideBySideHandler.Blocking ? new BlockingEngine(options, names) : new WorkersEngine(options, names);
        using var stage = new HttpConnectionHandler(engine, names, proxy: null, proxyCredentials: null);
        using var dotNet = new HttpMessageInvoker(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (context, token) =>
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(await LookUpAsync(context.DnsEndPoint.Host, token), context.DnsEndPoint.Port, token);
                return new NetworkStream(socket, ownsSocket: true);
            },
        });
        for (int minute = 0; minute < 8; minute++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://a.example:{server.Port}/");
            Task<HttpResponseMessage> sending = which == SideBySideHandler.DotNet ? dotNet.SendAsync(request, Token) : stage.SendAsync(request, async: true, Token).AsTask();
            using HttpResponseMessage answer = await sending.WaitAsync(TimeSpan.FromSeconds(20), Token);
            Assert.Equal("ok", await answer.Content.ReadAsStringAsync(Token));
            while (names.IsLookingUp("a.example"))
            {
                await Task.Delay(1, Token);
            }

            Interlocked.Add(ref now, 60_000);
        }

        Assert.Equal((which == SideBySideHandler.DotNet ? 1 : 8, 1), (lookups, server.Connections));
    }

    /// <summary>
    /// A program whose connection stands goes on whatever becomes of its server's name, as it does over .NET's handler, which asks for a name where it connects and at no other time; ours asks once a minute. (Until 2026-12-25 every request failed from the end of the name's minute on,
    /// for as long as the name server was out, or waited with it.) Where there is no such name any more, the first request that has to connect says so, over each handler.
    /// </summary>
    /// <param name="which">.NET's handler, or one of our engines.</param>
    /// <param name="fault">What the name server says once the connection stands: that it cannot say, or that there is no such name; null where it says nothing at all.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, SocketError.TryAgain)]
    [InlineData(SideBySideHandler.DotNet, SocketError.HostNotFound)]
    [InlineData(SideBySideHandler.DotNet, null)]
    [InlineData(SideBySideHandler.Workers, SocketError.TryAgain)]
    [InlineData(SideBySideHandler.Workers, SocketError.HostNotFound)]
    [InlineData(SideBySideHandler.Workers, null)]
    [InlineData(SideBySideHandler.Blocking, SocketError.TryAgain)]
    [InlineData(SideBySideHandler.Blocking, SocketError.HostNotFound)]
    [InlineData(SideBySideHandler.Blocking, null)]
    public async Task GoesOnWhateverBecomesOfItsServersName(SideBySideHandler which, SocketError? fault)
    {
        Platform.RequireLinuxX64();
        using var server = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> _rest))
            {
                // (It says that it closes: .NET's handler goes by the answer alone, and sent the last request over the connection that was closing, once in dozens of runs of all tests.)
                bool closes = head.Contains("Connection: close", StringComparison.OrdinalIgnoreCase);
                socket.Send([.. "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"u8, .. closes ? "Connection: close\r\n\r\nok"u8 : "\r\nok"u8]);
                if (closes)
                {
                    break;
                }
            }
        });
        long now = 0;
        Task<IPAddress[]> says = Task.FromResult<IPAddress[]>([IPAddress.Loopback]);
        var names = new HostResolver((_, _) => Volatile.Read(ref says), () => Volatile.Read(ref now));
        HttpAsmClientOptions options = new HttpAsmClientOptions { Workers = 1 }.Clone();
        using IClientEngine engine = which == SideBySideHandler.Blocking ? new BlockingEngine(options, names) : new WorkersEngine(options, names);
        using var stage = new HttpConnectionHandler(engine, names, proxy: null, proxyCredentials: null);
        using var dotNet = new HttpMessageInvoker(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (context, token) =>
            {
                IPAddress address = (await Volatile.Read(ref says).WaitAsync(token))[0];
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(address, context.DnsEndPoint.Port, token);
                return new NetworkStream(socket, ownsSocket: true);
            },
        });

        async Task<string> AskAsync(bool close)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://a.example:{server.Port}/");
            request.Headers.ConnectionClose = close ? true : null;
            Task<HttpResponseMessage> sending = which == SideBySideHandler.DotNet ? dotNet.SendAsync(request, Token) : stage.SendAsync(request, async: true, Token).AsTask();
            using HttpResponseMessage answer = await sending.WaitAsync(TimeSpan.FromSeconds(20), Token);
            return await answer.Content.ReadAsStringAsync(Token);
        }

        for (int i = 0; i < 6; i++)
        {
            Assert.Equal("ok", await AskAsync(close: i == 5));

            // The name server is out from now on, or knows the name no more, and a minute passes before each request.
            Volatile.Write(ref says, fault is { } error ? Task.FromException<IPAddress[]>(new SocketException((int)error)) : new TaskCompletionSource<IPAddress[]>().Task);
            while (fault is not null && names.IsLookingUp("a.example"))
            {
                await Task.Delay(1, Token);
            }

            Interlocked.Add(ref now, 60_000);
            engine.Pools.Look();                                            // (which lets go of the addresses that nobody needs)
        }

        Assert.Equal(1, server.Connections);
        if (fault == SocketError.HostNotFound)
        {
            await ProxyCases.UntilAsync(() => !engine.IsOpen(new Origin(IPAddress.Loopback, (ushort)server.Port, $"a.example:{server.Port}", Host: "a.example")), "the connection closed on this side too");
            HttpRequestException none = await Assert.ThrowsAsync<HttpRequestException>(() => AskAsync(close: false));
            Assert.Equal((HttpRequestError.NameResolutionError, 1), (none.HttpRequestError, server.Connections));
        }
    }

    /// <summary>
    /// One of two connections ends with an answer that no client can read, and the name server says nothing by then: the next requests go over the other one, and wait for no name, over each handler. (Until 2026-12-25 ours forgot a name's address with every request that failed, and whoever came
    /// next waited for the name server, for 1.8 seconds where that was out.)
    /// </summary>
    /// <param name="which">.NET's handler, or one of our engines.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task GoesOnBesideARequestThatFailed(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var both = new Barrier(2);
        using var server = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> _rest))
            {
                if (head.StartsWith("GET /broken ", StringComparison.Ordinal))
                {
                    socket.Send("NONSENSE\r\n\r\n"u8.ToArray());
                    break;
                }

                if (head.StartsWith("GET /both ", StringComparison.Ordinal))
                {
                    both.SignalAndWait(TimeSpan.FromSeconds(20), Token);    // (so that two connections are open)
                }

                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
            }
        });
        Task<IPAddress[]> says = Task.FromResult<IPAddress[]>([IPAddress.Loopback]);
        var names = new HostResolver((_, _) => Volatile.Read(ref says), () => 0) { Patience = Timeout.InfiniteTimeSpan };
        HttpAsmClientOptions options = new HttpAsmClientOptions { Workers = 1 }.Clone();
        using IClientEngine engine = which == SideBySideHandler.Blocking ? new BlockingEngine(options, names) : new WorkersEngine(options, names);
        using var stage = new HttpConnectionHandler(engine, names, proxy: null, proxyCredentials: null);
        using var dotNet = new HttpMessageInvoker(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectCallback = async (context, token) =>
            {
                IPAddress address = (await Volatile.Read(ref says).WaitAsync(token))[0];
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
                await socket.ConnectAsync(address, context.DnsEndPoint.Port, token);
                return new NetworkStream(socket, ownsSocket: true);
            },
        });

        async Task<string> AskAsync(string path)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://a.example:{server.Port}{path}");
            Task<HttpResponseMessage> sending = which == SideBySideHandler.DotNet ? dotNet.SendAsync(request, Token) : stage.SendAsync(request, async: true, Token).AsTask();
            using HttpResponseMessage answer = await sending.WaitAsync(TimeSpan.FromSeconds(20), Token);
            return await answer.Content.ReadAsStringAsync(Token);
        }

        Assert.All(await Task.WhenAll(AskAsync("/both"), AskAsync("/both")), answer => Assert.Equal("ok", answer));
        Volatile.Write(ref says, new TaskCompletionSource<IPAddress[]>().Task);
        HttpRequestException broken = await Assert.ThrowsAsync<HttpRequestException>(() => AskAsync("/broken"));
        Assert.Equal(HttpRequestError.InvalidResponse, broken.HttpRequestError);
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal("ok", await AskAsync("/"));
        }

        Assert.Equal(2, server.Connections);
    }

    /// <summary>
    /// A request that failed ends its name's minute. Where it had reached the server, or the proxy, the next one goes on over what is open there, whatever the name server takes, and the one behind the lookup goes where the name leads now. Where nobody could connect, everybody waits for the lookup; and so does,
    /// behind either, who has to connect.
    /// </summary>
    /// <param name="failure">How it fails; null: the time of its connect passed.</param>
    /// <param name="reached">Whether that says that it had a connection.</param>
    /// <param name="scheme">The proxy's scheme; "" for none.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpRequestError.ResponseEnded, true, "")]
    [InlineData(HttpRequestError.InvalidResponse, true, "")]
    [InlineData(HttpRequestError.HttpProtocolError, true, "")]
    [InlineData(HttpRequestError.ConfigurationLimitExceeded, true, "")]
    [InlineData(HttpRequestError.Unknown, true, "")]
    [InlineData(HttpRequestError.ConnectionError, false, "")]
    [InlineData(HttpRequestError.SecureConnectionError, false, "")]
    [InlineData(null, false, "")]
    [InlineData(HttpRequestError.ProxyTunnelError, true, "http")]
    [InlineData(HttpRequestError.ConnectionError, false, "http")]
    [InlineData(HttpRequestError.ProxyTunnelError, true, "socks4")]
    [InlineData(HttpRequestError.ConnectionError, false, "socks4")]
    public async Task AsksForANameAgainBehindAFailure(HttpRequestError? failure, bool reached, string scheme)
    {
        TimeSpan soon = TimeSpan.FromSeconds(20);
        byte moved = 0;
        Task speaks = Task.CompletedTask;
        var names = new HostResolver(async (name, _) =>
        {
            await Volatile.Read(ref speaks);
            return [new IPAddress([10, moved, 0, (byte)name.Length])];
        }, () => 0) { Patience = Timeout.InfiniteTimeSpan };
        bool fails = false;
        Exception Failed() => failure is { } kind ? new HttpRequestException(kind, "it failed") : new TaskCanceledException("it took too long", new TimeoutException());
        using var engine = new ToldEngine(request => fails ? throw Failed() : new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request });
        using var stage = new HttpConnectionHandler(engine, names, scheme.Length == 0 ? null : new WebProxy(new Uri($"{scheme}://proxy.example:1080")), proxyCredentials: null);
        string uri = scheme == "http" ? "https://a.example/" : "http://a.example/";     // (what goes through a tunnel of the proxy's)
        foreach (bool open in (bool[])[true, false])
        {
            await SendAsync(stage, uri);
            Origin first = engine.Last;
            var silence = new TaskCompletionSource();
            Volatile.Write(ref speaks, silence.Task);
            moved++;
            fails = true;
            Assert.NotNull(await Record.ExceptionAsync(() => SendAsync(stage, uri)));
            fails = false;
            Assert.Equal(first, engine.Last);

            engine.IsOpenWhereItWas = open;
            Task next = SendAsync(stage, uri);
            if (reached && open)
            {
                await next.WaitAsync(soon, Token);
                Assert.Equal(first, engine.Last);
            }
            else
            {
                await Task.Delay(50, Token);
                Assert.False(next.IsCompleted);
            }

            silence.SetResult();
            await next.WaitAsync(soon, Token);
            while (names.IsLookingUp("a.example") || names.IsLookingUp("proxy.example"))
            {
                await Task.Delay(1, Token);
            }

            await SendAsync(stage, uri).WaitAsync(soon, Token);
            Assert.Equal(new IPAddress([10, moved, .. first.Address.GetAddressBytes()[2..]]), engine.Last.Address);
            Assert.Equal(scheme == "socks4" ? $"10.{moved}.0.9" : first.Way?.Host, engine.Last.Way?.Host);
        }
    }

    /// <summary>
    /// The time that a program gives its connects holds for the lookup of a name too, which is where the way to a server begins: where a name server says nothing, the request ends when it passed, with the exception of every connect whose time passed. (Until 2026-12-25
    /// the system's resolver alone said when, after ten seconds and more.)
    /// </summary>
    /// <param name="ours">Our stage, or .NET's handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EndsALookupWithTheTimeOfAConnect(bool ours)
    {
        TimeSpan time = TimeSpan.FromMilliseconds(100);
        var silence = new TaskCompletionSource<IPAddress[]>();
        using var engine = new ToldEngine();
        using var stage = new HttpConnectionHandler(engine, new HostResolver((_, _) => silence.Task, limit: time), proxy: null, proxyCredentials: null);
        using var dotNet = new HttpMessageInvoker(new SocketsHttpHandler
        {
            UseProxy = false,
            ConnectTimeout = time,
            ConnectCallback = async (_, token) =>
            {
                await silence.Task.WaitAsync(token);
                return Stream.Null;
            },
        });
        using var request = new HttpRequestMessage(HttpMethod.Get, "http://a.example/");
        Task<HttpResponseMessage> sending = ours ? stage.SendAsync(request, async: true, Token).AsTask() : dotNet.SendAsync(request, Token);
        TaskCanceledException late = await Assert.ThrowsAsync<TaskCanceledException>(() => sending.WaitAsync(TimeSpan.FromSeconds(20), Token));
        Assert.IsType<TimeoutException>(late.InnerException);
        Assert.Empty(engine.Told);

        // (what a handler gives its resolver)
        using var handler = new HttpAsmHandler(new HttpAsmClientOptions { ConnectTimeout = time, ConnectionLifetime = TimeSpan.FromMinutes(2) });
        Assert.Equal((time, 120_000), (handler.Names.Limit, handler.Names.ConnectionsMs));
    }

    /// <summary>
    /// A request that could not connect forgets its name's address, and with it every place that was made of it - its other ports, its other protocols -, and no other name's. An address literal has nothing to look up.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ForgetsEveryPlaceOfANameWhoseRequestFailed()
    {
        var names = new Names();
        bool fails = false;
        using var engine = new ToldEngine(request => fails
            ? throw NobodyThere()
            : new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request });
        using var stage = new HttpConnectionHandler(engine, names.Resolver, proxy: null, proxyCredentials: null);
        string[] uris = ["http://a.example/", "https://a.example/", "http://a.example:81/", "http://b.example/", "http://10.0.0.1/"];
        foreach (string uri in uris)
        {
            await SendAsync(stage, uri);
        }

        Assert.Equal(["a.example", "b.example"], names.Asked);

        fails = true;
        await Assert.ThrowsAsync<HttpRequestException>(() => SendAsync(stage, "http://a.example/"));
        await Assert.ThrowsAsync<HttpRequestException>(() => SendAsync(stage, "http://10.0.0.1/"));
        fails = false;
        names.Moved = 1;
        foreach (string uri in uris.Skip(1))
        {
            await SendAsync(stage, uri);
        }

        Assert.Equal(["a.example", "b.example", "a.example"], names.Asked);
        Assert.Equal([new IPAddress([10, 1, .. names.AddressOf("a.example").GetAddressBytes()[2..]]), new IPAddress([10, 1, .. names.AddressOf("a.example").GetAddressBytes()[2..]])],
            engine.Told.TakeLast(4).Take(2).Select(origin => origin.Address));
    }

    /// <summary>
    /// The look at an answer comes behind the engine's failures: where a redirect's next hop fails, it is that hop's name that is forgotten, and not the one whose answer led there; and the answer that led there is disposed.
    /// </summary>
    /// <param name="codings">Whether the codings' stage is there too.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ForgetsTheHopThatFailedAlone(bool codings)
    {
        var names = new Names();
        var left = new ConcurrentQueue<string>();
        using var engine = new ToldEngine(request =>
        {
            if (request.RequestUri!.Host == "b.example")
            {
                throw NobodyThere();
            }

            var moved = new HttpResponseMessage(HttpStatusCode.Found) { RequestMessage = request, Content = new NotedContent(() => left.Enqueue(request.RequestUri.Host)) };
            moved.Headers.TryAddWithoutValidation("Location", "http://b.example/");
            return moved;
        });
        using var connection = new HttpConnectionHandler(engine, names.Resolver, proxy: null, proxyCredentials: null);
        var redirects = new RedirectHandler(50, connection, disableAuthOnRedirect: false);
        var stage = new AnswerStage(connection, redirects, codings ? new DecompressionHandler(DecompressionMethods.All, chosen: false, redirects) : null);

        for (int time = 1; time <= 2; time++)
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => SendAsync(stage, "http://a.example/"));
            Assert.Equal(["a.example", .. Enumerable.Repeat("b.example", time)], names.Asked);
            Assert.Equal(Enumerable.Repeat("a.example", time), left);
        }
    }

    /// <summary>A content that says when it is disposed.</summary>
    /// <param name="disposed">Hears of it.</param>
    private sealed class NotedContent(Action disposed) : ByteArrayContent([])
    {
        /// <summary>Says so.</summary>
        /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                disposed();
            }

            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// An address with a zone is not kept: the zone names one of the machine's interfaces, and the next request may find another one under that name. The origin is made anew each time, and equal while nothing changed.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task FindsAnAddressWithAZoneAnew()
    {
        using var engine = new ToldEngine();
        using var stage = new HttpConnectionHandler(engine, new HostResolver(), proxy: null, proxyCredentials: null);
        await SendAsync(stage, "http://[fe80::1%251]/");
        await SendAsync(stage, "http://[fe80::1%251]/");
        await SendAsync(stage, "http://[fe80::1%252]/");
        Origin[] told = [.. engine.Told];
        Assert.NotSame(told[0], told[1]);
        Assert.Equal(told[0], told[1]);
        Assert.Equal([1, 1, 2], told.Select(origin => origin.Address.ScopeId));
    }

    // ------------------------------------------------------------------------------------------------- what is a request's own

    /// <summary>
    /// Over https a request's own Host header says whose certificate is asked for: that is this request's and nobody else's, neither the next one's without a header nor the next one's with another. Over http it says nothing of where a request goes.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsNoRequestsOwnHost()
    {
        var names = new Names();
        using var engine = new ToldEngine();
        using var stage = new HttpConnectionHandler(engine, names.Resolver, proxy: null, proxyCredentials: null);
        string?[] hosts = ["b.example", null, "c.example:444", "10.0.0.9", null, "b.example"];
        foreach (string? host in hosts)
        {
            await SendAsync(stage, "https://a.example/", host);
        }

        Assert.Equal([("b.example", false), ("a.example", false), ("c.example", false), ("10.0.0.9", true), ("a.example", false), ("b.example", false)], engine.Told.Select(origin => (origin.Host, origin.HostIsAddress)));
        Assert.All(engine.Told, origin => Assert.Equal((names.AddressOf("a.example"), "a.example"), (origin.Address, origin.Authority)));
        Assert.Same(engine.Told.ElementAt(1), engine.Told.ElementAt(4));
        Assert.Single(names.Asked);

        await SendAsync(stage, "http://a.example/", "b.example");
        await SendAsync(stage, "http://a.example/");
        Assert.Same(engine.Told.ElementAt(6), engine.Told.ElementAt(7));
        Assert.Equal("a.example", engine.Last.Host);
    }

    /// <summary>
    /// The proxy is asked for each request, once, and what it says holds for that request: one that goes directly goes where the last direct one went, and none that a proxy stands before is told a direct origin that was kept, nor the other way round.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AsksTheProxyForEachRequest()
    {
        var names = new Names();
        var proxy = new WaveringProxy(new Uri("http://proxy.example:3128"));
        using var engine = new ToldEngine();
        using var stage = new HttpConnectionHandler(engine, names.Resolver, proxy, proxyCredentials: null);
        for (int i = 0; i < 6; i++)
        {
            proxy.StandsBefore = i % 2 != 0;
            await SendAsync(stage, "http://a.example/");
        }

        Origin[] told = [.. engine.Told];
        Assert.Equal(6, proxy.Asked);
        Assert.Equal([false, true, false, true, false, true], told.Select(origin => origin.Way is not null));
        Assert.Same(told[0], told[2]);
        Assert.Same(told[0], told[4]);
        Assert.Equal((names.AddressOf("proxy.example"), (ushort)3128, "a.example"), (told[1].Address, told[1].Port, told[1].Authority));
        Assert.Equal(["a.example", "proxy.example"], names.Asked);
    }

    /// <summary>
    /// A failure behind a proxy that looks the server's name up itself says nothing of the address that this side has for that name, from requests that go there directly: they go on by it, and the proxy's own name alone is looked up again.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LeavesTheServersNameToItsProxy()
    {
        var names = new Names();
        var proxy = new WaveringProxy(new Uri("http://proxy.example:3128"));
        bool fails = false;
        using var engine = new ToldEngine(request => fails ? throw NobodyThere() : new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request });
        using var stage = new HttpConnectionHandler(engine, names.Resolver, proxy, proxyCredentials: null);
        await AskAsync(through: false);
        fails = true;
        Assert.IsType<HttpRequestException>(await Record.ExceptionAsync(() => AskAsync(through: true)));
        fails = false;
        await AskAsync(through: false);
        await AskAsync(through: true);
        Assert.Equal(["a.example", "proxy.example", "proxy.example"], names.Asked);

        Task AskAsync(bool through)
        {
            proxy.StandsBefore = through;
            return SendAsync(stage, "http://a.example/");
        }
    }

    /// <summary>
    /// What the blocking engine says of its connections: one that a request has for itself is somebody's who is connected there, and none that another request could go over; one that idles is both; one that its server closed behind an answer is neither. One that idled past its time is none to go over,
    /// though nobody has closed it yet; and once the engine's next look has, nobody is connected there any more.
    /// </summary>
    /// <returns>The test.</returns>
    /// <remarks>Such an engine looks as often as every half of the time that a connection may idle, from the first request on: every two seconds here. Its second request takes a second, so that connection's time is over in the middle between two looks.</remarks>
    [Fact]
    public async Task KnowsWhoseConnectionsAreOpen()
    {
        Platform.RequireLinuxX64();
        using var goes = new ManualResetEventSlim();
        using var server = new ScriptedUpstream(request =>
        {
            if (request.Target == "/closes")
            {
                return UpstreamReply.Raw("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", close: true);
            }

            goes.Wait(20_000);
            return UpstreamReply.Ok("ok");
        });
        using var engine = new BlockingEngine(new HttpAsmClientOptions { IdleTimeout = TimeSpan.FromSeconds(4) }, new HostResolver());
        var origin = new Origin(IPAddress.Loopback, (ushort)server.Port, $"127.0.0.1:{server.Port}");
        (bool ForARequest, bool ForAnybody) Open() => (engine.IsOpen(origin), engine.Pools.IsOpenAt(IPAddress.Loopback));
        Assert.Equal((false, false), Open());

        using var first = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{server.Port}/closes");
        (await engine.SendAsync(first, origin, null, Token)).Dispose();
        Assert.True(engine.Pools.Has(origin));                              // (the place is there still, and no look has gone through it yet)
        Assert.Equal((false, false), Open());

        using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{server.Port}/");
        Task<HttpResponseMessage> asked = Task.Run(() => engine.SendAsync(request, origin, null, Token), Token);      // (it blocks whoever asks)
        await ProxyCases.UntilAsync(() => server.Requests.Count == 2, "the second request");
        Assert.Equal((false, true), Open());
        await Task.Delay(1_000, Token);
        goes.Set();
        using HttpResponseMessage answer = await asked;
        Assert.Equal((true, true), Open());

        await ProxyCases.UntilAsync(() => !engine.IsOpen(origin), "the connection past its time");
        Assert.Equal((false, true), Open());
        await ProxyCases.UntilAsync(() => !engine.Pools.IsOpenAt(IPAddress.Loopback), "the connection closed");
    }

    /// <summary>A proxy that stands before a server, or not, as a test says.</summary>
    /// <param name="uri">Its URI.</param>
    private sealed class WaveringProxy(Uri uri) : IWebProxy
    {
        /// <summary>Whether it stands before every server now.</summary>
        public bool StandsBefore { get; set; }

        /// <summary>How often it was asked.</summary>
        public int Asked { get; private set; }

        /// <summary>None.</summary>
        public ICredentials? Credentials { get; set; }

        /// <summary>It.</summary>
        /// <param name="destination">Unused.</param>
        /// <returns>Its URI.</returns>
        public Uri GetProxy(Uri destination) => uri;

        /// <summary>Whether a request goes directly.</summary>
        /// <param name="host">Unused.</param>
        /// <returns>What the test said.</returns>
        public bool IsBypassed(Uri host)
        {
            Asked++;
            return !StandsBefore;
        }
    }

    // ------------------------------------------------------------------------------------------------- the origin itself

    /// <summary>
    /// Origins are equal by what they were made of, with one hash for equal ones, computed when it is first asked for: so a copy that differs in one member never has its original's, whether that was computed before or not, and one that is changed
    /// back has it again.
    /// </summary>
    /// <param name="before">Whether the original's hash was asked for before it is copied.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AChangedCopyIsAnotherOrigin(bool before)
    {
        var way = new ProxyWay(new ProxyServer(new Uri("socks5://127.0.0.1:1080"), null), "a.example", 443, "user", "password");
        var origin = new Origin(IPAddress.Loopback, 443, "a.example", Tls: true, Host: "a.example", HostIsAddress: false, ProtocolKind.Either, way);
        if (before)
        {
            _ = origin.GetHashCode();
        }

        Func<Origin, Origin>[] changes =
        [
            o => o with { Address = IPAddress.IPv6Loopback }, o => o with { Port = 444 }, o => o with { Authority = "b.example" }, o => o with { Tls = false }, o => o with { Host = "b.example" },
            o => o with { HostIsAddress = true }, o => o with { Kind = ProtocolKind.Http11 }, o => o with { Way = null }, o => o with { Way = way with { User = "another" } },
        ];
        foreach (Func<Origin, Origin> change in changes)
        {
            Origin changed = change(origin);
            Assert.NotEqual(origin, changed);
            Assert.False(origin == changed);
            Assert.NotEqual(origin.GetHashCode(), changed.GetHashCode());
            Origin back = changed with
            {
                Address = IPAddress.Loopback, Port = 443, Authority = "a.example", Tls = true, Host = "a.example", HostIsAddress = false, Kind = ProtocolKind.Either, Way = way with { User = "user" },
            };
            Assert.NotSame(origin, back);
            Assert.Equal(origin, back);
            Assert.Equal(origin.GetHashCode(), back.GetHashCode());
        }

        Assert.False(origin.Equals(null));
        Assert.DoesNotContain("password", origin.ToString(), StringComparison.Ordinal);
    }

    /// <summary>What http origins behind one HTTP proxy share their connections by leaves out which of them it is; behind a tunnel, and without a proxy, it is the origin itself, no copy of it.</summary>
    [Fact]
    public void SharesAProxysConnectionsAlone()
    {
        var proxy = new ProxyServer(new Uri("http://127.0.0.1:3128"), null);
        var a = new Origin(IPAddress.Loopback, 3128, "a.example", Way: new ProxyWay(proxy));
        Origin b = a with { Authority = "b.example" };
        Assert.NotEqual(a, b);
        Assert.Equal(a.Pool, b.Pool);
        Assert.Equal(a.Pool.GetHashCode(), b.Pool.GetHashCode());

        Origin tunnel = a with { Way = new ProxyWay(proxy, "a.example", 443) };
        Assert.Same(tunnel, tunnel.Pool);
        Origin direct = a with { Way = null };
        Assert.Same(direct, direct.Pool);
    }
}
