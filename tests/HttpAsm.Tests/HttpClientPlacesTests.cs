using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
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
    private sealed class ToldEngine(Func<HttpRequestMessage, HttpResponseMessage>? answer = null, bool speaksHttp2 = true) : IClientEngine
    {
        /// <summary>The origins, in the order of the requests.</summary>
        public ConcurrentQueue<Origin> Told { get; } = new();

        /// <summary>The last one.</summary>
        public Origin Last => Told.Last();

        /// <inheritdoc/>
        public bool SpeaksHttp2 => speaksHttp2;

        /// <inheritdoc/>
        public bool GoesThroughProxies => true;

        /// <summary>Notes the origin and answers.</summary>
        /// <param name="request">The request.</param>
        /// <param name="origin">Where it goes.</param>
        /// <param name="hop">Unused.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>The answer, or its failure.</returns>
        public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, RequestHop? hop, CancellationToken cancellationToken)
        {
            Told.Enqueue(origin);
            await Task.Yield();                                             // (as an engine's answer comes: later, on another thread)
            return answer?.Invoke(request) ?? new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request };
        }

        /// <summary>It holds nothing.</summary>
        public void Dispose()
        {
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
    private sealed class CheckingEngine(Action<HttpRequestMessage, Origin> check) : IClientEngine
    {
        /// <inheritdoc/>
        public bool SpeaksHttp2 => true;

        /// <inheritdoc/>
        public bool GoesThroughProxies => true;

        /// <summary>Looks, and answers 200.</summary>
        /// <param name="request">The request.</param>
        /// <param name="origin">Where it goes.</param>
        /// <param name="hop">Unused.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>The answer.</returns>
        public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, RequestHop? hop, CancellationToken cancellationToken)
        {
            check(request, origin);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request });
        }

        /// <summary>It holds nothing.</summary>
        public void Dispose()
        {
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
    /// A program whose connection stands goes on while the name server is out, as it does over .NET's handler, which asks for a name where it connects and at no other time; ours asks once a minute. (Until 2026-12-25 every request failed from the end of the name's minute on,
    /// for as long as the name server was out, or waited with it.)
    /// </summary>
    /// <param name="which">.NET's handler, or one of our engines.</param>
    /// <param name="silent">Whether the name server says nothing at all, rather than that it cannot say.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.Workers, true)]
    [InlineData(SideBySideHandler.Blocking, false)]
    [InlineData(SideBySideHandler.Blocking, true)]
    public async Task GoesOnWhileItsNameServerIsOut(SideBySideHandler which, bool silent)
    {
        Platform.RequireLinuxX64();
        using var server = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string _head, out List<byte> _rest))
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
            }
        });
        long now = 0;
        Task<IPAddress[]> says = Task.FromResult<IPAddress[]>([IPAddress.Loopback]);
        var names = new HostResolver((_, _) => Volatile.Read(ref says), () => Volatile.Read(ref now));
        HttpAsmClientOptions options = new HttpAsmClientOptions { Workers = 1 }.Clone();
        using IClientEngine engine = which == SideBySideHandler.Blocking ? new BlockingEngine(options) : new WorkersEngine(options, names);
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

        for (int i = 0; i < 4; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://a.example:{server.Port}/{i}");
            Task<HttpResponseMessage> sending = which == SideBySideHandler.DotNet ? dotNet.SendAsync(request, Token) : stage.SendAsync(request, async: true, Token).AsTask();
            using HttpResponseMessage answer = await sending.WaitAsync(TimeSpan.FromSeconds(20), Token);
            Assert.Equal("ok", await answer.Content.ReadAsStringAsync(Token));

            // The name server is out from now on, and a minute passes before each request.
            Volatile.Write(ref says, silent ? new TaskCompletionSource<IPAddress[]>().Task : Task.FromException<IPAddress[]>(new SocketException((int)SocketError.TryAgain)));
            Interlocked.Add(ref now, 60_000);
        }

        Assert.Equal(1, server.Connections);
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
        using var handler = new HttpAsmHandler(new HttpAsmClientOptions { ConnectTimeout = time });
        Assert.Equal(time, handler.Names.Limit);
    }

    /// <summary>
    /// A request that failed forgets its name's address, and with it every place that was made of it - its other ports, its other protocols -, and no other name's. An address literal has nothing to look up.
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
