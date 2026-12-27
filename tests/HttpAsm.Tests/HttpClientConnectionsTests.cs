using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) How many connections a program's requests take over HTTP/1.1, the same for .NET's handler and for both engines of ours: one after the other, a redirect's hops among them,
/// they keep to one, however many workers the engine has; and as many at once as there are idle connections open none. <see cref="UpstreamIdleTests"/> has the rule under it. And a program's limit on them holds.
/// </summary>
public sealed class HttpClientConnectionsTests
{
    /// <summary>Who sends the requests (public: a theory's parameter).</summary>
    public enum Sender
    {
        /// <summary>.NET's own handler.</summary>
        DotNet,

        /// <summary>The blocking engine.</summary>
        Blocking,

        /// <summary>The workers engine, with one worker.</summary>
        OneWorker,

        /// <summary>... with four.</summary>
        FourWorkers,

        /// <summary>... with twenty: more than the counts one look takes in.</summary>
        TwentyWorkers,

        /// <summary>... as many as a program gets that says nothing of it.</summary>
        Workers,
    }

    /// <summary>How requests come to a server of HTTP/1.1 (public: a theory's parameter).</summary>
    public enum Way
    {
        /// <summary>http.</summary>
        InTheClear,

        /// <summary>http, through a proxy that reads the requests, to five servers by turns: the connections to it are all there are.</summary>
        ThroughAProxy,

        /// <summary>https, asked for as HTTP/1.1.</summary>
        OverTls,

        /// <summary>https, asked for as HTTP/2 or lower: TLS says which.</summary>
        AsHttp2OrLower,

        /// <summary>https, asked for as HTTP/3 or lower, which nobody speaks there.</summary>
        AsHttp3OrLower,
    }

    /// <summary>A client on a handler with a program's defaults.</summary>
    /// <param name="sender">Which.</param>
    /// <returns>It.</returns>
    private static HttpClient Client(Sender sender) => new(sender switch
    {
        Sender.DotNet => new SocketsHttpHandler { UseProxy = false },
        Sender.Blocking => new HttpAsmHandler(new HttpAsmClientOptions { Engine = HttpAsmClientEngine.Blocking }),
        _ => new HttpAsmHandler(new HttpAsmClientOptions { Workers = WorkersOf(sender) }),
    });

    /// <summary>How many workers a sender has.</summary>
    /// <param name="sender">Which.</param>
    /// <returns>The option's value.</returns>
    internal static int WorkersOf(Sender sender) => sender switch { Sender.OneWorker => 1, Sender.FourWorkers => 4, Sender.TwentyWorkers => 20, _ => 0 };

    /// <summary>A client whose program limits its connections, whichever handler it has.</summary>
    /// <param name="sender">Which.</param>
    /// <param name="limit">MaxConnectionsPerServer.</param>
    /// <param name="way">How it reaches its server, or null: in the clear.</param>
    /// <param name="port">The server's port, for a proxy.</param>
    /// <param name="pki">What signed the server's certificate.</param>
    /// <returns>It.</returns>
    private static HttpClient Limited(Sender sender, int limit, Way way = Way.InTheClear, int port = 0, TlsTestPki? pki = null)
    {
        HttpClient client = ProxyCases.Client(sender switch { Sender.DotNet => SideBySideHandler.DotNet, Sender.Blocking => SideBySideHandler.Blocking, _ => SideBySideHandler.Workers },
            way == Way.ThroughAProxy ? ProxyCases.At(port) : null, pki?.Root, handler => handler.MaxConnectionsPerServer = limit, options => options.Workers = WorkersOf(sender));
        client.DefaultRequestVersion = way switch { Way.AsHttp2OrLower => HttpVersion.Version20, Way.AsHttp3OrLower => HttpVersion.Version30, _ => HttpVersion.Version11 };
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower;
        return client;
    }

    /// <summary>A server of HTTP/1.1 that counts the connections open to it, over a socket or over TLS.</summary>
    /// <param name="holds">How long it takes for each answer, ms.</param>
    /// <param name="all">How many connections have to be open before the first answer goes out: so a client that may have them needs them, however long its machine takes. One that opens fewer has its answers after ten seconds, and is told by the count.</param>
    private sealed class Counting(int holds, int all = 1) : IDisposable
    {
        /// <summary>Set once as many were open.</summary>
        private readonly ManualResetEventSlim _full = new();

        /// <summary>The connections open now.</summary>
        private int _open;

        /// <summary>The most that were open at once.</summary>
        private int _most;

        /// <summary><see cref="_most"/>.</summary>
        internal int Most => Volatile.Read(ref _most);

        /// <summary><see cref="_open"/>.</summary>
        internal int Open => Volatile.Read(ref _open);

        /// <summary>Lets an event stream end.</summary>
        internal ManualResetEventSlim Ends { get; } = new();

        /// <inheritdoc/>
        public void Dispose()
        {
            Ends.Dispose();
            _full.Dispose();
        }

        /// <summary>Serves a connection to its end: "ok" for each request, and "/events" a content that goes on until <see cref="Ends"/>.</summary>
        /// <param name="stream">The connection.</param>
        internal void Serve(Stream stream)
        {
            int open = Interlocked.Increment(ref _open);
            for (int most = Most; open > most && Interlocked.CompareExchange(ref _most, open, most) != most; most = Most)
            {
            }

            if (open >= all)
            {
                _full.Set();
            }

            try
            {
                var head = new List<byte>();
                byte[] buffer = new byte[4096];
                for (int got = stream.Read(buffer); got > 0; got = stream.Read(buffer))
                {
                    head.AddRange(buffer.AsSpan(0, got));
                    if (!System.Runtime.InteropServices.CollectionsMarshal.AsSpan(head).EndsWith("\r\n\r\n"u8))
                    {
                        continue;
                    }

                    if (System.Text.Encoding.Latin1.GetString([.. head]).Split(' ', 3)[1].EndsWith("/events", StringComparison.Ordinal))
                    {
                        stream.Write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n"u8);
                        Ends.Wait(60_000);
                        stream.Write("0\r\n\r\n"u8);
                    }
                    else
                    {
                        _full.Wait(10_000);
                        Thread.Sleep(holds);
                        stream.Write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
                    }

                    head.Clear();
                }
            }
            finally
            {
                Interlocked.Decrement(ref _open);
            }
        }
    }

    /// <summary>Every sender, with every way that it goes and some limits: below the number of workers, not a multiple of it, and above.</summary>
    /// <returns>They.</returns>
    public static TheoryData<Sender, Way, int> Limits()
    {
        var cases = new TheoryData<Sender, Way, int>();
        foreach (Way way in Enum.GetValues<Way>())
        {
            foreach (int limit in new[] { 1, 2, 7, 30 })
            {
                foreach (Sender sender in new[] { Sender.DotNet, Sender.Blocking, Sender.OneWorker, Sender.FourWorkers, Sender.TwentyWorkers })
                {
                    // (the blocking engine goes through no proxy, and .NET's pool gives it no thirty threads at once)
                    if (sender != Sender.Blocking || (way != Way.ThroughAProxy && limit < 30))
                    {
                        cases.Add(sender, way, limit);
                    }
                }
            }
        }

        // (64 for each of four workers: a share each then)
        cases.Add(Sender.DotNet, Way.InTheClear, 256);
        cases.Add(Sender.FourWorkers, Way.InTheClear, 256);
        return cases;
    }

    /// <summary>
    /// A program's limit on its connections holds, however many workers there are and however its requests come to HTTP/1.1, and all of it is used: two bursts of more requests than it allows at once, none answered before that many connections are open, have as many as it says, no more and no fewer. (Until
    /// 2026-12-25 every worker had one at the least: sixteen where one was allowed, for a program with a worker on each of 16 CPUs.)
    /// </summary>
    /// <param name="sender">Who sends them.</param>
    /// <param name="way">How they come to HTTP/1.1.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Limits))]
    public async Task KeepsToTheLimitOfItsProgram(Sender sender, Way way, int limit)
    {
        Platform.RequireLinuxX64();
        CancellationToken token = TestContext.Current.CancellationToken;
        using var counting = new Counting(holds: 5, all: limit);
        bool secure = way is not (Way.InTheClear or Way.ThroughAProxy);
        using TlsTestPki? pki = secure ? new TlsTestPki() : null;
        using var plain = secure ? null : new RawUpstream((socket, _) =>
        {
            using var stream = new NetworkStream(socket);
            counting.Serve(stream);
        });
        using var tls = pki is null ? null : new TlsOrigin(pki.Server, connection => counting.Serve(connection.Stream), alpn: [SslApplicationProtocol.Http11]);
        int port = plain?.Port ?? tls!.Port;
        using HttpClient client = Limited(sender, limit, way, port, pki);
        for (int burst = 0; burst < 2; burst++)
        {
            string[] answers = await Task.WhenAll(Enumerable.Range(0, (limit * 2) + 5).Select(i => client.GetStringAsync(way switch
            {
                Way.InTheClear => $"http://127.0.0.1:{port}/",
                Way.ThroughAProxy => $"http://n{i % 5}.example/",
                _ => $"https://localhost:{port}/",
            }, token)));
            Assert.All(answers, answer => Assert.Equal("ok", answer));
            Assert.Equal((limit, limit), (counting.Most, plain?.Connections ?? tls!.Connections));
        }

        Assert.Empty(tls?.Failures ?? []);
    }

    /// <summary>
    /// Where the workers share an origin's connections, the requests to a server that may speak HTTP/2 are one worker's until its first answer says that it speaks HTTP/1.1. What was opened for them closes with them then, and does not idle beside the connections that the workers have from
    /// there on: else there were up to twice as many as the program allows.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ClosesWhatItOpenedBeforeTheServerChose()
    {
        Platform.RequireLinuxX64();
        const int Burst = 10;
        CancellationToken token = TestContext.Current.CancellationToken;
        using var counting = new Counting(holds: 0, all: Burst);
        using var pki = new TlsTestPki();
        using var server = new TlsOrigin(pki.Server, connection => counting.Serve(connection.Stream), alpn: [SslApplicationProtocol.Http11]);
        using HttpClient client = Limited(Sender.FourWorkers, 4 * 64, Way.AsHttp2OrLower, pki: pki);
        async Task AskAsync() => Assert.All(await Task.WhenAll(Enumerable.Range(0, Burst).Select(_ => client.GetStringAsync($"https://localhost:{server.Port}/", token))), answer => Assert.Equal("ok", answer));
        await AskAsync();
        Assert.Equal(Burst, server.Connections);
        await ProxyCases.UntilAsync(() => counting.Open == 0, "the end of the connections from before");
        await AskAsync();
        await Task.Delay(300, token);
        Assert.InRange(server.Connections, Burst + 1, 2 * Burst);
        Assert.Equal(server.Connections - Burst, counting.Open);                    // the later ones are kept, every one of them
        Assert.Empty(server.Failures);
    }

    /// <summary>
    /// Answers that last - event streams, a content that nobody reads - hold a connection each, and no request waits for one of those while there is room: 200 requests, one after the other and then all at once, go over what is left. (Until 2026-12-25 each worker had its share of a low
    /// limit: a request that was handed to one whose share an event stream held waited as long as that.)
    /// </summary>
    /// <param name="sender">Who sends them.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(Sender.DotNet, 2)]
    [InlineData(Sender.Blocking, 2)]
    [InlineData(Sender.OneWorker, 2)]
    [InlineData(Sender.FourWorkers, 2)]
    [InlineData(Sender.TwentyWorkers, 2)]
    [InlineData(Sender.DotNet, 9)]
    [InlineData(Sender.FourWorkers, 9)]
    [InlineData(Sender.TwentyWorkers, 9)]
    public async Task WaitsForNoAnswerThatLasts(Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        CancellationToken token = TestContext.Current.CancellationToken;
        using var counting = new Counting(holds: 0);
        using var server = new RawUpstream((socket, _) =>
        {
            using var stream = new NetworkStream(socket);
            counting.Serve(stream);
        });
        using HttpClient client = Limited(sender, limit);
        client.BaseAddress = new Uri($"http://127.0.0.1:{server.Port}");
        Task<string>[] last;
        if (sender == Sender.Blocking)
        {
            last = [.. Enumerable.Range(1, limit - 1).Select(_ => client.GetStringAsync("/events", token))];       // (it hands no answer over before its end)
        }
        else
        {
            last = [.. (await Task.WhenAll(Enumerable.Range(1, limit - 1).Select(_ => client.GetAsync("/events", HttpCompletionOption.ResponseHeadersRead, token)))).Select(async response =>
            {
                using (response)
                {
                    return await response.Content.ReadAsStringAsync(token);
                }
            })];
        }

        await ProxyCases.UntilAsync(() => server.Connections == limit - 1, "the answers that last");
        for (int i = 0; i < 200; i++)
        {
            Assert.Equal("ok", await client.GetStringAsync("/", token));
        }

        if (sender != Sender.Blocking)                  // (.NET's pool gives it no two hundred threads at once)
        {
            Assert.All(await Task.WhenAll(Enumerable.Range(0, 200).Select(_ => client.GetStringAsync("/", token))), answer => Assert.Equal("ok", answer));
        }

        Assert.Equal(limit, server.Connections);
        counting.Ends.Set();
        Assert.All(await Task.WhenAll(last), content => Assert.Equal("one", content));
    }

    /// <summary>
    /// HTTP/2 with a connection for each of four workers (Http2ConnectionPerWorker), which a limit below four does not give: the origin has one connection then, as without that option. And where a request allows HTTP/1.1 as well, whose connections the limit has to count, it takes a
    /// limit that gives each worker a share. So it is where HTTP/3 was asked for too, which this server does not speak.
    /// </summary>
    /// <param name="limit">The limit.</param>
    /// <param name="version">The version that is asked for.</param>
    /// <param name="exact">Whether nothing but that version will do.</param>
    /// <param name="connections">The connections that sixteen requests at once have.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(3, "2.0", true, 1)]
    [InlineData(4, "2.0", true, 4)]
    [InlineData(int.MaxValue, "2.0", true, 4)]
    [InlineData(4, "2.0", false, 1)]
    [InlineData((4 * 64) - 1, "2.0", false, 1)]
    [InlineData(4 * 64, "2.0", false, 4)]
    [InlineData(int.MaxValue, "2.0", false, 4)]
    [InlineData(4, "3.0", false, 1)]
    [InlineData((4 * 64) - 1, "3.0", false, 1)]
    [InlineData(4 * 64, "3.0", false, 4)]
    public async Task GivesEachWorkerAConnectionWhereTheLimitDoes(int limit, string version, bool exact, int connections)
    {
        Platform.RequireLinuxX64();
        CancellationToken token = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                Thread.Sleep(20);
                peer.Respond(request.Stream, 200, "ok"u8.ToArray());
            }
        }, tls: _ => UpstreamH2TlsTests.Engine(HttpClientHttp3Tests.CredentialOf(pki), "h2"));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 4,
            Http2ConnectionPerWorker = true,
            MaxConnectionsPerOrigin = limit,
            Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] },
        }))
        {
            DefaultRequestVersion = Version.Parse(version),
            DefaultVersionPolicy = exact ? HttpVersionPolicy.RequestVersionExact : HttpVersionPolicy.RequestVersionOrLower,
        };
        for (int burst = 0; burst < 3; burst++)
        {
            string[] answers = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => client.GetStringAsync($"https://localhost:{origin.Port}/", token)));
            Assert.All(answers, answer => Assert.Equal("ok", answer));
        }

        Assert.Equal(connections, origin.Connections);
        origin.AssertNoFailures();
    }

    /// <summary>
    /// A server sends its HTTP/2 connection away (GOAWAY, as nginx does after a thousand requests) with an answer on it that lasts, an event stream's, and the program allows one connection: what it asks next is answered over another at once, with .NET's
    /// handler, whose limit counts HTTP/1.1's connections, and with ours. (With ours every request waited for the end of that answer until 2026-12-27.)
    /// </summary>
    /// <param name="sender">Who sends them.</param>
    /// <param name="exact">HTTP/2 or nothing; else what the server chooses over TLS.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(Sender.DotNet, false)]
    [InlineData(Sender.DotNet, true)]
    [InlineData(Sender.OneWorker, false)]
    [InlineData(Sender.OneWorker, true)]
    [InlineData(Sender.FourWorkers, false)]
    [InlineData(Sender.FourWorkers, true)]
    public async Task AsksOnWhileAnAnswerLastsOnAConnectionThatWasSentAway(Sender sender, bool exact)
    {
        Platform.RequireLinuxX64();
        CancellationToken token = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        using var over = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, number) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") != "/events")
                {
                    peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes($"over {number}"));
                    continue;
                }

                peer.SendHeaders(request.Stream, endStream: false, (":status", "200"));
                peer.SendData(request.Stream, "one "u8, endStream: false);
                peer.SendGoAway(request.Stream, H2Peer.NoError);
                over.Wait(20_000);
                peer.SendData(request.Stream, "two"u8, endStream: true);
            }
        }, tls: _ => UpstreamH2TlsTests.Engine(HttpClientHttp3Tests.CredentialOf(pki), "h2"));
        using HttpClient client = Limited(sender, 1, Way.AsHttp2OrLower, origin.Port, pki);
        client.DefaultVersionPolicy = exact ? HttpVersionPolicy.RequestVersionExact : HttpVersionPolicy.RequestVersionOrLower;
        string url = $"https://localhost:{origin.Port}/";
        using HttpResponseMessage events = await client.GetAsync(url + "events", HttpCompletionOption.ResponseHeadersRead, token);
        await using Stream stream = await events.Content.ReadAsStreamAsync(token);
        byte[] first = new byte[4];
        await stream.ReadExactlyAsync(first, token);
        string[] answers = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => client.GetStringAsync(url, token))).WaitAsync(TimeSpan.FromSeconds(10), token);
        Assert.All(answers, answer => Assert.Equal("over 2", answer));
        over.Set();
        using var rest = new StreamReader(stream);
        Assert.Equal("two", await rest.ReadToEndAsync(token));
        Assert.Equal(2, origin.Connections);
        origin.AssertNoFailures();
    }

    /// <summary>
    /// HTTP/2 where every worker has connections of its own (Http2ConnectionPerWorker) and more than one of them (EnableMultipleHttp2Connections), to a server that allows one stream on each: a worker opens its share of the limit and no more,
    /// or four workers would have four times what the program allows.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SharesTheLimitBetweenWorkersWithConnectionsOfTheirOwn()
    {
        Platform.RequireLinuxX64();
        const int Workers = 4, Limit = 8;
        CancellationToken token = TestContext.Current.CancellationToken;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 1));                                     // (SETTINGS_MAX_CONCURRENT_STREAMS)
            while (peer.ReadRequest() is { } request)
            {
                Thread.Sleep(5);
                peer.Respond(request.Stream, 200, "ok"u8.ToArray());
            }
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = Workers,
            Http2ConnectionPerWorker = true,
            EnableMultipleHttp2Connections = true,
            MaxConnectionsPerOrigin = Limit,
        }))
        {
            DefaultRequestVersion = HttpVersion.Version20,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        for (int burst = 0; burst < 3; burst++)
        {
            // (sixteen for each worker: far more than its two connections take, so each opens what it may)
            string[] answers = await Task.WhenAll(Enumerable.Range(0, 16 * Workers).Select(_ => client.GetStringAsync($"http://127.0.0.1:{origin.Port}/", token)));
            Assert.All(answers, answer => Assert.Equal("ok", answer));
        }

        Assert.Equal(Limit, origin.Connections);
        origin.AssertNoFailures();
    }

    /// <summary>
    /// One request after the other, as programs ask: answers read whole and as a stream, contents with a length and without one, seven hops of a redirect. Each of them goes over the
    /// first one's connection.
    /// </summary>
    /// <param name="sender">Who sends them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(Sender.DotNet)]
    [InlineData(Sender.Blocking)]
    [InlineData(Sender.OneWorker)]
    [InlineData(Sender.FourWorkers)]
    [InlineData(Sender.TwentyWorkers)]
    [InlineData(Sender.Workers)]
    public async Task KeepsToOneForOneAtATime(Sender sender)
    {
        Platform.RequireLinuxX64();
        CancellationToken token = TestContext.Current.CancellationToken;
        byte[] large = UpstreamPinTests.Pattern(300_000);
        using var origin = new ScriptedUpstream(r => r.Target switch
        {
            "/large" => new UpstreamReply([.. "HTTP/1.1 200 OK\r\nContent-Length: 300000\r\n\r\n"u8, .. large]),
            "/content" => UpstreamReply.Ok($"{r.Body.Length}"),
            "/hop/0" => UpstreamReply.Ok("there"),
            _ when r.Target.StartsWith("/hop/", StringComparison.Ordinal) =>
                UpstreamReply.Raw($"HTTP/1.1 302 Found\r\nLocation: /hop/{int.Parse(r.Target[5..], System.Globalization.CultureInfo.InvariantCulture) - 1}\r\nContent-Length: 4\r\n\r\nthis"),
            _ => UpstreamReply.Ok("ok"),
        });
        using HttpClient client = Client(sender);
        client.BaseAddress = new Uri($"http://127.0.0.1:{origin.Port}");
        for (int i = 0; i < 6; i++)
        {
            Assert.Equal("ok", await client.GetStringAsync("/", token));
            Assert.Equal("there", await client.GetStringAsync("/hop/7", token));
            using (HttpResponseMessage response = await client.GetAsync("/large", HttpCompletionOption.ResponseHeadersRead, token))
            {
                await using Stream body = await response.Content.ReadAsStreamAsync(token);
                using var read = new MemoryStream();
                await body.CopyToAsync(read, token);
                Assert.Equal(large, read.ToArray());
            }

            using (HttpResponseMessage response = await client.PostAsync("/content", new ByteArrayContent(large, 0, 20_000), token))
            {
                Assert.Equal("20000", await response.Content.ReadAsStringAsync(token));
            }

            using var chunked = new HttpRequestMessage(HttpMethod.Put, "/content") { Content = new StreamContent(new MemoryStream(large, 0, 100_000)) };
            chunked.Headers.TransferEncodingChunked = true;
            using (HttpResponseMessage response = await client.SendAsync(chunked, token))
            {
                Assert.Equal("100000", await response.Content.ReadAsStringAsync(token));
            }

            Assert.True(origin.Connections == 1, $"{origin.Connections} connections after {origin.Requests.Count} requests");
        }
    }

    /// <summary>
    /// An event stream has its connection to itself for as long as it goes on, and brings nobody another: the requests beside it, one after the other, have one between them, whichever of the workers the stream lies on and however many there are of either.
    /// Once the streams have ended their connections idle like any: neither the next requests nor a burst of as many as there are connections open one.
    /// </summary>
    /// <param name="sender">Who sends them.</param>
    /// <param name="streams">How many event streams come, forty requests between one and the next.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(Sender.DotNet, 1)]
    [InlineData(Sender.OneWorker, 1)]
    [InlineData(Sender.FourWorkers, 1)]
    [InlineData(Sender.TwentyWorkers, 1)]
    [InlineData(Sender.DotNet, 5)]
    [InlineData(Sender.OneWorker, 5)]
    [InlineData(Sender.FourWorkers, 5)]
    [InlineData(Sender.TwentyWorkers, 5)]
    public async Task KeepsToOneBesideEventStreams(Sender sender, int streams)
    {
        Platform.RequireLinuxX64();
        CancellationToken token = TestContext.Current.CancellationToken;
        using var counting = new Counting(holds: 0);
        using var server = new RawUpstream((socket, _) =>
        {
            using var stream = new NetworkStream(socket);
            counting.Serve(stream);
        });
        using HttpClient client = Client(sender);
        client.BaseAddress = new Uri($"http://127.0.0.1:{server.Port}");
        async Task AskAsync(int connections)
        {
            for (int i = 0; i < 40; i++)
            {
                Assert.Equal("ok", await client.GetStringAsync("/", token));
            }

            Assert.True(server.Connections == connections, $"{server.Connections} connections where {connections} were enough");
        }

        var going = new List<HttpResponseMessage>();
        try
        {
            await AskAsync(1);
            for (int i = 1; i <= streams; i++)
            {
                going.Add(await client.GetAsync("/events", HttpCompletionOption.ResponseHeadersRead, token));
                await AskAsync(i + 1);
            }

            counting.Ends.Set();
            foreach (HttpResponseMessage response in going)
            {
                Assert.Equal("one", await response.Content.ReadAsStringAsync(token));
            }

            await AskAsync(streams + 1);
            Assert.All(await Task.WhenAll(Enumerable.Range(0, streams + 1).Select(_ => client.GetStringAsync("/", token))), answer => Assert.Equal("ok", answer));
            await AskAsync(streams + 1);
        }
        finally
        {
            counting.Ends.Set();                                                    // (or the server's threads would wait on for a minute)
            going.ForEach(response => response.Dispose());
        }
    }

    /// <summary>
    /// Bursts, each request on its way until its whole burst came: as many connections as the largest had requests, and not one more for a later burst, or for what comes one after
    /// the other between them.
    /// </summary>
    /// <param name="sender">Who sends them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(Sender.DotNet)]
    [InlineData(Sender.OneWorker)]
    [InlineData(Sender.FourWorkers)]
    [InlineData(Sender.TwentyWorkers)]
    [InlineData(Sender.Workers)]
    public async Task KeepsAsManyAsItsLargestBurst(Sender sender)
    {
        Platform.RequireLinuxX64();
        CancellationToken token = TestContext.Current.CancellationToken;
        CountdownEvent there = new(1);
        using var origin = new ScriptedUpstream(r =>
        {
            if (r.Target == "/burst")
            {
                CountdownEvent all = Volatile.Read(ref there);
                all.Signal();
                all.Wait(20_000);
            }

            return UpstreamReply.Ok("ok");
        });
        using HttpClient client = Client(sender);
        client.BaseAddress = new Uri($"http://127.0.0.1:{origin.Port}");
        int most = 0;
        foreach (int count in new[] { 5, 30, 30, 7, 30 })
        {
            Volatile.Write(ref there, new CountdownEvent(count));
            string[] answers = await Task.WhenAll(Enumerable.Range(0, count).Select(_ => client.GetStringAsync("/burst", token)));
            Assert.All(answers, answer => Assert.Equal("ok", answer));
            for (int i = 0; i < 5; i++)
            {
                Assert.Equal("ok", await client.GetStringAsync("/", token));
            }

            most = Math.Max(most, count);
            Assert.True(origin.Connections == most, $"{origin.Connections} connections, and no more than {most} requests at once");
        }
    }
}
