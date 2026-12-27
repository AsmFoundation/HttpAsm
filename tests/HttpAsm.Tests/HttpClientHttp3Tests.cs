using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Stages;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4d) HTTP/3 through HttpAsmHandler's workers engine: a request's version and policy choose it as .NET's
/// SocketsHttpHandler reads them - raced against TCP where a lower version may carry the request -, HttpResponseMessage.Version is
/// 3.0 then, and everything the handler does over the other versions it does over this one: streamed answers and uploads, 100
/// (Continue), cancellation, one connection an origin and what the options change of that. An origin without HTTP/3 is answered
/// lower, or fails the request that allows nothing lower, beside SocketsHttpHandler. Another host that an origin names for its
/// HTTP/3 is looked up as the origin's own was, once at a time; and what one network taught goes with it. The origins are the
/// library's own server, with HTTPS and HTTP/3 on one port, and a scripted QUIC server (<see cref="RawH3Origin"/>).
/// </summary>
public sealed class HttpClientHttp3Tests
{
    /// <summary>The library's own server on 127.0.0.1, with HTTPS over TCP and, on the same port, HTTP/3.</summary>
    internal sealed class Http3Origin : IDisposable
    {
        /// <summary>TLS over TCP.</summary>
        private readonly HttpsConfig tls;

        /// <summary>QUIC's configuration, or null: no HTTP/3.</summary>
        private readonly QuicServerConfig? quic;

        /// <summary>The server.</summary>
        private readonly TestServer server;

        /// <summary>Starts it.</summary>
        /// <param name="pki">Whose server certificate it shows.</param>
        /// <param name="handler">Its handler (null: "VERSION TARGET", the version it read: 11, 20 or 30).</param>
        /// <param name="http3">With HTTP/3.</param>
        /// <param name="protocols">What TLS over TCP chooses from (null: h2 and http/1.1).</param>
        /// <param name="configure">Changes QUIC's configuration, its versions say (null: as it is).</param>
        public Http3Origin(TlsTestPki pki, Action<Exchange>? handler = null, bool http3 = true, IReadOnlyList<string>? protocols = null,
            QuicConfigSetter? configure = null)
        {
            TlsInteropTests.Credential credential = CredentialOf(pki);
            tls = new HttpsConfig(credential.Key, [credential.Certificate], protocols ?? ["h2", "http/1.1"]);
            quic = http3 ? new QuicServerConfig(protocols: H3ClientTests.H3, configure: configure, credential: credential) : null;
            server = new TestServer(handler ?? (x => x.Respond(200, $"{x.Version} {x.Target}")), workers: 2, maxBody: 16 << 20, tls: tls,
                edit: quic?.Options() ?? ((ref ServerOptions o) => o.Port = OriginPorts.Free()));    // (its UDP port is nobody's)
        }

        /// <summary>Its port.</summary>
        public int Port => server.Port;

        /// <summary>Stops it, and frees its configurations.</summary>
        public void Dispose()
        {
            server.Dispose();
            quic?.Dispose();
            tls.Dispose();
        }
    }

    /// <summary>A PKI's server certificate and key, as the library's servers take them.</summary>
    /// <param name="pki">The PKI.</param>
    /// <returns>The credential.</returns>
    internal static TlsInteropTests.Credential CredentialOf(TlsTestPki pki)
    {
        using var key = pki.Server.GetECDsaPrivateKey()!;
        return new TlsInteropTests.Credential(key.ExportPkcs8PrivateKey(), pki.Server.RawData);
    }

    /// <summary>The options of a handler that trusts the test root, one worker unless told otherwise.</summary>
    /// <param name="root">The root.</param>
    /// <param name="change">Changes them (null: as they are).</param>
    /// <returns>The options.</returns>
    private static HttpAsmClientOptions Options(X509Certificate2 root, Action<HttpAsmClientOptions>? change = null)
    {
        var options = new HttpAsmClientOptions { Workers = 1, Tls = new HttpAsmTlsOptions { TrustedRoots = [root] } };
        change?.Invoke(options);
        return options;
    }

    /// <summary>A client over the handler.</summary>
    /// <param name="root">The root it trusts.</param>
    /// <param name="change">Changes the handler's options (null: as they are).</param>
    /// <returns>The client (dispose it).</returns>
    private static HttpClient Ours(X509Certificate2 root, Action<HttpAsmClientOptions>? change = null) => new(new HttpAsmHandler(Options(root, change)));

    /// <summary>.NET's own handler, the reference: it accepts the test server's certificate (the test's PKI is no system
    /// anchor).</summary>
    /// <returns>The client (dispose it).</returns>
    private static HttpClient Theirs() => new(new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true } });

    /// <summary>
    /// (C5) A handshake over HTTP/3 that its server breaks off has the kind that .NET's handler gives it: one ended by a TLS alert is TLS's, one ended for a reason of QUIC's own is the connection's. (.NET's ConnectHelper reads a kind from the
    /// exception: QUIC's AuthenticationException, which an alert makes, is a SecureConnectionError, and every other end of its handshake a ConnectionError.)
    /// </summary>
    /// <param name="error">The error that the server's CONNECTION_CLOSE has.</param>
    /// <param name="kind">The kind.</param>
    [Theory]
    [InlineData(0x0150UL, HttpRequestError.SecureConnectionError)]                  // CRYPTO_ERROR with the alert internal_error
    [InlineData(0x000aUL, HttpRequestError.ConnectionError)]                        // PROTOCOL_VIOLATION
    [InlineData(0x0002UL, HttpRequestError.ConnectionError)]                        // CONNECTION_REFUSED
    public async Task TellsWhoBrokeAHandshakeOff(ulong error, HttpRequestError kind)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new RawH3Origin((_, _) => { }) { RefusesWith = error };
        using HttpClient client = Ours(pki.Root);
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{origin.Port}/")
        {
            Version = HttpVersion.Version30,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, TestContext.Current.CancellationToken));
        Assert.True(failure.HttpRequestError == kind, failure.ToString());
        Assert.Null(origin.Failure);
    }

    /// <summary>A GET with this version and policy: the answer's version and body, or the exception's type and its error.</summary>
    /// <param name="client">The client.</param>
    /// <param name="url">The URL.</param>
    /// <param name="version">The request's version.</param>
    /// <param name="policy">Its policy.</param>
    /// <returns>"version body", or the exception's type name - with the HttpRequestError when it is about the version, (C5) and of the exception inside where ConnectTimeout passed.</returns>
    private static async Task<string> Probe(HttpMessageInvoker client, string url, Version version, HttpVersionPolicy policy)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url) { Version = version, VersionPolicy = policy };
        try
        {
            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            return $"{response.Version} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";
        }
        catch (HttpRequestException e)
        {
            return e.HttpRequestError == HttpRequestError.VersionNegotiationError ? "HttpRequestException about the version" : "HttpRequestException";
        }
        catch (NotSupportedException)
        {
            return "NotSupportedException";
        }
        catch (TaskCanceledException e) when (e.InnerException is TimeoutException)
        {
            return "TimeoutException";
        }
    }

    /// <summary>Sends requests until one is answered as expected; every one before it was answered too, some other way.</summary>
    /// <param name="ask">Sends one and tells its answer.</param>
    /// <param name="expected">How the answer awaited begins.</param>
    /// <returns>That answer.</returns>
    private static async Task<string> Until(Func<Task<string>> ask, string expected)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            string answer = await ask();
            if (answer.StartsWith(expected, StringComparison.Ordinal))
            {
                return answer;
            }

            Assert.False(answer.StartsWith("HttpRequestException", StringComparison.Ordinal), answer);
            Assert.True(clock.ElapsedMilliseconds < 10_000, $"no answer like \"{expected}\" in 10 s; the last: {answer}");
            await Task.Delay(5, TestContext.Current.CancellationToken);
        }
    }

    // ------------------------------------------------------------------------------------------------- which protocol

    /// <summary>
    /// The kind each version and policy asks for, https and http, case by case: HTTP/3 for 3.0 under any policy and for a lower
    /// version under OrHigher, over https alone; alone where nothing lower is allowed, raced otherwise.
    /// </summary>
    /// <param name="major">The request's major version.</param>
    /// <param name="policy">Its policy.</param>
    /// <param name="tls">The kind over https.</param>
    /// <param name="clear">The kind over http; null: refused, as .NET's handler refuses it.</param>
    [Theory]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrLower, "Http11", "Http11")]
    [InlineData(1, HttpVersionPolicy.RequestVersionExact, "Http11", "Http11")]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrHigher, "Any", "Http11")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrLower, "Either", "Http11")]
    [InlineData(2, HttpVersionPolicy.RequestVersionExact, "Http2", "Http2")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrHigher, "Http3Or2", "Http2")]
    [InlineData(3, HttpVersionPolicy.RequestVersionOrLower, "Any", "Http11")]
    [InlineData(3, HttpVersionPolicy.RequestVersionExact, "Http3", null)]
    [InlineData(3, HttpVersionPolicy.RequestVersionOrHigher, "Http3", null)]
    public async Task ReadsAVersionAndItsPolicy(int major, HttpVersionPolicy policy, string tls, string? clear)
    {
        Platform.RequireLinuxX64();
        var version = new Version(major, major == 1 ? 1 : 0);
        Assert.Equal(tls, HttpConnectionHandler.KindOf(version, policy, tls: true).ToString());
        if (clear is not null)
        {
            Assert.Equal(clear, HttpConnectionHandler.KindOf(version, policy, tls: false).ToString());
            return;
        }

        using var pki = new TlsTestPki();
        using var server = new TestServer(x => x.Respond(200, $"{x.Version}"));
        using HttpClient ours = Ours(pki.Root), theirs = Theirs();
        Assert.Equal("HttpRequestException about the version", await Probe(ours, $"http://127.0.0.1:{server.Port}/", version, policy));
        Assert.Equal("HttpRequestException about the version", await Probe(theirs, $"http://127.0.0.1:{server.Port}/", version, policy));
    }

    /// <summary>
    /// An origin that speaks every version answers each request over the highest its version and policy allow: at once where one
    /// alone will do, and from some request on - the first, as a rule - where HTTP/3 is raced against TCP. The server's word (the
    /// version it read) agrees with HttpResponseMessage.Version.
    /// </summary>
    /// <param name="major">The request's major version.</param>
    /// <param name="policy">Its policy.</param>
    /// <param name="expected">The answer's version and the one the server read.</param>
    [Theory]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrLower, "1.1 11")]
    [InlineData(1, HttpVersionPolicy.RequestVersionExact, "1.1 11")]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrHigher, "3.0 30")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrLower, "2.0 20")]
    [InlineData(2, HttpVersionPolicy.RequestVersionExact, "2.0 20")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrHigher, "3.0 30")]
    [InlineData(3, HttpVersionPolicy.RequestVersionOrLower, "3.0 30")]
    [InlineData(3, HttpVersionPolicy.RequestVersionExact, "3.0 30")]
    [InlineData(3, HttpVersionPolicy.RequestVersionOrHigher, "3.0 30")]
    public async Task AnswersOverTheHighestVersionAllowed(int major, HttpVersionPolicy policy, string expected)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new Http3Origin(pki);
        using HttpClient client = Ours(pki.Root);
        var version = new Version(major, major == 1 ? 1 : 0);
        bool raced = policy == HttpVersionPolicy.RequestVersionOrLower ? major == 3 : policy == HttpVersionPolicy.RequestVersionOrHigher && major < 3;
        if (raced)
        {
            await Until(() => Probe(client, $"https://localhost:{origin.Port}/first", version, policy), expected);
        }

        for (int i = 0; i < 5; i++)
        {
            Assert.Equal($"{expected} /{i}", await Probe(client, $"https://localhost:{origin.Port}/{i}", version, policy));
        }
    }

    /// <summary>
    /// An origin without HTTP/3: a request that may go lower is answered lower, from the first one on and with no wait to notice -
    /// nothing listens at its UDP port, or something there says nothing at all -, and one that may not fails. Each as
    /// SocketsHttpHandler does it.
    /// </summary>
    /// <param name="major">The request's major version.</param>
    /// <param name="policy">Its policy.</param>
    /// <param name="http2">TCP's server speaks h2 beside http/1.1.</param>
    /// <param name="silent">A socket that never answers holds the UDP port.</param>
    /// <param name="expected">The answer.</param>
    [Theory]
    [InlineData(3, HttpVersionPolicy.RequestVersionOrLower, true, false, "2.0 20 /")]
    [InlineData(3, HttpVersionPolicy.RequestVersionOrLower, true, true, "2.0 20 /")]
    [InlineData(3, HttpVersionPolicy.RequestVersionOrLower, false, false, "1.1 11 /")]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrHigher, true, true, "2.0 20 /")]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrHigher, false, true, "1.1 11 /")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrHigher, true, false, "2.0 20 /")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrHigher, false, false, "HttpRequestException")]
    [InlineData(3, HttpVersionPolicy.RequestVersionExact, true, false, "HttpRequestException")]
    [InlineData(3, HttpVersionPolicy.RequestVersionOrHigher, true, true, "HttpRequestException")]
    public async Task GoesLowerWhereItMayAndAnOriginHasNoHttp3(int major, HttpVersionPolicy policy, bool http2, bool silent, string expected)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        (Http3Origin origin, IDisposable udp) = UpstreamRaceTests.OnePort<Http3Origin, IDisposable>(
            () => new Http3Origin(pki, http3: false, protocols: http2 ? null : ["http/1.1"]), o => o.Port, port => silent ? new UdpProbe(port) : new MemoryStream());
        using (origin)
        using (udp)
        {
            using HttpClient ours = Ours(pki.Root, o => o.ConnectTimeout = TimeSpan.FromMilliseconds(1_500)), theirs = Theirs();
            var version = new Version(major, major == 1 ? 1 : 0);
            var clock = Stopwatch.StartNew();
            string first = await Probe(ours, $"https://localhost:{origin.Port}/", version, policy);
            // (C5: where only the time ends it, it is ours that passes, and QUIC's own ten seconds for .NET's handler here)
            string oursExpected = expected[0] == 'H' && silent ? "TimeoutException" : expected;
            Assert.StartsWith(oursExpected, first, StringComparison.Ordinal);
            Assert.True(clock.ElapsedMilliseconds < (expected[0] == 'H' ? 5_000 : 1_000), $"{clock.ElapsedMilliseconds} ms: {first}");
            Assert.StartsWith(oursExpected, await Probe(ours, $"https://localhost:{origin.Port}/", version, policy), StringComparison.Ordinal);
            Assert.StartsWith(expected, await Probe(theirs, $"https://localhost:{origin.Port}/", version, policy), StringComparison.Ordinal);
        }
    }

    /// <summary>An origin whose HTTP/3 works though TCP is refused: a request for 3.0 is answered, whether or not a lower version may
    /// carry it.</summary>
    /// <param name="policy">The policy.</param>
    [Theory]
    [InlineData(HttpVersionPolicy.RequestVersionExact)]
    [InlineData(HttpVersionPolicy.RequestVersionOrLower)]
    public async Task AnswersOverHttp3WhereTcpIsRefused(HttpVersionPolicy policy)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        for (int attempt = 1; ; attempt++)
        {
            (TcpClosedPort tcp, RawH3Origin udp) = UpstreamRaceTests.OnePort(() => new TcpClosedPort(), p => p.Port, port => At("own", pki, port));
            using (tcp)
            using (udp)
            {
                using HttpClient client = Ours(pki.Root);
                string first = await Probe(client, $"https://localhost:{udp.Port}/0", HttpVersion.Version30, policy);
                if (first == "HttpRequestException" && policy == HttpVersionPolicy.RequestVersionOrLower && attempt < 10)
                {
                    continue;                                       // (TCP is tried beside it there, and HTTP/3 has 100 ms from its refusal: in one of ten tries at least)
                }

                Assert.Equal("3.0 own /0|", first);
                for (int i = 1; i < 3; i++)
                {
                    Assert.Equal($"3.0 own /{i}|", await Probe(client, $"https://localhost:{udp.Port}/{i}", HttpVersion.Version30, policy));
                }

                udp.AssertNoFailure();
                return;
            }
        }
    }

    /// <summary>A scripted origin of HTTP/3: each answer "NAME TARGET|ALT-USED".</summary>
    /// <param name="name">Its name.</param>
    /// <param name="pki">Whose server certificate it shows.</param>
    /// <param name="port">Its port (0: one the kernel chooses).</param>
    /// <returns>The origin.</returns>
    private static RawH3Origin At(string name, TlsTestPki pki, int port = 0) =>
        new((peer, request) => peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{name} {request.Path}|{request.Field("alt-used")}")),
            RawH3Origin.NoSettings, port: port, credential: CredentialOf(pki));

    // ------------------------------------------------------------------------------------------------------- everything over it

    /// <summary>
    /// Over HTTP/3 the handler's paths hold as over the other versions: a 1 MiB answer read as a stream, a 3 MiB upload of unknown
    /// length, a whole body, an upload that expects 100 (Continue), and an answer given up half read - after which the same
    /// connection answers on. On both of the event loops' interfaces.
    /// </summary>
    /// <param name="backend">The interface.</param>
    [Theory]
    [InlineData(HttpAsmIoBackend.Epoll)]
    [InlineData(HttpAsmIoBackend.IoUring)]
    public async Task CarriesStreamsUploadsAndExpectationsOverHttp3(HttpAsmIoBackend backend)
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        byte[] large = UpstreamH2Tests.Pattern(1 << 20);
        using var pki = new TlsTestPki();
        using var origin = new Http3Origin(pki, x =>
        {
            if (x.Target == "/big")
            {
                x.Respond(200, large, ("x-version", $"{x.Version}"));
            }
            else
            {
                x.Respond(200, $"{x.Version} {x.Body.Length}|{UpstreamH2Tests.Digest(x.Body)}");
            }
        });
        using HttpClient client = Ours(pki.Root, o => o.IoBackend = backend);
        client.DefaultRequestVersion = HttpVersion.Version30;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        string url = $"https://localhost:{origin.Port}";

        using (HttpResponseMessage big = await client.GetAsync($"{url}/big", HttpCompletionOption.ResponseHeadersRead, ct))
        {
            Assert.Equal((HttpVersion.Version30, "30"), (big.Version, big.Headers.GetValues("x-version").Single()));
            await using Stream stream = await big.Content.ReadAsStreamAsync(ct);
            using var copy = new MemoryStream();
            await stream.CopyToAsync(copy, ct);
            Assert.Equal(large, copy.ToArray());
        }

        byte[] upload = UpstreamH2Tests.Pattern(3 << 20);
        using (var content = new StreamContent(new MemoryStream(upload, writable: false)))
        {
            content.Headers.ContentLength = null;                   // unknown length: the pieces end the stream
            using HttpResponseMessage echoed = await client.PostAsync($"{url}/echo", content, ct);
            Assert.Equal($"30 {upload.Length}|{UpstreamH2Tests.Digest(upload)}", await echoed.Content.ReadAsStringAsync(ct));
        }

        byte[] whole = UpstreamH2Tests.Pattern(100_000);
        using (HttpResponseMessage echoed = await client.PostAsync($"{url}/echo", new ByteArrayContent(whole), ct))
        {
            Assert.Equal($"30 {whole.Length}|{UpstreamH2Tests.Digest(whole)}", await echoed.Content.ReadAsStringAsync(ct));
        }

        using (var expecting = new HttpRequestMessage(HttpMethod.Post, $"{url}/echo")
        {
            Content = new StreamContent(new MemoryStream(upload, writable: false)),
            Version = HttpVersion.Version30,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        })
        {
            expecting.Headers.ExpectContinue = true;
            using HttpResponseMessage echoed = await client.SendAsync(expecting, ct);
            Assert.Equal(HttpVersion.Version30, echoed.Version);
            Assert.Equal($"30 {upload.Length}|{UpstreamH2Tests.Digest(upload)}", await echoed.Content.ReadAsStringAsync(ct));
        }

        using (HttpResponseMessage half = await client.GetAsync($"{url}/big", HttpCompletionOption.ResponseHeadersRead, ct))
        {
            await using Stream stream = await half.Content.ReadAsStreamAsync(ct);
            using var stop = new CancellationTokenSource();
            byte[] room = new byte[1000];
            await stream.ReadExactlyAsync(room, ct);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stream.ReadExactlyAsync(new byte[1 << 20], stop.Token).AsTask());
        }

        Assert.Equal($"30 0|{UpstreamH2Tests.Digest([])}", await client.GetStringAsync($"{url}/after", ct));
    }

    /// <summary>
    /// One HTTP/3 connection carries an origin's requests, forty at once from four workers' handler (RFC 9114 3.3): where the
    /// options ask for a connection a worker there are four; and past the server's stream limit the requests wait for a stream,
    /// or, with EnableMultipleHttp3Connections, open another connection.
    /// </summary>
    /// <param name="perWorker">Http2ConnectionPerWorker.</param>
    /// <param name="multiple">EnableMultipleHttp3Connections.</param>
    /// <param name="streams">The server's stream limit, per connection.</param>
    /// <param name="connections">The connections it sees, while all forty wait for their answers.</param>
    [Theory]
    [InlineData(false, false, 100ul, 1)]
    [InlineData(true, false, 100ul, 4)]
    [InlineData(false, false, 10ul, 1)]
    [InlineData(false, true, 10ul, 4)]
    [Requirement("RFC9114-3.3-4#1", "RFC9114-3.3-4#3")]
    public async Task OpensOneConnectionForAnOrigin(bool perWorker, bool multiple, ulong streams, int connections)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        var held = new ConcurrentQueue<(H3Peer Peer, ulong Stream)>();
        bool released = false;
        using var udp = new RawH3Origin((peer, request) =>
        {
            if (Volatile.Read(ref released))
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
            }
            else
            {
                held.Enqueue((peer, request.Stream));
            }
        }, RawH3Origin.NoSettings, p => p with { InitialMaxStreamsBidi = streams }, credential: CredentialOf(pki));
        using HttpClient client = Ours(pki.Root, o =>
        {
            o.Workers = 4;
            o.Http2ConnectionPerWorker = perWorker;
            o.EnableMultipleHttp3Connections = multiple;
        });
        string url = $"https://localhost:{udp.Port}/";
        Task<string>[] asked = [.. Enumerable.Range(0, 40).Select(_ => Probe(client, url, HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact))];
        int waiting = (int)Math.Min(40ul, streams * (ulong)connections);
        Assert.True(SpinWait.SpinUntil(() => held.Count == waiting, 10_000), $"{held.Count} requests came, not {waiting}");
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Equal((waiting, connections), (held.Count, udp.Peers().Count));
        udp.Do(_ =>
        {
            Volatile.Write(ref released, true);
            foreach ((H3Peer peer, ulong stream) in held)
            {
                peer.Answer(stream, "ok"u8.ToArray());
                peer.Flush();
            }
        });
        Assert.All(await Task.WhenAll(asked), answer => Assert.Equal("3.0 ok", answer));
        Assert.Equal(connections, udp.Peers().Count);
        udp.AssertNoFailure();
    }

    // ------------------------------------------------------------------------------------------------------------- windows

    /// <summary>What the options' windows make of HTTP/3's: a handshake's ten seconds where ConnectTimeout is infinite, and QUIC's idle
    /// timeout a second past IdleTimeout, from 30 seconds to ten minutes.</summary>
    [Fact]
    public void TakesItsWindowsFromTheOptions()
    {
        Assert.Equal(10_000u, WorkersEngine.HandshakeWindow(uint.MaxValue));
        Assert.Equal(60_000u, WorkersEngine.HandshakeWindow(60_000));
        Assert.Equal(1u, WorkersEngine.HandshakeWindow(1));
        Assert.Equal(30_000u, WorkersEngine.QuicIdleTimeout(1));
        Assert.Equal(30_000u, WorkersEngine.QuicIdleTimeout(29_000));
        Assert.Equal(30_001u, WorkersEngine.QuicIdleTimeout(29_001));
        Assert.Equal(61_000u, WorkersEngine.QuicIdleTimeout(60_000));
        Assert.Equal(600_000u, WorkersEngine.QuicIdleTimeout(599_001));
        Assert.Equal(600_000u, WorkersEngine.QuicIdleTimeout(uint.MaxValue));
    }

    /// <summary>... and what a server hears of it: max_idle_timeout, 61 seconds by default, as the options' minute and one more.</summary>
    [Fact]
    public async Task TellsItsServerHowLongItMayIdle()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using RawH3Origin udp = At("own", pki);
        using HttpClient client = Ours(pki.Root);
        Assert.Equal("3.0 own /|", await Probe(client, $"https://localhost:{udp.Port}/", HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact));
        ulong told = 0;
        udp.Do(peer => told = MaxIdleTimeout(peer));
        Assert.Equal(61_000ul, told);

        static unsafe ulong MaxIdleTimeout(H3Peer peer)
        {
            (int answer, byte[]? raw) = TlsQuic.PeerParams(peer.Connection.Tls);
            Assert.Equal(0, answer);
            QuicParams parsed;
            fixed (byte* p = raw)
            {
                Assert.Equal(0, Native.QuicParamsRead(p, (nuint)raw!.Length, 0, &parsed));
            }

            return parsed.MaxIdleTimeout;
        }
    }

    /// <summary>
    /// A server of QUIC version 2: one that speaks version 1 too and prefers 2 moves the connection there, and one that speaks 2 alone answers
    /// the first packet with a Version Negotiation, upon which the handshake begins anew - its certificate judged by the origin's name
    /// all the same.
    /// </summary>
    /// <param name="alone">Version 2 alone.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReachesAServerOfVersion2(bool alone)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using Http3Origin origin = OfVersion2(pki, alone);
        using HttpClient client = Ours(pki.Root, o => o.IdleTimeout = TimeSpan.FromMilliseconds(50));
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal($"3.0 30 /{i}", await Probe(client, $"https://localhost:{origin.Port}/{i}", HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact));
            await Task.Delay(150, TestContext.Current.CancellationToken);       // (each on a connection of its own)
        }
    }

    /// <summary>The library's own server, of QUIC version 2.</summary>
    /// <param name="pki">The PKI.</param>
    /// <param name="alone">Version 2 alone, else before 1.</param>
    /// <returns>The origin.</returns>
    private static unsafe Http3Origin OfVersion2(TlsTestPki pki, bool alone) => new(pki, configure: c =>
    {
        c->Versions[0] = QuicApi.V2;
        c->Versions[1] = alone ? 0 : QuicApi.V1;
    });

    // ------------------------------------------------------------------------------------------------- sessions, early data

    /// <summary>
    /// (C4e) A later connection to an origin resumes the session an earlier one was given, unless Tls.AllowTlsResume says no; and with
    /// EnableEarlyData, alone, a GET that waits for it goes in its early data, the POST beside it after the handshake. Every request is
    /// answered whatever the options say.
    /// </summary>
    /// <param name="resume">AllowTlsResume.</param>
    /// <param name="early">EnableEarlyData.</param>
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task ResumesSessionsAndSendsEarlyDataWhereAsked(bool resume, bool early)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        var seen = new ConcurrentQueue<string>();
        using RawH3Origin udp = Resumable(pki, (peer, request) =>
        {
            bool came = peer.Connection.Events.Any(e => e.Kind == QuicApi.EventStream && e.A == request.Stream && (e.Flags & QuicApi.EfEarly) != 0);
            seen.Enqueue($"{(came ? "early " : "")}{peer.Number} {request.Field(":method")}");
            peer.Answer(request.Stream, "ok"u8.ToArray());
        });
        using HttpClient client = Ours(pki.Root, o =>
        {
            o.Tls.AllowTlsResume = resume;
            o.EnableEarlyData = early;
        });
        client.DefaultRequestVersion = HttpVersion.Version30;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        string url = $"https://localhost:{udp.Port}/";
        Assert.Equal("ok", await client.GetStringAsync(url, TestContext.Current.CancellationToken));
        UpstreamH3Tests.End(udp, 1);
        udp.Asleep = true;                                          // (both wait for the one handshake)
        Task<HttpResponseMessage> post = client.PostAsync(url, new StringContent("content"), TestContext.Current.CancellationToken);
        Task<string> get = client.GetStringAsync(url, TestContext.Current.CancellationToken);
        await Task.Delay(50, TestContext.Current.CancellationToken);
        udp.Asleep = false;
        Assert.Equal("ok", await get);
        using (HttpResponseMessage response = await post)
        {
            Assert.Equal("ok", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }

        Assert.Equal(resume, (udp.Await(e => e.Kind == QuicApi.EventConnected, "the second handshake", 2).Flags & QuicApi.EfResumed) != 0);
        Assert.Equal(resume && early ? ["1 GET", "2 POST", "early 2 GET"] : ["1 GET", "2 GET", "2 POST"], seen.Order(StringComparer.Ordinal));
        udp.AssertNoFailure();
    }

    /// <summary>A scripted origin of the PKI's whose tickets allow early data.</summary>
    /// <param name="pki">The PKI.</param>
    /// <param name="answer">The script.</param>
    /// <returns>The origin.</returns>
    private static unsafe RawH3Origin Resumable(TlsTestPki pki, Action<H3Peer, H3ScriptRequest> answer) =>
        new(answer, RawH3Origin.NoSettings, tls: c => c->MaxEarlyData = uint.MaxValue, credential: CredentialOf(pki));

    // --------------------------------------------------------------------------------------------- where HTTP/3 is (RFC 7838)

    /// <summary>
    /// An origin on "localhost" that names another host for its HTTP/3, an address here: the requests go there from some request on, each
    /// with Alt-Used, under the origin's own authority - and its certificate, which names localhost alone, is judged by that name.
    /// </summary>
    [Fact]
    [Requirement("RFC7838-2.1-p1", "RFC7838-5-p4")]
    public async Task FollowsHttp3ToAnotherHost()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(addresses: []);
        using RawH3Origin alt = At("alt", pki);
        using var origin = new Http3Origin(pki, x => x.Respond(200, $"{x.Version} {x.Target}", ("alt-svc", $"h3=\"127.0.0.1:{alt.Port}\"; ma=3600")), http3: false);
        using HttpClient client = Ours(pki.Root);
        string url = $"https://localhost:{origin.Port}/a";
        Assert.StartsWith("2.0 20 /a", await Probe(client, url, HttpVersion.Version30, HttpVersionPolicy.RequestVersionOrLower), StringComparison.Ordinal);
        Assert.Equal($"3.0 alt /a|127.0.0.1:{alt.Port}",
            await Until(() => Probe(client, url, HttpVersion.Version30, HttpVersionPolicy.RequestVersionOrLower), "3.0"));
        Assert.Equal($"localhost:{origin.Port}", alt.Peers()[0].Requests[0].Field(":authority"));
        alt.AssertNoFailure();
    }

    /// <summary>
    /// The other host is looked up by the handler's own resolver, once at a time however often the origin names it, and off the
    /// worker, whose requests go on meanwhile; one that does not resolve is asked for again when it is named again, a second later;
    /// and a name no resolver takes is not asked for at all.
    /// </summary>
    /// <param name="how">"slow": the lookup lasts longer than that second; "too long": longer than a connect may take as well, which no request has to hear of; "fails": the first one does; "no name": a uri-host that is no
    /// DNS name.</param>
    [Theory]
    [InlineData("slow")]
    [InlineData("too long")]
    [InlineData("fails")]
    [InlineData("no name")]
    public async Task LooksAnotherHostUpOnce(string how)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using RawH3Origin alt = At("alt", pki);
        string host = how == "no name" ? "a!b" : "alt.example";
        using var origin = new Http3Origin(pki, x => x.Respond(200, $"{x.Version}", ("alt-svc", $"h3=\"{host}:{alt.Port}\"")), http3: false);
        var looked = new ConcurrentQueue<string>();
        var answers = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var engine = new WorkersEngine(Options(pki.Root).Clone(), new HostResolver((name, _) =>
        {
            looked.Enqueue(name);
            return how == "fails" && looked.Count == 1
                ? Task.FromException<IPAddress[]>(new SocketException((int)SocketError.HostNotFound))
                : answers.Task;
        }, limit: how == "too long" ? TimeSpan.FromMilliseconds(100) : null));
        var unheard = new ConcurrentQueue<string>();
        void Note(object? sender, UnobservedTaskExceptionEventArgs e) => unheard.Enqueue(e.Exception.ToString());
        Func<Task<string>> ask = Asking(engine, origin.Port);
        TaskScheduler.UnobservedTaskException += Note;
        try
        {
            Assert.Equal("2.0 20", await ask());
            var clock = Stopwatch.StartNew();
            // (Long enough for the value to be read again. Where that has the host looked up a second time, until it was: on a busy machine the last answer within the time may come too early for it, and the lookup is told
            // behind the answer that leads to it.)
            while (clock.ElapsedMilliseconds < 1_300 || (how == "fails" && looked.Count < 2 && clock.ElapsedMilliseconds < 20_000))
            {
                Assert.Equal("2.0 20", await ask());
                await Task.Delay(50, TestContext.Current.CancellationToken);
            }

            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= Note;
        }

        Assert.DoesNotContain(unheard, e => e.Contains("alt.example", StringComparison.Ordinal));   // (a lookup that fails for the engine alone is no failure that a program hears of)
        Assert.Equal(how switch { "slow" or "too long" => 1, "fails" => 2, _ => 0 }, looked.Count);
        Assert.All(looked, name => Assert.Equal("alt.example", name));
        answers.SetResult([IPAddress.Loopback]);
        if (how == "no name")
        {
            Assert.Equal("2.0 20", await ask());
            Assert.Empty(alt.Peers());
            return;
        }

        Assert.Equal($"3.0 alt /|alt.example:{alt.Port}", await Until(ask, "3.0"));
        Assert.Single(alt.Peers());
    }

    /// <summary>Asks an engine for "/" of an origin at localhost, HTTP/3 or lower.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="port">The origin's port.</param>
    /// <returns>Sends one request and tells its answer's version and body.</returns>
    private static Func<Task<string>> Asking(WorkersEngine engine, int port)
    {
        var origin = new Origin(IPAddress.Loopback, (ushort)port, $"localhost:{port}", Tls: true, Host: "localhost", Kind: ProtocolKind.Any);
        return async () =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{port}/") { Version = HttpVersion.Version30 };
            using HttpResponseMessage response = await engine.SendAsync(request, origin, null, TestContext.Current.CancellationToken);
            return $"{response.Version} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";
        };
    }

    /// <summary>An engine disposed while a host is looked up: the answer finds it gone, and nothing is done with it.</summary>
    [Fact]
    public async Task GoesWhileAHostIsLookedUp()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using RawH3Origin alt = At("alt", pki);
        using var origin = new Http3Origin(pki, x => x.Respond(200, $"{x.Version}", ("alt-svc", $"h3=\"alt.example:{alt.Port}\"")), http3: false);
        using var looking = new SemaphoreSlim(0);
        var answers = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        using (var engine = new WorkersEngine(Options(pki.Root).Clone(), new HostResolver((_, _) =>
        {
            looking.Release();
            return answers.Task;
        })))
        {
            Assert.Equal("2.0 20", await Asking(engine, origin.Port)());
            Assert.True(await looking.WaitAsync(10_000, TestContext.Current.CancellationToken), "the host was never looked up");
        }

        answers.SetResult([IPAddress.Loopback]);
        await Task.Delay(100, TestContext.Current.CancellationToken);
        Assert.Empty(alt.Peers());
    }

    /// <summary>The machine's network changed (.NET's NetworkAddressChanged): an origin whose HTTP/3 failed on the one before, and would rest
    /// for ten minutes, is tried again at once.</summary>
    [Fact]
    [Requirement("RFC7838-2.2-p5")]
    public async Task TriesHttp3AgainOnAnotherNetwork()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new Http3Origin(pki, http3: false);
        using var engine = new WorkersEngine(Options(pki.Root).Clone());
        Func<Task<string>> ask = Asking(engine, origin.Port);
        Assert.Equal("2.0 20 /", await ask());
        await Task.Delay(50, TestContext.Current.CancellationToken);        // refused at its own UDP port: it rests
        using RawH3Origin udp = At("own", pki, origin.Port);
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal("2.0 20 /", await ask());
        }

        Assert.Empty(udp.Peers());
        engine.NetworkChanged();
        Assert.Equal("3.0 own /|", await Until(ask, "3.0"));
        engine.Dispose();
        engine.NetworkChanged();                                    // (the event may come once more: nothing is left to tell)
    }
}
