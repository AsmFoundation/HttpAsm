using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// HTTPS on the driver (M2 step 5): the server's options carry a TLS configuration and every
/// connection speaks TLS 1.3 (src/HttpAsm/tls.asm), on both backends (tests/run-linux.sh runs
/// the suite with each). HttpClient and SslStream - .NET's TLS over OpenSSL - are the clients:
/// HTTP/1.1, and HTTP/2 chosen by ALPN; the protocol rules ALPN brings (no HTTP/2 without "h2",
/// only HTTP/2 with it); bodies across many records both ways; a client that does not speak TLS
/// answered with an alert.
/// </summary>
public sealed class HttpsServerTests
{
    /// <summary>A configuration over a test credential, both protocols offered (h2 first).</summary>
    /// <param name="kind">The credential ("p256", "p384", "rsa2048", ...).</param>
    /// <param name="protocols">The protocols over ALPN (null: h2 and http/1.1; empty: no ALPN).</param>
    /// <param name="flags">HTTPASM_TLS_* configuration flags.</param>
    /// <param name="configure">More "in" fields before init (null: none).</param>
    /// <returns>The configuration (dispose it after the servers that use it).</returns>
    internal static HttpsConfig Config(string kind = "p256", IReadOnlyList<string>? protocols = null, uint flags = 0, ConfigSetter? configure = null)
    {
        TlsInteropTests.Credential c = TlsClientTests.Credential(kind);
        return new HttpsConfig(c.Key, [c.Certificate], protocols ?? ["h2", "http/1.1"], flags, configure);
    }

    /// <summary>An HttpClient that trusts any certificate (the tests' are self-signed), asking for
    /// exactly this version.</summary>
    /// <param name="version">1.1 or 2.0.</param>
    /// <param name="policy">How it may fall back (exact by default).</param>
    /// <returns>The client.</returns>
    internal static HttpClient Client(Version version, HttpVersionPolicy policy = HttpVersionPolicy.RequestVersionExact) =>
        new(new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true } })
        {
            DefaultRequestVersion = version,
            DefaultVersionPolicy = policy,
            Timeout = TimeSpan.FromSeconds(30),
        };

    /// <summary>The echo handler the tests share: GET answers n octets of a pattern (?n=...),
    /// anything else answers its body back; each answer says its version and whether TLS
    /// carried it.</summary>
    /// <param name="x">The exchange.</param>
    internal static void Echo(Exchange x)
    {
        string version = x.Version == 20 ? "2" : "1.1";
        string tls = Native.ExchangeTls(x.Pointer) != 0 ? "tls" : "clear";
        if (x.Method == "GET")
        {
            int n = x.Target.StartsWith("/?n=", StringComparison.Ordinal) ? int.Parse(x.Target[4..], System.Globalization.CultureInfo.InvariantCulture) : 5;
            x.Respond(200, Pattern(n), ("X-Version", version), ("X-Tls", tls));
            return;
        }

        x.Respond(200, x.Body, ("X-Version", version), ("X-Tls", tls));
    }

    /// <summary>n octets of a pattern that does not repeat within a record (i * 7 + i / 251).</summary>
    /// <param name="n">How many.</param>
    /// <returns>Them.</returns>
    internal static byte[] Pattern(int n) => [.. Enumerable.Range(0, n).Select(i => (byte)((i * 7) + (i / 251)))];

    /// <summary>
    /// HTTP/1.1 over TLS through HttpClient (ALPN "http/1.1"): answers of 0 octets to 3 MiB and
    /// uploads echoed back, sizes on and around a record's 16 KiB and spanning many records, on
    /// one kept-alive connection; the handler sees the connection's TLS state
    /// (httpasm_exchange_tls).
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ServesHttp11OverTls()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config();
        using var server = new TestServer(Echo, tls: config);
        using HttpClient client = Client(HttpVersion.Version11);
        foreach (int n in new[] { 0, 1, 100, 16_383, 16_384, 16_385, 100_000, 3 << 20 })
        {
            using HttpResponseMessage r = await client.GetAsync(new Uri(server.Address, $"?n={n}"), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
            Assert.Equal(HttpVersion.Version11, r.Version);
            Assert.Equal("tls", r.Headers.GetValues("X-Tls").Single());
            Assert.Equal(Pattern(n), await r.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        }

        foreach (int n in new[] { 1, 16_384, 16_385, 70_000, 1 << 20 })
        {
            byte[] body = Pattern(n);
            using HttpResponseMessage r = await client.PostAsync(server.Address, new ByteArrayContent(body), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
            Assert.Equal(body, await r.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        }
    }

    /// <summary>
    /// HTTP/2 over TLS, chosen by ALPN "h2" (RFC 9113 3.2): HttpClient asking for HTTP/2 exactly
    /// gets it; 32 requests at once on the connection's streams; an upload and an answer of
    /// 2 MiB each across many records and DATA frames.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC9113-3.2-3")]
    public async Task ServesHttp2ChosenByAlpn()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config();
        using var server = new TestServer(Echo, maxBody: 16 << 20, tls: config);
        using HttpClient client = Client(HttpVersion.Version20);
        HttpResponseMessage[] answers = await Task.WhenAll(Enumerable.Range(0, 32).Select(i => client.GetAsync(new Uri(server.Address, $"?n={i * 1000}"), TestContext.Current.CancellationToken)));
        for (int i = 0; i < answers.Length; i++)
        {
            using HttpResponseMessage r = answers[i];
            Assert.Equal(HttpVersion.Version20, r.Version);
            Assert.Equal("2", r.Headers.GetValues("X-Version").Single());
            Assert.Equal(Pattern(i * 1000), await r.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        }

        byte[] body = Pattern(2 << 20);
        using HttpResponseMessage echo = await client.PostAsync(server.Address, new ByteArrayContent(body), TestContext.Current.CancellationToken);
        Assert.Equal(body, await echo.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        using HttpResponseMessage big = await client.GetAsync(new Uri(server.Address, $"?n={2 << 20}"), TestContext.Current.CancellationToken);
        Assert.Equal(Pattern(2 << 20), await big.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// What ALPN chose decides the protocol, nothing else: a configuration offering only
    /// http/1.1, or nothing, serves HTTP/1.1 to a client that would take HTTP/2 (RFC 9113 3.3:
    /// no HTTP/2 over TLS without "h2"); with "h2" chosen, a connection that opens with an
    /// HTTP/1.1 request instead of HTTP/2's preface is closed without an answer (RFC 9113 3.4);
    /// with http/1.1 chosen, HTTP/2's preface is an HTTP/1.1 request like any other, its version
    /// refused (505).
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC9113-3.3-2")]
    public async Task FollowsWhatAlpnChose()
    {
        Platform.RequireLinuxX64();
        foreach (string[] offered in new[] { new[] { "http/1.1" }, [] })
        {
            using HttpsConfig only11 = Config(protocols: offered);
            using var server = new TestServer(Echo, tls: only11);
            using HttpClient client = Client(HttpVersion.Version20, HttpVersionPolicy.RequestVersionOrLower);
            using HttpResponseMessage r = await client.GetAsync(server.Address, TestContext.Current.CancellationToken);
            Assert.Equal(HttpVersion.Version11, r.Version);
        }

        using HttpsConfig both = Config();
        using (var server = new TestServer(Echo, tls: both))
        {
            using SslStream h2 = await Open(server.Port, "h2");
            Assert.Equal(SslApplicationProtocol.Http2, h2.NegotiatedApplicationProtocol);
            await h2.WriteAsync("GET / HTTP/1.1\r\nHost: x\r\n\r\n"u8.ToArray(), TestContext.Current.CancellationToken);
            Assert.Equal(0, await ReadToEnd(h2));     // closed, nothing said

            using SslStream h11 = await Open(server.Port, "http/1.1");
            Assert.Equal(SslApplicationProtocol.Http11, h11.NegotiatedApplicationProtocol);
            await h11.WriteAsync("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"u8.ToArray(), TestContext.Current.CancellationToken);
            byte[] answer = new byte[4096];
            int n = await h11.ReadAsync(answer, TestContext.Current.CancellationToken);
            Assert.StartsWith("HTTP/1.1 505 ", Encoding.ASCII.GetString(answer, 0, n), StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// A client that does not speak TLS - an HTTP/1.1 request in the clear on the HTTPS port - is
    /// answered with a TLS alert record (content type 21) and the connection closes: nothing of
    /// HTTP is spoken before the handshake.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AnswersCleartextWithAnAlert()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = Config();
        using var server = new TestServer(Echo, tls: config);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(IPAddress.Loopback, server.Port, TestContext.Current.CancellationToken);
        await socket.SendAsync("GET / HTTP/1.1\r\nHost: x\r\n\r\n"u8.ToArray(), TestContext.Current.CancellationToken);
        var received = new List<byte>();
        byte[] buffer = new byte[1024];
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        while (true)
        {
            int n = await socket.ReceiveAsync(buffer, SocketFlags.None, timeout.Token);
            if (n == 0)
            {
                break;
            }

            received.AddRange(buffer.AsSpan(0, n).ToArray());
        }

        Assert.True(received.Count >= 7, $"{received.Count} octets");
        Assert.Equal(21, received[0]);                  // an alert record, in the clear
        Assert.Equal(2, received[5]);                   // fatal
    }

    /// <summary>
    /// The handler that reports what the handshake established, read through
    /// httpasm_exchange_tls: the client's leaf certificate's SHA-256 (X-Client; "none" when the
    /// client sent none, "clear" on a cleartext connection), the protocol ALPN chose (X-Alpn)
    /// and the suite (X-Suite, hexadecimal).
    /// </summary>
    /// <param name="x">The exchange.</param>
    internal static unsafe void Who(Exchange x)
    {
        var c = (TlsConnection*)Native.ExchangeTls(x.Pointer);
        if (c == null)
        {
            x.Respond(200, "", ("X-Client", "clear"));
            return;
        }

        string client = "none";
        byte* list;
        nuint length;
        if (Native.Tls13PeerCertificates(c, &list, &length) > 0)
        {
            // the leaf is the list's first entry (the library's own reader walks it)
            byte* cert;
            nuint n;
            TlsExtensions extensions;
            if (Native.Tls13CertificateEntry(list, length, 0, &cert, &n, &extensions) > 0)
            {
                client = Convert.ToHexString(SHA256.HashData(new ReadOnlySpan<byte>(cert, (int)n)));
            }
        }

        byte* name;
        nuint alpn = Native.Tls13Alpn(c, &name);
        uint suite;
        Native.Tls13Negotiated(c, &suite, null, null);
        x.Respond(200, "", ("X-Client", client), ("X-Alpn", alpn == 0 ? "" : Encoding.ASCII.GetString(name, (int)alpn)),
            ("X-Suite", suite.ToString("x4", System.Globalization.CultureInfo.InvariantCulture)));
    }

    /// <summary>A test credential as .NET's client certificate: the DER certificate with its
    /// PKCS#8 key attached (an ephemeral key: Linux's TLS takes it as it is).</summary>
    /// <param name="c">The credential (an EC key).</param>
    /// <returns>The certificate with its key (dispose it).</returns>
    internal static X509Certificate2 WithKey(TlsInteropTests.Credential c)
    {
        using X509Certificate2 bare = X509CertificateLoader.LoadCertificate(c.Certificate);
        using ECDsa key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(c.Key, out _);
        return bare.CopyWithPrivateKey(key);
    }

    /// <summary>An HttpClient as <see cref="Client"/> makes, presenting a client certificate when
    /// the server asks for one.</summary>
    /// <param name="version">1.1 or 2.0.</param>
    /// <param name="certificate">The certificate with its key.</param>
    /// <returns>The client.</returns>
    internal static HttpClient ClientWith(Version version, X509Certificate2 certificate) =>
        new(new SocketsHttpHandler
        {
            SslOptions =
            {
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
                ClientCertificates = [certificate],
            },
        })
        {
            DefaultRequestVersion = version,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Timeout = TimeSpan.FromSeconds(30),
        };

    /// <summary>
    /// Client authentication (RFC 9846 4.3.2, 4.4.2) on the driver: under HTTPASM_TLS_CLIENT_AUTH_REQUIRE
    /// a client presenting its certificate is served over HTTP/1.1 and HTTP/2, and its handler
    /// reads that certificate through httpasm_exchange_tls (with the protocol and the suite); a
    /// client without one is refused (certificate_required: the request fails). Under _REQUEST
    /// the anonymous client is served too, its handler told there is no certificate.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC9846-4.5.1.3-3#1")]
    public async Task HandsTheClientCertificateToTheHandler()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        TlsInteropTests.Credential mine = TlsClientTests.Credential("p384");
        string expected = Convert.ToHexString(SHA256.HashData(mine.Certificate));
        using X509Certificate2 certificate = WithKey(mine);
        using (HttpsConfig require = Config(flags: TlsEngine.ClientAuthRequire))
        using (var server = new TestServer(Who, tls: require))
        {
            // (HttpClient offers no ALPN when it asks for HTTP/1.1 exactly: the server then
            // chooses none and speaks HTTP/1.1)
            foreach ((Version version, string protocol) in new[] { (HttpVersion.Version11, ""), (HttpVersion.Version20, "h2") })
            {
                using HttpClient named = ClientWith(version, certificate);
                using HttpResponseMessage r = await named.GetAsync(server.Address, ct);
                Assert.Equal(HttpStatusCode.OK, r.StatusCode);
                Assert.Equal(expected, r.Headers.GetValues("X-Client").Single());
                Assert.Equal(protocol, r.Headers.GetValues("X-Alpn").Single());
                Assert.StartsWith("130", r.Headers.GetValues("X-Suite").Single(), StringComparison.Ordinal);
            }

            using HttpClient anonymous = Client(HttpVersion.Version11);
            await Assert.ThrowsAsync<HttpRequestException>(() => anonymous.GetAsync(server.Address, ct));
        }

        using (HttpsConfig request = Config(flags: TlsEngine.ClientAuthRequest))
        using (var server = new TestServer(Who, tls: request))
        {
            using HttpClient anonymous = Client(HttpVersion.Version11);
            using HttpResponseMessage none = await anonymous.GetAsync(server.Address, ct);
            Assert.Equal("none", none.Headers.GetValues("X-Client").Single());
            using HttpClient named = ClientWith(HttpVersion.Version11, certificate);
            using HttpResponseMessage r = await named.GetAsync(server.Address, ct);
            Assert.Equal(expected, r.Headers.GetValues("X-Client").Single());
        }
    }

    /// <summary>
    /// httpasm_exchange_tls is NULL on a cleartext server's connections (the handler tells the
    /// two apart by it), and httpasm_server_create refuses a TLS configuration
    /// httpasm_tls13_server_config_init has not filled (its memory 0) with -EINVAL, before any
    /// connection could meet it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsCleartextApartAndRefusesAnEmptyConfiguration()
    {
        Platform.RequireLinuxX64();
        using (var server = new TestServer(Who))
        using (var client = new HttpClient())
        {
            using HttpResponseMessage r = await client.GetAsync(server.Address, TestContext.Current.CancellationToken);
            Assert.Equal("clear", r.Headers.GetValues("X-Client").Single());
        }

        (nint created, int error) = CreateOverAnEmptyConfiguration();
        Assert.Equal(0, created);
        Assert.Equal(-22, error);
    }

    /// <summary>httpasm_server_create with a handler and a zeroed TLS configuration (init never
    /// ran on it: its memory 0). Apart from the async test, whose locals cannot be pointed at.</summary>
    /// <returns>The server create made (0 when refused) and the error it reported.</returns>
    private static unsafe (nint Created, int Error) CreateOverAnEmptyConfiguration()
    {
        TlsServerConfig empty = default;
        var options = new ServerOptions { Handler = 1, Tls = (nint)(&empty) };
        int error = 0;
        nint created = Native.ServerCreate(&options, &error);
        if (created != 0)
        {
            Native.ServerDestroy(created);              // a server create should not have made
        }

        return (created, error);
    }

    /// <summary>
    /// Many TLS connections at once across the workers: 64 HTTP/1.1 connections (each its own
    /// handshake, engine memory and record buffers) carrying 640 requests together, each
    /// answered whole - the connections' memory taken and given back under load.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ServesManyConnectionsAtOnce()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using HttpsConfig config = Config();
        using var server = new TestServer(Echo, workers: 4, tls: config);
        using var client = new HttpClient(new SocketsHttpHandler
        {
            MaxConnectionsPerServer = 64,
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        })
        {
            DefaultRequestVersion = HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Timeout = TimeSpan.FromSeconds(60),
        };
        int[] sizes = [.. Enumerable.Range(0, 640).Select(i => (i * 37) % 20_000)];
        byte[][] bodies = await Task.WhenAll(sizes.Select(async n =>
        {
            using HttpResponseMessage r = await client.GetAsync(new Uri(server.Address, $"?n={n}"), ct);
            return await r.Content.ReadAsByteArrayAsync(ct);
        }));
        for (int i = 0; i < sizes.Length; i++)
        {
            Assert.Equal(Pattern(sizes[i]), bodies[i]);
        }
    }

    /// <summary>
    /// An HTTPS server set up from PEM files as a C caller sets it up (M2 step 5's C ABI for keys,
    /// certificates and configurations): the key's PEM to httpasm_private_key_load, the
    /// fullchain's PEM (leaf, then an intermediate, with the key's block between them, as some
    /// tools write it) to httpasm_pem_certificates, its certificates to the configuration's init;
    /// the client then receives exactly that chain, in that order, and is served.
    /// </summary>
    [Fact]
    public unsafe void ServesTheChainOfItsPemFile()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = TlsClientTests.Credential("p256"), middle = TlsClientTests.Credential("p384");
        byte[] keyPem = Encoding.ASCII.GetBytes(new string(PemEncoding.Write("PRIVATE KEY", leaf.Key)));
        byte[] fullchain = Encoding.ASCII.GetBytes(new string(PemEncoding.Write("CERTIFICATE", leaf.Certificate)) + "\n"
            + new string(PemEncoding.Write("PRIVATE KEY", leaf.Key)) + "\n"
            + new string(PemEncoding.Write("CERTIFICATE", middle.Certificate)) + "\n");

        // the two-call sizing, as httpasm.h has it: measure, then read into exactly that much
        var chain = new List<byte[]>();
        fixed (byte* text = fullchain)
        {
            nuint capacity = 0, count = 0;
            Assert.Equal(-2, Native.PemCertificates(text, (nuint)fullchain.Length, null, &capacity, null, null, &count));
            byte[] der = new byte[(int)capacity];
            byte*[] pointers = new byte*[(int)count];
            nuint[] lengths = new nuint[(int)count];
            fixed (byte* d = der)
            fixed (byte** p = pointers)
            fixed (nuint* l = lengths)
            {
                Assert.Equal(0, Native.PemCertificates(text, (nuint)fullchain.Length, d, &capacity, p, l, &count));
                for (int i = 0; i < (int)count; i++)
                {
                    chain.Add(new ReadOnlySpan<byte>(p[i], (int)l[i]).ToArray());
                }
            }
        }

        Assert.Equal([leaf.Certificate, middle.Certificate], chain);
        using var config = new HttpsConfig(keyPem, chain, ["http/1.1"]);
        using var server = new TestServer(Echo, tls: config);
        using var wire = new HttpsWire(server.Port, ["http/1.1"]);
        Assert.True(wire.Handshake());
        Assert.Equal(chain, wire.Tls.PeerChain());
        Assert.True(wire.Write("GET /?n=12 HTTP/1.1\r\nHost: localhost\r\n\r\n") > 0);
        Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1));
        Assert.Equal(Pattern(12), HttpsPlain.Responses(wire.Plain)[0].Body);
    }

    /// <summary>
    /// A configuration edited after the server took it (httpasm.h: leave it as init made it): a
    /// connection the engine cannot start under it - its memory measure lowered below what the
    /// configuration needs, so httpasm_tls13_server_init refuses - is closed at once, nothing
    /// said, and the server serves again once the configuration is whole.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ClosesConnectionsItCannotStart()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using HttpsConfig config = Config();
        using var server = new TestServer(Echo, tls: config);
        nuint memory = SetMemory(config, 64);
        try
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            await socket.ConnectAsync(IPAddress.Loopback, server.Port, ct);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(10));
            int n;
            try
            {
                n = await socket.ReceiveAsync(new byte[64], SocketFlags.None, timeout.Token);
            }
            catch (SocketException)
            {
                n = 0;                                  // a reset is the close too
            }

            Assert.Equal(0, n);                         // closed, not a word
        }
        finally
        {
            SetMemory(config, memory);
        }

        using HttpClient client = Client(HttpVersion.Version11);
        using HttpResponseMessage r = await client.GetAsync(server.Address, ct);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    /// <summary>Sets a configuration's memory field in place (a caller's edit after create).
    /// Apart from the async test, whose locals cannot be pointed at.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="memory">The new value.</param>
    /// <returns>The value it replaced.</returns>
    private static unsafe nuint SetMemory(HttpsConfig config, nuint memory)
    {
        var c = (TlsServerConfig*)config.Pointer;
        nuint before = c->Memory;
        c->Memory = memory;
        return before;
    }

    /// <summary>
    /// The idle timeout's windows over TLS: a 3 MiB answer that a client reads in 64 KiB pieces every 100 ms takes nine
    /// times the 500 ms timeout, and arrives whole. The records between the answer and the socket count neither for the
    /// client nor against it: what its kernel acknowledged does (ServerTests' test of the same name says why).
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.5-4")]
    public void SendsAnswersLongerThanTheIdleTimeout()
    {
        Platform.RequireLinuxX64();
        const int Timeout = 500;
        byte[] big = Pattern(3 << 20);
        using HttpsConfig config = Config();
        using var server = new TestServer(x => x.Respond(200, big), idleMs: Timeout, tls: config);
        for (int attempt = 1; ; attempt++)
        {
            var pace = new ReadingPace();   // (from here on: a client that says nothing for a window is idle, and may be held up before its request too)
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true, ReceiveBufferSize = 65_536, ReceiveTimeout = 10_000 };
            socket.Connect(IPAddress.Loopback, server.Port);
            using var ssl = new SslStream(new NetworkStream(socket), false, (_, _, _, _) => true);
            ssl.AuthenticateAsClient(new SslClientAuthenticationOptions { TargetHost = "localhost", ApplicationProtocols = [SslApplicationProtocol.Http11] });
            ssl.Write("GET / HTTP/1.1\r\nHost: t\r\n\r\n"u8);
            var got = new MemoryStream();
            byte[] piece = new byte[65_536];
            string cut = "nothing";
            try
            {
                for (int n, paused = 0; (n = ssl.Read(piece)) != 0;)    // to the close, which is the timeout's
                {
                    got.Write(piece, 0, n);
                    pace.Came(got.Length);
                    if (got.Length / piece.Length > paused)
                    {
                        paused++;
                        Pause.AtLeast(100);
                    }
                }
            }
            catch (IOException e)
            {
                cut = e.Message;
            }

            byte[] all = got.ToArray();
            int head = all.AsSpan().IndexOf("\r\n\r\n"u8) + 4;
            long slowest = pace.Slowest(200_000);
            if (all.Length - head < big.Length)
            {
                slowest = Math.Max(slowest, pace.Latest(200_000));
                if (slowest >= Timeout && attempt < 8)
                {
                    continue;               // (this machine held the reader up, not the server the answer)
                }
            }

            Assert.True(head > 4, $"no answer, cut by {cut}, to a client that was held up for {slowest} ms at the most");
            Assert.True(big.AsSpan().SequenceEqual(all.AsSpan(head)), $"{all.Length - head} of {big.Length} octets came, cut by {cut}, to a reader that needed {slowest} ms at the most for 200 KB");
            Assert.True(pace.ElapsedMs > 9 * Timeout, $"{pace.ElapsedMs} ms: the read was not slow");
            return;
        }
    }

    /// <summary>
    /// A request whose answer the program gives later than the idle timeout is answered over TLS as it is in the clear: while the program has it, its client waits for the server and is not idle, however many windows end meanwhile.
    /// </summary>
    /// <param name="version">The HTTP version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    public async Task KeepsAConnectionWhoseAnswerTakesLongerThanTheIdleTimeout(string version)
    {
        Platform.RequireLinuxX64();
        const int Timeout = 300;
        int asked = 0;
        using HttpsConfig config = Config();
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref asked);
            x.Defer();
            _ = Task.Run(async () =>
            {
                await Task.Delay(4 * Timeout);
                x.Respond(200, "late");
            });
        }, idleMs: Timeout, tls: config);
        using HttpClient client = Client(Version.Parse(version));
        Assert.Equal("late", await client.GetStringAsync(server.Address, TestContext.Current.CancellationToken));
        Assert.Equal(1, asked);             // (over the connection that asked, and not over another that asked again)
    }

    /// <summary>A TLS 1.3 connection to the server through SslStream, offering one protocol.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="protocol">The protocol offered over ALPN.</param>
    /// <returns>The authenticated stream.</returns>
    internal static async Task<SslStream> Open(int port, string protocol)
    {
        var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port, TestContext.Current.CancellationToken);
        var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            EnabledSslProtocols = SslProtocols.Tls13,
            ApplicationProtocols = [new SslApplicationProtocol(protocol)],
        }, TestContext.Current.CancellationToken);
        return ssl;
    }

    /// <summary>Reads a stream to its end.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The octets read before it ended (0 for a close with nothing).</returns>
    internal static async Task<int> ReadToEnd(Stream stream)
    {
        byte[] buffer = new byte[4096];
        int total = 0;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(10));
        try
        {
            while (true)
            {
                int n = await stream.ReadAsync(buffer, timeout.Token);
                if (n == 0)
                {
                    return total;
                }

                total += n;
            }
        }
        catch (IOException)
        {
            return total;                               // a reset counts as the end
        }
    }
}
