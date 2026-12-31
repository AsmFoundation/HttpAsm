using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// HTTPS over TLS 1.2 (M3 step 9d): the driver's TLS layer (src/HttpAsm/tls.asm) and the C client (src/HttpAsm/client.asm)
/// over the engine's TLS 1.2 (steps 9b and 9c), on both backends (tests/run-linux.sh runs the suite with each). HttpClient
/// asking for TLS 1.2 alone - .NET's TLS over OpenSSL - is served HTTP/1.1 and HTTP/2 across many records, HTTP/2 under
/// the suite and curve RFC 9113 9.2.2 makes every deployment's; our engine as the client over a socket
/// (<see cref="HttpsWire"/>) shows what HttpClient cannot - answers sealed in whole TLS 1.2 records, a TLS 1.2 session
/// resumed under HTTP/2, a connection closed at AES-GCM's record bound instead of stalled; the TLS 1.2 model as the client
/// (<see cref="Tls12TestClient"/> over <see cref="ModelWire"/>) sends what no client of ours does - a hello below TLS 1.2,
/// DEFLATE offered before null, RFC 9113 Appendix A's suites, records at TLS 1.2's framing bound, a renegotiation, which
/// HTTP/2 makes a connection error (9.2.1); and the C client speaks TLS 1.2 to our server - every size, its certificate,
/// its sessions - and to the model as the server, which sends it records at the framing bound.
/// </summary>
public sealed class HttpsTls12Tests
{
    /// <summary>The protocols an HTTP/1.1 client offers.</summary>
    private static readonly string[] Http11 = ["http/1.1"];

    /// <summary>The protocols an HTTP/2 client offers.</summary>
    private static readonly string[] Http2 = ["h2"];

    /// <summary>HTTPASM_ERROR_TLS_ALERT: a TLS failure's error is minus this plus the alert.</summary>
    private const int TlsAlert = 0x1000;

    /// <summary>HTTPASM_ERROR_TLS_PEER: added to it when the alert was the server's.</summary>
    private const int TlsPeer = 0x0100;

    /// <summary>
    /// The most plaintext a TLS 1.2 record's fragment frames under AES-GCM: 2^14 + 2048 octets less its explicit nonce (8)
    /// and tag (16) - past 2^14, so record_overflow once opened, but inside the framing a receiver must take whole to
    /// judge it (RFC 5246 6.2.3); 18,437 octets on the wire, past the 17 KiB a TLS 1.3 record takes.
    /// </summary>
    private const int Framed = 16384 + 2048 - 8 - 16;

    /// <summary>A record header alone announcing a fragment of 2^14 + 2049 octets (0x4801): past TLS 1.2's framing,
    /// refused record_overflow at the header itself, its octets never awaited.</summary>
    private static readonly byte[] PastFraming = [23, 3, 3, 0x48, 0x01];

    /// <summary>A TLS 1.2 ClientHello asking to renegotiate (sealed under the client's key after the handshake): its
    /// version, a random of zeros, no session id, one suite, null compression, no extensions.</summary>
    private static readonly byte[] Renegotiation = TlsTestClient.Message(1, [3, 3, .. new byte[32], 0, 0, 2, 0xC0, 0x2B, 1, 0]);

    /// <summary>
    /// The handler of these tests: GET answers n octets of the pattern (?n=...; 5 without), anything else its body back;
    /// every answer says its HTTP version (X-Version) and what its connection's handshake negotiated - the TLS version,
    /// suite and group (X-Tls-Version, X-Suite, X-Group: httpasm_tls13_version and httpasm_tls13_negotiated on
    /// httpasm_exchange_tls, four hex digits each).
    /// </summary>
    /// <param name="x">The exchange.</param>
    internal static unsafe void Described(Exchange x)
    {
        var c = (TlsConnection*)Native.ExchangeTls(x.Pointer);
        uint suite = 0, group = 0, scheme = 0;
        int version = 0;
        if (c != null)
        {
            version = Native.Tls13Version(c);
            Native.Tls13Negotiated(c, &suite, &group, &scheme);
        }

        (string, string)[] fields =
        [
            ("X-Version", x.Version == 20 ? "2" : "1.1"),
            ("X-Tls-Version", version.ToString("X4", CultureInfo.InvariantCulture)),
            ("X-Suite", suite.ToString("X4", CultureInfo.InvariantCulture)),
            ("X-Group", group.ToString("X4", CultureInfo.InvariantCulture)),
        ];
        if (x.Method == "GET")
        {
            int n = x.Target.StartsWith("/?n=", StringComparison.Ordinal) ? int.Parse(x.Target[4..], CultureInfo.InvariantCulture) : 5;
            x.Respond(200, HttpsServerTests.Pattern(n), fields);
            return;
        }

        x.Respond(200, x.Body, fields);
    }

    /// <summary>An HttpClient asking for TLS 1.2 alone and exactly this HTTP version (trusting any certificate: the
    /// tests' are self-signed).</summary>
    /// <param name="version">1.1 or 2.0.</param>
    /// <returns>The client.</returns>
    private static HttpClient Client12(Version version) =>
        new(new SocketsHttpHandler
        {
            SslOptions =
            {
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
                EnabledSslProtocols = SslProtocols.Tls12,
            },
        })
        {
            DefaultRequestVersion = version,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Timeout = TimeSpan.FromSeconds(30),
        };

    /// <summary>A C client's connect that must succeed.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="config">The client configuration (it must outlive the client).</param>
    /// <param name="session">A session to offer, or null.</param>
    /// <returns>The client.</returns>
    private static AsmClient Connect(int port, HttpsClientConfig config, byte[]? session = null)
    {
        (AsmClient? client, int error) = AsmClient.ConnectTls(port, config, session: session);
        Assert.True(client is not null && error == 0, $"httpasm_client_connect_tls: {error}");
        return client;
    }

    /// <summary>The model's full handshake over its wire: its hello, the server's flight (its ServerKeyExchange must
    /// verify), its own flight, the server's ChangeCipherSpec and Finished (which must verify).</summary>
    /// <param name="wire">The wire.</param>
    private static void Handshake(ModelWire wire)
    {
        wire.Send(wire.Model.Hello());
        Assert.True(wire.Pump(w => w.Model.ServerDone), $"the server's flight did not come: alerts {string.Join(", ", wire.Model.Alerts)}");
        Assert.True(wire.Model.KeyExchange is { Verified: true }, "the ServerKeyExchange did not verify");
        wire.Send(wire.Model.Flight());
        Assert.True(wire.Pump(w => w.Model.ServerFinished), $"the server's Finished did not come: alerts {string.Join(", ", wire.Model.Alerts)}");
    }

    /// <summary>Whether a stream's response ended in the HTTP/2 plaintext: a DATA or HEADERS frame of it with END_STREAM.</summary>
    /// <param name="plain">The server's plaintext so far.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>Whether it ended.</returns>
    private static bool StreamEnded(IReadOnlyList<byte> plain, int stream) => HttpsPlain.Frames(plain).Any(f =>
        f.Stream == stream && (f.Type == H2Connection.Data || f.Type == H2Connection.Headers) && (f.Flags & H2Connection.EndStream) != 0);

    /// <summary>
    /// HTTP/2 on a fresh model connection: the preface, SETTINGS and a GET of n octets on stream 1, answered 200 with the
    /// pattern under TLS 1.2 (the connection's one HPACK decoder decodes every block that came).
    /// </summary>
    /// <param name="wire">The wire, its handshake done and nothing sent over it yet.</param>
    /// <param name="n">The octets asked for.</param>
    private static void Served(ModelWire wire, int n)
    {
        using var encoder = new HpackTable(4096);
        wire.Send(wire.Model.SealData(HttpsPlain.Get(encoder, 1, $"/?n={n}")));
        Assert.True(wire.Pump(w => StreamEnded(w.Plain, 1)), "stream 1 was not answered");
        using var decoder = new HpackTable(4096);
        (List<HpackField> fields, byte[] body) = HttpsPlain.Response2(HttpsPlain.Frames(wire.Plain), decoder, 1)!.Value;
        Assert.Contains(fields, f => f.Name == ":status" && f.Value == "200");
        Assert.Contains(fields, f => f.Name == "x-tls-version" && f.Value == "0303");
        Assert.Equal(HttpsServerTests.Pattern(n), body);
    }

    /// <summary>
    /// HTTP/1.1 over TLS 1.2 through HttpClient asking for TLS 1.2 alone, to a server that speaks both versions (TLS 1.2
    /// to a hello offering no more: M3 step 9b): answers of 0 octets to 3 MiB and uploads echoed back, sizes on and around
    /// a record's 2^14 octets and across many records, on one kept-alive connection - every answer whole, none stalled
    /// on its last octets (tls_fill measures a record by the larger overhead, TLS 1.2's); the handler reads TLS 1.2
    /// (0x0303) on its connection.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ServesHttp11OverTls12()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Described, maxBody: 4 << 20, tls: config);
        using HttpClient client = Client12(HttpVersion.Version11);
        foreach (int n in new[] { 0, 1, 100, 16_383, 16_384, 16_385, 100_000, 3 << 20 })
        {
            using HttpResponseMessage r = await client.GetAsync(new Uri(server.Address, $"?n={n}"), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
            Assert.Equal(HttpVersion.Version11, r.Version);
            Assert.Equal("0303", r.Headers.GetValues("X-Tls-Version").Single());
            Assert.Equal(HttpsServerTests.Pattern(n), await r.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        }

        foreach (int n in new[] { 1, 16_384, 16_385, 70_000, 1 << 20 })
        {
            byte[] body = HttpsServerTests.Pattern(n);
            using HttpResponseMessage r = await client.PostAsync(server.Address, new ByteArrayContent(body), TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, r.StatusCode);
            Assert.Equal(body, await r.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        }
    }

    /// <summary>
    /// HTTP/2 over TLS 1.2 under what RFC 9113 9.2.2 makes every deployment's: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 with
    /// the P-256 curve - an RSA-2048 key and a server of P-256 alone, HttpClient asking for TLS 1.2 and HTTP/2 exactly (it
    /// would refuse HTTP/2 under a suite of Appendix A). 32 requests at once on the connection's streams, and an upload and
    /// an answer of 2 MiB each across many records and DATA frames; each handler reads TLS 1.2, the suite 0xC02F and the
    /// group 0x0017 on its connection - an ephemeral exchange of 256 bits (9.2.1: 224 at least for ECDHE).
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC9113-9.2.2-4", "RFC9113-9.2.1-6#1")]
    public async Task ServesHttp2UnderTheSuiteHttp2Requires()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = RsaOverP256();
        using var server = new TestServer(Described, maxBody: 16 << 20, tls: config);
        using HttpClient client = Client12(HttpVersion.Version20);
        HttpResponseMessage[] answers = await Task.WhenAll(Enumerable.Range(0, 32).Select(i =>
            client.GetAsync(new Uri(server.Address, $"?n={i * 1000}"), TestContext.Current.CancellationToken)));
        for (int i = 0; i < answers.Length; i++)
        {
            using HttpResponseMessage r = answers[i];
            Assert.Equal(HttpVersion.Version20, r.Version);
            Assert.Equal(("2", "0303", "C02F", "0017"), (r.Headers.GetValues("X-Version").Single(), r.Headers.GetValues("X-Tls-Version").Single(),
                r.Headers.GetValues("X-Suite").Single(), r.Headers.GetValues("X-Group").Single()));
            Assert.Equal(HttpsServerTests.Pattern(i * 1000), await r.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        }

        byte[] body = HttpsServerTests.Pattern(2 << 20);
        using HttpResponseMessage echo = await client.PostAsync(server.Address, new ByteArrayContent(body), TestContext.Current.CancellationToken);
        Assert.Equal(body, await echo.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        using HttpResponseMessage big = await client.GetAsync(new Uri(server.Address, $"?n={2 << 20}"), TestContext.Current.CancellationToken);
        Assert.Equal(HttpsServerTests.Pattern(2 << 20), await big.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>The configuration of RFC 9113 9.2.2's suite: an RSA-2048 key (ECDHE_RSA's suites) and P-256 alone among the
    /// groups, both protocols offered (h2 first).</summary>
    /// <returns>The configuration (dispose it after the server that uses it).</returns>
    private static unsafe HttpsConfig RsaOverP256() => HttpsServerTests.Config("rsa2048", configure: c =>
    {
        c->Groups[0] = TlsEngine.Secp256r1;
        c->GroupCount = 1;
    });

    /// <summary>
    /// HTTP/2 over TLS below 1.2 is refused (RFC 9113 9.2: TLS 1.2 or higher; RFC 8996): a hello offering h2 under a
    /// legacy_version of TLS 1.1 and no supported_versions, and one whose supported_versions name TLS 1.1 and 1.0, each gets
    /// protocol_version from the HTTPS server and the connection's end - no ServerHello, nothing served.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-9.2-1#1")]
    public void RefusesTlsBelow12()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        int requests = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref requests);
            Described(x);
        }, tls: config);
        foreach ((string what, Action<Tls12TestClient> shape) in new (string, Action<Tls12TestClient>)[]
        {
            ("a legacy_version of TLS 1.1", c => c.LegacyVersion = 0x0302),
            ("supported_versions naming TLS 1.1 and 1.0", c => c.Versions = [0x0302, 0x0301]),
        })
        {
            using var model = new Tls12TestClient { Alpn = Http2 };
            shape(model);
            using var wire = new ModelWire(server.Port, model);
            wire.Send(model.Hello());
            Assert.True(wire.Pump(w => w.Ended), $"{what}: still open");
            Assert.Equal([((byte)2, (byte)70)], model.Alerts);
            Assert.Equal(0, (int)model.ServerVersion);
        }

        Assert.Equal(0, Volatile.Read(ref requests));
    }

    /// <summary>
    /// No TLS compression under HTTP/2 (RFC 9113 9.2.1: a deployment over TLS 1.2 MUST disable it; 10.6: no generic stream
    /// compression with HTTP/2): a hello offering DEFLATE before null, with h2, gets null in the ServerHello - the engine
    /// takes no other method, RFC 5246 7.4.1.2's required one alone - and h2 chosen; the connection then serves HTTP/2, a
    /// request on stream 1 answered whole.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-9.2.1-2", "RFC9113-10.6-3#3")]
    public void NeverCompressesUnderHttp2()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Described, tls: config);
        using var model = new Tls12TestClient { Alpn = Http2, CompressionMethods = [1, 0] };
        using var wire = new ModelWire(server.Port, model);
        Handshake(wire);
        // the ServerHello, the first record's first message: its compression_method after the version (2), the random
        // (32), the session id (its length octet and itself) and the suite (2)
        byte[] first = wire.Records[0];
        Assert.Equal(2, first[5]);
        int at = 5 + 4 + 2 + 32;
        at += 1 + first[at] + 2;
        Assert.Equal(0, first[at]);
        Assert.Equal("h2"u8.ToArray(), model.ServerExtensions.Single(x => x.Type == 16).Data[3..]);
        Served(wire, 9);
    }

    /// <summary>
    /// HTTP/2 over TLS 1.2 under every suite the engine negotiates - each ECDHE with an AEAD, none of RFC 9113 Appendix A's
    /// - and never one of those: a hello listing Appendix A's suites first (RSA key exchange with AES-GCM, ECDHE and RSA
    /// with CBC) and one allowed suite last gets that suite (9.2.2: no prohibited suite under HTTP/2), and the connection
    /// serves a request on stream 1 - no INADEQUATE_SECURITY for an allowed suite (9.2.2-3) - for each of the six, ECDSA's
    /// three under a P-256 key and RSA's three under an RSA one; a hello of Appendix A's suites alone gets
    /// handshake_failure.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-9.2.2-1", "RFC9113-9.2.2-3")]
    public void ServesHttp2UnderEveryAllowedSuite()
    {
        Platform.RequireLinuxX64();
        // Appendix A's: TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        // TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_RSA_WITH_AES_128_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384
        ushort[] prohibited = [0x009C, 0xC009, 0xC013, 0x002F, 0xC028];
        foreach ((string kind, ushort suite) in new (string, ushort)[]
        {
            ("p256", 0xC02B), ("p256", 0xC02C), ("p256", 0xCCA9), ("rsa2048", 0xC02F), ("rsa2048", 0xC030), ("rsa2048", 0xCCA8),
        })
        {
            using HttpsConfig config = HttpsServerTests.Config(kind);
            using var server = new TestServer(Described, tls: config);
            using var model = new Tls12TestClient { Alpn = Http2, Suites = [.. prohibited, suite] };
            using var wire = new ModelWire(server.Port, model);
            Handshake(wire);
            Assert.Equal(suite, model.Suite);
            Served(wire, 7);
        }

        using HttpsConfig only = HttpsServerTests.Config();
        using var refusing = new TestServer(Described, tls: only);
        using var alone = new Tls12TestClient { Alpn = Http2, Suites = prohibited };
        using var refused = new ModelWire(refusing.Port, alone);
        refused.Send(alone.Hello());
        Assert.True(refused.Pump(w => w.Ended), "still open");
        Assert.Equal([((byte)2, (byte)40)], alone.Alerts);
    }

    /// <summary>
    /// A large answer over TLS 1.2 goes in whole records, as over TLS 1.3 (M2 step 6g's bulk path): a 1 MiB answer from a
    /// server of TLS 1.2 alone comes in at most 70 records, most of them 2^14 octets of plaintext - 16,413 on the wire, TLS
    /// 1.2's explicit nonce and tag beside the header, where a record measured by TLS 1.3's overhead held 7 octets less -
    /// and its body arrives whole; the small answer after it is one record.
    /// </summary>
    [Fact]
    public void SealsAnswersInWholeTls12Records()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config(flags: TlsEngine.Tls12Only);
        using var server = new TestServer(Described, tls: config);
        using var wire = new HttpsWire(server.Port, Http11);
        Assert.True(wire.Handshake());
        Assert.Equal(0x0303, wire.Tls.Version());
        int before = wire.Events.Count;
        string large = $"GET /?n={1 << 20} HTTP/1.1\r\nHost: localhost\r\n\r\n";
        Assert.Equal(large.Length, wire.Write(large));
        Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1, 30_000), "the large answer did not come whole");
        var records = wire.Events.Skip(before).Where(e => e.Event.Kind == TlsEngine.EventData).Select(e => e.Answer).ToList();
        int whole = records.Count(n => n == 5 + 8 + 16384 + 16);
        Assert.True(records.Count <= 70 && whole >= 60, $"{records.Count} records, {whole} whole: {string.Join(",", records.Take(8))}");
        Assert.True(HttpsPlain.Responses(wire.Plain)[0].Body.AsSpan().SequenceEqual(HttpsServerTests.Pattern(1 << 20)), "the body");

        before = wire.Events.Count;
        string small = "GET /?n=100 HTTP/1.1\r\nHost: localhost\r\n\r\n";
        Assert.Equal(small.Length, wire.Write(small));
        Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 2, 10_000), "the small answer did not come");
        Assert.Single(wire.Events.Skip(before), e => e.Event.Kind == TlsEngine.EventData);
    }

    /// <summary>
    /// The HTTPS server takes TLS 1.2's records as TLS 1.2 frames them (RFC 5246 6.2.3: up to 2^14 + 2048 octets of
    /// fragment), so each is judged whole instead of awaited forever: a record of 2^14 octets of plaintext - the most one
    /// carries - holding a request and its body is served; one that opens to one octet more, one at the most a fragment
    /// frames (past the 17 KiB a TLS 1.3 record takes: the input's room holds it since step 9d), and a header announcing
    /// one octet past that, each end the connection record_overflow.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-6.2.3-p5", "RFC5246-6.2.1-p7")]
    public void TakesRecordsAtTls12sFramingBound()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Described, maxBody: 1 << 20, tls: config);
        using (var model = new Tls12TestClient { Alpn = Http11 })
        using (var wire = new ModelWire(server.Port, model))
        {
            Handshake(wire);
            // a request of exactly 2^14 octets: a POST whose body is the rest of the record
            const string Head = "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {0}\r\n\r\n";
            int body = 16384 - string.Format(CultureInfo.InvariantCulture, Head, 12345).Length;
            byte[] request = [.. Encoding.ASCII.GetBytes(string.Format(CultureInfo.InvariantCulture, Head, body)), .. HttpsServerTests.Pattern(body)];
            Assert.Equal(16384, request.Length);
            wire.Send(model.SealData(request));
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1), "the request was not answered");
            Assert.Equal(HttpsServerTests.Pattern(body), HttpsPlain.Responses(wire.Plain)[0].Body);
        }

        foreach ((string what, Func<Tls12TestClient, byte[]> record) in new (string, Func<Tls12TestClient, byte[]>)[]
        {
            ("2^14 + 1 octets of plaintext", m => m.SealData(new byte[16385])),
            ("the most a fragment frames", m => m.SealData(new byte[Framed])),
            ("a fragment past the framing", _ => PastFraming),
        })
        {
            using var model = new Tls12TestClient { Alpn = Http11 };
            using var wire = new ModelWire(server.Port, model);
            Handshake(wire);
            var clock = Stopwatch.StartNew();
            wire.Send(record(model));
            Assert.True(wire.Pump(w => w.Ended), $"{what}: still open after {clock.ElapsedMilliseconds} ms");
            Assert.Equal(((byte)2, (byte)22), model.Alerts[^1]);
        }
    }

    /// <summary>
    /// AES-GCM's record bound on a TLS 1.2 HTTPS connection, which cannot rekey (RFC 9325 4.4: 2^24.5 records under one key;
    /// TLS 1.2 changes keys by renegotiation alone, which the engine refuses): the handler moves its connection's write
    /// key two records short of the bound (white-box), and the answer's first record goes, then the connection closes -
    /// close_notify, the key's last record, then the FIN - where the rest of the answer would have waited forever: the
    /// client reads one record of data (an answer cut short, which its Content-Length shows), the server's close_notify
    /// and the end, no alert. Under ChaCha20-Poly1305, whose sequence numbers bound nothing a connection reaches, the same
    /// count lets the whole answer through and the connection stays open.
    /// </summary>
    /// <param name="gcm">AES-128-GCM (else ChaCha20-Poly1305).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9325-4.4-6")]
    public unsafe void ClosesAtAesGcmsRecordBound(bool gcm)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config(flags: TlsEngine.Tls12Only, configure: c =>
        {
            c->Suites[0] = gcm ? (ushort)0x1301 : (ushort)0x1303;
            c->SuiteCount = 1;
        });
        using var server = new TestServer(x =>
        {
            // white-box: the connection's write key two records short of AES-GCM's bound - the handler runs on the worker
            // that seals its answer, before it does, so nothing races the write
            var c = (byte*)Native.ExchangeTls(x.Pointer);
            *(ulong*)(c + TlsServerHarness.WriteSequenceOffset) = (ulong)Abi.TlsGcmRecords - 2;
            Described(x);
        }, tls: config);
        using var wire = new HttpsWire(server.Port, Http11);
        Assert.True(wire.Handshake());
        Assert.Equal(0x0303, wire.Tls.Version());
        string get = "GET /?n=100000 HTTP/1.1\r\nHost: localhost\r\n\r\n";
        Assert.Equal(get.Length, wire.Write(get));
        // the server's next record is the answer's first, at the sequence the handler set: ours to match before it is
        // opened (Pump opens what came; nothing came since the handshake)
        wire.Tls.ReadSequence = (ulong)Abi.TlsGcmRecords - 2;
        int before = wire.Events.Count;
        if (!gcm)
        {
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1), "the answer did not come");
            Assert.Equal(HttpsServerTests.Pattern(100_000), HttpsPlain.Responses(wire.Plain)[0].Body);
            Assert.False(wire.Ended, "the connection ended");
            return;
        }

        Assert.True(wire.PumpToEnd(), "the connection stayed open");
        Assert.Single(wire.Events.Skip(before), e => e.Event.Kind == TlsEngine.EventData);
        Assert.True(wire.PeerClosed, "no close_notify");
        Assert.Null(wire.Alert);
        Assert.False(wire.Reset, "a reset, not a FIN");
        Assert.Empty(HttpsPlain.Responses(wire.Plain));
    }

    /// <summary>
    /// A TLS 1.2 session resumed under HTTP/2: the first connection's session comes with its CONNECTED (TLS 1.2's ticket
    /// comes inside the handshake: HTTPASM_TLS_EVENT_SESSION), the second offers it and resumes - an abbreviated
    /// handshake, the server's Finished before ours - and the server's SETTINGS and an answer on stream 1 still come,
    /// HTTP/2 beginning at CONNECTED as after a full handshake.
    /// </summary>
    [Fact]
    public void ResumesTls12SessionsUnderHttp2()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.UseRealTime();
        using HttpsConfig config = HttpsServerTests.Config(protocols: Http2, flags: TlsEngine.Tls12Only, configure: world.ServerSettings());
        using var server = new TestServer(Described, tls: config);
        byte[] session;
        using (var first = new HttpsWire(server.Port, Http2, world))
        {
            Assert.True(first.Handshake());
            Assert.True((first.ConnectedFlags & TlsEngine.EventSession) != 0, $"no session at CONNECTED: {first.ConnectedFlags}");
            session = Assert.Single(first.Tls.Sessions);
        }

        using var wire = new HttpsWire(server.Port, Http2, world, session);
        Assert.True(wire.Handshake());
        Assert.True((wire.ConnectedFlags & TlsEngine.EventResumed) != 0, $"not resumed: {wire.ConnectedFlags}");
        Assert.Equal(0x0303, wire.Tls.Version());
        using var encoder = new HpackTable(4096);
        Assert.True(wire.Write(HttpsPlain.Get(encoder, 1, "/?n=9")) > 0);
        Assert.True(wire.Pump(w => StreamEnded(w.Plain, 1)), "stream 1 was not answered");
        List<HttpsPlain.Frame> frames = HttpsPlain.Frames(wire.Plain);
        Assert.Equal(H2Connection.Settings, frames[0].Type);                // (the server's preface first)
        using var decoder = new HpackTable(4096);
        (List<HpackField> fields, byte[] body) = HttpsPlain.Response2(frames, decoder, 1)!.Value;
        Assert.Contains(fields, f => f.Name == ":status" && f.Value == "200");
        Assert.Equal(HttpsServerTests.Pattern(9), body);
    }

    /// <summary>
    /// A TLS renegotiation is HTTP/2's connection error (RFC 9113 9.2.1: renegotiation disabled, and one treated as a
    /// PROTOCOL_ERROR): after a request on stream 1 is answered, the client's ClientHello under its key gets the engine's
    /// warning no_renegotiation, then GOAWAY with PROTOCOL_ERROR and the last stream 1, then close_notify and the end
    /// (ha_h2_renegotiation), and the same on a connection that was quiet for two seconds, whose HTTP/2 state the server has
    /// packed away by then (fold.asm); one before HTTP/2 began (no preface yet: nothing may come before the server's SETTINGS)
    /// ends the connection with nothing said in HTTP/2. Under HTTP/1.1 the warning is all (RFC 5746 4.4): a request after
    /// it is answered and the connection stays open.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-9.2.1-3#1", "RFC9113-9.2.1-3#2")]
    public void TreatsRenegotiationAsAConnectionError()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Described, tls: config);
        foreach (int quietMs in new[] { 0, 2_500 })                              // (a second quiet, and the look that finds it so within one more)
        {
            using var model = new Tls12TestClient { Alpn = Http2 };
            using var wire = new ModelWire(server.Port, model);
            Handshake(wire);
            Served(wire, 9);
            Thread.Sleep(quietMs);
            wire.Send(model.Seal(22, Renegotiation));
            Assert.True(wire.Pump(w => w.Ended), "still open after the renegotiation");
            Assert.Equal([((byte)1, (byte)100), ((byte)1, (byte)0)], model.Alerts);  // no_renegotiation, then close_notify
            HttpsPlain.Frame goaway = Assert.Single(HttpsPlain.Frames(wire.Plain), f => f.Type == H2Connection.GoAway);
            Assert.Equal([0, 0, 0, 1, 0, 0, 0, 1], goaway.Payload);              // the last stream 1, PROTOCOL_ERROR
        }

        using (var model = new Tls12TestClient { Alpn = Http2 })
        using (var wire = new ModelWire(server.Port, model))
        {
            Handshake(wire);
            wire.Send(model.Seal(22, Renegotiation));
            Assert.True(wire.Pump(w => w.Ended), "still open after a renegotiation before the preface");
            Assert.Equal([((byte)1, (byte)100), ((byte)1, (byte)0)], model.Alerts);
            Assert.Empty(wire.Plain);
        }

        using (var model = new Tls12TestClient { Alpn = Http11 })
        using (var wire = new ModelWire(server.Port, model))
        {
            Handshake(wire);
            wire.Send(model.Seal(22, Renegotiation));
            wire.Send(model.SealData(Encoding.ASCII.GetBytes("GET /?n=4 HTTP/1.1\r\nHost: localhost\r\n\r\n")));
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 1), "the request after the renegotiation was not answered");
            Assert.Equal([((byte)1, (byte)100)], model.Alerts);
            Assert.Equal(HttpsServerTests.Pattern(4), HttpsPlain.Responses(wire.Plain)[0].Body);
            Assert.False(wire.Ended, "the connection ended");
        }
    }

    /// <summary>
    /// Content lent to an HTTP/2 answer goes in records of whole DATA frames under TLS 1.2 as under 1.3 (HttpsWireTests.SealsWholeFramesOfLentContent), with AES-GCM, whose records have a nonce before their content, and with
    /// ChaCha20-Poly1305, whose have none; and in records as small as the client says (record_size_limit, which counts the content alone here: RFC 8449 4).
    /// </summary>
    /// <param name="suite">The suite.</param>
    /// <param name="limit">The client's record_size_limit; 0: it says none.</param>
    /// <param name="length">The content's octets.</param>
    [Theory]
    [InlineData(0xC02B, 0, (1 << 20) + 1)]
    [InlineData(0xC02C, 0, 40_000)]
    [InlineData(0xCCA9, 0, 300_000)]
    [InlineData(0xC02B, 64, 70_000)]
    [InlineData(0xCCA9, 500, 90_000)]
    public void SealsWholeFramesOfLentContent(int suite, int limit, int length)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config();
        using var lent = new Lent(length);
        using (var server = new TestServer(x => Assert.Equal(0, lent.Answer(x.Pointer)), tls: config))
        using (var model = new Tls12TestClient { Alpn = Http2, Suites = [(ushort)suite], RecordSizeLimit = limit == 0 ? null : (ushort)limit })
        using (var wire = new ModelWire(server.Port, model))
        {
            Handshake(wire);
            using var encoder = new HpackTable(4096);
            byte[] wide = [0x40, 0, 0, 0];
            wire.Send(model.SealData([
                .. HttpsPlain.Get(encoder, 1, "/"), .. HttpsPlain.Frame9(H2Connection.WindowUpdate, 0, 0, wide), .. HttpsPlain.Frame9(H2Connection.WindowUpdate, 0, 1, wide)]));
            Assert.True(wire.Pump(_ => model.Data.Count > 0 && model.Data[^1].Length < 20_000 && HttpsPlain.Frames(model.Data[^1]) is [.., { Type: H2Connection.Data, Flags: H2Connection.EndStream }]), "the answer did not come");
            Assert.Equal(suite, model.Suite);
            Assert.Empty(model.Alerts);
            int most = limit == 0 ? 16_384 : limit;
            Assert.InRange(lent.AssertCameInRecords(model.Data, most), length / most, (length / (most - 9)) + 2);
        }

        lent.AssertOver();
    }

    /// <summary>
    /// The C client over TLS 1.2 (httpasm_client_connect_tls to a server of TLS 1.2 alone: its hello offers 1.2 beside
    /// 1.3, M3 step 9c): TLS 1.2 negotiated (httpasm_tls13_version on httpasm_client_tls), answers of 0 octets to 3 MiB -
    /// records of 2^14 octets with TLS 1.2's overhead, each read whole - and uploads of up to 1 MiB echoed, on one
    /// kept-alive connection.
    /// </summary>
    [Fact]
    public unsafe void TheCClientSpeaksTls12()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config(flags: TlsEngine.Tls12Only);
        using var server = new TestServer(Described, maxBody: 4 << 20, tls: config);
        using var settings = new HttpsClientConfig(Http11);
        using AsmClient client = Connect(server.Port, settings);
        Assert.Equal(0x0303, Native.Tls13Version(Native.ClientTls(client.Handle)));
        foreach (int n in new[] { 0, 1, 100, 16_383, 16_384, 16_385, 100_000, 3 << 20 })
        {
            ClientResult r = client.Send("GET", $"/?n={n}");
            Assert.Equal(0, r.Result);
            Assert.Equal("0303", r.Field("X-Tls-Version"));
            Assert.Equal(HttpsServerTests.Pattern(n), r.Body);
        }

        foreach (int n in new[] { 1, 16_384, 16_385, 70_000, 1 << 20 })
        {
            byte[] body = HttpsServerTests.Pattern(n);
            ClientResult r = client.Send("POST", "/", body);
            Assert.Equal(0, r.Result);
            Assert.Equal(body, r.Body);
        }
    }

    /// <summary>
    /// The C client's TLS 1.2 sessions: the server's ticket comes inside the handshake, so httpasm_client_session holds the
    /// session as soon as the connect returns (the CONNECTED event's HTTPASM_TLS_EVENT_SESSION saved, as a TLS 1.3
    /// TICKET event's ticket is); a second connection offering it resumes (httpasm_tls13_resumed) in TLS 1.2 and is
    /// served, and the renewed ticket of its abbreviated handshake is saved in its turn.
    /// </summary>
    /// <exception cref="InvalidOperationException">The first connection saved no session (the test fails with it).</exception>
    [Fact]
    public unsafe void TheCClientSavesAndResumesTls12Sessions()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.UseRealTime();
        using HttpsConfig config = HttpsServerTests.Config(flags: TlsEngine.Tls12Only, configure: world.ServerSettings());
        using var server = new TestServer(Described, tls: config);
        using var settings = new HttpsClientConfig(Http11);
        byte[] session;
        using (AsmClient first = Connect(server.Port, settings))
        {
            session = HttpsClientTests.Session(first) ?? throw new InvalidOperationException("no session was saved at the connect");
            Assert.Equal(0, first.Send("GET", "/?n=1").Result);
        }

        using AsmClient second = Connect(server.Port, settings, session);
        Assert.True(Native.Tls13Resumed(Native.ClientTls(second.Handle), null) >= 1, "the session was not resumed");
        Assert.Equal(0x0303, Native.Tls13Version(Native.ClientTls(second.Handle)));
        Assert.Equal(HttpsServerTests.Pattern(9), second.Send("GET", "/?n=9").Body);
        Assert.NotNull(HttpsClientTests.Session(second));
    }

    /// <summary>
    /// Client authentication through the C client over TLS 1.2, to a server that requires it: with a P-256 or an RSA key
    /// the client answers the CertificateRequest (its chain and a CertificateVerify) and the handler reads its
    /// certificate; without one - none configured, or an Ed25519 key, which TLS 1.2's CertificateVerify cannot carry (an
    /// EdDSA signature covers the messages themselves, not their hash) - the client declines with an empty Certificate,
    /// and the server refuses it handshake_failure (TLS 1.2 has no certificate_required) before its Finished: the connect
    /// fails with the server's alert.
    /// </summary>
    [Fact]
    public void TheCClientPresentsItsCertificateOverTls12()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig config = HttpsServerTests.Config(flags: TlsEngine.Tls12Only | TlsEngine.ClientAuthRequire);
        using var server = new TestServer(HttpsServerTests.Who, tls: config);
        foreach (string kind in new[] { "p256", "rsa2048" })
        {
            TlsInteropTests.Credential mine = Tls12ServerTests.Credential(kind);
            using var named = new HttpsClientConfig(Http11, mine);
            using AsmClient client = Connect(server.Port, named);
            Assert.Equal(Convert.ToHexString(SHA256.HashData(mine.Certificate)), client.Send("GET", "/").Field("X-Client"));
        }

        foreach (TlsInteropTests.Credential? declined in new TlsInteropTests.Credential?[] { null, Tls12ServerTests.Credential("ed25519") })
        {
            using var anonymous = new HttpsClientConfig(Http11, declined);
            (AsmClient? refused, int error) = AsmClient.ConnectTls(server.Port, anonymous);
            refused?.Dispose();
            Assert.Null(refused);
            Assert.Equal(-(TlsAlert + TlsPeer + 40), error);
        }
    }

    /// <summary>
    /// The C client takes TLS 1.2's records as TLS 1.2 frames them (up to 2^14 + 2048 octets of fragment), so each is
    /// judged whole instead of awaited until its timeout: the TLS 1.2 model as the server (<see cref="Tls12TestServer"/>
    /// over a socket) answers the request with a record of 2^14 octets of plaintext - an answer, read - or a record that
    /// opens to one octet more, one at the most a fragment frames (past the 17 KiB a TLS 1.3 record takes: the input's
    /// room holds it since step 9d), or a header announcing one octet past that: each of these fails the send at once with
    /// record_overflow, our own alert, which the model receives.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TheCClientJudgesRecordsAtTls12sFramingBound()
    {
        Platform.RequireLinuxX64();
        const string Head = "HTTP/1.1 200 OK\r\nContent-Length: {0}\r\n\r\n";
        int bodyLength = 16384 - string.Format(CultureInfo.InvariantCulture, Head, 12345).Length;
        byte[] answer = [.. Encoding.ASCII.GetBytes(string.Format(CultureInfo.InvariantCulture, Head, bodyLength)), .. HttpsServerTests.Pattern(bodyLength)];
        Assert.Equal(16384, answer.Length);
        foreach ((string what, Func<Tls12TestServer, byte[]> record, int result) in new (string, Func<Tls12TestServer, byte[]>, int)[]
        {
            ("an answer in one record of 2^14 octets", m => m.SealData(answer), 0),
            ("2^14 + 1 octets of plaintext", m => m.SealData(new byte[16385]), -(TlsAlert + 22)),
            ("the most a fragment frames", m => m.SealData(new byte[Framed]), -(TlsAlert + 22)),
            ("a fragment past the framing", _ => PastFraming, -(TlsAlert + 22)),
        })
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            using var model = new Tls12TestServer("p256");
            Task serving = OwnThread.Run(() => Serve(listener, model, record));
            using (var settings = new HttpsClientConfig(Http11))
            using (AsmClient client = Connect(((IPEndPoint)listener.LocalEndpoint).Port, settings))
            {
                ClientResult r = client.Send("GET", "/");
                Assert.True(r.Result == result, $"{what}: {r.Result}");
                if (result == 0)
                {
                    Assert.Equal(HttpsServerTests.Pattern(bodyLength), r.Body);
                }
            }

            // the model's side ends with the client's close (its exception, if any, fails the test here)
            await serving.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
            if (result != 0)
            {
                Assert.Contains(((byte)2, (byte)22), model.Alerts);
            }
        }
    }

    /// <summary>
    /// The C client refuses a TLS 1.2 server's renegotiation and goes on (RFC 5746 4.4; it never renegotiates): the TLS
    /// 1.2 model as the server sends a HelloRequest, then the answer, in reply to a request - the client answers the
    /// HelloRequest with its warning no_renegotiation, which the model receives, and reads the answer whole; a second
    /// request on the connection is served after it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC5746-4.2-p2#2")]
    public async Task TheCClientRefusesRenegotiation()
    {
        Platform.RequireLinuxX64();
        byte[] answer = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var model = new Tls12TestServer("p256");
        // the HelloRequest and the first answer in reply to the first request; the second answer after the client's next
        // record that carries data (its warning comes first, then its second request)
        Task serving = OwnThread.Run(() => Serve(listener, model, m => [.. m.HelloRequest(), .. m.SealData(answer)], m =>
            m.Data.Count >= 2 ? m.SealData(answer) : null));
        using (var settings = new HttpsClientConfig(Http11))
        using (AsmClient client = Connect(((IPEndPoint)listener.LocalEndpoint).Port, settings))
        {
            ClientResult first = client.Send("GET", "/");
            Assert.True(first.Result == 0, $"the first request: {first.Result}");
            Assert.Equal("ok"u8.ToArray(), first.Body);
            ClientResult second = client.Send("GET", "/");
            Assert.True(second.Result == 0, $"the second request: {second.Result}");
            Assert.Equal("ok"u8.ToArray(), second.Body);
        }

        await serving.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        Assert.Contains(((byte)1, (byte)100), model.Alerts);
    }

    /// <summary>
    /// (M3 step 9d) The C client forgets the session of a connection a fatal alert ended (RFC 5246 7.2: "the session
    /// identifier MUST be invalidated, preventing the failed session from being used to establish new connections";
    /// 7.2.2: "any connection terminated with a fatal alert MUST NOT be resumed"): the TLS 1.2 model as the server issues a
    /// ticket inside its handshake - httpasm_client_session holds the session once the connect returns - then answers the
    /// request with its own fatal internal_error, or with a record that does not open (our fatal bad_record_mac, which the
    /// model receives): the send fails with that alert and httpasm_client_session answers 0 from then on. A close without
    /// an alert keeps the session (7.2.1: an improper close no longer ends one): an answer the server's close_notify ends
    /// is read whole, the client answers that close_notify with its own (7.2.1: "MUST respond with a close_notify alert of
    /// its own"), and the session stays.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC5246-7.2-p1", "RFC5246-7.2.2-p1#1", "RFC5246-7.2.2-p1#2")]
    public async Task TheCClientForgetsTheSessionOfAFailedConnection()
    {
        Platform.RequireLinuxX64();
        byte[] answer = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        byte[] closing = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok");
        foreach ((string what, Func<Tls12TestServer, byte[]> record, int result, bool kept, (byte, byte)? received) in
            new (string, Func<Tls12TestServer, byte[]>, int, bool, (byte, byte)?)[]
        {
            ("the server's fatal internal_error", m => m.Alert(2, 80), -(TlsAlert + TlsPeer + 80), false, null),
            ("a record that does not open", m => { byte[] r = m.SealData(answer); r[^1] ^= 1; return r; }, -(TlsAlert + 20), false, ((byte)2, (byte)20)),
            ("an answer the server's close_notify ends", m => [.. m.SealData(closing), .. m.Alert(1, 0)], 0, true, ((byte)1, (byte)0)),
        })
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            using var model = new Tls12TestServer("p256") { SessionTicket = true };
            Task serving = OwnThread.Run(() => Serve(listener, model, record));
            using (var settings = new HttpsClientConfig(Http11))
            using (AsmClient client = Connect(((IPEndPoint)listener.LocalEndpoint).Port, settings))
            {
                Assert.True(HttpsClientTests.Session(client) is not null, $"{what}: no session saved at the connect");
                ClientResult r = client.Send("GET", "/");
                Assert.True(r.Result == result, $"{what}: {r.Result}");
                Assert.True((HttpsClientTests.Session(client) is not null) == kept, $"{what}: the session {(kept ? "forgotten" : "kept")}");
            }

            // the model's side ends with the client's close (its exception, if any, fails the test here)
            await serving.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
            if (received is { } alert)
            {
                Assert.Contains(alert, model.Alerts);
            }
        }
    }

    /// <summary>
    /// (M3 step 9d) The server answers a TLS 1.2 close_notify at once (RFC 5246 7.2.1: "The other party MUST respond with a
    /// close_notify alert of its own and close down the connection immediately, discarding any pending writes"): an
    /// HTTP/1.1 request and the model's close_notify in one write get no answer - the request read before the alert never
    /// reaches the handler, nothing pending is written - only the server's close_notify, then its FIN; a close_notify
    /// alone after an answered request gets the same at once. TLS 1.3 keeps its half-close (RFC 9846 6.1, which names this
    /// change): the same server, met by our engine in TLS 1.3 with the request and close_notify in one write, answers the
    /// request whole before its own close_notify (HttpsWireTests.SendsCloseNotifyBeforeItsFin has them apart).
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.2.1-p4")]
    public void AnswersCloseNotifyAtOnce()
    {
        Platform.RequireLinuxX64();
        int handled = 0;
        void Counting(Exchange x)
        {
            Interlocked.Increment(ref handled);
            Described(x);
        }

        using HttpsConfig config = HttpsServerTests.Config();
        using var server = new TestServer(Counting, tls: config);
        byte[] request = Encoding.ASCII.GetBytes("GET /?n=10 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        using (var model = new Tls12TestClient { Alpn = Http11 })
        using (var wire = new ModelWire(server.Port, model))
        {
            Handshake(wire);
            wire.Send([.. model.SealData(request), .. model.Alert(1, 0)]);
            Assert.True(wire.Pump(w => w.Ended), "the server did not close");
            Assert.Empty(wire.Plain);
            Assert.Equal([((byte)1, (byte)0)], model.Alerts);
            Assert.Equal(0, Volatile.Read(ref handled));
        }

        using (var model = new Tls12TestClient { Alpn = Http11 })
        using (var wire = new ModelWire(server.Port, model))
        {
            Handshake(wire);
            wire.Send(model.SealData(request));
            Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count() == 1), "the request was not answered");
            wire.Send(model.Alert(1, 0));
            Assert.True(wire.Pump(w => w.Ended), "the server did not close");
            Assert.Equal([((byte)1, (byte)0)], model.Alerts);
            HttpsPlain.Response r = Assert.Single(HttpsPlain.Responses(wire.Plain));
            Assert.Equal(HttpsServerTests.Pattern(10), r.Body);
            Assert.Equal(1, Volatile.Read(ref handled));
        }

        // the control, TLS 1.3's half-close (RFC 9846 6.1): the same request and our close_notify in one write - our
        // engine as the client, which the same server answers in TLS 1.3 - are answered whole, then the server's own
        // close_notify, then its FIN
        using (var wire = new HttpsWire(server.Port, Http11))
        {
            Assert.True(wire.Handshake(), "the TLS 1.3 handshake");
            Assert.True(wire.Tls.Send(request) == request.Length, "the request not taken");
            Assert.Equal(0, wire.Tls.Close());
            wire.Flush();                                                   // both records in one send
            Assert.True(wire.PumpToEnd(), "the server did not end the connection");
            HttpsPlain.Response r = Assert.Single(HttpsPlain.Responses(wire.Plain));
            Assert.Equal(HttpsServerTests.Pattern(10), r.Body);
            Assert.True(wire.PeerClosed, "no close_notify before the FIN");
            Assert.Equal(2, Volatile.Read(ref handled));
        }
    }

    /// <summary>
    /// The model server's side of one C client connection: the client's hello, the model's flight, the client's own
    /// (ClientKeyExchange, ChangeCipherSpec, Finished - which must verify), the model's ChangeCipherSpec and Finished, the
    /// client's request, then the test's record - and whatever the client says after it (an alert, a warning, another
    /// request, close_notify) until it closes or resets, answered once more when the test asks.
    /// </summary>
    /// <param name="listener">The listener the client connects to.</param>
    /// <param name="model">The model server.</param>
    /// <param name="record">The records the test answers the request with.</param>
    /// <param name="after">Asked after each record the client sends past that answer: records to send once (the
    /// answer to a later request), or null for nothing yet; null: nothing more is ever sent.</param>
    /// <exception cref="EndOfStreamException">The client closed before the request came.</exception>
    /// <exception cref="SocketException">A receive timed out (10 s) or failed before the request came.</exception>
    /// <exception cref="InvalidDataException">The client sent what the model cannot read.</exception>
    private static void Serve(TcpListener listener, Tls12TestServer model, Func<Tls12TestServer, byte[]> record,
        Func<Tls12TestServer, byte[]?>? after = null)
    {
        using Socket socket = listener.AcceptSocket();
        socket.ReceiveTimeout = 10_000;
        model.Take(ReadRecord(socket));                                     // the ClientHello: one record
        socket.Send(model.Flight());
        while (!model.ClientFinished)
        {
            model.Take(ReadRecord(socket));
        }

        socket.Send(model.Finish());
        while (model.Data.Count == 0)
        {
            model.Take(ReadRecord(socket));
        }

        socket.Send(record(model));
        bool more = after is not null;
        try
        {
            while (true)
            {
                model.Take(ReadRecord(socket));
                if (more && after!(model) is { } next)
                {
                    socket.Send(next);
                    more = false;                                           // (once)
                }
            }
        }
        catch (Exception e) when (e is EndOfStreamException or SocketException)
        {
            // the client's end, a FIN or a reset: what it said before it is in the model
        }
    }

    /// <summary>One whole TLS record from a socket, blocking: its header, then the octets it announces.</summary>
    /// <param name="socket">The socket.</param>
    /// <returns>The record.</returns>
    /// <exception cref="EndOfStreamException">The peer closed before a whole record came.</exception>
    /// <exception cref="SocketException">The receive timed out or failed.</exception>
    /// <remarks>Internal: HttpsClientTests' TLS 1.3 model reads its client's records with it too (M3 step 9d).</remarks>
    internal static byte[] ReadRecord(Socket socket)
    {
        byte[] header = ReadExactly(socket, 5);
        return [.. header, .. ReadExactly(socket, header[3] << 8 | header[4])];
    }

    /// <summary>Exactly count octets from a socket, blocking.</summary>
    /// <param name="socket">The socket.</param>
    /// <param name="count">The octets.</param>
    /// <returns>Them.</returns>
    /// <exception cref="EndOfStreamException">The peer closed first.</exception>
    /// <exception cref="SocketException">The receive timed out or failed.</exception>
    private static byte[] ReadExactly(Socket socket, int count)
    {
        byte[] octets = new byte[count];
        for (int at = 0; at < count;)
        {
            int n = socket.Receive(octets, at, count - at, SocketFlags.None);
            if (n == 0)
            {
                throw new EndOfStreamException("the peer closed");
            }

            at += n;
        }

        return octets;
    }

    /// <summary>
    /// The TLS 1.2 model as a client over a socket (M3 step 9d): what a test seals with it goes out as it is, what comes
    /// is taken a whole record at a time (<see cref="Tls12TestClient.Take"/> reads whole records only) until a condition
    /// holds, the socket ends, or the time runs out - so the driver's TLS 1.2 meets what our engine as a client never
    /// sends.
    /// </summary>
    /// <remarks>Footgun: blocking sends and polled receives - a test waiting on something that never comes fails at its
    /// timeout (10 s by default), not at once; and a record the model cannot read throws out of <see cref="Pump"/> (the
    /// test fails with it).</remarks>
    private sealed class ModelWire : IDisposable
    {
        /// <summary>The socket, connected to 127.0.0.1.</summary>
        private readonly Socket socket;

        /// <summary>Octets received and not yet taken: the start of a record whose rest is on its way.</summary>
        private readonly List<byte> pending = [];

        /// <summary>Connects.</summary>
        /// <param name="port">The server's port on 127.0.0.1.</param>
        /// <param name="model">The model client (the caller's to dispose).</param>
        /// <exception cref="SocketException">The connection was refused.</exception>
        public ModelWire(int port, Tls12TestClient model)
        {
            Model = model;
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            socket.Connect(IPAddress.Loopback, port);
        }

        /// <summary>The model client: its handshake state, the server's alerts and data.</summary>
        public Tls12TestClient Model { get; }

        /// <summary>Every whole record that came, in order, as it came (the ServerHello's is the first).</summary>
        public List<byte[]> Records { get; } = [];

        /// <summary>Whether the socket ended: the server's FIN, or a reset.</summary>
        public bool Ended { get; private set; }

        /// <summary>The server's application data so far, in order.</summary>
        public byte[] Plain => [.. Model.Data.SelectMany(d => d)];

        /// <summary>Sends octets as they are; a send the server refuses (it closed) marks the socket ended instead of
        /// throwing - the tests judge what came before it.</summary>
        /// <param name="octets">The octets.</param>
        public void Send(ReadOnlySpan<byte> octets)
        {
            try
            {
                while (octets.Length > 0)
                {
                    octets = octets[socket.Send(octets)..];
                }
            }
            catch (SocketException)
            {
                Ended = true;
            }
        }

        /// <summary>Takes what comes, record by record, until a condition holds, the socket ends, or the time runs out.</summary>
        /// <param name="until">The condition, judged before every wait.</param>
        /// <param name="timeoutMs">The most it waits.</param>
        /// <returns>Whether the condition held.</returns>
        /// <exception cref="InvalidDataException">A record the model cannot read.</exception>
        public bool Pump(Func<ModelWire, bool> until, int timeoutMs = 10_000)
        {
            var clock = Stopwatch.StartNew();
            byte[] buffer = new byte[1 << 16];
            while (true)
            {
                if (until(this))
                {
                    return true;
                }

                long left = timeoutMs - clock.ElapsedMilliseconds;
                if (Ended || left <= 0)
                {
                    return false;
                }

                if (!socket.Poll((int)Math.Min(left, 100) * 1000, SelectMode.SelectRead))
                {
                    continue;
                }

                int n;
                try
                {
                    n = socket.Receive(buffer);
                }
                catch (SocketException)
                {
                    n = 0;                                  // a reset ends the stream as a FIN does
                }

                if (n == 0)
                {
                    Ended = true;
                    continue;                               // once more: the condition may hold at the end
                }

                pending.AddRange(buffer.AsSpan(0, n));
                // whole records to the model, in order; a partial one waits for its rest
                while (pending.Count >= 5)
                {
                    int length = 5 + (pending[3] << 8 | pending[4]);
                    if (pending.Count < length)
                    {
                        break;
                    }

                    byte[] record = [.. pending.GetRange(0, length)];
                    pending.RemoveRange(0, length);
                    Records.Add(record);
                    Model.Take(record);
                }
            }
        }

        /// <summary>Closes the socket (a FIN, or a reset with octets unread).</summary>
        public void Dispose() => socket.Dispose();
    }
}
