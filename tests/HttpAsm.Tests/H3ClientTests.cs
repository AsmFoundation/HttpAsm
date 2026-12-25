using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 9) The C client over QUIC - HTTP/3 (client_quic.asm: httpasm_client_connect_quic, and httpasm_client_send,
/// _close, _limit, _tls and _session on such a client) - against our own HTTP/3 server on both backends
/// (tests/run-linux.sh: epoll, then io_uring): requests of every shape and their answers, the server's settings, Retry
/// and stop, resumption, the client's bounds, and every refusal of the connect and of a request.
/// </summary>
public sealed class H3ClientTests
{
    /// <summary>The protocol an HTTP/3 client offers.</summary>
    internal static readonly string[] H3 = ["h3"];

    /// <summary>HTTPASM_ERROR_TLS_ALERT.</summary>
    private const int TlsAlert = 0x1000;

    /// <summary>HTTPASM_ERROR_TLS_PEER.</summary>
    private const int TlsPeer = 0x0100;

    /// <summary>HTTPASM_ERROR_RULE.</summary>
    internal const int Rule = 0x3000;

    /// <summary>HTTPASM_REQUEST_EXPECT_CONTINUE.</summary>
    private const uint ExpectContinue = 0x0008;

    /// <summary>HTTPASM_REQUEST_CLOSE.</summary>
    private const uint Close = 0x0080;

    /// <summary>The handler the tests share: GET and HEAD answer n octets of a pattern (?n=...; HEAD the same head and no
    /// body: the server's rule), anything else answers its body back; every answer says the version, scheme and
    /// authority the request came with.</summary>
    /// <param name="x">The exchange.</param>
    internal static void Echo(Exchange x)
    {
        (string, string)[] said =
        [
            ("x-version", x.Version.ToString(CultureInfo.InvariantCulture)), ("x-scheme", x.Scheme ?? ""), ("x-authority", x.Authority ?? ""),
        ];
        if (x.Method is "GET" or "HEAD")
        {
            int n = x.Target.StartsWith("/?n=", StringComparison.Ordinal) ? int.Parse(x.Target[4..], CultureInfo.InvariantCulture) : 5;
            x.Respond(200, HttpsServerTests.Pattern(n), said);
            return;
        }

        x.Respond(200, x.Body, said);
    }

    /// <summary>A QUIC server configuration offering the protocols, with ticket keys (a session to resume) on real time.</summary>
    /// <param name="tickets">The resumption world (its ticket keys, replay filter and clock).</param>
    /// <param name="protocols">The server's protocols in its order (null: "h3").</param>
    /// <param name="maxEarlyData">(9c) Non-zero: its tickets allow 0-RTT (QUIC's 0xffffffff).</param>
    /// <returns>The configuration (it must outlive the server).</returns>
    internal static QuicServerConfig ServerConfig(TlsTickets tickets, IReadOnlyList<string>? protocols = null, uint maxEarlyData = 0)
    {
        tickets.UseRealTime();
        return new QuicServerConfig(protocols: protocols ?? H3, tlsSettings: tickets.ServerSettings(maxEarlyData));
    }

    /// <summary>
    /// (M4 step 9c) 0-RTT. A session whose ticket allows early data lets the next connect return before its handshake
    /// completes: its control stream and its first call's safe requests go in 0-RTT - the handler sees the GET marked
    /// HTTPASM_REQUEST_EARLY_DATA -, while a POST in the same call waits for the handshake and comes unmarked (replayable
    /// data: RFC 8470's advice, which RFC 9114 10.9 makes HTTP/3's). The same session offered to a server of the same
    /// ticket keys that allows no early data - the resumption stands, its 0-RTT is refused - has its 0-RTT request sent
    /// over in 1-RTT (RFC 9001 4.6.2: the client starts its streams, and HTTP/3 on them, over): answered, unmarked, and
    /// the connection serves the next request. (M4 step 12a) Holding the POST back is RFC 9001 5.6-5's MAY, taken: the
    /// client restricts what it sends before the handshake completes.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.6.2-3", "RFC9001-5.6-5")]
    [Requirement("RFC9114-10.9-1")]
    public unsafe void SendsSafeRequestsIn0Rtt()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets, maxEarlyData: 0xFFFFFFFF);
        var seen = new System.Collections.Concurrent.ConcurrentDictionary<string, uint>();
        using var server = new TestServer(x =>
        {
            seen[x.Target] = x.Flags;
            Echo(x);
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        byte[]? session;
        using (AsmClient first = Connect(server.Port, config))
        {
            Assert.Equal(0, first.Send("GET", "/first").Result);
            session = HttpsClientTests.Session(first);
            Assert.NotNull(session);
        }

        (string, string)[] none = [];
        using (AsmClient early = Connect(server.Port, config, session))
        {
            (int result, ClientResult[] answers) = early.SendMany([("GET", "/early", 0u, none), ("POST", "/later", 0u, none)]);
            Assert.Equal(0, result);
            Assert.All(answers, a => Assert.Equal(200, a.Status));
            Assert.Equal(2, Native.Tls13Resumed(Native.ClientTls(early.Handle), null));
        }

        Assert.NotEqual(0u, seen["/early"] & 0x0100);                      // HTTPASM_REQUEST_EARLY_DATA
        Assert.Equal(0u, seen["/later"] & 0x0100);
        using QuicServerConfig noEarly = ServerConfig(tickets);            // the same ticket keys, no early data
        using var strict = new TestServer(x =>
        {
            seen[x.Target] = x.Flags;
            Echo(x);
        }, workers: 1, edit: noEarly.Options());
        using (AsmClient refused = Connect(strict.Port, config, session))
        {
            ClientResult again = refused.Send("GET", "/again");
            Assert.Equal((0, 200), (again.Result, again.Status));
            Assert.Equal(2, Native.Tls13Resumed(Native.ClientTls(refused.Handle), null));   // resumed all the same
            Assert.Equal(0, refused.Send("GET", "/after").Result);
        }

        Assert.Equal(0u, seen["/again"] & 0x0100);                          // refused in 0-RTT, sent over in 1-RTT
    }

    /// <summary>A client configuration of HTTP/3: HTTPASM_TLS_QUIC, "h3" offered (or the protocols given).</summary>
    /// <param name="protocols">The protocols (null: "h3").</param>
    /// <param name="configure">Changes it before it is initialized (null: as it is).</param>
    /// <returns>The configuration.</returns>
    internal static HttpsClientConfig ClientConfig(IReadOnlyList<string>? protocols = null, ClientConfigSetter? configure = null) =>
        new(protocols ?? H3, flags: TlsEngine.Quic, configure: configure);

    /// <summary>A connect that must succeed.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="config">The client configuration.</param>
    /// <param name="session">A session to offer, or null.</param>
    /// <param name="ipv6">Over ::1.</param>
    /// <returns>The client.</returns>
    internal static AsmClient Connect(int port, HttpsClientConfig config, byte[]? session = null, bool ipv6 = false)
    {
        (AsmClient? client, int error) = AsmClient.ConnectQuic(port, config, session: session, ipv6: ipv6);
        Assert.True(client is not null, $"httpasm_client_connect_quic: {error}");
        Assert.Equal(0, error);
        return client;
    }

    /// <summary>
    /// The client against our HTTP/3 server: answers of 0 octets to 3 MiB, around a packet's size and across many, and
    /// bodies of up to 1 MiB echoed back (flow control both ways), all on one connection; HEAD's answer keeps its
    /// content-length and brings no body; the request reaches the handler as HTTP/3's (version 30, :scheme https, the
    /// request's authority), its field names lower-cased; ALPN chose "h3", and httpasm_client_tls answers the QUIC
    /// connection's TLS state.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.2-2#1")]
    [Requirement("RFC9114-4.1-13#1")]
    public unsafe void SpeaksHttp3ToOurServer()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        string? seenName = null;
        using var server = new TestServer(x =>
        {
            seenName = x.Fields.FirstOrDefault(f => f.Name.StartsWith("x-", StringComparison.Ordinal))?.Name;
            Echo(x);
        }, workers: 1, maxBody: 4 << 20, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        using AsmClient client = Connect(server.Port, config);
        byte* name;
        nuint length = Native.Tls13Alpn(Native.ClientTls(client.Handle), &name);
        Assert.Equal("h3", Encoding.ASCII.GetString(name, (int)length));
        foreach (int n in new[] { 0, 1, 100, 1_200, 16_383, 16_384, 100_000, 3 << 20 })
        {
            ClientResult r = client.Send("GET", $"/?n={n}");
            Assert.True(r.Result == 0, $"GET {n}: {r.Result}");
            Assert.Equal(200, r.Status);
            Assert.Equal(("30", "https", "127.0.0.1"), (r.Field("x-version"), r.Field("x-scheme"), r.Field("x-authority")));
            Assert.Equal(HttpsServerTests.Pattern(n), r.Body);
            Assert.Equal(n.ToString(CultureInfo.InvariantCulture), r.Field("content-length"));
        }

        foreach (int n in new[] { 1, 1_200, 16_385, 70_000, 1 << 20 })
        {
            byte[] body = HttpsServerTests.Pattern(n);
            ClientResult r = client.Send("POST", "/", body, 0, ("X-Mixed-Case", "kept"));
            Assert.True(r.Result == 0, $"POST {n}: {r.Result}");
            Assert.Equal(body, r.Body);
        }

        Assert.Equal("x-mixed-case", seenName);
        ClientResult head = client.Send("HEAD", "/?n=777");
        Assert.Equal(0, head.Result);
        Assert.Equal("777", head.Field("content-length"));
        Assert.Empty(head.Body);
        Assert.NotEqual(0u, head.Flags & 0x0008);                          // HTTPASM_RESPONSE_HEAD_NO_BODY
    }

    /// <summary>(M5's client, C5) httpasm_client_cancel is not for a QUIC client, whose waits are on a datagram socket: it is
    /// refused (-EOPNOTSUPP), and the connection goes on as if nothing had been said.</summary>
    [Fact]
    public void RefusesToBeCancelled()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        using var server = new TestServer(Echo, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        using AsmClient client = Connect(server.Port, config);
        Assert.Equal(-95, client.Cancel());
        Assert.Equal(0, client.Send("GET", "/").Result);
    }

    /// <summary>A request without an authority of its own goes with the connect's server_name as its :authority (RFC 9114
    /// 4.3.1: an https request names its authority, by :authority rather than Host); one with an authority sends that;
    /// without a server name either, the request is refused before anything is sent (H2_MISSING: the server's own rule),
    /// the connection unchanged. Over IPv6 as over IPv4.</summary>
    [Fact]
    [Requirement("RFC9114-4.3.1-2.12.1#2")]
    [Requirement("RFC9114-4.3.1-4#1")]
    public void NamesItsAuthority()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        TestServer.OptionsEdit quicEdit = quic.Options();
        using var server = new TestServer(Echo, workers: 1, edit: (ref ServerOptions o) =>
        {
            quicEdit(ref o);
            o.Flags |= ServerIo.Ipv4 | ServerIo.Ipv6;
            unsafe
            {
                o.Address6[15] = 1;                                         // ::1
            }
        });
        using HttpsClientConfig config = ClientConfig();
        using (AsmClient six = Connect(server.Port, config, ipv6: true))
        {
            six.Authority = null;
            ClientResult r = six.Send("GET", "/");
            Assert.Equal(0, r.Result);
            Assert.Equal("localhost", r.Field("x-authority"));
            six.Authority = "example.test:8443";
            Assert.Equal("example.test:8443", six.Send("GET", "/").Field("x-authority"));
        }

        (AsmClient? nameless, int error) = AsmClient.ConnectQuic(server.Port, config, serverName: null);
        using (nameless)
        {
            Assert.Equal(0, error);
            nameless!.Authority = null;
            Assert.Equal(-(Rule + 35), nameless.Send("GET", "/").Result); // HTTPASM_ERROR_H2_MISSING: nothing sent
            nameless.Authority = "127.0.0.1";
            Assert.Equal(0, nameless.Send("GET", "/").Result);            // the connection goes on
        }
    }

    /// <summary>
    /// What the client refuses before its handshake - no address or configuration, a configuration init never filled or
    /// one without HTTPASM_TLS_QUIC (the QUIC layer's refusal), a family other than IPv4's and IPv6's, a server name past
    /// a DNS name's 253 octets - and what ends it: nothing listening (the ICMP error, -ECONNREFUSED), no protocol in
    /// common (the server's no_application_protocol), a protocol other than h3 chosen (the client closes with
    /// no_application_protocol's 0x0178 itself: -EPROTO), a server that never answers (-ETIMEDOUT within the timeout).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.1-2#2")]
    [Requirement("RFC9001-8.1-3#4")]
    public unsafe void RefusesWhatItMust()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        using var server = new TestServer(Echo, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        Assert.Equal(-22, AsmClient.ConnectQuic(server.Port, null).Error);
        Assert.Equal(-22, AsmClient.ConnectQuic(server.Port, config, noAddress: true).Error);
        int error = 0;
        var address = new HttpAsmAddress { Family = 2, Port = (ushort)server.Port };
        TlsClientConfig empty = default;
        Assert.Equal(0, Native.ClientConnectQuic(&address, 1000, &empty, null, null, 0, &error));
        Assert.Equal(-22, error);
        Assert.Equal(0, Native.ClientConnectQuic(&address, 1000, &empty, null, null, 0, null));   // error may be NULL
        using (HttpsClientConfig tcpOnly = new(H3))
        {
            Assert.Equal(-22, AsmClient.ConnectQuic(server.Port, tcpOnly).Error);                  // no HTTPASM_TLS_QUIC
        }

        Assert.Equal(-97, AsmClient.ConnectQuic(server.Port, config, family: 1).Error);            // -EAFNOSUPPORT
        Assert.Equal(-22, AsmClient.ConnectQuic(server.Port, config, serverName: new string('a', 254)).Error);
        (AsmClient? named, error) = AsmClient.ConnectQuic(server.Port, config, serverName: new string('a', 63));
        Assert.Equal(0, error);
        named!.Dispose();
        // Port 1 on loopback: nothing listens (a test cannot bind below 1024), so the kernel answers the first Initial
        // with an ICMP port unreachable, which the connected socket reports - to the read that follows the poll it wakes
        // (qc_run's .icmp). (M4 step 9d, mutation testing's R1) Within 500 ms: the first PTO's two probes come about a
        // second later (kInitialRtt's three), and their second send would meet the error its first one caused - a
        // client that let the read's report pass would still answer -ECONNREFUSED, but only then.
        var clock = Stopwatch.StartNew();
        Assert.Equal(-111, AsmClient.ConnectQuic(1, config, timeoutMs: 5000).Error);              // -ECONNREFUSED
        Assert.True(clock.ElapsedMilliseconds < 500, $"the refusal took {clock.ElapsedMilliseconds} ms");
        // That first flight is two datagrams (the default key shares make the ClientHello pass 1,200 octets), so the
        // second's sendto meets the error the first caused (qc_flush's QC_REFUSED). One of X25519 alone fits one: then
        // only the read after the poll reports it (qc_run's .icmp) - mutation testing's R1, which let that report pass
        // and so answered only at the first PTO's second probe, a second later.
        using (HttpsClientConfig small = new(H3, flags: TlsEngine.Quic, configure: c =>
        {
            c->Groups[0] = TlsEngine.X25519;
            c->GroupCount = 1;
            c->ShareCount = 1;
        }))
        {
            clock.Restart();
            Assert.Equal(-111, AsmClient.ConnectQuic(1, small, timeoutMs: 5000).Error);           // -ECONNREFUSED
            Assert.True(clock.ElapsedMilliseconds < 500, $"the one-datagram flight's refusal took {clock.ElapsedMilliseconds} ms");
        }

        using (QuicServerConfig hqOnly = ServerConfig(tickets, QuicServerConfig.HqInterop))
        using (var hq = new TestServer(Echo, workers: 1, edit: hqOnly.Options()))
        {
            Assert.Equal(-(TlsAlert + TlsPeer + 120), AsmClient.ConnectQuic(hq.Port, config).Error);  // no_application_protocol
            using HttpsClientConfig offersBoth = ClientConfig(["hq-interop", "h3"]);
            Assert.Equal(-71, AsmClient.ConnectQuic(hq.Port, offersBoth).Error);                      // -EPROTO
        }

        // A socket held bound and never read: the client's Initials go unanswered.
        using var silent = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        silent.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        clock.Restart();
        Assert.Equal(-110, AsmClient.ConnectQuic(((IPEndPoint)silent.LocalEndPoint!).Port, config, timeoutMs: 300).Error);
        Assert.InRange(clock.ElapsedMilliseconds, 250, 3000);
    }

    /// <summary>
    /// A request the client refuses before anything is sent, the connection unchanged: a field it owns (Host: the
    /// :authority is the request's; Content-Length: the body's), (M5's client, C5) a TE that asks for a transfer coding -
    /// "trailers" goes, as HTTP/1.1's writer lets it -, a field name that is no token, a field section past the
    /// server's SETTINGS_MAX_FIELD_SECTION_SIZE (RFC 9114 4.2.2) once those settings came, a target of octets no
    /// :path may hold (the server's own request rule). A request of ours after each is answered.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.2.2-2")]
    public void RefusesARequestItCannotSend()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        using var server = new TestServer(Echo, workers: 1, limits: new H1Limits { MaxHead = 1024 }, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        using AsmClient client = Connect(server.Port, config);
        Assert.Equal(0, client.Send("GET", "/").Result);                   // the server's SETTINGS come by now
        Assert.Equal(-(Rule + 24), client.Send("GET", "/", "", 0, ("Host", "elsewhere")).Result);       // FRAMING_FIELD
        Assert.Equal(-(Rule + 24), client.Send("POST", "/", "x", 0, ("Content-Length", "1")).Result);
        Assert.Equal(-(Rule + 24), client.Send("GET", "/", "", 0, ("TE", "gzip")).Result);
        ClientResult welcome = client.Send("GET", "/", "", 0, ("TE", "trailers"));
        Assert.Equal((0, 200), (welcome.Result, welcome.Status));
        Assert.Equal(-(Rule + 10), client.Send("GET", "/", "", 0, ("bad name", "x")).Result);          // FIELD_NAME
        Assert.Equal(ErrorRule.Of(ParseError.PeerFieldLimit), client.Send("GET", "/", "", 0, ("x-big", new string('v', 1100))).Result);
        Assert.Equal(-(Rule + 4), client.Send("GET", "/a b").Result);                                   // TARGET
        ClientResult after = client.Send("GET", "/?n=3");
        Assert.Equal(0, after.Result);
        Assert.Equal(HttpsServerTests.Pattern(3), after.Body);
    }

    /// <summary>
    /// The server's interim answer is skipped: a request asking 100-continue (its body sent at once all the same: RFC 9110
    /// 10.1.1's MAY) gets the server's 100 first, then its final answer, which the client returns; answers without
    /// content (204, 304) come with none; a request that asks to close (HTTPASM_REQUEST_CLOSE) gets its answer, and the
    /// client takes no more (-ENOTCONN).
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1-12")]
    public void ReadsTheAnswersItWaitsFor()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        using var server = new TestServer(x =>
        {
            switch (x.Target)
            {
                case "/204": x.Respond(204); break;
                case "/304": x.Respond(304); break;
                default: Echo(x); break;
            }
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        using AsmClient client = Connect(server.Port, config);
        ClientResult r = client.Send("POST", "/", HttpsServerTests.Pattern(5000), ExpectContinue);
        Assert.Equal(0, r.Result);
        Assert.Equal(200, r.Status);
        Assert.Equal(HttpsServerTests.Pattern(5000), r.Body);
        foreach (int status in new[] { 204, 304 })
        {
            ClientResult none = client.Send("GET", $"/{status}");
            Assert.Equal((0, status), (none.Result, none.Status));
            Assert.Empty(none.Body);
            Assert.NotEqual(0u, none.Flags & 0x0008);                      // NO_BODY
        }

        Assert.Equal(0, client.Send("GET", "/", "", Close).Result);
        Assert.Equal(-107, client.Send("GET", "/").Result);              // -ENOTCONN
    }

    /// <summary>
    /// The session the server's ticket gave (httpasm_client_session) resumes a later QUIC client of the server
    /// (httpasm_tls13_resumed on its TLS state: 2, the session carrying the server's leaf); a session the server cannot
    /// take - another server's tickets - leaves the handshake a full one.
    /// </summary>
    [Fact]
    public unsafe void ResumesWithItsSession()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        using var server = new TestServer(Echo, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        byte[]? session;
        using (AsmClient first = Connect(server.Port, config))
        {
            Assert.Equal(0, Native.Tls13Resumed(Native.ClientTls(first.Handle), null));
            Assert.Equal(0, first.Send("GET", "/").Result);
            session = HttpsClientTests.Session(first);
            Assert.NotNull(session);
        }

        using (AsmClient resumed = Connect(server.Port, config, session))
        {
            // 2: resumed, the session carrying the server's leaf (a client's resumption always does)
            Assert.Equal(2, Native.Tls13Resumed(Native.ClientTls(resumed.Handle), null));
            Assert.Equal(0, resumed.Send("GET", "/?n=10").Result);
        }

        using (var otherTickets = new TlsTickets())
        using (QuicServerConfig other = ServerConfig(otherTickets))
        using (var stranger = new TestServer(Echo, workers: 1, edit: other.Options()))
        using (AsmClient full = Connect(stranger.Port, config, session))
        {
            Assert.Equal(0, Native.Tls13Resumed(Native.ClientTls(full.Handle), null));
            Assert.Equal(0, full.Send("GET", "/").Result);
        }

        // Octets that are no session at all: the engine refuses to start with them, and the connect starts again
        // without them - a full handshake.
        using AsmClient fresh = Connect(server.Port, config, [.. Enumerable.Repeat((byte)0x5A, 64)]);
        Assert.Equal(0, Native.Tls13Resumed(Native.ClientTls(fresh.Handle), null));
        Assert.Equal(0, fresh.Send("GET", "/").Result);
    }

    /// <summary>
    /// httpasm_client_limit over HTTP/3: an answer past max_response fails (-EMSGSIZE) - at its content-length, before its
    /// octets come -, a send past total_ms fails (-ETIMEDOUT: a handler that never answers), each request's stream
    /// cancelled and the connection going on: the next request is answered.
    /// </summary>
    [Fact]
    public void BoundsAnAnswer()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        Exchange? held = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/never")
            {
                x.Defer();                                                  // (answered below, once its client gave up: a deferred
                Volatile.Write(ref held, x);                                // exchange is held until it is answered)
                return;
            }

            Echo(x);
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        using AsmClient client = Connect(server.Port, config);
        client.Limit(1000, 0);
        Assert.Equal(-90, client.Send("GET", "/?n=5000").Result);         // -EMSGSIZE
        Assert.Equal(0, client.Send("GET", "/?n=500").Result);
        client.Limit(0, 300);
        var clock = Stopwatch.StartNew();
        Assert.Equal(-110, client.Send("GET", "/never").Result);          // -ETIMEDOUT
        Assert.InRange(clock.ElapsedMilliseconds, 250, 3000);
        ClientResult after = client.Send("GET", "/?n=20");
        Assert.Equal(0, after.Result);
        Assert.Equal(HttpsServerTests.Pattern(20), after.Body);
        Volatile.Read(ref held)!.Respond(200, "too late"u8.ToArray());
    }

    /// <summary>
    /// (M5's client, C5) httpasm_client_timeout over HTTP/3, whose waits no socket bounds but the client itself: the connect's second holds until the client is given another bound. With none, an answer that
    /// comes after a second and a half is read; with 100 ms the same answer comes too late (-ETIMEDOUT).
    /// </summary>
    [Fact]
    public void WaitsAsLongAsItIsTold()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        using var server = new TestServer(x =>
        {
            x.Defer();                                                      // (held until it is answered, whoever waits for it then)
            new Thread(() =>
            {
                Pause.AtLeast(1500);
                x.Respond(200, "late"u8.ToArray());
            }) { IsBackground = true }.Start();
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        (AsmClient? client, int error) = AsmClient.ConnectQuic(server.Port, config, timeoutMs: 1000);
        Assert.Equal(0, error);
        using (client)
        {
            Assert.Equal(0, client!.Timeout(0));
            Assert.Equal("late", client.Send("GET", "/").Text);
            Assert.Equal(0, client.Timeout(100));
            var clock = Stopwatch.StartNew();
            Assert.Equal(-110, client.Send("GET", "/").Result);             // -ETIMEDOUT
            Assert.True(clock.ElapsedMilliseconds < 1400, $"{clock.ElapsedMilliseconds} ms");
        }

        Pause.AtLeast(1600);                                                // (the second answer is given before its server goes)
    }

    /// <summary>
    /// (M4 step 9b) httpasm_client_send_many against our server: 300 requests at once - more than the server's 100
    /// streams and our 127, so the rest open as earlier ones end (MAX_STREAMS, our slots) - answered with 0 octets to
    /// 256 KiB each, every response its own (its body and head kept apart, all of them valid together until the next
    /// call); HEAD's among them (its content-length, no body), and a POST's (content-length 0: the call carries no
    /// bodies). count 0 answers 0 and reads nothing; a NULL client -EINVAL; an HTTP/1.1 client -EOPNOTSUPP (no streams).
    /// A single request after the exchange is answered too.
    /// </summary>
    [Fact]
    public unsafe void SendsManyAtOnce()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        using var server = new TestServer(Echo, workers: 2, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        using AsmClient client = Connect(server.Port, config);
        (string, string)[] none = [];
        int Size(int i) => i * 877 % 262_144;
        var requests = Enumerable.Range(0, 300).Select(i => i switch
        {
            7 => ("HEAD", "/?n=777", 0u, none),
            9 => ("POST", "/", 0u, none),
            _ => ("GET", $"/?n={Size(i)}", 0u, new[] { ("x-index", i.ToString(CultureInfo.InvariantCulture)) }),
        }).ToList();
        (int result, ClientResult[] answers) = client.SendMany(requests);
        Assert.Equal(0, result);
        for (int i = 0; i < answers.Length; i++)
        {
            ClientResult a = answers[i];
            Assert.True(a.Result == 0 && a.Status == 200, $"request {i}: {a.Result}, {a.Status}");
            switch (i)
            {
                case 7:
                    Assert.Empty(a.Body);
                    Assert.Equal("777", a.Field("content-length"));
                    break;
                case 9:
                    Assert.Empty(a.Body);
                    break;
                default:
                    Assert.Equal(HttpsServerTests.Pattern(Size(i)), a.Body);
                    break;
            }
        }

        Assert.Equal(0, client.SendMany([]).Result);
        Assert.Equal(-22, Native.ClientSendMany(0, null, 0, null));
        using (var tcp = new TestServer(Echo))
        using (var plain = new AsmClient(tcp.Port))
        {
            Assert.Equal(-95, Native.ClientSendMany(plain.Handle, null, 1, null));
        }

        ClientResult after = client.Send("GET", "/?n=9");
        Assert.Equal(HttpsServerTests.Pattern(9), after.Body);
    }

    /// <summary>
    /// A server that asks every client for a Retry first (HTTPASM_SERVER_QUIC_RETRY) is connected to all the same (the
    /// core answers the Retry); a server that stops says GOAWAY and closes: the client, idle meanwhile, learns of it at its
    /// next send, which fails before anything is sent (-ENOTCONN: safe to retry on a new connection), and the client
    /// takes no more (-ENOTCONN again).
    /// </summary>
    [Fact]
    public async Task FollowsTheServersRetryAndStop()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = ServerConfig(tickets);
        using var server = new TestServer(Echo, workers: 1, flags: ServerIo.QuicRetry, edit: quic.Options());
        using HttpsClientConfig config = ClientConfig();
        using AsmClient client = Connect(server.Port, config);
        Assert.Equal(0, client.Send("GET", "/").Result);
        Task stop = server.StopInBackground(TestContext.Current.CancellationToken);
        await Task.Delay(300, TestContext.Current.CancellationToken);       // its GOAWAY sent (nobody reads it yet)
        int result = client.Send("GET", "/").Result;
        Assert.True(result == -107, $"the send after the stop: {result}");  // -ENOTCONN
        Assert.Equal(-107, client.Send("GET", "/").Result);
        await stop.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }
}
