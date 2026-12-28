using System.Net;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's merge of phase G, 2026-12-12: the coverage gate's gaps.) Phase G2's proxy (proxy.asm) on the paths its first
/// tests never took - visible to the gate only once the merge made the file instrumentable: what create refuses besides
/// what <see cref="ProxyTests.CreateRefusesWhatItCannotUse"/> tries (and the route hosts it accepts), tls_select for a
/// client no rule holds, cookie lines an HTTP/1.1 request repeats, a client's own Early-Data, Connection's option lists
/// in every shape, a client address with two-digit octets, an absolute-form target with a lone query, IP-literal and
/// empty hosts, a HEAD answer's Content-Length in every shape, answers the client's side refuses, and a request the stop
/// cancels. Every test runs on both backends (tests/run-linux.sh).
/// </summary>
public sealed unsafe class ProxyPathTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>
    /// Create refuses what <see cref="ProxyTests.CreateRefusesWhatItCannotUse"/> does not try - a route count with no
    /// routes, more than 256 rules, more than 65,536 fingerprints, a route's flags or reserved field set, a default route
    /// with a host length - and, with no error pointer, answers NULL without writing through it. Route hosts: a name may
    /// hold '-' and '_'; an IP literal is "[" hexadecimal digits, ':' and '.' "]" - "[]", "[::1" and "[::g]" are refused,
    /// "[fe80::1]" and "[::ffff:1.2.3.4]" accepted.
    /// </summary>
    [Fact]
    public void CreateRefusesTheRestOfWhatItCannotUse()
    {
        Platform.RequireLinuxX64();
        nint upstream = TestProxy.Upstream(ScriptedUpstream.ClosedPort());
        try
        {
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, change: o => o with { Routes = null }));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, change: o => o with { RuleCount = 257 }));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, change: o => o with { FingerprintCount = 65537 }));
            Assert.Equal(Einval, Routes(upstream, r => r with { Flags = 1 }));
            Assert.Equal(Einval, Routes(upstream, r => r with { Reserved = 1 }));
            Assert.Equal(Einval, Routes(upstream, r => r with { Host = null, HostLength = 3 }));
            Assert.Equal(0, Native.ProxyCreate(null, null));

            Assert.Equal(0, TestProxy.Refusal(["a-b.test", "a_b.test", "[fe80::1]", "[::ffff:1.2.3.4]"], upstream));
            Assert.Equal(Einval, TestProxy.Refusal(["[]"], upstream));
            Assert.Equal(Einval, TestProxy.Refusal(["[::1"], upstream));
            Assert.Equal(Einval, TestProxy.Refusal(["[::g]"], upstream));
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// tls_select gives the certificate configuration only to a client a CERTIFICATE rule holds: a client no rule holds
    /// gets NULL (the server's own configuration), though the proxy has one to give.
    /// </summary>
    [Fact]
    public void SelectsNoCertificateConfigurationForAClientNoRuleHolds()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        const nint configuration = 0x1000;                                   // never read by tls_select: a token
        using var proxy = new TestProxy([("a.test", a.Port)],
            rules: [new AccessRule { Network = Address(10, 0, 0, 0), Prefix = 8, Access = ProxyAbi.Certificate }], certificateTls: configuration);
        Assert.Equal(configuration, proxy.TlsSelect(IPAddress.Parse("10.1.2.3")));
        Assert.Equal(0, proxy.TlsSelect(IPAddress.Parse("192.168.1.1")));
    }

    /// <summary>
    /// Cookie lines an HTTP/1.1 request repeats go on as one field, "; " between them, as HTTP/2's split cookies do; a
    /// client's own Early-Data goes on as it came, once (RFC 8470 5.1: the proxy adds none of its own over it).
    /// </summary>
    [Fact]
    [Requirement("RFC8470-5.1-p7#1", "RFC8470-5.1-p10#1")]
    public void JoinsRepeatedCookieLinesAndKeepsTheClientsEarlyData()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET /c HTTP/1.1\r\nHost: a.test\r\nCookie: a=1\r\nCookie: b=2\r\nEarly-Data: 1\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);
        UpstreamRequest seen = Assert.Single(a.Requests);
        Assert.Equal(["a=1; b=2"], seen.All("Cookie"));
        Assert.Equal(["1"], seen.All("Early-Data"));
        // An empty cookie line among them joins as nothing between its separators (a value of no octets copied).
        c.Send("GET /e HTTP/1.1\r\nHost: a.test\r\nCookie: a=1\r\nCookie:\r\nCookie: b=2\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);
        Assert.Equal(["a=1; ; b=2"], a.Requests.Single(r => r.Target == "/e").All("Cookie"));
    }

    /// <summary>
    /// A request that came in TLS 0-RTT data (HTTPASM_REQUEST_EARLY_DATA) goes upstream with Early-Data: 1 (RFC 8470
    /// 5.1), so the origin may answer 425 rather than risk a replay; a 0-RTT request that carries its own Early-Data
    /// keeps that one, with none added; a request after the handshake carries none.
    /// </summary>
    [Fact]
    [Requirement("RFC8470-3-p13", "RFC8470-5.1-p6#1", "RFC8470-5.1-p6#2")]
    public void MarksEarlyRequestsForTheOrigin()
    {
        Platform.RequireLinuxX64();
        string[] http11 = ["http/1.1"];
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([(null, a.Port)]);
        (TlsTickets world, HttpsConfig config) = HttpsWireTests.EarlyConfig(http11);
        using (world)
        using (config)
        {
            using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1, tls: config);
            byte[] session = HttpsWireTests.FirstSession(server.Port, world, http11);
            using (var wire = new HttpsWire(server.Port, http11, world, session, early: true))
            {
                string early = "GET /early HTTP/1.1\r\nHost: a.test\r\n\r\nGET /own HTTP/1.1\r\nHost: a.test\r\nEarly-Data: 1\r\n\r\n";
                Assert.Equal(early.Length, wire.Write(early));                  // both before the handshake's end
                Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 2));
                Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, wire.ConnectedFlags);
                Assert.True(wire.Write("GET /after HTTP/1.1\r\nHost: a.test\r\n\r\n") > 0);
                Assert.True(wire.Pump(w => HttpsPlain.Responses(w.Plain).Count >= 3));
                Assert.All(HttpsPlain.Responses(wire.Plain), r => Assert.Equal(200, r.Status));
            }
        }

        Assert.Equal(["1"], a.Requests.Single(r => r.Target == "/early").All("Early-Data"));
        Assert.Equal(["1"], a.Requests.Single(r => r.Target == "/own").All("Early-Data"));
        Assert.Empty(a.Requests.Single(r => r.Target == "/after").All("Early-Data"));
    }

    /// <summary>
    /// Connection's options in every shape a list allows: separated by commas, spaces and tabs, with whitespace after an
    /// option, close among them (never a field's name: skipped), an option of keep-alive's length that is not
    /// keep-alive - each option's field stays behind. An option compared without case is still compared exactly where
    /// case is not at stake: "x^" does not name the field "x~" ('^' and '~' differ by the case bit but are no letters),
    /// which goes on.
    /// </summary>
    [Fact]
    public void ReadsConnectionsOptionsInEveryShape()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close, x-one ,\tx-two\t, x-abcdefgh,x^\r\n"
            + "X-One: 1\r\nX-Two: 2\r\nX-Abcdefgh: 3\r\nx~: 4\r\nX-Kept: 5\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);
        UpstreamRequest seen = Assert.Single(a.Requests);
        Assert.Null(seen.Header("X-One"));
        Assert.Null(seen.Header("X-Two"));
        Assert.Null(seen.Header("X-Abcdefgh"));
        Assert.Equal("4", seen.Header("x~"));
        Assert.Equal("5", seen.Header("X-Kept"));
    }

    /// <summary>
    /// X-Forwarded-For writes a client's address in dotted decimal whatever its octets' widths: 127.0.0.42 (one octet of
    /// two digits, others of one and three).
    /// </summary>
    [Fact]
    public void WritesAClientAddressOfTwoDigitOctets()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var c = new RawConnection(server.Port, local: IPAddress.Parse("127.0.0.42"));

        c.Send("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);
        Assert.Equal("127.0.0.42", Assert.Single(a.Requests).Header("X-Forwarded-For"));
    }

    /// <summary>
    /// An absolute-form target with a query and no path goes on as "/" and its query ("http://a.test?q=1" as "/?q=1").
    /// An absolute URI with no "//" authority ("urn:abc"), which the parser takes (RFC 3986 absolute-URI), names no
    /// origin - its authority is the target's (RFC 9112 3.2.2: Host is ignored), so it has none - and is answered 421
    /// before anything would make an origin-form of it.
    /// </summary>
    [Fact]
    public void SendsAnAbsoluteFormQueryWithItsSlashAndMisdirectsAUrn()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port), (null, a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET http://a.test?q=1 HTTP/1.1\r\nHost: a.test\r\n\r\n");
        Assert.Equal(200, c.ReadResponse().Status);
        c.Send("GET urn:abc HTTP/1.1\r\nHost: a.test\r\n\r\n");
        Assert.Equal(421, c.ReadResponse().Status);                       // even with a default route
        Assert.Equal("/?q=1", Assert.Single(a.Requests).Target);
    }

    /// <summary>
    /// Routing by host: an IP literal's host is everything through its "]" (the port after it left out), so a route
    /// for "[::1]" takes "Host: [::1]:8080"; an empty Host names no origin - no route takes it (421).
    /// </summary>
    [Fact]
    public void RoutesAnIpLiteralAndMisdirectsAnEmptyHost()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("literal"));
        using var proxy = new TestProxy([("[::1]", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n");
        Assert.Equal("literal", c.ReadResponse().Text);
        c.Send("GET / HTTP/1.1\r\nHost:\r\n\r\n");
        Assert.Equal(421, c.ReadResponse().Status);
    }

    /// <summary>
    /// A HEAD's answer relays the upstream's declared length only when it is plain: two Content-Length lines that agree
    /// give their value; a list ("7, 7", which the parser accepts as one value) is not read as a number, nor is a value
    /// of more than 19 digits (here 7 with twenty leading zeros, which the parser accepts: its value is small). The
    /// relayed answer says nothing of its length then, as where the upstream's said nothing, for its GET would come in
    /// chunks: a length that is known to be wrong must not be passed on, nor one made up (RFC 9110 8.6). Until 2026-12-28
    /// it said 0, and this test asked for that.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-8.6-6#2", "RFC9110-8.6-12", "RFC9110-8.6-13#1")]
    public void RelaysAHeadAnswersLengthOnlyWhenPlain()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(r => r.Target switch
        {
            "/twice" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 7\r\nContent-Length: 7\r\n\r\n"),
            "/zeros" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 000000000000000000007\r\n\r\n"),
            "/chunked" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"),
            _ => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 7, 7\r\n\r\n"),
        });
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("HEAD /twice HTTP/1.1\r\nHost: a.test\r\n\r\n");
        RawResponse twice = c.ReadResponse(head: true);
        Assert.Equal(200, twice.Status);
        Assert.Equal("7", twice.Field("Content-Length"));
        using var h2 = new H2Connection(server.Port);
        int stream = 1;
        foreach (string target in new[] { "/list", "/zeros", "/chunked" })
        {
            c.Send($"HEAD {target} HTTP/1.1\r\nHost: a.test\r\n\r\n");
            RawResponse unsaid = c.ReadResponse(head: true);
            Assert.Equal((target, 200, null), (target, unsaid.Status, unsaid.Field("Content-Length")));
            Assert.Null(unsaid.Field("Transfer-Encoding"));
            h2.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, stream,
                h2.Block((":method", "HEAD"), (":scheme", "http"), (":path", target), (":authority", "a.test")));
            H2Response over2 = h2.ReadResponse(stream);
            Assert.Equal((target, 200), (target, over2.Status));
            Assert.DoesNotContain(over2.Fields, f => f.Name == "content-length");
            stream += 2;
        }
    }

    /// <summary>
    /// Answers the client's side cannot take become 502: a status past 599 (the server's writer refuses it), and an
    /// answer whose Connection lists more options than any answer needs (past sixteen).
    /// </summary>
    [Fact]
    public void AnswersBadGatewayForAnswersTheClientCannotTake()
    {
        Platform.RequireLinuxX64();
        string options = string.Join(", ", Enumerable.Range(0, 17).Select(i => $"x-{i}"));
        using var a = new ScriptedUpstream(r => r.Target == "/600"
            ? UpstreamReply.Raw("HTTP/1.1 600 Odd\r\nContent-Length: 0\r\n\r\n")
            : UpstreamReply.Raw($"HTTP/1.1 200 OK\r\nConnection: {options}\r\nContent-Length: 0\r\n\r\n"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET /600 HTTP/1.1\r\nHost: a.test\r\n\r\n");
        Assert.Equal(502, c.ReadResponse().Status);
        c.Send("GET /options HTTP/1.1\r\nHost: a.test\r\n\r\n");
        Assert.Equal(502, c.ReadResponse().Status);
    }

    /// <summary>
    /// A request on its way when the server stops: its upstream never answers, the stop's grace ends, and the worker's
    /// end cancels it - the proxy answers 503 (the server stops) to a client that may already be gone; the stop ends.
    /// </summary>
    [Fact]
    public void AnswersARequestTheStopCancels()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Quiet);
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var c = new RawConnection(server.Port, timeoutMs: 20_000);

        c.Send("GET / HTTP/1.1\r\nHost: a.test\r\n\r\n");
        Assert.True(SpinWait.SpinUntil(() => !a.Requests.IsEmpty, 10_000));
        long start = Environment.TickCount64;
        server.Stop();
        Assert.True(Environment.TickCount64 - start < 15_000, "the stop did not end within its grace");
    }

    /// <summary>A route list of one route to "a.test" with a change made to it, given to create.</summary>
    /// <param name="upstream">The route's upstream.</param>
    /// <param name="change">Changes the route.</param>
    /// <returns>0 when created (the proxy is then freed), else the error.</returns>
    private static int Routes(nint upstream, Func<ProxyRoute, ProxyRoute> change)
    {
        byte[] host = Encoding.Latin1.GetBytes("a.test");
        fixed (byte* h = host)
        {
            ProxyRoute route = change(new ProxyRoute { Host = h, HostLength = (uint)host.Length, Upstream = upstream });
            var o = new ProxyOptions { Routes = &route, RouteCount = 1 };
            int error = 0;
            nint proxy = Native.ProxyCreate(&o, &error);
            Native.ProxyDestroy(proxy);
            return proxy != 0 ? 0 : error;
        }
    }

    /// <summary>An IPv4 address in network byte order, from its four octets.</summary>
    /// <param name="a">The first octet.</param>
    /// <param name="b">The second.</param>
    /// <param name="c">The third.</param>
    /// <param name="d">The fourth.</param>
    /// <returns>The address as the ABI holds it.</returns>
    private static uint Address(byte a, byte b, byte c, byte d) => (uint)(a | (b << 8) | (c << 16) | (d << 24));
}
