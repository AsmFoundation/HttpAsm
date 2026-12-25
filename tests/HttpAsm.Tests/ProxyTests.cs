using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Phase G2's proxy module (httpasm.h, "The proxy"; docs/DESIGN.md section 7, step G2): httpasm_proxy_handler run as
/// a server's own native handler, in front of <see cref="ScriptedUpstream"/>s. Each step of the header's list is
/// proven here: access by the client's network and by a listed client certificate, CONNECT, routing by host,
/// forwarding (what stays behind, what is added, cookies joined, origin-form targets, the body), the answer relayed
/// (HEAD's length kept, the failures mapped), and the live swap with the references it moves. Every test runs on
/// both backends (tests/run-linux.sh).
/// </summary>
public sealed class ProxyTests
{
    /// <summary>127.0.0.1 in network byte order.</summary>
    private const uint Loopback = 0x0100007F;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>The ABI's three new structures have the sizes this binding uses (httpasm_struct_size 46-48).</summary>
    [Fact]
    public unsafe void ReportsItsStructSizes()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(32, sizeof(ProxyRoute));
        Assert.Equal(16, sizeof(AccessRule));
        Assert.Equal(56, sizeof(ProxyOptions));
        Assert.Equal((uint)sizeof(ProxyRoute), Native.StructSize(ProxyAbi.RouteStruct));
        Assert.Equal((uint)sizeof(AccessRule), Native.StructSize(ProxyAbi.RuleStruct));
        Assert.Equal((uint)sizeof(ProxyOptions), Native.StructSize(ProxyAbi.OptionsStruct));
    }

    /// <summary>
    /// httpasm_proxy_create refuses with -EINVAL every option httpasm.h names: no options or routes, too many, a route
    /// without an upstream, a host empty, too long, with a port or a space, named twice (without case), two defaults,
    /// a flag or reserved field set, a rule's prefix past 32, its unknown access, its network bits past the prefix,
    /// arrays missing for their counts. A good set is accepted.
    /// </summary>
    [Fact]
    public unsafe void CreateRefusesWhatItCannotUse()
    {
        Platform.RequireLinuxX64();
        nint upstream = TestProxy.Upstream(ScriptedUpstream.ClosedPort());
        try
        {
            int error = 0;
            Assert.Equal(0, Native.ProxyCreate(null, &error));
            Assert.Equal(Einval, error);

            Assert.Equal(Einval, TestProxy.Refusal([], upstream));
            Assert.Equal(Einval, TestProxy.Refusal([.. Enumerable.Range(0, 1025).Select(i => $"h{i}.test")], upstream));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], 0));
            Assert.Equal(Einval, TestProxy.Refusal([""], upstream));
            Assert.Equal(Einval, TestProxy.Refusal([new string('a', 256)], upstream));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test:80"], upstream));
            Assert.Equal(Einval, TestProxy.Refusal(["a test"], upstream));
            Assert.Equal(Einval, TestProxy.Refusal(["A.test", "a.TEST"], upstream));
            Assert.Equal(Einval, TestProxy.Refusal([null, null], upstream));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, change: o => o with { Flags = 1 }));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, change: o => o with { Reserved = 1 }));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, rules: [new AccessRule { Prefix = 33 }]));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, rules: [new AccessRule { Access = 3 }]));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, rules: [new AccessRule { Network = Address(192, 168, 50, 7), Prefix = 24 }]));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, rules: [new AccessRule { Reserved = 1 }]));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, change: o => o with { RuleCount = 1, Rules = null }));
            Assert.Equal(Einval, TestProxy.Refusal(["a.test"], upstream, change: o => o with { FingerprintCount = 1, Fingerprints = null }));
            Assert.Equal(0, TestProxy.Refusal(["a.test", "B.test", "[::1]", null], upstream,
                rules: [new AccessRule { Network = Address(192, 168, 50, 0), Prefix = 24, Access = ProxyAbi.Certificate }, new AccessRule()]));
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A request goes to the route that names its host, compared without case and without its port; a host no
    /// route names goes to the default route.
    /// </summary>
    [Fact]
    public void RoutesByHostWithoutCaseOrPort()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("a"));
        using var b = new ScriptedUpstream(_ => UpstreamReply.Ok("b"));
        using var c = new ScriptedUpstream(_ => UpstreamReply.Ok("c"));
        using var proxy = new TestProxy([("a.test", a.Port), ("b.test", b.Port), (null, c.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        Assert.Equal("a", Get(connection, "A.TEST:8080").Text);
        Assert.Equal("b", Get(connection, "b.test").Text);
        Assert.Equal("c", Get(connection, "elsewhere.test").Text);
    }

    /// <summary>
    /// Without a default route, a host no route names is answered 421 (Misdirected Request), as is an HTTP/1.0 request
    /// that names no host; neither reaches an upstream. CONNECT is answered 501: no tunnels yet.
    /// </summary>
    [Fact]
    public void MisdirectsUnknownHostsAndRefusesConnect()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("a"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using (var connection = new RawConnection(server.Port))
        {
            Assert.Equal(421, Get(connection, "elsewhere.test").Status);
            connection.Send("CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n");
            Assert.Equal(501, connection.ReadResponse().Status);
        }

        using (var old = new RawConnection(server.Port))
        {
            old.Send("GET / HTTP/1.0\r\n\r\n");
            Assert.Equal(421, old.ReadResponse().Status);
        }

        Assert.Empty(a.Requests);
    }

    /// <summary>
    /// What goes on and what stays behind (RFC 9110 7.6.1): the end-to-end fields go on; Connection and every field it
    /// lists, Keep-Alive, TE, Proxy-Authorization and Expect stay behind; the client's X-Forwarded-For, -Proto and
    /// -Host are replaced by the proxy's own, once each; Host is the authority; the target is as it came.
    /// </summary>
    [Fact]
    public void ForwardsEndToEndFieldsAndReplacesForwardedOnes()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        connection.Send("GET /p?q=1 HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive, X-Secret\r\nX-Secret: s\r\n" +
            "Keep-Alive: timeout=5\r\nTE: trailers\r\nProxy-Authorization: Basic eDp5\r\nX-Forwarded-For: 6.6.6.6\r\n" +
            "x-forwarded-proto: https\r\nX-FORWARDED-HOST: evil.test\r\nX-Mine: 1\r\nAccept: */*\r\n\r\n");
        Assert.Equal(200, connection.ReadResponse().Status);

        UpstreamRequest seen = Assert.Single(a.Requests);
        Assert.Equal("GET", seen.Method);
        Assert.Equal("/p?q=1", seen.Target);
        Assert.Equal(["a.test"], seen.All("Host"));
        Assert.Equal(["1"], seen.All("X-Mine"));
        Assert.Equal(["*/*"], seen.All("Accept"));
        Assert.Equal(["127.0.0.1"], seen.All("X-Forwarded-For"));
        Assert.Equal(["http"], seen.All("X-Forwarded-Proto"));
        Assert.Equal(["a.test"], seen.All("X-Forwarded-Host"));
        foreach (string gone in new[] { "Connection", "X-Secret", "Keep-Alive", "TE", "Proxy-Authorization" })
        {
            Assert.Empty(seen.All(gone));
        }
    }

    /// <summary>
    /// The client's address goes on in X-Forwarded-For in dotted decimal whatever the widths of its octets
    /// (127.100.200.255, a client bound to that loopback address), and the access rules match it: a /24 that holds it
    /// is denied while 127.0.0.1 is served.
    /// </summary>
    [Fact]
    public void ForwardsAndJudgesAnyClientAddress()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using (var bound = new RawConnection(server.Port, local: IPAddress.Parse("127.100.200.255")))
        {
            Assert.Equal(200, Get(bound, "a.test").Status);
        }

        Assert.Equal(["127.100.200.255"], Assert.Single(a.Requests).All("X-Forwarded-For"));

        Assert.Equal(0, proxy.Update([("a.test", a.Port)], rules: [Rule(127, 100, 200, 0, 24, ProxyAbi.Deny)]));
        using (var bound = new RawConnection(server.Port, local: IPAddress.Parse("127.100.200.9")))
        {
            Assert.Equal(403, Get(bound, "a.test").Status);
        }

        using (var plain = new RawConnection(server.Port))
        {
            Assert.Equal(200, Get(plain, "a.test").Status);
        }
    }

    /// <summary>
    /// A request too large for the handler's own room (over 4 KiB of records and strings: a hundred fields and a long
    /// cookie over HTTP/1.1, three long cookie crumbs joined over HTTP/2) is built on the heap and goes on whole.
    /// </summary>
    [Fact]
    public void ForwardsALargeRequestWhole()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        string cookie = new('c', 5000);
        using (var connection = new RawConnection(server.Port))
        {
            var head = new StringBuilder("GET /big HTTP/1.1\r\nHost: a.test\r\n");
            for (int i = 0; i < 100; i++)
            {
                head.Append(System.Globalization.CultureInfo.InvariantCulture, $"X-F{i}: v{i}\r\n");
            }

            head.Append("Cookie: ").Append(cookie).Append("\r\n\r\n");
            connection.Send(head.ToString());
            Assert.Equal(200, connection.ReadResponse().Status);
        }

        using (var h2 = new H2Connection(server.Port))
        {
            h2.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, 1,
                h2.Block((":method", "GET"), (":scheme", "http"), (":path", "/crumbs"), (":authority", "a.test"),
                    ("cookie", new string('x', 2000)), ("cookie", new string('y', 2000)), ("cookie", new string('z', 2000))));
            Assert.Equal(200, h2.ReadResponse(1).Status);
        }

        UpstreamRequest[] seen = [.. a.Requests];
        Assert.All(Enumerable.Range(0, 100), i => Assert.Equal([$"v{i}"], seen[0].All($"X-F{i}")));
        Assert.Equal([cookie], seen[0].All("Cookie"));
        Assert.Equal([$"{new string('x', 2000)}; {new string('y', 2000)}; {new string('z', 2000)}"], seen[1].All("Cookie"));
    }

    /// <summary>
    /// A Connection field may list sixteen options beyond close and keep-alive, each of whose fields then stays
    /// behind; one that lists seventeen is answered 400, since no real client needs that many.
    /// </summary>
    [Fact]
    public void ListsAtMostSixteenConnectionOptions()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);
        string sixteen = string.Join(", ", Enumerable.Range(0, 16).Select(i => $"X-O{i}"));

        connection.Send($"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close-not, keep-alive, {sixteen}\r\nX-O3: 3\r\nX-O15: 15\r\nX-Kept: 1\r\n\r\n");
        Assert.Equal(400, connection.ReadResponse().Status);      // "close-not" is an option too: seventeen
        Assert.Empty(a.Requests);

        using var again = new RawConnection(server.Port);
        again.Send($"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive, {sixteen}\r\nX-O3: 3\r\nX-O15: 15\r\nX-Kept: 1\r\n\r\n");
        Assert.Equal(200, again.ReadResponse().Status);
        UpstreamRequest seen = Assert.Single(a.Requests);
        Assert.Empty(seen.All("X-O3"));
        Assert.Empty(seen.All("X-O15"));
        Assert.Equal(["1"], seen.All("X-Kept"));
    }

    /// <summary>
    /// The answer comes back with its status, body and end-to-end fields (both Set-Cookie lines); its Connection and
    /// the field Connection lists, its Keep-Alive and its own Date stay behind (the server writes one Date).
    /// </summary>
    [Fact]
    public void RelaysTheAnswersEndToEndFields()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Raw("HTTP/1.1 201 Created\r\nContent-Length: 5\r\nConnection: X-Hop\r\n" +
            "X-Hop: 1\r\nKeep-Alive: timeout=9\r\nDate: Mon, 01 Jan 1990 00:00:00 GMT\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n" +
            "X-Up: yes\r\n\r\nhello"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        RawResponse answer = Get(connection, "a.test");
        Assert.Equal(201, answer.Status);
        Assert.Equal("hello", answer.Text);
        Assert.Equal("yes", answer.Field("X-Up"));
        Assert.Equal(["a=1", "b=2"], answer.Fields.Where(f => f.Name.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase)).Select(f => f.Value));
        Assert.Null(answer.Field("X-Hop"));
        Assert.Null(answer.Field("Keep-Alive"));
        string date = Assert.Single(answer.Fields, f => f.Name.Equals("Date", StringComparison.OrdinalIgnoreCase)).Value;
        Assert.DoesNotContain("1990", date, StringComparison.Ordinal);
    }

    /// <summary>
    /// (M5's client, C5) An origin's authentication goes through as it came, both ways: every WWW-Authenticate field in its place and octet
    /// for octet, whatever stands in it, the Authorization field that answers them, and Authentication-Info - RFC 9110 11.6's "MUST NOT
    /// modify" and RFC 7616 3.6's "completely transparent". (A comma or a space put right would change what a hash is made of.)
    /// </summary>
    [Fact]
    [Requirement("RFC9110-11.6.1-4", "RFC9110-11.6.2-4", "RFC7616-3.6-p5#1", "RFC7616-3.6-p5#2")]
    public void PassesAnOriginsAuthenticationThroughUntouched()
    {
        Platform.RequireLinuxX64();
        string[] challenges = ["Digest  realm=\"a, \\\"b\\\"\" ,nonce=\"n\",  qop=\"auth,auth-int\", opaque=", "NEGOTIATE", "Basic realm=x y;z"];
        const string credentials = "Digest username=\"a \\\"b\\\"\",realm=\"a, \\\"b\\\"\",  nonce=\"n\", uri=\"/\", response=\"0\"", info = "nextnonce=\"m\" ,rspauth=\"00\"";
        using var a = new ScriptedUpstream(request => UpstreamReply.Raw(request.Header("Authorization") is null
            ? $"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n{string.Concat(challenges.Select(c => $"WWW-Authenticate: {c}\r\n"))}\r\n"
            : $"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nAuthentication-Info: {info}\r\n\r\n"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        RawResponse refused = Get(connection, "a.test");
        Assert.Equal(401, refused.Status);
        Assert.Equal(challenges, refused.Fields.Where(f => f.Name.Equals("WWW-Authenticate", StringComparison.OrdinalIgnoreCase)).Select(f => f.Value));
        connection.Send($"GET / HTTP/1.1\r\nHost: a.test\r\nAuthorization: {credentials}\r\n\r\n");
        RawResponse taken = connection.ReadResponse();
        Assert.Equal((200, info), (taken.Status, taken.Field("Authentication-Info")));
        Assert.Equal([credentials], a.Requests.Last().All("Authorization"));
    }

    /// <summary>
    /// An origin that authenticates connections, as IIS does under NTLM and Negotiate: whoever proved who they are on a connection is the user of every
    /// later request on it, without a word. Any credentials that end in "alice" are hers, NTLM's third message only behind its first on the same
    /// connection; its answers say who the user is, and everybody else is refused with a challenge.
    /// </summary>
    /// <returns>The origin; the caller disposes it.</returns>
    private static ScriptedUpstream OriginThatAuthenticatesConnections()
    {
        var users = new ConcurrentDictionary<int, string>();
        var begun = new ConcurrentDictionary<int, bool>();
        return new ScriptedUpstream(request =>
        {
            string challenge = "WWW-Authenticate: Negotiate\r\nWWW-Authenticate: NTLM\r\n";
            bool close = request.Header("Connection") == "close";
            foreach (string credentials in request.All("Authorization"))
            {
                if (credentials == "NTLM first")
                {
                    begun[request.Connection] = true;
                    challenge = "WWW-Authenticate: NTLM second\r\n";
                }
                else if (credentials.EndsWith(" alice", StringComparison.Ordinal) && (credentials != "NTLM third alice" || begun.ContainsKey(request.Connection)))
                {
                    users[request.Connection] = "alice";
                }
            }

            string closes = close ? "Connection: close\r\n" : "";
            return UpstreamReply.Raw(users.TryGetValue(request.Connection, out string? user)
                ? $"HTTP/1.1 200 OK\r\nContent-Length: {user.Length}\r\n{closes}\r\n{user}" : $"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n{challenge}{closes}\r\n", close);
        });
    }

    /// <summary>
    /// (M5's client, C5) NTLM and Negotiate authenticate a connection, so the one to the upstream over which a client's went carries nobody else's request:
    /// it closes with that request's answer (RFC 4559 6: a proxy "must take care to not share authenticated connections between different authenticated clients
    /// to the same server"). Until 2026-12-24 the next client, who said nothing of itself, was served as the one before. Whatever could be such
    /// credentials counts: the scheme in any case, squid's third one, Kerberos, a second one in the field or in a second field, and a field that cannot be read.
    /// </summary>
    /// <param name="fields">The request's Authorization values.</param>
    [Theory]
    [InlineData("NTLM alice")]
    [InlineData("Negotiate alice")]
    [InlineData("nEGOTIATE alice")]
    [InlineData("Kerberos alice")]
    [InlineData("CredSSP alice")]
    [InlineData("Basic dXNlcjpwYXNz, NTLM alice")]
    [InlineData("Kerberoz x, NTLM alice")]
    [InlineData("Basic dXNlcjpwYXNz", "NTLM alice")]
    [InlineData("NTLM alice", "Basic dXNlcjpwYXNz")]
    [InlineData("Basic realm=\"x, NTLM alice")]
    public void SharesNoConnectionThatAClientAuthenticated(params string[] fields)
    {
        Platform.RequireLinuxX64();
        using ScriptedUpstream origin = OriginThatAuthenticatesConnections();
        using var proxy = new TestProxy([("a.test", origin.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using RawConnection alice = new(server.Port), another = new(server.Port);

        alice.Send($"GET / HTTP/1.1\r\nHost: a.test\r\n{string.Concat(fields.Select(f => $"Authorization: {f}\r\n"))}\r\n");
        RawResponse hers = alice.ReadResponse();
        RawResponse theirs = Get(another, "a.test");
        Assert.Equal((200, "alice"), (hers.Status, hers.Text));
        Assert.Equal((401, ""), (theirs.Status, theirs.Text));
        Assert.Equal(2, origin.Connections);
        Assert.Equal([1, 0], origin.Requests.Select(r => r.All("Connection").Count));
        Assert.Equal(401, Get(alice, "a.test").Status);                         // nor does it stay hers: what she proved ended with its connection
        Assert.Equal(2, origin.Connections);                                    // (the second client's, kept: nobody proved anything on it)
    }

    /// <summary>
    /// NTLM's three messages need one connection, and each has one of its own here: the third is refused, where a proxy that kept a client's connection for it
    /// would let it in (the open question of docs/DESIGN.md's "C5, credentials").
    /// </summary>
    [Fact]
    public void LetsNoNtlmThrough()
    {
        Platform.RequireLinuxX64();
        using ScriptedUpstream origin = OriginThatAuthenticatesConnections();
        using var proxy = new TestProxy([("a.test", origin.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var alice = new RawConnection(server.Port);

        Assert.Equal(401, Get(alice, "a.test").Status);
        alice.Send("GET / HTTP/1.1\r\nHost: a.test\r\nAuthorization: NTLM first\r\n\r\n");
        RawResponse second = alice.ReadResponse();
        Assert.Equal((401, "NTLM second"), (second.Status, second.Field("WWW-Authenticate")));
        alice.Send("GET / HTTP/1.1\r\nHost: a.test\r\nAuthorization: NTLM third alice\r\n\r\n");
        Assert.Equal(401, alice.ReadResponse().Status);
    }

    /// <summary>Credentials that speak for one request alone leave the connection where it was: the next request goes over it, and nothing asked for its end.</summary>
    [Fact]
    public void KeepsTheConnectionOfEveryOtherScheme()
    {
        Platform.RequireLinuxX64();
        string[] credentials = ["Basic dXNlcjpwYXNz", "Digest username=\"a\", realm=\"NTLM alice\", nonce=\"n\", uri=\"/\", response=\"0\"", "Bearer eyJhbGciOiJub25lIn0.e30.",
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
            "Token 0123456789abcdef", "NTLMv2 x", "Negotiator x", "Kerberoz x", "CredSSQ x", "Cred x", ""];
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("a"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);
        foreach (string value in credentials)
        {
            connection.Send($"GET / HTTP/1.1\r\nHost: a.test\r\nAuthorization: {value}\r\n\r\n");
            Assert.Equal("a", connection.ReadResponse().Text);
        }

        Assert.Equal(1, a.Connections);
        Assert.All(a.Requests, r => Assert.Empty(r.All("Connection")));
        Assert.Equal(credentials, a.Requests.Select(r => r.Header("Authorization")));
    }

    /// <summary>
    /// A body goes on decoded, framed by Content-Length, whether the client sent it framed by length or chunked; the
    /// client's Transfer-Encoding stays behind.
    /// </summary>
    [Fact]
    public void ForwardsTheBodyFramedByLength()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(r => UpstreamReply.Ok(Encoding.Latin1.GetString(r.Body)));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        connection.Send("POST /f HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhello");
        Assert.Equal("hello", connection.ReadResponse().Text);
        connection.Send("POST /c HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n");
        Assert.Equal("abcde", connection.ReadResponse().Text);

        UpstreamRequest[] seen = [.. a.Requests];
        Assert.Equal(["5"], seen[0].All("Content-Length"));
        Assert.Equal(["5"], seen[1].All("Content-Length"));
        Assert.Empty(seen[1].All("Transfer-Encoding"));
    }

    /// <summary>
    /// An absolute-form target (RFC 9112 3.2.2) goes on as origin-form: its path and query, "/" when it has none; an
    /// asterisk-form one (OPTIONS *) as it came.
    /// </summary>
    [Fact]
    public void SendsAbsoluteFormTargetsAsOriginForm()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        connection.Send("GET http://a.test/x?y=1 HTTP/1.1\r\nHost: a.test\r\n\r\n");
        Assert.Equal(200, connection.ReadResponse().Status);
        connection.Send("GET http://a.test HTTP/1.1\r\nHost: a.test\r\n\r\n");
        Assert.Equal(200, connection.ReadResponse().Status);
        connection.Send("OPTIONS * HTTP/1.1\r\nHost: a.test\r\n\r\n");
        Assert.Equal(200, connection.ReadResponse().Status);

        Assert.Equal(["/x?y=1", "/", "*"], a.Requests.Select(r => r.Target));
    }

    /// <summary>
    /// HTTP/2 splits a cookie into several fields (RFC 9113 8.2.3); they go on to the HTTP/1.1 upstream as one, "; "
    /// between them, and :authority becomes Host.
    /// </summary>
    [Fact]
    public void JoinsHttp2CookiesIntoOne()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var h2 = new H2Connection(server.Port);

        h2.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, 1,
            h2.Block((":method", "GET"), (":scheme", "http"), (":path", "/c"), (":authority", "a.test"), ("cookie", "a=1"), ("cookie", "b=2"), ("cookie", "c=3")));
        Assert.Equal(200, h2.ReadResponse(1).Status);

        UpstreamRequest seen = Assert.Single(a.Requests);
        Assert.Equal(["a=1; b=2; c=3"], seen.All("Cookie"));
        Assert.Equal(["a.test"], seen.All("Host"));
    }

    /// <summary>
    /// A HEAD's answer keeps the upstream's Content-Length - what GET would send - with no octets of a body, over
    /// HTTP/1.1 and HTTP/2 alike (httpasm_exchange_respond never reads a HEAD answer's body).
    /// </summary>
    [Fact]
    public void KeepsTheUpstreamsLengthForHead()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nX-Up: 1\r\n\r\n"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using (var connection = new RawConnection(server.Port))
        {
            connection.Send("HEAD / HTTP/1.1\r\nHost: a.test\r\n\r\n");
            RawResponse answer = connection.ReadResponse(head: true);
            Assert.Equal(200, answer.Status);
            Assert.Equal("1234", answer.Field("Content-Length"));
            Assert.Empty(answer.Body);
            Assert.True(connection.QuietFor(200));                      // nothing more: no body followed
        }

        using var h2 = new H2Connection(server.Port);
        h2.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, 1,
            h2.Block((":method", "HEAD"), (":scheme", "http"), (":path", "/"), (":authority", "a.test")));
        H2Response response = h2.ReadResponse(1);
        Assert.Equal(200, response.Status);
        Assert.Equal("1234", response.Fields.Single(f => f.Name == "content-length").Value);
        Assert.Empty(response.Body);
    }

    /// <summary>
    /// An upstream that fails is answered for: refused (every member resting past try_duration) and reset are 502, a
    /// head that never comes is 504, and so is a connection that is not made in time.
    /// </summary>
    [Fact]
    public void MapsUpstreamFailures()
    {
        Platform.RequireLinuxX64();
        using var silent = new ScriptedUpstream(_ => UpstreamReply.Quiet);
        using var rude = new ScriptedUpstream(_ => UpstreamReply.Hangup);
        using var full = new FullListener();                                // (takes no more connections: a dial there waits)
        int closed = ScriptedUpstream.ClosedPort();
        using var proxy = new TestProxy([("refused.test", closed), ("silent.test", silent.Port), ("rude.test", rude.Port), ("full.test", full.Port)],
            options: o => o with { ConnectTimeoutMs = 200, TryDurationMs = 300, ResponseTimeoutMs = 300 });
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        Assert.Equal(502, Get(connection, "refused.test").Status);
        Assert.Equal(504, Get(connection, "silent.test").Status);
        Assert.Equal(502, Get(connection, "rude.test").Status);
        Assert.Equal(504, Get(connection, "full.test").Status);
    }

    /// <summary>
    /// (M5's client, C5) An upstream that says every time that it did not process the request takes none for now: 503, as a server of ours refuses a request over HTTP/1.1, not 502.
    /// </summary>
    [Fact]
    public unsafe void AnswersForAnUpstreamThatProcessesNothing()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.SendU32(H2Peer.RstStream, request.Stream, H2Peer.RefusedStream);
            }
        });
        using var proxy = new TestProxy([("full.test", origin.Port)], options: o =>
        {
            o.Members[0].Flags = UpstreamAbi.MemberH2c;
            return o;
        });
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);
        Assert.Equal(503, Get(connection, "full.test").Status);
        origin.AssertNoFailures();
    }

    /// <summary>
    /// (The merge of phase G into M5's branch, 2026-12-12: phase G was written before M4's IPv6 listener.) An IPv6
    /// client has no address a rule's IPv4 network can hold: while any rule exists it is refused 403 - even under an
    /// allow-all 0.0.0.0/0 that would serve every IPv4 client -, fail closed, and nothing goes upstream.
    /// </summary>
    [Fact]
    public void RefusesAnIpv6ClientUnderRules()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)], rules: [Rule(0, 0, 0, 0, 0, ProxyAbi.Allow)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1, edit: PeerTests.OnlyIpv6Loopback);
        using var connection = new RawConnection(server.Port, remote: IPAddress.IPv6Loopback);

        Assert.Equal(403, Get(connection, "a.test").Status);
        Assert.Empty(a.Requests);
    }

    /// <summary>
    /// (The merge, as above) With no rule, an IPv6 client is proxied as any other but without X-Forwarded-For: its
    /// address is not kept, and a false 0.0.0.0 would mislead the upstream. X-Forwarded-Proto and -Host go on.
    /// </summary>
    [Fact]
    public void ForwardsAnIpv6ClientWithoutXForwardedFor()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1, edit: PeerTests.OnlyIpv6Loopback);
        using var connection = new RawConnection(server.Port, remote: IPAddress.IPv6Loopback);

        Assert.Equal(200, Get(connection, "a.test").Status);
        UpstreamRequest seen = Assert.Single(a.Requests);
        Assert.Empty(seen.All("X-Forwarded-For"));
        Assert.Equal(["http"], seen.All("X-Forwarded-Proto"));
        Assert.Equal(["a.test"], seen.All("X-Forwarded-Host"));
    }

    /// <summary>
    /// (The merge, as above: phase G was written before M4's QUIC.) An HTTP/3 request is answered 501 before the proxy
    /// reads anything of its connection - a QUIC connection, not a TCP one - since it cannot go upstream yet
    /// (httpasm_exchange_send refuses it); nothing reaches the upstream.
    /// </summary>
    [Fact]
    public void AnswersHttp3With501()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);

        ClientResult answer = client.Send("GET", "/");
        Assert.Equal((0, 501), (answer.Result, answer.Status));
        Assert.Empty(a.Requests);
    }

    /// <summary>
    /// Access by the client's network: the first rule that holds the client decides (DENY answers 403 before any
    /// routing; ALLOW serves; a rule that does not hold it is passed over); no rule that holds it serves; a
    /// CERTIFICATE rule on cleartext is 403. The rules change by httpasm_proxy_update, under the running server.
    /// </summary>
    [Fact]
    public void DecidesAccessByTheFirstRuleThatHoldsTheClient()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var proxy = new TestProxy([("a.test", a.Port)], rules: [Rule(127, 0, 0, 1, 32, ProxyAbi.Deny)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        Assert.Equal(403, Get(connection, "a.test").Status);
        Assert.Empty(a.Requests);

        Assert.Equal(0, proxy.Update([("a.test", a.Port)], rules: [Rule(127, 0, 0, 0, 8, ProxyAbi.Allow), Rule(0, 0, 0, 0, 0, ProxyAbi.Deny)]));
        Assert.Equal(200, Get(connection, "a.test").Status);
        Assert.Equal(0, proxy.Update([("a.test", a.Port)], rules: [Rule(10, 0, 0, 0, 8, ProxyAbi.Deny)]));
        Assert.Equal(200, Get(connection, "a.test").Status);
        Assert.Equal(0, proxy.Update([("a.test", a.Port)], rules: [Rule(0, 0, 0, 0, 0, ProxyAbi.Deny)]));
        Assert.Equal(403, Get(connection, "a.test").Status);
        Assert.Equal(0, proxy.Update([("a.test", a.Port)], rules: [Rule(127, 0, 0, 1, 32, ProxyAbi.Certificate)]));
        Assert.Equal(403, Get(connection, "a.test").Status);
        Assert.Equal(2, a.Requests.Count);
    }

    /// <summary>
    /// httpasm_proxy_tls_select gives the options' certificate_tls to a client that a CERTIFICATE rule covers (the
    /// first rule that holds its address), and NULL - the server's own configuration - to every other client, and to
    /// all of them when there is no certificate_tls. (2026-12-18) An IPv6 client - asked about now, the server giving
    /// tls_select either family - fits no rule's IPv4 network, the catch-all /0 included: NULL, as the handler refuses
    /// it while rules exist.
    /// </summary>
    [Fact]
    public void AsksOnlyTheCoveredClientsForACertificate()
    {
        Platform.RequireLinuxX64();
        nint marker = 0x7_0000;                                        // compared, never read
        using var proxy = new TestProxy([("a.test", ScriptedUpstream.ClosedPort())],
            rules: [Rule(10, 0, 0, 0, 8, ProxyAbi.Certificate), Rule(0, 0, 0, 0, 0, ProxyAbi.Allow)], certificateTls: marker);

        Assert.Equal(marker, proxy.TlsSelect(IPAddress.Parse("10.1.2.3")));
        Assert.Equal(0, proxy.TlsSelect(IPAddress.Loopback));           // the ALLOW rule holds it: nothing asked

        // (2026-12-18) A catch-all CERTIFICATE rule covers every IPv4 client, and still no IPv6 one, nor an
        // IPv4-mapped IPv6 address (a family of its own here, as the server never sees one: IPV6_V6ONLY).
        Assert.Equal(0, proxy.Update([("a.test", ScriptedUpstream.ClosedPort())],
            rules: [Rule(0, 0, 0, 0, 0, ProxyAbi.Certificate)], certificateTls: marker));
        Assert.Equal(marker, proxy.TlsSelect(IPAddress.Loopback));
        Assert.Equal(0, proxy.TlsSelect(IPAddress.IPv6Loopback));
        Assert.Equal(0, proxy.TlsSelect(IPAddress.Parse("::ffff:10.1.2.3")));

        Assert.Equal(0, proxy.Update([("a.test", ScriptedUpstream.ClosedPort())], rules: [Rule(10, 0, 0, 0, 8, ProxyAbi.Certificate)]));
        Assert.Equal(0, proxy.TlsSelect(IPAddress.Parse("10.1.2.3")));  // no certificate_tls given: NULL for all
    }

    /// <summary>
    /// The gateway's gate end to end: an HTTPS server whose tls_select is the proxy's asks the client a CERTIFICATE
    /// rule covers for a certificate (certificate_tls has HTTPASM_TLS_CLIENT_AUTH_REQUEST); a client with a listed
    /// certificate is served, one with another certificate or none is answered 403.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ServesOnlyListedCertificatesUnderACertificateRule()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using HttpsConfig plain = HttpsServerTests.Config("p256", ["http/1.1"]);
        using HttpsConfig asking = HttpsServerTests.Config("p256", ["http/1.1"], TlsEngine.ClientAuthRequest);
        TlsInteropTests.Credential listed = TlsInteropTests.Make("p256");
        TlsInteropTests.Credential other = TlsInteropTests.Make("p256");
        using var proxy = new TestProxy([(null, a.Port)], rules: [Rule(127, 0, 0, 1, 32, ProxyAbi.Certificate)],
            fingerprints: [SHA256.HashData(listed.Certificate)], certificateTls: asking.Pointer);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1, tls: plain,
            tlsSelect: Native.ProxyTlsSelectFunction, tlsSelectContext: proxy.Pointer);

        using (X509Certificate2 mine = HttpsServerTests.WithKey(listed))
        using (HttpClient client = HttpsServerTests.ClientWith(HttpVersion.Version11, mine))
        using (HttpResponseMessage answer = await client.GetAsync(server.Address, ct))
        {
            Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        }

        using (X509Certificate2 theirs = HttpsServerTests.WithKey(other))
        using (HttpClient client = HttpsServerTests.ClientWith(HttpVersion.Version11, theirs))
        using (HttpResponseMessage answer = await client.GetAsync(server.Address, ct))
        {
            Assert.Equal(HttpStatusCode.Forbidden, answer.StatusCode);
        }

        using (HttpClient anonymous = HttpsServerTests.Client(HttpVersion.Version11))
        using (HttpResponseMessage answer = await anonymous.GetAsync(server.Address, ct))
        {
            Assert.Equal(HttpStatusCode.Forbidden, answer.StatusCode);
        }

        UpstreamRequest seen = Assert.Single(a.Requests);
        Assert.Equal(["https"], seen.All("X-Forwarded-Proto"));    // the connection's scheme, over TLS
    }

    /// <summary>
    /// A live swap under load: four connections keep sending while the default route moves from one upstream to
    /// another; every request is answered 200 by one of the two (never a mixture, never a failure), and once the
    /// update returned, new requests reach the new upstream.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SwapsRoutesLiveUnderLoad()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("a"));
        using var b = new ScriptedUpstream(_ => UpstreamReply.Ok("b"));
        using var proxy = new TestProxy([(null, a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 2);
        var answers = new ConcurrentQueue<(int Status, string Text)>();
        using var stop = new CancellationTokenSource();
        Task[] load = [.. Enumerable.Range(0, 4).Select(_ => Task.Factory.StartNew(() =>
        {
            using var connection = new RawConnection(server.Port);
            while (!stop.IsCancellationRequested)
            {
                RawResponse answer = Get(connection, "site.test");
                answers.Enqueue((answer.Status, answer.Text));
            }
        }, TaskCreationOptions.LongRunning))];

        Pause.AtLeast(150);
        Assert.Equal(0, proxy.Update([(null, b.Port)]));
        using (var after = new RawConnection(server.Port))
        {
            Assert.Equal("b", Get(after, "site.test").Text);
        }

        Pause.AtLeast(150);
        stop.Cancel();
        await Task.WhenAll(load);

        Assert.NotEmpty(answers);
        Assert.All(answers, x => Assert.Equal(200, x.Status));
        Assert.All(answers, x => Assert.Contains(x.Text, new[] { "a", "b" }));
        Assert.Contains(answers, x => x.Text == "a");
        Assert.Contains(answers, x => x.Text == "b");
    }

    /// <summary>
    /// An update with options create would refuse is refused the same way (-EINVAL), and the proxy keeps routing as
    /// before; a NULL proxy is refused too.
    /// </summary>
    [Fact]
    public unsafe void UpdateRefusesBadOptionsAndKeepsTheOldSet()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("a"));
        using var proxy = new TestProxy([("a.test", a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        Assert.Equal(Einval, proxy.Update([]));
        Assert.Equal(Einval, proxy.Update([("a.test", a.Port), ("A.TEST", a.Port)]));
        ProxyOptions nothing = default;
        Assert.Equal(Einval, Native.ProxyUpdate(0, &nothing));
        Assert.Equal("a", Get(connection, "a.test").Text);
    }

    /// <summary>
    /// References (phase G2): once a swap dropped an upstream that nothing else holds (the test released its own
    /// reference at once), the worker closes that upstream's idle connection at the end of its next turn - long
    /// before the upstream's own 30-second keep-alive would - and frees it.
    /// </summary>
    [Fact]
    public void ClosesTheIdleConnectionsOfAReplacedUpstream()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("a"));
        using var b = new ScriptedUpstream(_ => UpstreamReply.Ok("b"));
        using var proxy = new TestProxy([(null, a.Port)], options: o => o with { KeepaliveMs = 30_000 });
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        using var connection = new RawConnection(server.Port);

        Assert.Equal("a", Get(connection, "site.test").Text);
        Assert.Equal(0, a.PeerCloses);
        Assert.Equal(0, proxy.Update([(null, b.Port)]));
        Assert.Equal("b", Get(connection, "site.test").Text);      // a turn of the worker: it sees a's pool unowned

        var waited = System.Diagnostics.Stopwatch.StartNew();
        while (a.PeerCloses == 0 && waited.ElapsedMilliseconds < 3000)
        {
            Pause.AtLeast(20);
        }

        Assert.Equal(1, a.PeerCloses);
        Assert.Equal(1, a.Connections);
    }

    /// <summary>
    /// h2spec 2.6.0's 146 cases (docs/DESIGN.md phase G's gates: "h2spec through it") with the proxy as the server's
    /// handler: every request answered asynchronously, through an upstream, by the worker that read it - HTTP/2's
    /// rules hold the same as for a handler that answers at once.
    /// </summary>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">The h2spec process could not be started.</exception>
    [Fact]
    public async Task PassesH2specThroughTheProxy()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(_ => UpstreamReply.Ok("Hello, World!\n", "Content-Type: text/plain"));
        using var proxy = new TestProxy([(null, a.Port)]);
        using var server = new TestServer(Native.ProxyHandlerFunction, proxy.Pointer, workers: 1);
        await Http2Tests.RunH2spec(server.Port, tls: false);
    }

    /// <summary>One GET with a Host, answered on the same connection.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="host">The Host field's value.</param>
    /// <returns>The answer.</returns>
    private static RawResponse Get(RawConnection connection, string host)
    {
        connection.Send($"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        return connection.ReadResponse();
    }

    /// <summary>An IPv4 address in network byte order.</summary>
    /// <param name="a">Its first octet.</param>
    /// <param name="b">Its second.</param>
    /// <param name="c">Its third.</param>
    /// <param name="d">Its fourth.</param>
    /// <returns>The address as httpasm_access_rule.network holds it.</returns>
    private static uint Address(byte a, byte b, byte c, byte d) => (uint)(a | (b << 8) | (c << 16) | (d << 24));

    /// <summary>An access rule.</summary>
    /// <param name="a">The network's first octet.</param>
    /// <param name="b">Its second.</param>
    /// <param name="c">Its third.</param>
    /// <param name="d">Its fourth.</param>
    /// <param name="prefix">The prefix length.</param>
    /// <param name="access">What its clients must show.</param>
    /// <returns>The rule.</returns>
    private static AccessRule Rule(byte a, byte b, byte c, byte d, uint prefix, uint access) =>
        new() { Network = Address(a, b, c, d), Prefix = prefix, Access = access };
}

/// <summary>
/// A proxy for the tests: its upstreams made for members on 127.0.0.1 (one per route, each released by the test as
/// soon as the proxy holds it, so the proxy's references alone keep them), its routes, rules and fingerprints built in
/// native memory only for the call (create and update copy them). Dispose after every server that runs it.
/// </summary>
internal sealed unsafe class TestProxy : IDisposable
{
    /// <summary>The upstreams' settings (a zero one takes its default).</summary>
    private readonly Func<UpstreamOptions, UpstreamOptions>? options;

    /// <summary>Creates the proxy.</summary>
    /// <param name="routes">Each route's host (null: the default route) and its upstream's one member's port.</param>
    /// <param name="rules">The access rules, or null.</param>
    /// <param name="fingerprints">The listed client certificates' SHA-256s, or null.</param>
    /// <param name="certificateTls">The configuration httpasm_proxy_tls_select gives covered clients, or 0.</param>
    /// <param name="options">Changes the upstreams' settings, or null.</param>
    /// <exception cref="InvalidOperationException">httpasm_proxy_create refused.</exception>
    public TestProxy((string? Host, int Port)[] routes, AccessRule[]? rules = null, byte[][]? fingerprints = null, nint certificateTls = 0,
        Func<UpstreamOptions, UpstreamOptions>? options = null)
    {
        this.options = options;
        int error = 0;
        nint made = Call(routes, rules, fingerprints, certificateTls, o =>
        {
            int e = 0;
            nint proxy = Native.ProxyCreate((ProxyOptions*)o, &e);
            error = e;
            return proxy;
        });
        Pointer = made != 0 ? made : throw new InvalidOperationException($"httpasm_proxy_create: {error}");
    }

    /// <summary>The native proxy: a server's handler context, and tls_select's.</summary>
    public nint Pointer { get; private set; }

    /// <summary>httpasm_proxy_tls_select called directly, as the server would for a client at an address (port 443,
    /// which the proxy never reads).</summary>
    /// <param name="client">The client's address, either family.</param>
    /// <returns>The configuration it would start under: certificate_tls, or 0 (the server's own).</returns>
    public nint TlsSelect(IPAddress client)
    {
        var peer = HttpAsmAddress.From(client, 443);
        return Native.ProxyTlsSelect(Pointer, &peer);
    }

    /// <summary>An upstream for one member on 127.0.0.1.</summary>
    /// <param name="port">The member's port.</param>
    /// <param name="change">Changes its settings, or null.</param>
    /// <returns>The upstream (the caller's reference).</returns>
    /// <exception cref="InvalidOperationException">httpasm_upstream_create refused.</exception>
    public static nint Upstream(int port, Func<UpstreamOptions, UpstreamOptions>? change = null)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(port) };
        var settings = new UpstreamOptions { Members = &member, MemberCount = 1 };
        if (change is not null)
        {
            settings = change(settings);
        }

        int error = 0;
        nint upstream = Native.UpstreamCreate(&settings, &error);
        return upstream != 0 ? upstream : throw new InvalidOperationException($"httpasm_upstream_create: {error}");
    }

    /// <summary>What httpasm_proxy_create says of a set of routes, all to one upstream (a proxy it makes is freed).</summary>
    /// <param name="hosts">The routes' hosts (null: a default route).</param>
    /// <param name="upstream">Their upstream (0: none).</param>
    /// <param name="rules">The access rules, or null.</param>
    /// <param name="change">Changes the options after they are built, or null.</param>
    /// <returns>0 when created, else the error.</returns>
    public static int Refusal(string?[] hosts, nint upstream, AccessRule[]? rules = null, Func<ProxyOptions, ProxyOptions>? change = null)
    {
        byte[][] names = [.. hosts.Select(h => h is null ? [] : Encoding.Latin1.GetBytes(h))];
        var pins = names.Select(n => System.Runtime.InteropServices.GCHandle.Alloc(n, System.Runtime.InteropServices.GCHandleType.Pinned)).ToList();
        try
        {
            ProxyRoute[] list = [.. hosts.Select((h, i) => new ProxyRoute
            {
                Host = h is null ? null : (byte*)pins[i].AddrOfPinnedObject(),
                HostLength = (uint)names[i].Length,
                Upstream = upstream,
            })];
            fixed (ProxyRoute* r = list)
            fixed (AccessRule* a = rules)
            {
                var o = new ProxyOptions { Routes = list.Length > 0 ? r : null, RouteCount = (uint)list.Length, Rules = a, RuleCount = (uint)(rules?.Length ?? 0) };
                if (change is not null)
                {
                    o = change(o);
                }

                int error = 0;
                nint proxy = Native.ProxyCreate(&o, &error);
                Native.ProxyDestroy(proxy);
                return proxy != 0 ? 0 : error;
            }
        }
        finally
        {
            pins.ForEach(p => p.Free());
        }
    }

    /// <summary>A live swap to a new set (httpasm_proxy_update), its upstreams made as the constructor's are.</summary>
    /// <param name="routes">The routes.</param>
    /// <param name="rules">The access rules, or null.</param>
    /// <param name="fingerprints">The listed fingerprints, or null.</param>
    /// <param name="certificateTls">The configuration for covered clients, or 0.</param>
    /// <returns>httpasm_proxy_update's result.</returns>
    public int Update((string? Host, int Port)[] routes, AccessRule[]? rules = null, byte[][]? fingerprints = null, nint certificateTls = 0)
    {
        return (int)Call(routes, rules, fingerprints, certificateTls, o => Native.ProxyUpdate(Pointer, (ProxyOptions*)o));
    }

    /// <summary>Frees the proxy (and, with its references, its upstreams). Every server that runs it must be gone.</summary>
    public void Dispose()
    {
        Native.ProxyDestroy(Pointer);
        Pointer = 0;
    }

    /// <summary>
    /// Builds the options in pinned memory for one call, the upstreams made first and the test's references released
    /// right after the call (the proxy holds its own, or, refused, nothing does: they go at once).
    /// </summary>
    /// <param name="routes">The routes.</param>
    /// <param name="rules">The access rules, or null.</param>
    /// <param name="fingerprints">The fingerprints, or null.</param>
    /// <param name="certificateTls">The configuration for covered clients, or 0.</param>
    /// <param name="call">Calls create or update with the options' address, and returns its result.</param>
    /// <returns>What <paramref name="call"/> returned.</returns>
    private nint Call((string? Host, int Port)[] routes, AccessRule[]? rules, byte[][]? fingerprints, nint certificateTls, Func<nint, nint> call)
    {
        nint[] upstreams = [.. routes.Select(r => Upstream(r.Port, options))];
        byte[][] names = [.. routes.Select(r => r.Host is null ? [] : Encoding.Latin1.GetBytes(r.Host))];
        byte[] prints = fingerprints is null ? [] : [.. fingerprints.SelectMany(f => f)];
        var pins = names.Select(n => System.Runtime.InteropServices.GCHandle.Alloc(n, System.Runtime.InteropServices.GCHandleType.Pinned)).ToList();
        try
        {
            ProxyRoute[] list = [.. routes.Select((r, i) => new ProxyRoute
            {
                Host = r.Host is null ? null : (byte*)pins[i].AddrOfPinnedObject(),
                HostLength = (uint)names[i].Length,
                Upstream = upstreams[i],
            })];
            fixed (ProxyRoute* r = list)
            fixed (AccessRule* a = rules)
            fixed (byte* f = prints)
            {
                var o = new ProxyOptions
                {
                    Routes = list.Length > 0 ? r : null,
                    RouteCount = (uint)list.Length,
                    Rules = a,
                    RuleCount = (uint)(rules?.Length ?? 0),
                    Fingerprints = prints.Length > 0 ? f : null,
                    FingerprintCount = (uint)(fingerprints?.Length ?? 0),
                    CertificateTls = certificateTls,
                };
                return call((nint)(&o));
            }
        }
        finally
        {
            pins.ForEach(p => p.Free());
            foreach (nint upstream in upstreams)
            {
                Native.UpstreamDestroy(upstream);
            }
        }
    }
}
