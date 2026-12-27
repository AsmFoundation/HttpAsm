using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Phase G's asynchronous upstream client (httpasm.h, "Upstreams"; docs/DESIGN.md section 7, phase G): a handler
/// sends its exchange's request with httpasm_exchange_send and returns; the worker that read the request drives the
/// upstream connection in its own loop and answers in done(). Each test runs a <see cref="TestServer"/> whose handler
/// forwards (<see cref="Forwarder"/>) to a <see cref="ScriptedUpstream"/>, and reads the answer as a client would.
/// The suite runs every test once on epoll and once on io_uring (tests/run-linux.sh), so both backends are proven.
/// </summary>
public sealed unsafe class UpstreamTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-ECONNREFUSED: no member could take the request within try_duration.</summary>
    private const int Econnrefused = -111;

    /// <summary>-ETIMEDOUT: the head (or a body's next octets) did not come in time.</summary>
    private const int Etimedout = -110;

    /// <summary>-ECONNRESET: the upstream closed before the answer was whole.</summary>
    private const int Econnreset = -104;

    /// <summary>-EMSGSIZE: the answer is larger than max_response.</summary>
    private const int Emsgsize = -90;

    /// <summary>-ECANCELED: the server stopped first.</summary>
    private const int Ecanceled = -125;

    /// <summary>
    /// The ABI's two new structures have the sizes this binding uses: a member is 16 octets, the options 72 since
    /// M5's C1 added the TLS members' configuration and options (56 before; httpasm_struct_size 99 and 100), 80 since
    /// C2 added expect_timeout_ms and a reserved word, 88 since C3c added ping_delay_ms and ping_timeout_ms, 96 since C4a
    /// added quic, 112 since C4c added on_alternative and its context, 120 since C5 added proxy.
    /// </summary>
    [Fact]
    public void ReportsItsStructSizes()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((uint)sizeof(UpstreamMember), Native.StructSize(UpstreamAbi.MemberStruct));
        Assert.Equal((uint)sizeof(UpstreamOptions), Native.StructSize(UpstreamAbi.OptionsStruct));
        Assert.Equal(32, sizeof(UpstreamMember));                        // (2026-12-18) an httpasm_address; 16 before
        Assert.Equal(120, sizeof(UpstreamOptions));                      // (C1) + tls, tls_options; (C2) + expect, reserved;
                                                                         // (C3c) + the ping's delay and timeout; (C4a) +
                                                                         // quic; (C4c) + on_alternative, its context;
                                                                         // (C5) + proxy
    }

    /// <summary>
    /// httpasm_upstream_create refuses with -EINVAL what it cannot use: no options, no members, more than 64, a
    /// port of 0, an unknown policy or member kind, a reserved field set, (M5's client, C1) a flag it does not know.
    /// A good set is accepted and freed - (C1) with HTTPASM_UPSTREAM_FAIL_FAST and a lifetime too, (C3a step 3) with
    /// HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS, alone and beside FAIL_FAST, (C3c) with HTTPASM_UPSTREAM_PING_ALWAYS
    /// and the ping's two windows, any values, (C4a) with HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS whatever its members
    /// speak, (C4c) with any quic_rest_ms (the reserved word before), (C4e) with HTTPASM_UPSTREAM_NO_RESUMPTION and
    /// HTTPASM_UPSTREAM_EARLY_DATA.
    /// </summary>
    [Fact]
    public void CreateRefusesWhatItCannotUse()
    {
        Platform.RequireLinuxX64();
        int error = 0;
        Assert.Equal(0, Native.UpstreamCreate(null, &error));
        Assert.Equal(Einval, error);

        UpstreamMember* members = stackalloc UpstreamMember[65];
        for (int i = 0; i < 65; i++)
        {
            members[i] = new UpstreamMember { Address = HttpAsmAddress.Loopback(9) };
        }

        Assert.Equal(Einval, Create(members, 0, o => o));
        Assert.Equal(Einval, Create(members, 65, o => o));
        Assert.Equal(Einval, Create(members, 1, o => o with { Policy = 2 }));
        Assert.Equal(Einval, Create(members, 1, o => o with { Flags = 128 }));             // (C1) the word's old reserved check; (C3a step 3) 2,
                                                                                            // (C3c) 4 and 8, (C4a) 16, (C4e) 32 and 64 are flags now
        Assert.Equal(Einval, Create(members, 1, o => o with { Flags = 1u << 31 }));
        members[0].Address.Port = 0;
        Assert.Equal(Einval, Create(members, 1, o => o));
        members[0].Address.Port = 9;
        members[0].Flags = 8;                                                               // (C1) 1 is TLS since C1, (C3a) 2 H2C,
        Assert.Equal(Einval, Create(members, 1, o => o));                                   // (C4a) 4 HTTP/3 (UpstreamH3Tests),
                                                                                            // (C4c) 5 and 7 raced (UpstreamRaceTests)
        members[0].Flags = 3;                                                               // (C3a step 4) TLS with H2C: no TLS
                                                                                            // configuration here
        Assert.Equal(Einval, Create(members, 1, o => o));
        members[0].Flags = 0;
        members[0].Reserved = 1;
        Assert.Equal(Einval, Create(members, 1, o => o));
        members[0].Reserved = 0;
        // (M5's merge of phase G, its coverage) a member count with no members; and a refusal with no error pointer,
        // which create must not write through.
        Assert.Equal(Einval, Create(null, 1, o => o));
        // (2026-12-18, one address type everywhere: the member's address an httpasm_address, the two reserved fields
        // before it gone) a family other than AF_INET and AF_INET6 refused - none, and AF_UNIX's 1, and 3 - and an
        // IPv6 member made, alone and beside an IPv4 one.
        foreach (ushort family in new ushort[] { 0, 1, 3 })
        {
            members[0].Address.Family = family;
            Assert.Equal(Einval, Create(members, 1, o => o));
        }

        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback6(9) };
        Assert.Equal(0, Create(members, 1, o => o));
        Assert.Equal(0, Create(members, 2, o => o));
        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(9) };
        Assert.Equal(0, Native.UpstreamCreate(null, null));
        Assert.Equal(0, Create(members, 64, o => o with { Policy = UpstreamAbi.RoundRobin }));
        Assert.Equal(0, Create(members, 1, o => o with { Flags = UpstreamAbi.FailFast, LifetimeMs = 1000 }));
        Assert.Equal(0, Create(members, 1, o => o with { Flags = UpstreamAbi.MultipleHttp2Connections }));
        Assert.Equal(0, Create(members, 1, o => o with { Flags = UpstreamAbi.FailFast | UpstreamAbi.MultipleHttp2Connections }));
        Assert.Equal(0, Create(members, 1, o => o with { Flags = UpstreamAbi.MultipleHttp3Connections }));  // (C4a) any member's
        Assert.Equal(0, Create(members, 1, o => o with { ExpectTimeoutMs = 250 }));                // (C2) any window
        Assert.Equal(0, Create(members, 1, o => o with { QuicRestMs = 1 }));                       // (C4c) likewise
        Assert.Equal(0, Create(members, 1, o => o with { Flags = UpstreamAbi.PingAlways }));       // (C3c) alone, and beside the
        Assert.Equal(0, Create(members, 1, o => o with                                             // others, with any windows
        {
            Flags = UpstreamAbi.FailFast | UpstreamAbi.MultipleHttp2Connections | UpstreamAbi.PingAlways,
            PingDelayMs = 1,
            PingTimeoutMs = uint.MaxValue,
        }));
        // (C3c step 3) HTTPASM_UPSTREAM_ONE_WORKER's creates are OneWorkerTests' alone: each takes a turn of a
        // process-wide counter, which that class reads in order.
    }

    /// <summary>
    /// (The merge of phase G into M5's branch, 2026-12-12: phase G was written before M4's QUIC.) An exchange over QUIC
    /// - an HTTP/3 request - cannot go upstream yet: httpasm_exchange_send answers -EOPNOTSUPP with nothing sent and the
    /// exchange unchanged, so its handler answers it as any other; the upstream never sees a request.
    /// </summary>
    [Fact]
    public void RefusesAnExchangeOverQuic()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("never"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        var results = new System.Collections.Concurrent.ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            results.Enqueue(forwarder.Send(x));
            x.Respond(200, "answered here");                // unchanged by the refusal: still the handler's to answer
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);

        ClientResult answer = client.Send("GET", "/");
        Assert.Equal((0, 200), (answer.Result, answer.Status));
        Assert.Equal(PeerTests.Eopnotsupp, Assert.Single(results));
        Assert.Empty(upstream.Requests);
    }

    /// <summary>
    /// (M5's client, C5) Of the flags of an exchange's request HTTPASM_REQUEST_CLOSE alone is kept (httpasm_exchange_send): a handler may hand on the request it was given with everything its parser said of it, and none of that says
    /// how the forwarded one is framed. No Content-Length for a DELETE without content, though the client's named one of 0, no expectation, whose 100 nobody here waits for; and the connection closes behind the answer.
    /// </summary>
    [Fact]
    public void KeepsOneFlagOfAnExchangesRequest()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("gone"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var client = new AsmClient(server.Port);
        forwarder.Flags = Abi.RequestContentLength | Abi.RequestExpectContinue;
        Assert.Equal("gone", client.Send("DELETE", "/a").Text);
        forwarder.Flags |= Abi.RequestClose;
        Assert.Equal("gone", client.Send("DELETE", "/b").Text);
        Assert.Equal("gone", client.Send("DELETE", "/c").Text);

        UpstreamRequest[] seen = [.. upstream.Requests];
        Assert.All(seen, r => Assert.Equal((null, null), (r.Header("Content-Length"), r.Header("Expect"))));
        Assert.Equal([null, "close", "close"], seen.Select(r => r.Header("Connection")));
        Assert.Equal([1, 1, 2], seen.Select(r => r.Connection));
    }

    /// <summary>
    /// A request goes to the upstream and its answer comes back whole: status, end-to-end fields, body. The
    /// request's hop-by-hop fields stay behind, and the forwarder's X-Forwarded-Host reaches the upstream.
    /// </summary>
    [Fact]
    public void RelaysAnAnswer()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("hello " + r.Target, "X-Up: 1"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET /a?b=c HTTP/1.1\r\nHost: site.test\r\nConnection: keep-alive\r\nX-Mine: 2\r\n\r\n");
        RawResponse response = c.ReadResponse();

        Assert.Equal(200, response.Status);
        Assert.Equal("hello /a?b=c", response.Text);
        Assert.Equal("1", response.Field("X-Up"));
        Assert.True(upstream.Requests.TryPeek(out UpstreamRequest? seen));
        Assert.Equal("GET", seen.Method);
        Assert.Equal("site.test", seen.Header("Host"));
        Assert.Equal("2", seen.Header("X-Mine"));
        Assert.Equal("site.test", seen.Header("X-Forwarded-Host"));
        Assert.Null(seen.Header("Connection"));
        Assert.Equal([0], forwarder.Errors);
    }

    /// <summary>
    /// Five requests one after the other take one upstream connection: it is kept alive between them (the
    /// answer keeps it, nothing stray followed it).
    /// </summary>
    [Fact]
    public void KeepsTheUpstreamConnectionAlive()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("n" + r.Index));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        for (int i = 1; i <= 5; i++)
        {
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("n" + i, c.ReadResponse().Text);
        }

        Assert.Equal(1, upstream.Connections);
    }

    /// <summary>
    /// An answer that closes its connection (Connection: close) leaves nothing to keep: the next request dials a
    /// new one.
    /// </summary>
    [Fact]
    public void DialsAgainAfterAClosingAnswer()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r =>
            UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok", close: true));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        for (int i = 0; i < 2; i++)
        {
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("ok", c.ReadResponse().Text);
        }

        Assert.Equal(2, upstream.Connections);
    }

    /// <summary>
    /// A chunked answer is decoded in place, and its trailer section is kept apart from the head's fields
    /// (done() sees one trailer); the client gets the decoded body.
    /// </summary>
    [Fact]
    public void DecodesAChunkedAnswerAndKeepsItsTrailersApart()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Raw(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\none-\r\n4\r\ntwo-\r\n5\r\nthree\r\n0\r\nX-Sum: 3\r\n\r\n"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");

        Assert.Equal("one-two-three", c.ReadResponse().Text);
        Assert.Equal([1u], forwarder.Trailers);
    }

    /// <summary>
    /// (M5's client, C5) What old servers send is read: chunk sizes padded with blanks, a trailer field over two lines, and framing fields over two, which count by both (RFC 9112 5.2).
    /// The connection goes on behind each.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-5.2-6")]
    public void ReadsPaddedChunksAndFoldedFraming()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Raw(r.Target == "/padded"
            ? "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5   \r\nhello\r\n1 \t\r\n!\r\n0   \r\nX-Sum: 4\r\n\t2\r\n\r\n"
            : "HTTP/1.1 200 OK\r\nContent-Length:\r\n 6\r\nConnection: x,\r\n\tkeep-alive\r\n\r\nfolded"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);
        foreach ((string target, string body) in new[] { ("/padded", "hello!"), ("/folded", "folded"), ("/padded", "hello!") })
        {
            c.Send($"GET {target} HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal(body, c.ReadResponse().Text);
        }

        Assert.Equal(1, upstream.Connections);
    }

    /// <summary>
    /// An answer with neither Content-Length nor chunked framing runs until the upstream closes (RFC 9112 6.3),
    /// and the connection is not kept.
    /// </summary>
    [Fact]
    public void ReadsAnAnswerDelimitedByTheClose()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r =>
            UpstreamReply.Raw("HTTP/1.1 200 OK\r\nX-Kind: close\r\n\r\nuntil the close", close: true));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");

        Assert.Equal("until the close", c.ReadResponse().Text);
    }

    /// <summary>
    /// Interim answers (103 Early Hints here) are skipped, and the final one relayed; a 101 Switching
    /// Protocols, never asked for, is refused (-HTTPASM_ERROR_STATUS: done() answers 502).
    /// </summary>
    [Fact]
    public void SkipsInterimAnswersAndRefusesASwitch()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => r.Target == "/switch"
            ? UpstreamReply.Raw("HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\n")
            : UpstreamReply.Raw("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);

        using (var c = new RawConnection(server.Port))
        {
            c.Send("GET /hints HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("final", c.ReadResponse().Text);
        }

        using (var c = new RawConnection(server.Port))
        {
            c.Send("GET /switch HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal(502, c.ReadResponse().Status);
        }

        Assert.Contains(ErrorRule.Of(ParseError.Status), forwarder.Errors);
    }

    /// <summary>
    /// A first member that refuses the dial rests, and the request goes to the next one at once (FIRST). The
    /// next request skips the resting member without dialling it.
    /// </summary>
    [Fact]
    public void FailsOverPastAMemberThatRefuses()
    {
        Platform.RequireLinuxX64();
        int dead = ScriptedUpstream.ClosedPort();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("live"));
        using var forwarder = new Forwarder([dead, upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        var clock = Stopwatch.StartNew();
        for (int i = 0; i < 2; i++)
        {
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("live", c.ReadResponse().Text);
        }

        Assert.True(clock.ElapsedMilliseconds < 3000, $"{clock.ElapsedMilliseconds} ms");
        Assert.Equal([0, 0], forwarder.Errors);
    }

    /// <summary>
    /// With every member refusing, the request is tried again every 250 ms until try_duration passed (300 ms
    /// here), then fails with ECONNREFUSED (<see cref="DialError"/>): done() answers 502.
    /// </summary>
    [Fact]
    public void GivesUpWhenNoMemberTakesItWithinTheTryDuration()
    {
        Platform.RequireLinuxX64();
        using var forwarder = new Forwarder([ScriptedUpstream.ClosedPort()], o => o with { TryDurationMs = 300 });
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        var clock = Stopwatch.StartNew();
        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(502, c.ReadResponse().Status);

        Assert.InRange(clock.ElapsedMilliseconds, 250, 4000);
        Assert.Equal([DialError.Of(Econnrefused)], forwarder.Errors);
    }

    /// <summary>
    /// An upstream that takes the request and never answers fails it after response_timeout (300 ms here):
    /// -ETIMEDOUT, not retried (it may have been acted on).
    /// </summary>
    [Fact]
    public void TimesOutAnUpstreamThatNeverAnswers()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Quiet);
        using var forwarder = new Forwarder([upstream.Port], o => o with { ResponseTimeoutMs = 300 });
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");

        Assert.Equal(502, c.ReadResponse().Status);
        Assert.Equal([Etimedout], forwarder.Errors);
        Assert.Single(upstream.Requests);
    }

    /// <summary>
    /// A GET sent on a kept-alive connection that the upstream then closes, before any octet of the answer,
    /// goes again on a new connection (RFC 9112 9.3.1: an idempotent request may be retried): the client never
    /// sees the failure.
    /// </summary>
    [Fact]
    public void RepeatsAGetWhoseReusedConnectionClosedUnderIt()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => r.Connection == 1 && r.Index == 2
            ? UpstreamReply.Hangup
            : UpstreamReply.Ok("c" + r.Connection));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("c1", c.ReadResponse().Text);
        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("c2", c.ReadResponse().Text);

        Assert.Equal(2, upstream.Connections);
        Assert.Equal([0, 0], forwarder.Errors);
    }

    /// <summary>
    /// The same failure for a POST is not retried: it may have been acted on, and POST is not idempotent. The
    /// client gets 502 (-ECONNRESET), and the upstream saw the POST once.
    /// </summary>
    [Fact]
    public void NeverRepeatsAPost()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => r.Method == "POST"
            ? UpstreamReply.Hangup
            : UpstreamReply.Ok("got"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("got", c.ReadResponse().Text);
        c.Send("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc");
        Assert.Equal(502, c.ReadResponse().Status);

        Assert.Equal([0, Econnreset], forwarder.Errors);
        Assert.Single(upstream.Requests, r => r.Method == "POST");
    }

    /// <summary>
    /// An answer larger than max_response (1 KiB here) is refused (-EMSGSIZE): done() answers 502.
    /// </summary>
    [Fact]
    public void RefusesAnAnswerLargerThanMaxResponse()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok(new string('x', 2048)));
        using var forwarder = new Forwarder([upstream.Port], o => o with { MaxResponse = 1024 });
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");

        Assert.Equal(502, c.ReadResponse().Status);
        Assert.Equal([Emsgsize], forwarder.Errors);
    }

    /// <summary>
    /// A 12 MiB answer, past the first buffers and past the 8 MiB first proposed, is read whole and relayed: the
    /// input grows as it needs, past 1 MiB in a mapping of its own grown by mremap (the owner's note on large
    /// answers). The connection is kept, its input given back: the next request takes it again.
    /// </summary>
    [Fact]
    public void GrowsTheInputForALargeAnswer()
    {
        Platform.RequireLinuxX64();
        const int Size = 12 * 1024 * 1024;
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok(r.Target == "/big" ? new string('y', Size) : "small"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port, timeoutMs: 30000);

        c.Send("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse response = c.ReadResponse();
        c.Send("GET /after HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse after = c.ReadResponse();

        Assert.Equal(200, response.Status);
        Assert.Equal(Size, response.Body.Length);
        Assert.Equal(-1, response.Body.AsSpan().IndexOfAnyExcept((byte)'y'));
        Assert.Equal("small", after.Text);
        Assert.Equal(1, upstream.Connections);
    }

    /// <summary>
    /// A request's body goes to the upstream byte for byte, framed by Content-Length.
    /// </summary>
    [Fact]
    public void ForwardsTheRequestBody()
    {
        Platform.RequireLinuxX64();
        byte[] body = new byte[100_000];
        new Random(7).NextBytes(body);
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("len " + r.Body.Length));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send($"PUT /up HTTP/1.1\r\nHost: t\r\nContent-Length: {body.Length}\r\n\r\n");
        c.Send(body);

        Assert.Equal("len 100000", c.ReadResponse().Text);
        Assert.True(upstream.Requests.TryPeek(out UpstreamRequest? seen));
        Assert.Equal(body, seen.Body);
        Assert.Equal(body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture), seen.Header("Content-Length"));
    }

    /// <summary>
    /// done() runs on the worker that ran the handler, never inside httpasm_exchange_send: even a failure
    /// found at once (every member resting: the request waits for its tick) reaches done() later.
    /// </summary>
    [Fact]
    public void RunsDoneOnTheHandlersWorkerAndNeverInsideSend()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("ok"));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("ok", c.ReadResponse().Text);

        Assert.True(forwarder.HandlerThreads.TryPeek(out int handlerThread));
        Assert.True(forwarder.DoneCalls.TryPeek(out var done));
        Assert.Equal(handlerThread, done.Thread);
        Assert.False(done.InsideSend);
    }

    /// <summary>
    /// Once sent, the exchange is the worker's to answer in done(): a second send is -EINVAL, and so is an
    /// answer from another thread (only done() may answer it); done()'s answer reaches the client.
    /// </summary>
    [Fact]
    public void RefusesASecondSendAndOtherThreadsAnswers()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("ok", delayMs: 300));
        using var forwarder = new Forwarder([upstream.Port]);
        int second = 0, foreign = 0;
        using var server = new TestServer(x =>
        {
            forwarder.Handle(x);
            second = forwarder.Send(x);
            foreign = Task.Run(() => x.Respond(200, "not mine")).Result;
        }, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");

        Assert.Equal("ok", c.ReadResponse().Text);
        Assert.Equal(Einval, second);
        Assert.Equal(Einval, foreign);
    }

    /// <summary>
    /// A stop with a request on its way: the server's grace passes, the worker ends, and the request ends with
    /// -ECANCELED in done() (its client is closed by then: the answer is dropped).
    /// </summary>
    [Fact]
    public void EndsWhatIsOnItsWayWithCanceledAtAStop()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Quiet);
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port, timeoutMs: 20000);
        // (M5's merge of phase G, its coverage) The done() that hears -ECANCELED sends the exchange on again: the
        // worker's upstream side has ended (up_closed), so that send is refused at once, and done() answers instead.
        forwarder.Mode = ForwarderDone.SendAgain;
        forwarder.SecondUpstream = forwarder.Upstream;

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.True(SpinWait.SpinUntil(() => !upstream.Requests.IsEmpty, TimeSpan.FromSeconds(10)));
        server.Stop();

        Assert.Equal([Ecanceled], forwarder.Errors);
        Assert.Equal([Ecanceled], forwarder.SendsAgain);
    }

    /// <summary>
    /// A client that leaves while its request is upstream: done() still runs and answers (the answer is
    /// dropped, the connection released), and the server goes on serving.
    /// </summary>
    [Fact]
    public void AnswersAnExchangeWhoseClientLeft()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("late", delayMs: r.Target == "/slow" ? 300 : 0));
        using var forwarder = new Forwarder([upstream.Port]);
        using var server = new TestServer(forwarder.Handle, workers: 1);

        using (var gone = new RawConnection(server.Port))
        {
            gone.Send("GET /slow HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.True(SpinWait.SpinUntil(() => !upstream.Requests.IsEmpty, TimeSpan.FromSeconds(10)));
            gone.Abort();
        }

        Assert.True(SpinWait.SpinUntil(() => forwarder.Responds.Count == 1, TimeSpan.FromSeconds(10)));
        Assert.Equal([0], forwarder.Responds);
        using var c = new RawConnection(server.Port);
        c.Send("GET /next HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("late", c.ReadResponse().Text);
    }

    /// <summary>
    /// ROUND_ROBIN takes the members in turn per request, kept-alive connections included: four requests, two
    /// to each.
    /// </summary>
    [Fact]
    public void RoundRobinTakesTheMembersInTurn()
    {
        Platform.RequireLinuxX64();
        using var a = new ScriptedUpstream(r => UpstreamReply.Ok("a"));
        using var b = new ScriptedUpstream(r => UpstreamReply.Ok("b"));
        using var forwarder = new Forwarder([a.Port, b.Port], o => o with { Policy = UpstreamAbi.RoundRobin });
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);

        var answers = new List<string>();
        for (int i = 0; i < 4; i++)
        {
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            answers.Add(c.ReadResponse().Text);
        }

        Assert.Equal(2, answers.Count(t => t == "a"));
        Assert.Equal(2, answers.Count(t => t == "b"));
        Assert.Equal(1, a.Connections);
        Assert.Equal(1, b.Connections);
    }

    /// <summary>
    /// With max_connections 1, a second request waits for the first's connection instead of dialling another:
    /// both are answered, over one upstream connection.
    /// </summary>
    [Fact]
    public void WaitsForAConnectionPastMaxConnections()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("ok", delayMs: 200));
        using var forwarder = new Forwarder([upstream.Port], o => o with { MaxConnections = 1 });
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var first = new RawConnection(server.Port);
        using var second = new RawConnection(server.Port);

        first.Send("GET /1 HTTP/1.1\r\nHost: t\r\n\r\n");
        second.Send("GET /2 HTTP/1.1\r\nHost: t\r\n\r\n");

        Assert.Equal("ok", first.ReadResponse().Text);
        Assert.Equal("ok", second.ReadResponse().Text);
        Assert.Equal(1, upstream.Connections);
    }

    /// <summary>
    /// Calls httpasm_upstream_create with the members and one setting changed, and frees what it made.
    /// </summary>
    /// <param name="members">The members.</param>
    /// <param name="count">How many of them.</param>
    /// <param name="change">Returns the options with the setting under test changed.</param>
    /// <returns>0 when created (and freed), else the error create reported.</returns>
    private static int Create(UpstreamMember* members, uint count, Func<UpstreamOptions, UpstreamOptions> change)
    {
        UpstreamOptions options = change(new UpstreamOptions { Members = members, MemberCount = count });
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Native.UpstreamDestroy(upstream);
        return upstream != 0 ? 0 : error;
    }
}

/// <summary>One request as a <see cref="ScriptedUpstream"/> read it.</summary>
/// <param name="Connection">Which connection it came on (1 for the first accepted).</param>
/// <param name="Index">Its place on that connection (1 for the first).</param>
/// <param name="Method">The method.</param>
/// <param name="Target">The request-target.</param>
/// <param name="Headers">Its header fields (later ones of a name win).</param>
/// <param name="Body">Its body (Content-Length framed).</param>
/// <param name="Head">Its head as it came, the request-line and every field line (CRLF between them): what a test
/// counts repeated fields in, since <paramref name="Headers"/> keeps one value a name.</param>
internal sealed record UpstreamRequest(int Connection, int Index, string Method, string Target,
    IReadOnlyDictionary<string, string> Headers, byte[] Body, string Head)
{
    /// <summary>The field lines of a name, in order, as they came (case of the name does not matter).</summary>
    /// <param name="name">The field name.</param>
    /// <returns>Their values, trimmed.</returns>
    public IReadOnlyList<string> All(string name) => Head.Split("\r\n").Skip(1)
        .Where(l => l.IndexOf(':', StringComparison.Ordinal) is int c and > 0 && string.Equals(l[..c].Trim(), name, StringComparison.OrdinalIgnoreCase))
        .Select(l => l[(l.IndexOf(':', StringComparison.Ordinal) + 1)..].Trim()).ToList();

    /// <summary>A header field's value, or null when it was not sent.</summary>
    /// <param name="name">The field name (case does not matter).</param>
    /// <returns>Its value, or null.</returns>
    public string? Header(string name) => Headers.TryGetValue(name, out string? value) ? value : null;
}

/// <summary>What a <see cref="ScriptedUpstream"/> does with one request.</summary>
/// <param name="Bytes">Octets to send (null: none).</param>
/// <param name="Close">Close the connection after them (with no octets: a hang-up without an answer).</param>
/// <param name="Silent">Send nothing and keep the connection open until the upstream is disposed.</param>
/// <param name="DelayMs">Wait this long before acting.</param>
internal sealed record UpstreamReply(byte[]? Bytes, bool Close = false, bool Silent = false, int DelayMs = 0)
{
    /// <summary>
    /// The octets in pieces, each sent alone, <see cref="GapMs"/> apart (in place of <see cref="Bytes"/>): an answer
    /// that reaches the client in several reads, so its parser stops at each piece's end and resumes at the next -
    /// in a head, a body, a chunk line or the trailers. (M5's merge of phase G: the paths only such answers reach.)
    /// </summary>
    public byte[][]? Pieces { get; init; }

    /// <summary>The pause between two <see cref="Pieces"/>, long enough for each to arrive in a read of its own.</summary>
    public int GapMs { get; init; }

    /// <summary>With <see cref="UpstreamReply.Close"/>: wait this long after the octets before closing, so the client
    /// sees the answer first and the close later (a connection that idles, then is closed by the upstream).</summary>
    public int CloseAfterMs { get; init; }

    /// <summary>With <see cref="UpstreamReply.Close"/>: close with a reset (SO_LINGER 0: an RST) rather than a FIN, so
    /// the client's next read or write fails with ECONNRESET.</summary>
    public bool Reset { get; init; }

    /// <summary>The octets of each piece (Latin-1), sent <paramref name="gapMs"/> apart; the connection stays open.</summary>
    /// <param name="gapMs">The pause between pieces.</param>
    /// <param name="pieces">The pieces, in order.</param>
    /// <returns>The reply.</returns>
    public static UpstreamReply InPieces(int gapMs, params string[] pieces) =>
        new(Bytes: null) { Pieces = [.. pieces.Select(p => Encoding.Latin1.GetBytes(p))], GapMs = gapMs };

    /// <summary>A hang-up: the connection closes, no octet of an answer sent.</summary>
    public static UpstreamReply Hangup => new(null, Close: true);

    /// <summary>Silence: the request is taken and never answered.</summary>
    public static UpstreamReply Quiet => new(null, Silent: true);

    /// <summary>A 200 with a Content-Length body and the given extra field lines ("Name: value").</summary>
    /// <param name="body">The body (Latin-1).</param>
    /// <param name="delayMs">Wait this long before answering.</param>
    /// <param name="fields">Extra field lines.</param>
    /// <returns>The reply.</returns>
    public static UpstreamReply Ok(string body, string fields = "", int delayMs = 0) =>
        new(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n{(fields.Length > 0 ? fields + "\r\n" : "")}\r\n{body}"),
            DelayMs: delayMs);

    /// <summary>Octets as given, optionally closing after them.</summary>
    /// <param name="text">The octets (Latin-1).</param>
    /// <param name="close">Close after them.</param>
    /// <returns>The reply.</returns>
    public static UpstreamReply Raw(string text, bool close = false) => new(Encoding.Latin1.GetBytes(text), close);
}

/// <summary>
/// An HTTP/1.1 upstream on 127.0.0.1 whose every answer a test scripts: it accepts any number of connections,
/// reads each request (head and Content-Length body, or (C2) a chunked one, decoded), records it, and does what the
/// script says (answer, hang up,
/// stay silent, after a delay). Each connection is served on a thread of its own (LongRunning), as
/// <see cref="CannedServer"/> is, so a loaded pool cannot delay it.
/// </summary>
internal sealed class ScriptedUpstream : IDisposable
{
    /// <summary>
    /// The sockets holding <see cref="ClosedPort"/>'s ports, bound and never listening, kept for the process's life (a
    /// few dozen in a whole suite): a test may dial its closed port until it ends, and a hold let go would free the port
    /// for another test's listener again. The process's end closes them.
    /// </summary>
    private static readonly ConcurrentBag<Socket> HeldPorts = [];

    /// <summary>The listener.</summary>
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);

    /// <summary>The script.</summary>
    private readonly Func<UpstreamRequest, UpstreamReply> script;

    /// <summary>Set by Dispose: silent connections end, the accept loop stops.</summary>
    private readonly ManualResetEventSlim stopped = new();

    /// <summary>Every accepted socket, closed by Dispose.</summary>
    private readonly ConcurrentBag<Socket> sockets = [];

    /// <summary>Connections accepted so far.</summary>
    private int connections;

    /// <summary>Connections the other side closed (a read met the end of its stream).</summary>
    private int peerCloses;

    /// <summary>Replies whose pieces are on their way.</summary>
    private int speaking;

    /// <summary>Starts listening and accepting.</summary>
    /// <param name="script">Decides each request's reply (called on the connection's thread).</param>
    public ScriptedUpstream(Func<UpstreamRequest, UpstreamReply> script)
    {
        this.script = script;
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task.Factory.StartNew(Accept, TaskCreationOptions.LongRunning);
    }

    /// <summary>The port it listens on.</summary>
    public int Port { get; }

    /// <summary>How many connections it accepted.</summary>
    public int Connections => Volatile.Read(ref connections);

    /// <summary>How many connections the forwarder closed (each seen as the end of its stream).</summary>
    public int PeerCloses => Volatile.Read(ref peerCloses);

    /// <summary>Whether a reply in pieces is on its way still. A client may have had enough of it by then: what comes behind an answer's end would be the beginning of the next one, had that been asked for already.</summary>
    public bool IsSpeaking => Volatile.Read(ref speaking) != 0;

    /// <summary>Every request read, in the order they came (across connections).</summary>
    public ConcurrentQueue<UpstreamRequest> Requests { get; } = new();

    /// <summary>
    /// A port on 127.0.0.1 nothing listens on, and nothing can while the process runs: a dial to it is refused at once.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A socket bound to the port and never listening holds it (<see cref="HeldPorts"/>): a SYN to a port with no
    /// listener is answered RST - the dial's ECONNREFUSED. The socket is bound without SO_REUSEADDR, so no other socket
    /// can bind the port (Linux shares a port only between sockets that all set it), and no dial takes it as its
    /// ephemeral source port (connect's own port choice passes over a port bound explicitly): neither another test's
    /// listener nor a dial connecting to itself can answer on it.
    /// </para>
    /// <para>
    /// The socket is made with <see cref="ProtocolType.Unspecified"/> (TCP all the same: protocol 0 of a stream socket),
    /// because .NET's Bind sets SO_REUSEADDR on every socket made with <see cref="ProtocolType.Tcp"/> on Linux, whatever
    /// was set before (as Windows lets a bind pass a TIME_WAIT): measured 2026-12-19, a Tcp holder - even with
    /// ExclusiveAddressUse - let a TcpListener and a dual-stack listener bind and listen on its port, an Unspecified one
    /// refused both (AddressAlreadyInUse).
    /// </para>
    /// <para>
    /// Until 2026-12-19 the port was a listener's, closed at once - free again for the suite's parallel tests to take
    /// in between: CI 50415829343 (the suite at v4 on epoll) answered ProxyTests.MapsUpstreamFailures' refused member
    /// 504, a head that never came, where a refusal's 502 was due - its dial had reached a listener.
    /// </para>
    /// </remarks>
    /// <returns>The port.</returns>
    /// <exception cref="SocketException">No port could be bound (none free).</exception>
    public static int ClosedPort()
    {
        // Unspecified, not Tcp: .NET's Bind would set SO_REUSEADDR on a Tcp socket (see the remarks).
        var holder = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            // Explicitly off too: the hold must never be shareable.
            holder.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, false);
            holder.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        }
        catch
        {
            holder.Dispose();
            throw;
        }

        HeldPorts.Add(holder);
        return ((IPEndPoint)holder.LocalEndPoint!).Port;
    }

    /// <summary>Stops listening and closes every connection (silent ones end now).</summary>
    public void Dispose()
    {
        stopped.Set();
        listener.Stop();
        foreach (Socket socket in sockets)
        {
            socket.Dispose();
        }
    }

    /// <summary>Accepts until disposed, serving each connection on its own thread.</summary>
    private void Accept()
    {
        while (!stopped.IsSet)
        {
            Socket socket;
            try
            {
                socket = listener.AcceptSocket();
            }
            catch (Exception e) when (e is InvalidOperationException or SocketException or ObjectDisposedException)
            {
                return;                                                 // stopped
            }

            int index = Interlocked.Increment(ref connections);
            sockets.Add(socket);
            Task.Factory.StartNew(() => Serve(socket, index), TaskCreationOptions.LongRunning);
        }
    }

    /// <summary>Serves one connection: requests in order, each scripted, until it closes.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="connection">Its number (1 for the first).</param>
    private void Serve(Socket socket, int connection)
    {
        socket.NoDelay = true;
        var input = new List<byte>();
        byte[] buffer = new byte[65536];
        int index = 0;
        try
        {
            while (true)
            {
                int end;
                while ((end = HeadEnd(input)) < 0)
                {
                    int n = socket.Receive(buffer);
                    if (n == 0)
                    {
                        Interlocked.Increment(ref peerCloses);
                        return;
                    }

                    input.AddRange(buffer.AsSpan(0, n).ToArray());
                }

                string head = Encoding.Latin1.GetString(input.GetRange(0, end).ToArray());
                input.RemoveRange(0, end + 4);
                string[] lines = head.Split("\r\n");
                string[] start = lines[0].Split(' ');
                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (string line in lines.Skip(1))
                {
                    int colon = line.IndexOf(':', StringComparison.Ordinal);
                    headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
                }

                byte[] body;
                if (headers.TryGetValue("Transfer-Encoding", out string? coding)
                    && coding.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                {
                    // (C2) The workers engine streams a content of unknown length chunked: decoded here.
                    if (StreamOrigin.ReadChunked(socket, input, buffer, []) is not { } chunked)
                    {
                        Interlocked.Increment(ref peerCloses);
                        return;
                    }

                    body = chunked;
                }
                else
                {
                    int length = headers.TryGetValue("Content-Length", out string? text)
                        ? int.Parse(text, System.Globalization.CultureInfo.InvariantCulture) : 0;
                    if (!StreamOrigin.Fill(socket, input, buffer, length))
                    {
                        Interlocked.Increment(ref peerCloses);
                        return;
                    }

                    body = input.GetRange(0, length).ToArray();
                    input.RemoveRange(0, length);
                }
                var request = new UpstreamRequest(connection, ++index, start[0], start[1], headers, body, head);
                Requests.Enqueue(request);
                UpstreamReply reply = script(request);
                if (reply.DelayMs > 0)
                {
                    Pause.AtLeast(reply.DelayMs);
                }

                if (reply.Silent)
                {
                    stopped.Wait();
                    return;
                }

                if (reply.Pieces is { } pieces)
                {
                    Interlocked.Increment(ref speaking);
                    try
                    {
                        for (int i = 0; i < pieces.Length; i++)
                        {
                            if (i > 0)
                            {
                                Pause.AtLeast(reply.GapMs);
                            }

                            socket.Send(pieces[i]);
                        }
                    }
                    finally
                    {
                        Interlocked.Decrement(ref speaking);
                    }
                }
                else if (reply.Bytes is { } octets)
                {
                    socket.Send(octets);
                }

                if (reply.Close)
                {
                    Pause.AtLeast(reply.CloseAfterMs);
                    if (reply.Reset)
                    {
                        socket.LingerState = new LingerOption(true, 0);     // the close below sends an RST
                    }

                    return;                                                 // (the finally closes it)
                }
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // The forwarder closed, or the test ended: nothing more to serve.
        }
        finally
        {
            socket.Dispose();
        }
    }

    /// <summary>Where the first CRLF CRLF begins in the input, or -1.</summary>
    /// <param name="input">The octets read and not consumed.</param>
    /// <returns>The index, or -1.</returns>
    private static int HeadEnd(List<byte> input)
    {
        for (int i = 0; i + 3 < input.Count; i++)
        {
            if (input[i] == '\r' && input[i + 1] == '\n' && input[i + 2] == '\r' && input[i + 3] == '\n')
            {
                return i;
            }
        }

        return -1;
    }
}

/// <summary>What a <see cref="Forwarder"/>'s done() does with an outcome.</summary>
internal enum ForwarderDone
{
    /// <summary>Relays the answer, or 502 naming the error (up_deliver: answered in done()).</summary>
    Answer,

    /// <summary>The first time, sends the exchange on to <see cref="Forwarder.SecondUpstream"/> instead (up_deliver: sent
    /// on again, X_UPSTREAM); when that send is refused, answers as <see cref="Answer"/> does.</summary>
    SendAgain,

    /// <summary>Answers nothing: up_deliver leaves the exchange deferred (X_DEFERRED), for a test to answer from its
    /// own thread (<see cref="Forwarder.LeftExchange"/>).</summary>
    LeaveDeferred,
}

/// <summary>
/// A handler that forwards every request to an upstream with httpasm_exchange_send, and a done() that relays the
/// answer (status, end-to-end fields, body) or answers 502 naming the error. It records what a test checks: each
/// done()'s thread, whether it ran inside send, its error and the answer's trailer count; each send's result and
/// handler's thread; each respond's result.
/// </summary>
internal sealed unsafe class Forwarder : IDisposable
{
    /// <summary>127.0.0.1 in network byte order.</summary>
    private const uint Loopback = 0x0100007F;

    /// <summary>The fields a proxy never forwards (RFC 9110 7.6.1), and those the writers add themselves.</summary>
    private static readonly HashSet<string> HopByHop = new(StringComparer.OrdinalIgnoreCase)
    {
        "connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
        "content-length", "host", "date",
    };

    /// <summary>True on a thread while it is inside httpasm_exchange_send (done() must never see it).</summary>
    [ThreadStatic]
    private static bool inSend;

    /// <summary>Keeps this object reachable from done()'s context pointer.</summary>
    private GCHandle self;

    /// <summary>Creates the upstream for members on 127.0.0.1.</summary>
    /// <param name="ports">The members' ports, in order.</param>
    /// <param name="change">Returns the options with settings changed (null: every default).</param>
    /// <exception cref="InvalidOperationException">httpasm_upstream_create refused the options.</exception>
    public Forwarder(int[] ports, Func<UpstreamOptions, UpstreamOptions>? change = null)
    {
        UpstreamMember* members = stackalloc UpstreamMember[ports.Length];
        for (int i = 0; i < ports.Length; i++)
        {
            members[i] = new UpstreamMember { Address = HttpAsmAddress.FromIpv4(Loopback, ports[i]) };
        }

        var defaults = new UpstreamOptions { Members = members, MemberCount = (uint)ports.Length };
        UpstreamOptions options = change is null ? defaults : change(defaults);
        int error = 0;
        Upstream = Native.UpstreamCreate(&options, &error);
        if (Upstream == 0)
        {
            throw new InvalidOperationException($"httpasm_upstream_create: {error}");
        }

        self = GCHandle.Alloc(this);
    }

    /// <summary>The native upstream.</summary>
    public nint Upstream { get; private set; }

    /// <summary>Each done(): its thread, whether it ran inside send, its error, the answer's trailer count.</summary>
    public ConcurrentQueue<(int Thread, bool InsideSend, int Error, uint Trailers)> DoneCalls { get; } = new();

    /// <summary>Each done()'s error, in order (0 for an answer).</summary>
    public IEnumerable<int> Errors => DoneCalls.Select(d => d.Error);

    /// <summary>Each answer's trailer count, in order (errors left out).</summary>
    public IEnumerable<uint> Trailers => DoneCalls.Where(d => d.Error == 0).Select(d => d.Trailers);

    /// <summary>Each handler's thread.</summary>
    public ConcurrentQueue<int> HandlerThreads { get; } = new();

    /// <summary>(M5's client, C5) The flags of every request that <see cref="Send"/> sends (HTTPASM_REQUEST_*): none by default.</summary>
    public uint Flags { get; set; }

    /// <summary>Each done()'s httpasm_exchange_respond result.</summary>
    public ConcurrentQueue<int> Responds { get; } = new();

    /// <summary>
    /// What done() does with an outcome (M5's merge of phase G: the paths of up_deliver a relaying done() never
    /// takes). <see cref="ForwarderDone.Answer"/> by default.
    /// </summary>
    public ForwarderDone Mode { get; set; }

    /// <summary>Where <see cref="ForwarderDone.SendAgain"/> sends its one more request.</summary>
    public nint SecondUpstream { get; set; }

    /// <summary>Each send done() made again (<see cref="ForwarderDone.SendAgain"/>), its result.</summary>
    public ConcurrentQueue<int> SendsAgain { get; } = new();

    /// <summary>The exchange a done() left unanswered (<see cref="ForwarderDone.LeaveDeferred"/>), or 0: a test answers
    /// it from its own thread.</summary>
    public nint LeftExchange { get; private set; }

    /// <summary>
    /// True: the handler first calls httpasm_exchange_send with each argument it refuses - a NULL exchange, upstream,
    /// request or done, a body pointer missing for its length - and records each result (<see cref="Refusals"/>).
    /// </summary>
    public bool ProbeRefusals { get; set; }

    /// <summary>What each refused send of <see cref="ProbeRefusals"/> returned, in order.</summary>
    public ConcurrentQueue<int> Refusals { get; } = new();

    /// <summary>1 once done() sent again (<see cref="ForwarderDone.SendAgain"/> sends once per forwarder).</summary>
    private int sentAgain;

    /// <summary>The handler: forwards, or answers 500 naming send's refusal.</summary>
    /// <param name="x">The exchange.</param>
    public void Handle(Exchange x)
    {
        HandlerThreads.Enqueue(Environment.CurrentManagedThreadId);
        if (ProbeRefusals)
        {
            Probe(x.Pointer);
        }

        int sent = Send(x);
        if (sent != 0)
        {
            x.Respond(500, $"send {sent}");
        }
    }

    /// <summary>
    /// Sends the exchange's request to the upstream: its method, target and authority, its end-to-end fields and
    /// X-Forwarded-Host, its body. Every octet is pinned only for the call: send copies what it needs.
    /// </summary>
    /// <param name="x">The exchange (in its handler).</param>
    /// <returns>httpasm_exchange_send's result.</returns>
    public int Send(Exchange x)
    {
        var kept = x.Fields.Where(f => !HopByHop.Contains(f.Name)).ToList();
        string authority = x.Authority ?? "";
        var strings = new List<string> { x.Method, x.Target, authority };
        foreach (ParsedField f in kept)
        {
            strings.Add(f.Name);
            strings.Add(f.Value);
        }

        strings.Add("x-forwarded-host");
        strings.Add(authority);
        byte[] blob = Encoding.Latin1.GetBytes(string.Concat(strings));
        int fieldCount = kept.Count + 1;
        HttpField* fields = stackalloc HttpField[fieldCount];
        fixed (byte* b = blob)
        fixed (byte* body = x.Body)
        {
            byte* at = b;
            byte* Next(string s)
            {
                byte* here = at;
                at += s.Length;
                return here;
            }

            var request = new HttpRequest
            {
                Method = Next(x.Method),
                MethodLength = (uint)x.Method.Length,
                Target = Next(x.Target),
                TargetLength = (uint)x.Target.Length,
                Authority = x.Authority is null ? null : at,
                AuthorityLength = (uint)authority.Length,
                Fields = fields,
                FieldCount = (uint)fieldCount,
                Flags = Flags,
            };
            _ = Next(authority);
            for (int i = 0; i < kept.Count; i++)
            {
                byte* name = Next(kept[i].Name);
                byte* value = Next(kept[i].Value);
                fields[i] = new HttpField { Name = name, NameLength = (uint)kept[i].Name.Length, Value = value, ValueLength = (uint)kept[i].Value.Length };
            }

            byte* forwardedName = Next("x-forwarded-host");
            byte* forwardedValue = Next(authority);
            fields[kept.Count] = new HttpField { Name = forwardedName, NameLength = 16, Value = forwardedValue, ValueLength = (uint)authority.Length };
            inSend = true;
            try
            {
                return Native.ExchangeSend(x.Pointer, Upstream, &request, body, (nuint)x.Body.Length,
                    (nint)(delegate* unmanaged[Cdecl]<nint, nint, ClientResponse*, int, void>)&OnDone, GCHandle.ToIntPtr(self));
            }
            finally
            {
                inSend = false;
            }
        }
    }

    /// <summary>
    /// Sends a GET of /again (Host "a", no body) for the exchange to an upstream, with this forwarder's done() - what
    /// done() does under <see cref="ForwarderDone.SendAgain"/>. Inside a done(), the exchange is X_CALLBACK: send takes it
    /// on again (X_UPSTREAM) unless the worker's upstream side has ended (-ECANCELED).
    /// </summary>
    /// <param name="exchange">The exchange (in its handler or a done() of its own).</param>
    /// <param name="upstream">The upstream.</param>
    /// <returns>httpasm_exchange_send's result.</returns>
    public int SendGet(nint exchange, nint upstream)
    {
        byte[] text = Encoding.Latin1.GetBytes("GET/againa");
        fixed (byte* t = text)
        {
            var request = new HttpRequest { Method = t, MethodLength = 3, Target = t + 3, TargetLength = 6, Authority = t + 9, AuthorityLength = 1 };
            inSend = true;
            try
            {
                return Native.ExchangeSend(exchange, upstream, &request, null, 0,
                    (nint)(delegate* unmanaged[Cdecl]<nint, nint, ClientResponse*, int, void>)&OnDone, GCHandle.ToIntPtr(self));
            }
            finally
            {
                inSend = false;
            }
        }
    }

    /// <summary>
    /// <see cref="ProbeRefusals"/>' sends: one per argument httpasm_exchange_send refuses (-EINVAL), each recorded in
    /// <see cref="Refusals"/>; none sends anything, so the exchange stays the handler's.
    /// </summary>
    /// <param name="exchange">The exchange (in its handler).</param>
    private void Probe(nint exchange)
    {
        byte[] text = Encoding.Latin1.GetBytes("GET/a");
        nint done = (nint)(delegate* unmanaged[Cdecl]<nint, nint, ClientResponse*, int, void>)&OnDone;
        nint context = GCHandle.ToIntPtr(self);
        fixed (byte* t = text)
        {
            var request = new HttpRequest { Method = t, MethodLength = 3, Target = t + 3, TargetLength = 1, Authority = t + 4, AuthorityLength = 1 };
            Refusals.Enqueue(Native.ExchangeSend(0, Upstream, &request, null, 0, done, context));             // no exchange
            Refusals.Enqueue(Native.ExchangeSend(exchange, 0, &request, null, 0, done, context));             // no upstream
            Refusals.Enqueue(Native.ExchangeSend(exchange, Upstream, null, null, 0, done, context));          // no request
            Refusals.Enqueue(Native.ExchangeSend(exchange, Upstream, &request, null, 0, 0, context));         // no done
            Refusals.Enqueue(Native.ExchangeSend(exchange, Upstream, &request, null, 5, done, context));      // no body for 5
        }
    }

    /// <summary>Frees the upstream. Footgun: only after the server that used it stopped (declare the forwarder
    /// before the server: using-declarations dispose in reverse order).</summary>
    public void Dispose()
    {
        if (Upstream != 0)
        {
            Native.UpstreamDestroy(Upstream);
            Upstream = 0;
            self.Free();
        }
    }

    /// <summary>
    /// done(): records the call, then relays the answer's status, end-to-end fields and body, or answers 502 with
    /// the error. Runs on the exchange's worker; the response's pointers live until it returns.
    /// </summary>
    /// <param name="context">The forwarder's GCHandle.</param>
    /// <param name="exchange">The exchange.</param>
    /// <param name="response">The answer, or null.</param>
    /// <param name="error">0, or the failure.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnDone(nint context, nint exchange, ClientResponse* response, int error)
    {
        var forwarder = (Forwarder)GCHandle.FromIntPtr(context).Target!;
        forwarder.DoneCalls.Enqueue((Environment.CurrentManagedThreadId, inSend, error, response is null ? 0 : response->TrailerCount));
        if (forwarder.Mode == ForwarderDone.SendAgain && Interlocked.Exchange(ref forwarder.sentAgain, 1) == 0)
        {
            int again = forwarder.SendGet(exchange, forwarder.SecondUpstream);
            forwarder.SendsAgain.Enqueue(again);
            if (again == 0)
            {
                return;                                     // the exchange went upstream again: its next done() answers
            }
        }

        if (forwarder.Mode == ForwarderDone.LeaveDeferred)
        {
            forwarder.LeftExchange = exchange;              // unanswered: up_deliver leaves it X_DEFERRED
            return;
        }

        int result;
        if (response is null)
        {
            byte[] text = Encoding.Latin1.GetBytes($"upstream {error}");
            fixed (byte* t = text)
            {
                result = Native.ExchangeRespond(exchange, 502, null, 0, t, (nuint)text.Length);
            }
        }
        else
        {
            ResponseHead head = response->Head;
            HttpField* relay = stackalloc HttpField[(int)Math.Max(head.FieldCount, 1)];
            uint count = 0;
            for (uint i = 0; i < head.FieldCount; i++)
            {
                HttpField f = head.Fields[i];
                if (!HopByHop.Contains(Encoding.Latin1.GetString(f.Name, (int)f.NameLength)))
                {
                    relay[count++] = f;
                }
            }

            result = Native.ExchangeRespond(exchange, head.Status, relay, count, response->Body, response->BodyLength);
        }

        forwarder.Responds.Enqueue(result);
    }
}
