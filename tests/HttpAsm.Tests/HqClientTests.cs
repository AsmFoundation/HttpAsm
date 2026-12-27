using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 12c) The C client over hq-interop (client_quic.asm's QC_HQ: HTTP/0.9 over QUIC, the QUIC interop runner's
/// protocol for every test case but http3), against our own server's hq-interop: a TLS configuration offering
/// "hq-interop" alone selects it at the connect; each request is "GET target CRLF" with its stream's FIN, each answer the
/// stream's octets up to its FIN, given as status 200, version 9, no fields; what the line cannot carry is refused
/// unsent; a reset fails the request alone; 0-RTT goes as HTTP/3's does; and the server may open no unidirectional
/// stream to it.
/// </summary>
public sealed class HqClientTests
{
    /// <summary>The protocol an hq-interop client offers.</summary>
    private static readonly string[] Hq = ["hq-interop"];

    /// <summary>-EOPNOTSUPP: what HTTP/0.9's request line has no place for.</summary>
    private const int NotSupported = -95;

    /// <summary>-(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TARGET): a target HTTP/0.9's line cannot hold.</summary>
    private const int TargetRule = -(H3ClientTests.Rule + 4);

    /// <summary>HTTPASM_REQUEST_EXPECT_CONTINUE.</summary>
    private const uint ExpectContinue = 0x0008;

    /// <summary>The handler the tests share: "/?n=N" answers N octets of the pattern, "/status/N" status N (over
    /// hq-interop a status other than 2xx is the stream's reset with N as its code), anything else "hello TARGET".</summary>
    /// <param name="x">The exchange.</param>
    private static void Answer(Exchange x)
    {
        if (x.Target.StartsWith("/?n=", StringComparison.Ordinal))
        {
            x.Respond(200, HttpsServerTests.Pattern(int.Parse(x.Target[4..], CultureInfo.InvariantCulture)), ("x-dropped", "1"));
            return;
        }

        if (x.Target.StartsWith("/status/", StringComparison.Ordinal))
        {
            x.Respond(int.Parse(x.Target[8..], CultureInfo.InvariantCulture));
            return;
        }

        x.Respond(200, "hello " + x.Target);
    }

    /// <summary>
    /// The client against our server's hq-interop: ALPN chose "hq-interop"; answers of 0 octets to 3 MiB come whole,
    /// each status 200, version 9, no fields (the server's fields are HTTP/0.9's to drop), its octets the pattern; the
    /// handler sees each request as HTTP/0.9's (version 9, GET, the target as sent); many requests at once
    /// (httpasm_client_send_many) each come back on their own stream; a target with a query and visible punctuation
    /// goes as it is.
    /// </summary>
    [Fact]
    public unsafe void SpeaksHqInteropToOurServer()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, Hq);
        var seen = new System.Collections.Concurrent.ConcurrentQueue<(string Method, string Target, int Version)>();
        using var server = new TestServer(x =>
        {
            seen.Enqueue((x.Method, x.Target, x.Version));
            Answer(x);
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        byte* name;
        nuint length = Native.Tls13Alpn(Native.ClientTls(client.Handle), &name);
        Assert.Equal("hq-interop", Encoding.ASCII.GetString(name, (int)length));
        foreach (int n in new[] { 0, 1, 1_200, 16_384, 100_000, 3 << 20 })
        {
            ClientResult r = client.Send("GET", $"/?n={n}");
            Assert.True(r.Result == 0, $"GET {n}: {r.Result}");
            Assert.Equal((200, (byte)9), (r.Status, r.Version));
            Assert.Empty(r.Fields);
            Assert.Equal(HttpsServerTests.Pattern(n), r.Body);
        }

        Assert.Equal("hello /a-b_c.d~e!$&'()*+,;=:@%20?x=/y", client.Send("GET", "/a-b_c.d~e!$&'()*+,;=:@%20?x=/y").Text);
        (string, string)[] none = [];
        var many = Enumerable.Range(0, 40).Select(i => ("GET", $"/?n={i * 997}", 0u, none)).ToArray();
        (int result, ClientResult[] answers) = client.SendMany(many);
        Assert.Equal(0, result);
        for (int i = 0; i < many.Length; i++)
        {
            Assert.Equal(HttpsServerTests.Pattern(i * 997), answers[i].Body);
            Assert.Equal((byte)9, answers[i].Version);
        }

        Assert.All(seen, s => Assert.Equal(("GET", 9), (s.Method, s.Version)));
        Assert.Contains(seen, s => s.Target == "/?n=3145728");
    }

    /// <summary>
    /// The request goes as HTTP/0.9 has it, octet for octet - "GET ", the target, CR LF, then the stream's FIN - which a
    /// scripted server reads raw (our own server would take the line without its CRLF too, ended by the FIN; others of
    /// the interop runner's need it), answering with a body and its FIN: status 200, version 9.
    /// </summary>
    [Fact]
    public void WritesTheRequestLineExactly()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) => s.Write(r.Stream, "hello"u8.ToArray(), fin: true), settings: null,
            protocols: Hq);
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        ClientResult r = client.Send("GET", "/a/b?c=d");
        Assert.Equal((0, 200, (byte)9, "hello"), (r.Result, r.Status, r.Version, r.Text));
        Assert.Equal("GET /a/b?c=d\r\n", Encoding.ASCII.GetString(server.RawRequest(0)));
    }

    /// <summary>
    /// What HTTP/0.9's one line cannot carry is refused before anything is sent - each answered on its own, the
    /// connection serving on: another method, a field, a body or an expectation -EOPNOTSUPP; a target that is no
    /// absolute path of visible ASCII -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TARGET): empty, "*", one without its leading
    /// slash, one holding a space, a tab, a DEL or an octet past 0x7E. The server never sees any of them.
    /// </summary>
    /// <param name="what">The refusal's case.</param>
    [Theory]
    [InlineData("post")]
    [InlineData("head")]
    [InlineData("field")]
    [InlineData("body")]
    [InlineData("expect")]
    [InlineData("empty")]
    [InlineData("asterisk")]
    [InlineData("relative")]
    [InlineData("space")]
    [InlineData("tab")]
    [InlineData("del")]
    [InlineData("high")]
    public void RefusesWhatHttp09CannotCarry(string what)
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, Hq);
        int handled = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref handled);
            Answer(x);
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        ClientResult r = what switch
        {
            "post" => client.Send("POST", "/x"),
            "head" => client.Send("HEAD", "/x"),
            "field" => client.Send("GET", "/x", "", 0, ("Accept", "*/*")),
            "body" => client.Send("GET", "/x", [1, 2, 3]),
            "expect" => client.Send("GET", "/x", "", ExpectContinue),
            "empty" => client.Send("GET", ""),
            "asterisk" => client.Send("GET", "*"),
            "relative" => client.Send("GET", "x/y"),
            "space" => client.Send("GET", "/a b"),
            "tab" => client.Send("GET", "/a\tb"),
            "del" => client.Send("GET", "/a\u007fb"),
            _ => client.Send("GET", "/a\u0080b"),
        };
        int expected = what is "post" or "head" or "field" or "body" or "expect" ? NotSupported : TargetRule;
        Assert.Equal(expected, r.Result);
        Assert.Equal("hello /next", client.Send("GET", "/next").Text);        // nothing was sent: the connection serves on
        Assert.Equal(1, Volatile.Read(ref handled));
    }

    /// <summary>
    /// A request the server answers with another status than 2xx - over hq-interop its stream's reset, the status as the
    /// code - fails alone with that (C5), and the connection serves on;
    /// a 204 is an empty body ended by the FIN: an answer, status 200.
    /// </summary>
    [Fact]
    public void FailsARequestItsServerReset()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, Hq);
        using var server = new TestServer(Answer, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        Assert.Equal(CodeError.Reset(404), client.Send("GET", "/status/404").Result);
        ClientResult empty = client.Send("GET", "/status/204");
        Assert.Equal((0, 200), (empty.Result, empty.Status));
        Assert.Empty(empty.Body);
        Assert.Equal("hello /after", client.Send("GET", "/after").Text);
    }

    /// <summary>
    /// httpasm_client_limit's max_response holds hq-interop's answers as it holds HTTP/3's: an answer past it fails with
    /// -EMSGSIZE (its stream cancelled), one at it comes whole, and the connection serves on.
    /// </summary>
    [Fact]
    public void HoldsAnAnswerToMaxResponse()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, Hq);
        using var server = new TestServer(Answer, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        client.Limit(100_000, 0);
        Assert.Equal(-90, client.Send("GET", "/?n=100001").Result);         // -EMSGSIZE
        Assert.Equal(HttpsServerTests.Pattern(100_000), client.Send("GET", "/?n=100000").Body);
    }

    /// <summary>
    /// 0-RTT over hq-interop, as HTTP/3's: a session whose ticket allows early data lets the connect return before the
    /// handshake completes (the first request's own stream opened to learn the session's limits, there being no control
    /// stream), and the first call's requests go in 0-RTT - the handler sees them marked HTTPASM_REQUEST_EARLY_DATA. The
    /// same session to a server of the same ticket keys that refuses early data resumes without it, and the requests
    /// sent in 0-RTT go again in 1-RTT, answered, unmarked.
    /// </summary>
    [Fact]
    public unsafe void SendsItsRequestsIn0Rtt()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, Hq, maxEarlyData: 0xFFFFFFFF);
        var flags = new System.Collections.Concurrent.ConcurrentDictionary<string, uint>();
        using var server = new TestServer(x =>
        {
            flags[x.Target] = x.Flags;
            Answer(x);
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        byte[]? session;
        using (AsmClient first = H3ClientTests.Connect(server.Port, config))
        {
            Assert.Equal("hello /first", first.Send("GET", "/first").Text);
            session = HttpsClientTests.Session(first);
            Assert.NotNull(session);
        }

        (string, string)[] none = [];
        using (AsmClient early = H3ClientTests.Connect(server.Port, config, session))
        {
            (int result, ClientResult[] answers) = early.SendMany([("GET", "/early/1", 0u, none), ("GET", "/early/2", 0u, none)]);
            Assert.Equal(0, result);
            Assert.Equal(["hello /early/1", "hello /early/2"], answers.Select(a => a.Text));
        }

        Assert.All(new[] { "/early/1", "/early/2" }, t => Assert.NotEqual(0u, flags[t] & 0x0100));    // EARLY_DATA
        using QuicServerConfig noEarly = H3ClientTests.ServerConfig(tickets, Hq);
        using var strict = new TestServer(x =>
        {
            flags[x.Target] = x.Flags;
            Answer(x);
        }, workers: 1, edit: noEarly.Options());
        using (AsmClient refused = H3ClientTests.Connect(strict.Port, config, session))
        {
            Assert.Equal("hello /again", refused.Send("GET", "/again").Text);
            Assert.Equal(2, Native.Tls13Resumed(Native.ClientTls(refused.Handle), null));
            Assert.Equal("hello /after", refused.Send("GET", "/after").Text);
        }

        Assert.Equal(0u, flags["/again"] & 0x0100);                         // refused in 0-RTT, sent over in 1-RTT
    }

    /// <summary>
    /// 0-RTT to an hq-interop server that allows no unidirectional stream at all (initial_max_streams_uni 0, as a
    /// server of hq-interop alone may: the protocol has none): the connect's probe is a bidirectional stream - the first
    /// request's - so the session's remembered limits let it open, the connect returns at once, and the first call's
    /// requests go in 0-RTT, marked HTTPASM_REQUEST_EARLY_DATA. (Probing with HTTP/3's control stream would find no
    /// unidirectional stream to open, and fall back to a full handshake.)
    /// </summary>
    [Fact]
    public unsafe void Sends0RttToAServerOfNoUnidirectionalStream()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        tickets.UseRealTime();
        using var quic = new QuicServerConfig(protocols: Hq, tlsSettings: tickets.ServerSettings(0xFFFFFFFF),
            configure: c => c->Params.InitialMaxStreamsUni = 0);
        var flags = new System.Collections.Concurrent.ConcurrentDictionary<string, uint>();
        using var server = new TestServer(x =>
        {
            flags[x.Target] = x.Flags;
            Answer(x);
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        byte[]? session;
        using (AsmClient first = H3ClientTests.Connect(server.Port, config))
        {
            Assert.Equal("hello /first", first.Send("GET", "/first").Text);
            session = HttpsClientTests.Session(first);
            Assert.NotNull(session);
        }

        using (AsmClient early = H3ClientTests.Connect(server.Port, config, session))
        {
            Assert.Equal("hello /early", early.Send("GET", "/early").Text);
        }

        Assert.NotEqual(0u, flags["/early"] & 0x0100);                       // HTTPASM_REQUEST_EARLY_DATA
    }

    /// <summary>
    /// The connect's 0-RTT probe - the first request's stream, opened to learn the session's limits and kept for that
    /// request - is reset with every stream when the server refuses the 0-RTT (its numbering back at 0), so a probe still
    /// unused then is forgotten and the first request opens a stream of its own: here httpasm_client_update_keys' rounds
    /// take the refusal before any request was made, and the request after it is answered.
    /// </summary>
    [Fact]
    public void ForgetsItsProbeStreamWhenTheServerRefuses0Rtt()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, Hq, maxEarlyData: 0xFFFFFFFF);
        using var server = new TestServer(Answer, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        byte[]? session;
        using (AsmClient first = H3ClientTests.Connect(server.Port, config))
        {
            Assert.Equal("hello /first", first.Send("GET", "/first").Text);
            session = HttpsClientTests.Session(first);
            Assert.NotNull(session);
        }

        using QuicServerConfig noEarly = H3ClientTests.ServerConfig(tickets, Hq);
        using var strict = new TestServer(Answer, workers: 1, edit: noEarly.Options());
        using AsmClient client = H3ClientTests.Connect(strict.Port, config, session);
        Assert.Equal(0, client.UpdateKeys());                                // its rounds take the refused 0-RTT
        Assert.Equal("hello /x", client.Send("GET", "/x").Text);
        Assert.Equal("hello /y", client.Send("GET", "/y").Text);
    }

    /// <summary>
    /// (M4 step 12c's coverage) A server that lets one request stream open at a time (initial_max_streams_bidi 1), as
    /// HTTP/3's WaitsForTheServersStreamCredit: each hq-interop request after the first finds no stream to open (the core
    /// refuses past the limit, and qc_open_hq leaves everything as it was) and waits for the credit the server gives as
    /// the one before ends (its MAX_STREAMS: the client's STREAMS event), within its time, and is answered - one call at a
    /// time, and five in one httpasm_client_send_many, which opens each as the one before frees its stream.
    /// </summary>
    [Fact]
    public unsafe void WaitsForTheServersStreamCredit()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: Hq, configure: c => c->Params.InitialMaxStreamsBidi = 1);
        using var server = new TestServer(Answer, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        for (int i = 0; i < 4; i++)
        {
            Assert.Equal($"hello /{i}", client.Send("GET", $"/{i}").Text);
        }

        (string, string)[] none = [];
        (int result, ClientResult[] answers) = client.SendMany([.. Enumerable.Range(0, 5).Select(i => ("GET", $"/many{i}", 0u, none))]);
        Assert.Equal(0, result);
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal((0, 200, $"hello /many{i}"), (answers[i].Result, answers[i].Status, answers[i].Text));
        }
    }

    /// <summary>
    /// hq-interop has no unidirectional stream, so the client allows the server none (initial_max_streams_uni 0): a
    /// server that tries to open one after the handshake cannot - the stream limit it was given is 0 - while the same
    /// server facing an HTTP/3 client could (its control and QPACK streams need three).
    /// </summary>
    [Fact]
    public void AllowsTheServerNoUnidirectionalStream()
    {
        Platform.RequireLinuxX64();
        foreach (bool hq in new[] { true, false })
        {
            string[] protocols = hq ? Hq : H3ClientTests.H3;
            using var server = new H3ScriptServer((_, _) => { }, settings: null, protocols: protocols);
            using HttpsClientConfig config = H3ClientTests.ClientConfig(protocols);
            using AsmClient client = H3ClientTests.Connect(server.Port, config);
            long opened = 0;
            server.Do(s => opened = s.Connection.OpenStream(unidirectional: true));
            Assert.True(hq ? opened < 0 : opened >= 0, $"hq {hq}: {opened}");
        }
    }

    /// <summary>
    /// (M4 step 12c) ECN in the client's datapath (RFC 9000 13.4), whichever protocol: its datagrams carry the codepoint
    /// each burst names - ECT(0) through the path's test - and each datagram's mark from the server is read and counted
    /// (IP_RECVTOS / IPV6_RECVTCLASS), so its acknowledgments report the counts. Against our server, which does the same,
    /// over loopback (which keeps the marks) and across 100 KB both ways the client's ECN test passes - its marked
    /// packets acknowledged with matching ECT(0) counts: EC_CAPABLE - and its 1-RTT space counted the server's ECT(0)
    /// marks. Before, the client sent Not-ECT and read no mark: its test failed and the server's acknowledgments counted
    /// nothing, nor did ours.
    /// </summary>
    /// <param name="hq">hq-interop (else HTTP/3).</param>
    /// <param name="ipv6">Over ::1 (IPV6_TCLASS) rather than 127.0.0.1 (IP_TOS).</param>
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [Requirement("RFC9000-13.4.1-2")]
    public unsafe void MarksAndCountsEcn(bool hq, bool ipv6)
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        string[] protocols = hq ? Hq : H3ClientTests.H3;
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, protocols);
        TestServer.OptionsEdit quicEdit = quic.Options();
        using var server = new TestServer(Answer, workers: 1, edit: (ref ServerOptions o) =>
        {
            quicEdit(ref o);
            o.Flags |= ServerIo.Ipv4 | ServerIo.Ipv6;
            unsafe
            {
                o.Address6[15] = 1;                                         // ::1
            }
        });
        using HttpsClientConfig config = H3ClientTests.ClientConfig(protocols);
        using AsmClient client = H3ClientTests.Connect(server.Port, config, ipv6: ipv6);
        Assert.Equal(HttpsServerTests.Pattern(100_000), client.Send("GET", "/?n=100000").Body);
        byte* connection = client.QuicBlock;
        Assert.Equal(2, QuicCc.EcnState(connection));                      // EC_CAPABLE
        Assert.True(QuicCc.Received(connection, 2).Ect0 > 0, "no ECT(0) mark of the server's counted");
    }

    /// <summary>
    /// (M4 step 12c) httpasm_client_update_keys, right after the connect - the handshake complete but not confirmed yet,
    /// so the call waits for the server's HANDSHAKE_DONE, running the connection - then a transfer: the client's packets
    /// go under the next generation (its write phase 1) and the server answers in kind (the client's read phase 1), and
    /// the answer comes whole; whichever protocol. A connect without a timeout (timeout_ms 0) still has the call wait
    /// (UK_DEFAULT_MS, 1 s) - not give up at once, as it would were 0 taken for a bound of 0 ms (mutant U6 of the round).
    /// </summary>
    /// <param name="hq">hq-interop (else HTTP/3).</param>
    /// <param name="timeoutMs">The connect's timeout_ms (0: none, QUIC's idle timeout alone).</param>
    [Theory]
    [InlineData(true, 10_000u)]
    [InlineData(false, 10_000u)]
    [InlineData(true, 0u)]
    [Requirement("RFC9001-6-1")]
    public unsafe void UpdatesItsKeysOnRequest(bool hq, uint timeoutMs)
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        string[] protocols = hq ? Hq : H3ClientTests.H3;
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, protocols);
        using var server = new TestServer(Answer, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(protocols);
        (AsmClient? made, int error) = AsmClient.ConnectQuic(server.Port, config, timeoutMs: timeoutMs);
        Assert.True(made is not null, $"connect: {error}");
        using AsmClient client = made;
        byte* connection = client.QuicBlock;
        Assert.Equal((0, 0), (QuicKeys.WritePhase(connection), QuicKeys.ReadPhase(connection)));
        Assert.Equal(0, client.UpdateKeys());
        Assert.Equal(1, QuicKeys.WritePhase(connection));
        Assert.Equal(HttpsServerTests.Pattern(100_000), client.Send("GET", "/?n=100000").Body);
        Assert.Equal((1, 1), (QuicKeys.WritePhase(connection), QuicKeys.ReadPhase(connection)));
    }

    /// <summary>
    /// A second update right after the first, with nothing sent between, stays refused - no packet of the new generation
    /// can have been acknowledged (RFC 9001 6.1-5#2) - and the call gives up at the connect's timeout_ms (here 300 ms),
    /// -ETIMEDOUT, the generation unchanged; once a request went and was answered under the first update, the next
    /// update is taken (after three PTOs, which the call waits out), the write phase back at 0.
    /// </summary>
    /// <remarks>
    /// A server that a busy machine holds up acknowledges late, and the client probes meanwhile, under the keys that it has. Then a packet of the new
    /// generation was acknowledged, and the second update is taken: only then, as the numbers say, and another connection shows the refusal. For the same
    /// reason the last update may take several calls: a probe timeout is what the client measured of its server, and three of them can be longer than
    /// one call waits. Each call waits, as the refused one shows. (Until 2026-12-27 the first connection and one call had to do.)
    /// </remarks>
    [Fact]
    [Requirement("RFC9001-6.1-5#2")]
    public unsafe void WaitsOutAnUpdateTheCoreRefuses()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, Hq);
        using var server = new TestServer(Answer, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        for (int left = 8; !RefusesTheSecond(server.Port, config, last: left == 1); left--)
        {
        }
    }

    /// <summary>One connection of <see cref="WaitsOutAnUpdateTheCoreRefuses"/>.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="config">The client's configuration.</param>
    /// <param name="last">This one has to show the refusal.</param>
    /// <returns>False: the server was so late that a probe allowed the second update, and there are connections left.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">An update was taken that should have been refused, or refused that should have been taken.</exception>
    private static unsafe bool RefusesTheSecond(int port, HttpsClientConfig config, bool last)
    {
        (AsmClient? made, int error) = AsmClient.ConnectQuic(port, config, timeoutMs: 300);
        Assert.True(made is not null, $"connect: {error}");
        using AsmClient client = made;
        byte* connection = client.QuicBlock;
        Assert.Equal(0, client.UpdateKeys());
        ulong first = QuicKeys.WriteFirstPn(connection);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        int second = client.UpdateKeys();
        if (second == 0 && !last)
        {
            long acknowledged = QuicLoss.PeerAcknowledged(connection, QuicLoss.Application);
            Assert.True(acknowledged >= (long)first, $"updated with {acknowledged} acknowledged, below {first}, the first of this generation");
            return false;
        }

        Assert.Equal(-110, second);                                         // -ETIMEDOUT
        Assert.True(watch.ElapsedMilliseconds >= 250, $"gave up after {watch.ElapsedMilliseconds} ms");
        Assert.Equal(1, QuicKeys.WritePhase(connection));
        Assert.Equal("hello /x", client.Send("GET", "/x").Text);
        int taken;
        watch.Restart();
        do
        {
            taken = client.UpdateKeys();
        }
        while (taken == -110 && watch.ElapsedMilliseconds < 10_000);
        Assert.Equal(0, taken);
        Assert.Equal(0, QuicKeys.WritePhase(connection));
        Assert.Equal("hello /y", client.Send("GET", "/y").Text);
        return true;
    }

    /// <summary>
    /// httpasm_client_update_keys' refusals: NULL -EINVAL; a client over TCP -EOPNOTSUPP (TLS 1.3's KeyUpdate is not
    /// the call's); a connection that ends while the call waits - the server stopped right after the connect, its
    /// close and HANDSHAKE_DONE both waiting in the socket - answers the end (-ECONNRESET), and the next call -ENOTCONN.
    /// </summary>
    [Fact]
    public void RefusesAnUpdateItCannotMake()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(-22, Native.ClientUpdateKeys(0));                       // -EINVAL
        using (var tcp = new TestServer(Answer, workers: 1))
        {
            using var plain = new AsmClient(tcp.Port);
            Assert.Equal(-95, plain.UpdateKeys());                         // -EOPNOTSUPP
        }

        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, Hq);
        var server = new TestServer(Answer, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(Hq);
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        server.Dispose();                                                   // its close goes before it returns
        Assert.Equal(-104, client.UpdateKeys());                            // -ECONNRESET: the server's close
        Assert.Equal(-107, client.UpdateKeys());                            // -ENOTCONN
    }

    /// <summary>
    /// hq-interop is chosen by exactly its own one-protocol list: a list of the same eleven octets naming another
    /// protocol - one that differs from "hq-interop" in its last octet, or in its first - leaves the client an HTTP/3
    /// one, which the server can tell before anything fails: the transport parameters of the client's first flight let
    /// it open eight unidirectional streams (HTTP/3's control and QPACK streams and some to spare), where an hq-interop
    /// client allows none. (The connect then fails, -EPROTO: the server chose a protocol that is not h3.)
    /// </summary>
    /// <param name="protocol">The look-alike, ten octets as "hq-interop" is.</param>
    [Theory]
    [InlineData("hq-interoX")]
    [InlineData("xq-interop")]
    public unsafe void SpeaksHqInteropForItsOwnListAlone(string protocol)
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((_, _) => { }, settings: null, protocols: [protocol]);
        using HttpsClientConfig config = H3ClientTests.ClientConfig([protocol]);
        (AsmClient? client, int error) = AsmClient.ConnectQuic(server.Port, config);
        client?.Dispose();
        Assert.Equal(-71, error);                                           // -EPROTO: not h3
        QuicParams seen = default;
        int read = -1;
        server.Do(s =>
        {
            (int answer, byte[]? raw) = TlsQuic.PeerParams(s.Connection.Tls);
            if (answer == 0 && raw is not null)
            {
                fixed (byte* p = raw)
                {
                    QuicParams parsed;
                    read = Native.QuicParamsRead(p, (nuint)raw.Length, 0, &parsed);
                    seen = parsed;
                }
            }
        });
        Assert.Equal(0, read);
        Assert.Equal(8ul, seen.InitialMaxStreamsUni);                       // HTTP/3's QC_UNIS, not hq-interop's 0
    }

    /// <summary>
    /// hq-interop is chosen by a configuration offering it alone: one offering "h3" beside it speaks HTTP/3 - against a
    /// server of both it runs HTTP/3 (our server chooses by its own order, which puts h3 first here), and against a
    /// server of hq-interop alone the connect fails with -EPROTO, as HTTP/3's client refuses any protocol not its own.
    /// </summary>
    [Fact]
    public unsafe void SpeaksHttp3WhenItOffersBoth()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig both = H3ClientTests.ServerConfig(tickets, ["h3", "hq-interop"]);
        using var server = new TestServer(Answer, workers: 1, edit: both.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig(["h3", "hq-interop"]);
        using (AsmClient client = H3ClientTests.Connect(server.Port, config))
        {
            byte* name;
            nuint length = Native.Tls13Alpn(Native.ClientTls(client.Handle), &name);
            Assert.Equal("h3", Encoding.ASCII.GetString(name, (int)length));
            ClientResult r = client.Send("GET", "/x");
            Assert.Equal((0, (byte)30), (r.Result, r.Version));
        }

        using var tickets2 = new TlsTickets();
        using QuicServerConfig hqOnly = H3ClientTests.ServerConfig(tickets2, Hq);
        using var hqServer = new TestServer(Answer, workers: 1, edit: hqOnly.Options());
        (AsmClient? refused, int error) = AsmClient.ConnectQuic(hqServer.Port, config);
        refused?.Dispose();
        Assert.Equal(-71, error);                                           // -EPROTO
    }
}
