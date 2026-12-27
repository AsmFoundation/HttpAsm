using System.Diagnostics;
using System.Net;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 9d) The C client over QUIC at the edges the coverage gate found no earlier test reaching: requests of every
/// shape the C ABI can give (a :scheme given, or given empty; an authority given empty; the methods that define content
/// sent without any; a field list past the client's first room), the connect's own edges (no timeout at all, a session
/// of no octets, a configuration TLS cannot start a hello with, a two-octet protocol other than h3), 0-RTT for every safe
/// method and none of the others, and the server's ends of things - its own streams reset, a QPACK instruction cut
/// across datagrams and many taken in rounds, our control stream stopped, closes of every kind (a transport error, the
/// idle timeout, one found while the client idles, one under a call that answered part of it, one after a breach of
/// ours), a server gone without a word, an empty datagram, no unidirectional stream allowed.
/// </summary>
public sealed class H3ClientEdgesTests
{
    /// <summary>HTTPASM_ERROR_RULE.</summary>
    private const int Rule = H3ClientTests.Rule;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-EPROTO: the client's answer when the server broke QUIC's rules, or chose another protocol.</summary>
    private const int Eproto = -71;

    /// <summary>-ECONNRESET: the server ended the connection, and HTTP/3 gave no code.</summary>
    private const int Econnreset = -104;

    /// <summary>-ENOTCONN: every send after the connection's end.</summary>
    private const int Enotconn = -107;

    /// <summary>-ETIMEDOUT.</summary>
    private const int Etimedout = -110;

    /// <summary>HTTPASM_REQUEST_EARLY_DATA, as the handler reads a request's flags.</summary>
    private const uint EarlyData = 0x0100;

    /// <summary>A well-formed answer: 200 with "ok", the FIN.</summary>
    /// <param name="s">The server.</param>
    /// <param name="r">The request.</param>
    private static void Ok(H3ScriptServer s, H3ScriptRequest r) =>
        s.Write(r.Stream, [.. s.Head(r.Stream, (":status", "200"), ("content-length", "2")), .. H3Wire.Frame(H3.Data, "ok"u8)]);

    /// <summary>Sends GET /ok and holds its answer to the well-formed one.</summary>
    /// <param name="client">The client.</param>
    private static void AssertOk(AsmClient client)
    {
        ClientResult ok = client.Send("GET", "/ok");
        Assert.Equal((0, 200, "ok"), (ok.Result, ok.Status, ok.Text));
    }

    /// <summary>The client's CONNECTION_CLOSE as the server took it: from the peer, of the code, and an application's
    /// close (frame 0x1d, EF_APPLICATION) - HTTP/3's codes are the application's (RFC 9114 8.1); (M4 step 9d, mutation
    /// testing's FA2) a transport close of the same number would be another error, as 0x0100-0x01ff are CRYPTO_ERROR's
    /// there.</summary>
    /// <param name="server">The server.</param>
    /// <param name="code">The code (an HTTP/3 code: H3Codes).</param>
    /// <exception cref="TimeoutException">No such close came within the wait.</exception>
    private static void AssertClosedWith(H3ScriptServer server, int code) =>
        server.Await(e => e.Kind == QuicApi.EventClosed && e.A == (ulong)code && (e.Flags & QuicApi.EfPeer) != 0
                          && (e.Flags & QuicApi.EfApplication) != 0, $"the client's application close with 0x{code:x}");

    /// <summary>A connect to the scripted server that must succeed.</summary>
    /// <param name="server">The server.</param>
    /// <param name="config">The client configuration.</param>
    /// <param name="timeoutMs">The connect's timeout_ms (each later wait's too).</param>
    /// <returns>The client.</returns>
    private static AsmClient Connect(H3ScriptServer server, HttpsClientConfig config, uint timeoutMs = 10000)
    {
        (AsmClient? client, int error) = AsmClient.ConnectQuic(server.Port, config, timeoutMs: timeoutMs);
        Assert.True(client is not null, $"httpasm_client_connect_quic: {error}");
        return client;
    }

    /// <summary>The shape test's handler: each request's body back, with the :scheme, the :authority and the
    /// content-length it came with ("none" for none).</summary>
    /// <param name="x">The exchange.</param>
    private static void Report(Exchange x) =>
        x.Respond(200, x.Body, ("x-scheme", x.Scheme ?? ""), ("x-authority", x.Authority ?? ""),
            ("x-content-length", x.Field("content-length") ?? "none"));

    /// <summary>
    /// Every shape of request the C ABI gives, against our server (whose handler says the :scheme, :authority and
    /// content-length each request came with): a :scheme given goes as given; one given with no octets (a pointer, length
    /// 0) is none - the client's https -; an authority given with no octets is none too - the connect's server name -;
    /// PUT, PATCH, DELETE, OPTIONS and TRACE in one httpasm_client_send_many, the first two with content-length 0 (they
    /// define content: RFC 9110 8.6), the others with none, unless the caller says that there is content (DELETE again, with
    /// HTTPASM_REQUEST_CONTENT_LENGTH); a body on a method that defines none (DELETE, GET) with its
    /// content-length all the same, and echoed; and a request of 4,100 fields, whose list outgrows the client's first room
    /// (128 KiB of records and names) - grown, then refused for the server's SETTINGS_MAX_FIELD_SECTION_SIZE (64 KiB),
    /// nothing sent - after which the connection serves the next.
    /// </summary>
    [Fact]
    public void SendsEachShapeOfRequest()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        using var server = new TestServer(Report, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        client.Scheme = "http";
        ClientResult given = client.Send("GET", "/");
        Assert.Equal((0, "http"), (given.Result, given.Field("x-scheme")));
        client.Scheme = "";
        Assert.Equal("https", client.Send("GET", "/").Field("x-scheme"));
        client.Scheme = null;
        client.Authority = "";
        Assert.Equal("localhost", client.Send("GET", "/").Field("x-authority"));
        client.Authority = "127.0.0.1";
        (string, string)[] none = [];
        (int result, ClientResult[] answers) = client.SendMany([("PUT", "/put", 0u, none), ("PATCH", "/patch", 0u, none),
            ("DELETE", "/delete", 0u, none), ("OPTIONS", "/options", 0u, none), ("TRACE", "/trace", 0u, none), ("DELETE", "/empty", Abi.RequestContentLength, none)]);
        Assert.Equal(0, result);
        Assert.All(answers, a => Assert.Equal((0, 200, ""), (a.Result, a.Status, a.Text)));
        Assert.Equal(["0", "0", "none", "none", "none", "0"], answers.Select(a => a.Field("x-content-length")));
        foreach (string method in new[] { "DELETE", "GET" })
        {
            ClientResult bodied = client.Send(method, "/bodied", "xyz");
            Assert.Equal((0, "xyz", "3"), (bodied.Result, bodied.Text, bodied.Field("x-content-length")));
        }

        (string, string)[] many = [.. Enumerable.Range(0, 4100).Select(_ => ("a", "1"))];
        Assert.Equal(ErrorRule.Of(ParseError.PeerFieldLimit), client.Send("GET", "/", "", 0, many).Result);        // unsent
        Assert.Equal(0, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// The connect's own edges: timeout_ms 0 (the handshake and every wait bounded by QUIC's idle timeout alone) connects
    /// and serves; a session given as a pointer of no octets is none (a full handshake); a configuration TLS cannot start
    /// a hello with - a trust store and no server name to hold the chain to - is refused before anything is sent
    /// (-EINVAL: there is no session to drop and try again without); a server choosing another two-octet protocol from
    /// the client's offer ("h2" beside "h3") is closed with no_application_protocol by the client (-EPROTO, RFC 9001 8.1).
    /// (M4 step 12a) Offering "h2" beside "h3" in the same handshake is RFC 9114 3.2-3's MAY.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-8.1-3#4", "RFC9114-3.2-3")]
    public unsafe void ConnectsAtTheEdgesOfItsArguments()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        using var server = new TestServer(H3ClientTests.Echo, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        (AsmClient? patient, int error) = AsmClient.ConnectQuic(server.Port, config, timeoutMs: 0);
        using (patient)
        {
            Assert.Equal(0, error);
            Assert.Equal(0, patient!.Send("GET", "/").Result);
        }

        // a session the engine cannot offer (octets no httpasm_quic_session_save wrote): dropped, the handshake full
        byte[] nonsense = [.. Enumerable.Range(0, 64).Select(i => (byte)(i * 37 + 11))];
        (AsmClient? fresh, int freshError) = AsmClient.ConnectQuic(server.Port, config, session: nonsense);
        using (fresh)
        {
            Assert.Equal(0, freshError);
            Assert.Equal(0, fresh!.Send("GET", "/").Result);
            Assert.Equal(0, Native.Tls13Resumed(Native.ClientTls(fresh.Handle), null));
        }

        var address = new HttpAsmAddress { Family = 2, Port = (ushort)server.Port };
        IPAddress.Loopback.GetAddressBytes().CopyTo(new Span<byte>(address.Address, 16));
        byte[] name = [.. "localhost"u8, 0];
        byte room = 0;
        fixed (byte* n = name)
        {
            int e = 0;
            nint handle = Native.ClientConnectQuic(&address, 10000, config.Pointer, n, &room, 0, &e);
            Assert.True(handle != 0, $"a session of no octets: {e}");
            Native.ClientClose(handle);
        }

        using (var trust = new NativeTrust())
        using (var validating = new HttpsClientConfig(H3ClientTests.H3, flags: TlsEngine.Quic, configure: c => c->Trust = trust.Store))
        {
            Assert.Equal(Einval, AsmClient.ConnectQuic(server.Port, validating, serverName: null).Error);
        }

        using var h2 = new H3ScriptServer(Ok, settings: [], protocols: ["h2"]);
        using HttpsClientConfig offersBoth = H3ClientTests.ClientConfig(["h3", "h2"]);
        Assert.Equal(Eproto, AsmClient.ConnectQuic(h2.Port, offersBoth).Error);
        h2.Await(e => e.Kind == QuicApi.EventClosed && e.A == 0x0178 && (e.Flags & QuicApi.EfPeer) != 0,
            "the client's no_application_protocol");
    }

    /// <summary>
    /// 0-RTT for every safe method (RFC 9110 9.2.1: GET, HEAD, OPTIONS, TRACE) and for none of the others (PATCH and
    /// DELETE wait for the handshake - replayable data, RFC 8470's advice that RFC 9114 10.9 makes HTTP/3's): one call of
    /// all six on a 0-RTT connect, the handler seeing the safe ones marked HTTPASM_REQUEST_EARLY_DATA and the others not.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-10.9-1")]
    public void SendsEachSafeMethodIn0Rtt()
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets, maxEarlyData: 0xFFFFFFFF);
        var seen = new System.Collections.Concurrent.ConcurrentDictionary<string, uint>();
        using var server = new TestServer(x =>
        {
            seen[x.Target] = x.Flags;
            H3ClientTests.Echo(x);
        }, workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        byte[]? session;
        using (AsmClient first = H3ClientTests.Connect(server.Port, config))
        {
            Assert.Equal(0, first.Send("GET", "/first").Result);
            session = HttpsClientTests.Session(first);
            Assert.NotNull(session);
        }

        (string, string)[] none = [];
        string[] safe = ["GET", "HEAD", "OPTIONS", "TRACE"], unsafeMethods = ["PATCH", "DELETE"];
        using (AsmClient early = H3ClientTests.Connect(server.Port, config, session))
        {
            (int result, ClientResult[] answers) = early.SendMany([.. safe.Concat(unsafeMethods).Select(m => (m, "/" + m, 0u, none))]);
            Assert.Equal(0, result);
            Assert.All(answers, a => Assert.Equal(200, a.Status));
        }

        Assert.All(safe, m => Assert.True((seen["/" + m] & EarlyData) != 0, $"{m} came in 0-RTT"));
        Assert.All(unsafeMethods, m => Assert.True((seen["/" + m] & EarlyData) == 0, $"{m} waited for the handshake"));
    }

    /// <summary>
    /// The server's own unidirectional streams reset (RFC 9114 6.2): one reset before any octet of it went (the client
    /// holds nothing for it), one reset after half its type (a slot holding no type yet, freed) - each no error, the
    /// connection serving the next request -, and the control stream reset, a critical stream's end: the client closes
    /// with H3_CLOSED_CRITICAL_STREAM (RFC 9114 6.2.1). Each step comes with a request's answer, the reset one request
    /// after the octets it follows: a stream's first octets and its reset in one datagram would arrive as the reset
    /// alone (the core's STREAM_RESET: "data held for it is dropped"), so each state the client must meet is sent - and
    /// read, the answer after it proving that - before the reset comes.
    /// </summary>
    /// <param name="name">The case.</param>
    [Theory]
    [InlineData("before-any-octet")]
    [InlineData("half-a-type")]
    [InlineData("control")]
    [Requirement("RFC9114-6.2.1-2#6")]
    public void FollowsTheResetsOfTheServersOwnStreams(string name)
    {
        Platform.RequireLinuxX64();
        ulong? cut = null;
        using var server = new H3ScriptServer((s, r) =>
        {
            switch (r.Path)
            {
                case "/open-and-reset":
                    long fresh = s.Connection.OpenStream(unidirectional: true);
                    Assert.True(fresh >= 0, "a unidirectional stream");
                    Assert.Equal(0, s.Connection.ResetStream((ulong)fresh, H3Codes.NoError));
                    break;
                case "/half-a-type":
                    cut = s.OpenUni([0x40]);                                // the first octet of a two-octet type
                    break;
                case "/reset-half":
                    Assert.Equal(0, s.Connection.ResetStream(cut!.Value, H3Codes.NoError));
                    break;
                case "/reset-control":
                    Assert.Equal(0, s.Connection.ResetStream(s.Control!.Value, H3Codes.NoError));
                    return;                                                 // no answer: the client's close ends it
            }

            Ok(s, r);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        AssertOk(client);                                                   // the control stream's opening read
        switch (name)
        {
            case "before-any-octet":
                Assert.Equal(0, client.Send("GET", "/open-and-reset").Result);
                AssertOk(client);
                break;
            case "half-a-type":
                Assert.Equal(0, client.Send("GET", "/half-a-type").Result);
                Assert.Equal(0, client.Send("GET", "/reset-half").Result);
                AssertOk(client);
                break;
            default:
                Assert.Equal(CodeError.Broken(H3Codes.ClosedCriticalStream), client.Send("GET", "/reset-control").Result);
                AssertClosedWith(server, H3Codes.ClosedCriticalStream);
                break;
        }
    }

    /// <summary>
    /// (M5's client, C4g) An answer of 512 KiB whose first packet the network loses, every copy of it, until the client acknowledged 500,000 octets
    /// behind it: the client holds them, as its flow control let them come (RFC 9000 2.2), and answers whole once the first octets
    /// came.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-2")]
    public void HoldsAnAnswerBehindALostPacket()
    {
        Platform.RequireLinuxX64();
        byte[] body = HttpsServerTests.Pattern(512 * 1024);
        FirstLost? lost = null;
        using var server = new H3ScriptServer((s, r) =>
        {
            lost = new FirstLost(s.Connection, false, r.Stream, 500_000);
            s.LoseSent = lost.Judge;
            s.Write(r.Stream, [.. s.Head(r.Stream, (":status", "200")), .. H3Wire.Frame(0, body)]);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        ClientResult answer = client.Send("GET", "/large");
        Assert.True(answer.Result == 0, $"{answer.Result}: {server.Describe()}");
        Assert.True(body.AsSpan().SequenceEqual(answer.Body), $"the body differs at {body.AsSpan().CommonPrefixLength(answer.Body)}");
        Assert.True(lost is { Passed: true, Lost: > 0 }, $"{lost?.Lost} lost, passed: {lost?.Passed}");
    }

    /// <summary>
    /// QPACK's encoder stream through the client's tail: a hundred Set Dynamic Table Capacity 0 instructions in one write
    /// - more than the tail's 64 octets: taken in rounds, every one allowed - and the connection serves; an instruction
    /// cut across two requests' answers (Set Dynamic Table Capacity's first octet, 0x3F, with one; then 0x00 - capacity
    /// 31 - with the next) waits in the tail, nothing of it taken, and once whole is refused - past our table of 0 octets:
    /// QPACK_ENCODER_STREAM_ERROR (RFC 9204 4.3.1). Its halves go with two answers, not two writes in a row, so the
    /// first is read before the second is sent: two writes in a row could share a datagram (the server's pacer).
    /// </summary>
    /// <param name="name">The case.</param>
    [Theory]
    [InlineData("in-rounds")]
    [InlineData("rounds-to-the-end")]
    [InlineData("cut-in-two")]
    [Requirement("RFC9204-4.3.1-3#2")]
    public void TakesQpackInstructionsAsTheyCome(string name)
    {
        Platform.RequireLinuxX64();
        ulong? encoder = null;
        using var server = new H3ScriptServer((s, r) =>
        {
            switch (r.Path)
            {
                case "/rounds":
                    s.OpenUni([.. H3Wire.Varint(H3.EncoderStream), .. Enumerable.Repeat((byte)0x20, 100)]);
                    break;
                case "/rounds-end":
                    // 99 capacities of 0, then one of 1, past our table: the refusal sits past the tail's first rounds,
                    // so only a client that takes every octet of the write finds it
                    s.OpenUni([.. H3Wire.Varint(H3.EncoderStream), .. Enumerable.Repeat((byte)0x20, 99), 0x21]);
                    return;                                                 // no answer: the client's close ends it
                case "/first-half":
                    encoder = s.OpenUni([.. H3Wire.Varint(H3.EncoderStream), 0x3F]);
                    break;
                case "/second-half":
                    s.Write(encoder!.Value, [0x00], fin: false);
                    return;                                                 // no answer: the client's close ends it
            }

            Ok(s, r);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        if (name == "in-rounds")
        {
            Assert.Equal(0, client.Send("GET", "/rounds").Result);
            AssertOk(client);
            return;
        }

        if (name == "rounds-to-the-end")
        {
            Assert.Equal(CodeError.Broken(H3Codes.QpackEncoderStreamError), client.Send("GET", "/rounds-end").Result);
            AssertClosedWith(server, H3Codes.QpackEncoderStreamError);
            return;
        }

        Assert.Equal(0, client.Send("GET", "/first-half").Result);
        Assert.Equal(CodeError.Broken(H3Codes.QpackEncoderStreamError), client.Send("GET", "/second-half").Result);
        AssertClosedWith(server, H3Codes.QpackEncoderStreamError);
    }

    /// <summary>
    /// The server stopping our control stream (STOP_SENDING on stream 2: a control stream may not end, RFC 9114 6.2.1):
    /// the client closes with H3_CLOSED_CRITICAL_STREAM, the request in flight answering that.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-6.2.1-2#6")]
    public void ClosesWhenTheServerStopsItsControlStream()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) => Assert.Equal(0, s.Connection.StopStream(2, H3Codes.NoError)), settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        Assert.Equal(CodeError.Broken(H3Codes.ClosedCriticalStream), client.Send("GET", "/").Result);
        AssertClosedWith(server, H3Codes.ClosedCriticalStream);
        Assert.Equal(Enotconn, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// The connection's ends as the client reports them: the server's close with a transport error (PROTOCOL_VIOLATION,
    /// not HTTP/3's: -ECONNRESET); QUIC's idle timeout - the server's 300 ms, and no timeout_ms of the client's to end the
    /// wait first - (-ETIMEDOUT); a close that comes while the client idles, found by the next call's first round
    /// (-ENOTCONN, nothing sent, and again); a close under a call that answered one request of two (that answer
    /// kept, the other the close's code); a breach of the server's followed by its close in the same flight - the client's
    /// own end stands (H3_FRAME_UNEXPECTED), the close changing nothing; the server's stateless reset (RFC 9000 10.3: the token its
    /// transport parameters gave, at a datagram's end) under a request (-ECONNRESET); and (C5) a GOAWAY that comes while
    /// the client idles and takes no more requests (RFC 9114 5.2: -ENOTCONN, nothing sent, the connection closed), and a
    /// server that refuses the client behind the handshake, before any request: with its alert's code, which a new
    /// connection would only hear again.
    /// </summary>
    /// <param name="name">The case.</param>
    [Theory]
    [InlineData("transport-error")]
    [InlineData("idle-timeout")]
    [InlineData("while-idle")]
    [InlineData("under-a-call")]
    [InlineData("under-a-call-by-a-large-code")]
    [InlineData("after-a-breach")]
    [InlineData("stateless-reset")]
    [InlineData("goaway-while-idle")]
    [InlineData("refused-behind-the-handshake")]
    public void ReportsHowTheConnectionEnded(string name)
    {
        Platform.RequireLinuxX64();
        QuicParams parameters = QuicSide.DefaultParams();
        parameters.MaxIdleTimeout = name == "idle-timeout" ? 300ul : 30_000ul;
        int heard = 0;
        using var server = new H3ScriptServer((s, r) =>
        {
            Interlocked.Increment(ref heard);
            switch (name)
            {
                case "transport-error":
                    Assert.Equal(0, s.Connection.Close(0x0A, application: false));
                    break;
                case "idle-timeout":
                    break;                                                  // never answered
                case "stateless-reset":
                    s.SendStatelessReset();                                 // the request's answer
                    break;
                case "under-a-call" or "under-a-call-by-a-large-code" when r.Path == "/b":
                    // /a's answer out first: a connection that closes sends nothing it had queued but the close
                    s.Flush();
                    Assert.Equal(0, s.Connection.Close(name == "under-a-call" ? H3Codes.NoError : 1UL << 40, application: true));
                    break;
                case "after-a-breach":
                    // the breach (DATA before any head: H3_FRAME_UNEXPECTED) in one datagram, the close in the next: the
                    // client drains both in one round, its own end named first
                    s.Write(r.Stream, [.. H3Wire.Frame(H3.Data, "early"u8), .. s.Head(r.Stream, (":status", "200"))], fin: false);
                    s.Flush();
                    Assert.Equal(0, s.Connection.Close(H3Codes.NoError, application: true));
                    break;
                default:
                    Ok(s, r);
                    break;
            }
        }, settings: [], parameters: parameters);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config, timeoutMs: name == "idle-timeout" ? 0u : 10000u);
        switch (name)
        {
            case "transport-error":
            case "stateless-reset":
                Assert.Equal(Econnreset, client.Send("GET", "/").Result);
                break;
            case "idle-timeout":
                var clock = Stopwatch.StartNew();
                Assert.Equal(Etimedout, client.Send("GET", "/").Result);
                Assert.InRange(clock.ElapsedMilliseconds, 200, 5000);
                break;
            case "while-idle":
                AssertOk(client);
                server.Do(s =>
                {
                    Assert.Equal(0, s.Connection.Close(H3Codes.NoError, application: true));
                    s.Flush();
                });
                Pause.AtLeast(200);
                Assert.Equal(Enotconn, client.Send("GET", "/").Result);
                Assert.Equal(1, heard);
                break;
            case "goaway-while-idle":
                AssertOk(client);
                server.Do(s =>
                {
                    s.Write(s.Control!.Value, H3Wire.Value(H3.Goaway, 4), fin: false);      // (stream 0 was the request it answered)
                    s.Flush();
                });
                Pause.AtLeast(200);
                Assert.Equal(Enotconn, client.Send("GET", "/").Result);
                AssertClosedWith(server, H3Codes.NoError);
                Assert.Equal(1, heard);
                break;
            case "refused-behind-the-handshake":
                server.Do(s =>
                {
                    Assert.Equal(0, s.Connection.Close(0x100 + 116, application: false));   // CRYPTO_ERROR: certificate_required
                    s.Flush();
                });
                Pause.AtLeast(200);
                Assert.Equal(-(0x1000 + 0x100 + 116), client.Send("GET", "/").Result);      // HTTPASM_ERROR_TLS_ALERT, _PEER
                Assert.Equal(0, heard);
                break;
            case "under-a-call":
            case "under-a-call-by-a-large-code":
                (string, string)[] none = [];
                (int result, ClientResult[] answers) = client.SendMany([("GET", "/a", 0u, none), ("GET", "/b", 0u, none)]);
                int ended = name == "under-a-call" ? CodeError.Ended(H3Codes.NoError) : CodeError.Ended(1UL << 40);  // (told as HTTPASM_ERROR_CODE_OTHER)
                Assert.Equal(ended, result);
                Assert.Equal((0, "ok"), (answers[0].Result, answers[0].Text));
                Assert.Equal(ended, answers[1].Result);
                break;
            default:
                Assert.Equal(CodeError.Broken(H3Codes.FrameUnexpected), client.Send("GET", "/").Result);
                break;
        }

        Assert.Equal(Enotconn, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// A server gone without a word (its socket closed, no CONNECTION_CLOSE): the client's datagrams meet ICMP port
    /// unreachable, which its connected socket reports - after the handshake it proves nothing the connection's own
    /// timers would not, so it is ignored, and the send ends at timeout_ms without a datagram (-ETIMEDOUT). And an answer
    /// that completes while the request's own octets are still unacknowledged - an early answer to a 1 MiB POST - leaves
    /// the request's block to the close, which frees it.
    /// </summary>
    [Fact]
    public void OutlivesAServerThatVanished()
    {
        Platform.RequireLinuxX64();
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        var gone = new H3ScriptServer(Ok, settings: []);
        using (AsmClient client = Connect(gone, config, timeoutMs: 300))
        {
            AssertOk(client);
            gone.Dispose();
            var clock = Stopwatch.StartNew();
            Assert.Equal(Etimedout, client.Send("GET", "/ok").Result);
            Assert.InRange(clock.ElapsedMilliseconds, 250, 5000);
        }

        using var early = new H3ScriptServer(Ok, settings: [], early: true);
        using AsmClient poster = Connect(early, config);
        ClientResult answered = poster.Send("POST", "/", new byte[1 << 20]);
        Assert.Equal((0, "ok"), (answered.Result, answered.Text));
    }

    /// <summary>
    /// (M5's client, C4g) A server that breaks QUIC's own rules, below HTTP/3's - a frame of a type no one defined (RFC 9000 12.4) -: the client's
    /// transport closes the connection with FRAME_ENCODING_ERROR, the request under way ends -EPROTO, and a later one finds no connection.
    /// </summary>
    [Fact]
    public void ClosesWhatBreaksQuicsOwnRules()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            if (r.Path == "/ok")
            {
                Ok(s, r);
                return;
            }

            s.Forge([0x21]);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        AssertOk(client);
        Assert.Equal(Eproto, client.Send("GET", "/").Result);
        server.Await(e => e.Kind == QuicApi.EventClosed && e.A == 0x07 && (e.Flags & QuicApi.EfPeer) != 0 && (e.Flags & QuicApi.EfApplication) == 0,
            "the client's transport close with FRAME_ENCODING_ERROR");
        Assert.Equal(Enotconn, client.Send("GET", "/ok").Result);
    }

    /// <summary>
    /// timeout_ms bounds each wait for a datagram, not a call or an answer (httpasm.h: "no datagram from it for that
    /// long"): an answer whose DATA comes in five pieces 300 ms apart, 1,500 ms in all, completes under a timeout of
    /// 1,000 ms - every piece starts the wait again - and one whose pieces stop is cut off by it (-ETIMEDOUT). Each
    /// answer's pieces are timed from the moment the script took its request (<see cref="AwaitRequest"/>), and each gap
    /// leaves 700 ms of the timeout to spare: CI run 48292673837 timed 150 ms gaps under a 300 ms timeout from the send's
    /// start, and on a loaded runner the request had not reached the script by the first piece.
    /// </summary>
    [Fact]
    public async Task WaitsForEachPieceOfASlowAnswer()
    {
        Platform.RequireLinuxX64();
        ulong? slow = null;
        using var server = new H3ScriptServer((s, r) =>
        {
            if (r.Path != "/slow" && r.Path != "/stops")
            {
                Ok(s, r);
                return;
            }

            s.Write(r.Stream, s.Head(r.Stream, (":status", "200"), ("content-length", "5")), fin: false);
            slow = r.Stream;
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config, timeoutMs: 1000);
        AssertOk(client);
        Task<ClientResult> answer = OwnThread.Run(() => client.Send("GET", "/slow"));
        ulong stream = AwaitRequest(server, () => slow);
        for (int i = 0; i < 5; i++)
        {
            Pause.AtLeast(300);
            server.Do(s =>
            {
                s.Write(stream, H3Wire.Frame(H3.Data, [(byte)('a' + i)]), fin: i == 4);
                s.Flush();
            });
        }

        ClientResult whole = await answer;
        Assert.Equal((0, 200, "abcde"), (whole.Result, whole.Status, whole.Text));
        server.Do(_ => slow = null);
        Task<ClientResult> cut = OwnThread.Run(() => client.Send("GET", "/stops"));
        stream = AwaitRequest(server, () => slow);
        Pause.AtLeast(300);
        server.Do(s =>
        {
            s.Write(stream, H3Wire.Frame(H3.Data, "a"u8), fin: false);
            s.Flush();
        });
        Assert.Equal(Etimedout, (await cut).Result);
    }

    /// <summary>Waits until the script took a request whose stream it records - the record read under the server's lock,
    /// as the script sets it on the server's thread.</summary>
    /// <param name="server">The server.</param>
    /// <param name="stream">Reads the script's record (null until the request came).</param>
    /// <returns>The request's stream.</returns>
    /// <exception cref="TimeoutException">No request reached the script within 5 s.</exception>
    private static ulong AwaitRequest(H3ScriptServer server, Func<ulong?> stream)
    {
        long giveUp = Environment.TickCount64 + 5000;
        while (true)
        {
            ulong? seen = null;
            server.Do(_ => seen = stream());
            if (seen is not null)
            {
                return seen.Value;
            }

            if (Environment.TickCount64 > giveUp)
            {
                throw new TimeoutException("no request reached the script within 5 s");
            }

            Pause.AtLeast(2);
        }
    }

    /// <summary>
    /// Each of the server's unidirectional streams that ends gives its place back (qc_uni_data's slot, one of eight -
    /// our initial_max_streams_uni): sixteen streams of half a type each, ended (a stream that ends before its type is
    /// whole is tolerated: RFC 9114 6.2-10), four with each of four answers - more than eight in all, possible only as
    /// the client's MAX_STREAMS returns the credit of those that ended - and the connection serves throughout. (M4 step
    /// 9d, mutation testing's U10) Ended by their FIN, or reset after their octet arrived (flushed first: a stream's first
    /// octets and its reset in one datagram arrive as the reset alone, which no slot was made for) - each way frees it.
    /// </summary>
    /// <param name="reset">The streams end by RESET_STREAM (else by their FIN).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9114-6.2-10")]
    public void FreesThePlaceOfEachStreamThatEnds(bool reset)
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            if (r.Path == "/four")
            {
                for (int i = 0; i < 4; i++)
                {
                    if (reset)
                    {
                        ulong stream = s.OpenUni([0x40]);
                        s.Flush();
                        Assert.Equal(0, s.Connection.ResetStream(stream, H3Codes.NoError));
                    }
                    else
                    {
                        s.OpenUni([0x40], fin: true);
                    }
                }
            }

            Ok(s, r);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        AssertOk(client);
        for (int round = 0; round < 4; round++)
        {
            ClientResult r = client.Send("GET", "/four");
            Assert.True(r.Result == 0, $"round {round}: {r.Result} (server failure: {server.Failure?.Message})");
            AssertOk(client);
        }
    }

    /// <summary>
    /// A connection a TLS alert ends forgets its saved session, as over TCP (httpasm.h, httpasm_client_session; RFC 9846
    /// 6: such a session's PSKs "SHOULD be discarded"): the server's tickets saved first, then its CONNECTION_CLOSE of
    /// CRYPTO_ERROR + internal_error (RFC 9001 4.8: 0x0100 + the alert) - the call answering that alert as the server's
    /// (-(HTTPASM_ERROR_TLS_ALERT + HTTPASM_ERROR_TLS_PEER + 80)) - and the session is gone.
    /// </summary>
    [Fact]
    public void ForgetsItsSessionAfterAnAlert()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            if (r.Path == "/alert")
            {
                Assert.Equal(0, s.Connection.Close(0x0100 + 80, application: false));
                return;
            }

            Ok(s, r);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        AssertOk(client);
        AssertOk(client);
        Assert.NotNull(HttpsClientTests.Session(client));
        Assert.Equal(-(0x1000 + 0x0100 + 80), client.Send("GET", "/alert").Result);
        Assert.Null(HttpsClientTests.Session(client));
    }

    /// <summary>A HEADERS frame after the trailers: nothing may follow a trailer section (RFC 9114 4.1), so the client
    /// closes the connection with H3_FRAME_UNEXPECTED (RFC9114-4.1-7) - as for DATA after them.</summary>
    [Fact]
    [Requirement("RFC9114-4.1-7")]
    public void ClosesForAHeadAfterTheTrailers()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            ulong id = r.Stream;
            s.Write(id, [.. s.Head(id, (":status", "200")), .. H3Wire.Frame(H3.Data, "ok"u8), .. s.Head(id, ("x-trailer", "1")),
                .. s.Head(id, ("x-more", "1"))], fin: false);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        Assert.Equal(CodeError.Broken(H3Codes.FrameUnexpected), client.Send("GET", "/").Result);
        AssertClosedWith(server, H3Codes.FrameUnexpected);
    }

    /// <summary>
    /// A server that answers the client's first flight with Version Negotiation listing no version the client speaks (an
    /// unknown one and a reserved one: RFC 9000 6.2, the attempt abandoned) refuses the connect (-ECONNREFUSED). It
    /// answers twice: the first leaves the connection draining with CLOSED told (ha_quic_drain); the second, when qc_run's
    /// drain loop reads it in the same round, meets that draining connection and is dropped - the core answers 0 for it,
    /// not -1: only httpasm_quic_expire closes a connection, and qc_run's wait ends at the CLOSED before any expire
    /// (tests/coverage/unreachable.tsv's qc_run js .gone); read later, it is never read at all.
    /// </summary>
    [Fact]
    public async Task RefusesAServerOfNoVersionInCommon()
    {
        Platform.RequireLinuxX64();
        using var socket = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork, System.Net.Sockets.SocketType.Dgram,
            System.Net.Sockets.ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)socket.LocalEndPoint!).Port;
        Task<long> responder = OwnThread.Run(() => Negotiate(socket));
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        Assert.Equal(-111, AsmClient.ConnectQuic(port, config, timeoutMs: 5000).Error);   // -ECONNREFUSED
        Assert.True(await responder > 0, "the Version Negotiation was made");
    }

    /// <summary>RefusesAServerOfNoVersionInCommon's responder: the client's first datagram read, a Version Negotiation of
    /// version 5 (no version anyone speaks) and a reserved one made for it (httpasm_quic_version_negotiation), and sent
    /// back twice (the second to a connection draining already).</summary>
    /// <param name="socket">The responder's bound socket.</param>
    /// <returns>The packet's octets (-1: the library made none; 0: no datagram came).</returns>
    internal static unsafe long Negotiate(System.Net.Sockets.Socket socket)
    {
        byte[] buffer = new byte[65536];
        byte[] answer = new byte[1500];
        if (!socket.Poll(5_000_000, System.Net.Sockets.SelectMode.SelectRead))
        {
            return 0;
        }

        EndPoint from = new IPEndPoint(IPAddress.Any, 0);
        int n = socket.ReceiveFrom(buffer, ref from);
        long length;
        uint unknown = 5;
        fixed (byte* d = buffer)
        fixed (byte* a = answer)
        {
            QuicHeaderView view;
            if (Native.QuicHeader(d, (nuint)n, 0, &view) != 0)
            {
                return -1;
            }

            length = Native.QuicVersionNegotiation(&view, (nuint)n, &unknown, 1, 0x1a2a3a4a, a, (nuint)answer.Length);
        }

        if (length > 0)
        {
            socket.SendTo(answer[..(int)length], from);
            socket.SendTo(answer[..(int)length], from);
        }

        return length;
    }

    /// <summary>An empty DATA frame carries no content (RFC 9114 7.2.1), so it may come where none may: in a 204 and in
    /// HEAD's answer (whose content-length says the GET's), each taken whole.</summary>
    [Fact]
    public void TakesEmptyDataWhereNoContentMayCome()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            ulong id = r.Stream;
            byte[] head = r.Path == "/no-content" ? s.Head(id, (":status", "204")) : s.Head(id, (":status", "200"), ("content-length", "5"));
            s.Write(id, [.. head, .. H3Wire.Frame(H3.Data, []), .. H3Wire.Frame(H3.Data, [])]);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        ClientResult noContent = client.Send("GET", "/no-content");
        Assert.Equal((0, 204, ""), (noContent.Result, noContent.Status, noContent.Text));
        ClientResult head = client.Send("HEAD", "/head");
        Assert.Equal((0, 200, ""), (head.Result, head.Status, head.Text));
    }

    /// <summary>An empty datagram from the server's address (no packet in it: the socket hands it over all the same) is
    /// passed over, and the answer after it read.</summary>
    [Fact]
    public void PassesOverAnEmptyDatagram()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            s.SendRaw([]);
            Ok(s, r);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        AssertOk(client);
    }

    /// <summary>A server that allows the client no unidirectional stream (initial_max_streams_uni 0) leaves HTTP/3 no
    /// control stream (RFC 9114 6.2.1): the client closes with H3_GENERAL_PROTOCOL_ERROR - as our server answers a client
    /// that does the same - and the connect fails with that code. The close comes at the handshake's end, before it is
    /// confirmed: in Handshake packets it goes as APPLICATION_ERROR (0x0c, RFC 9000 10.2.3: an application's code is not
    /// shown there), in 1-RTT ones as itself, and the server takes whichever packet its datagram holds first.</summary>
    [Fact]
    public void RefusesAServerThatAllowsNoControlStream()
    {
        Platform.RequireLinuxX64();
        QuicParams parameters = QuicSide.DefaultParams();
        parameters.InitialMaxStreamsUni = 0;
        using var server = new H3ScriptServer(Ok, settings: [], parameters: parameters);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        Assert.Equal(CodeError.Broken(H3Codes.GeneralProtocolError), AsmClient.ConnectQuic(server.Port, config).Error);
        server.Await(e => e.Kind == QuicApi.EventClosed && (e.Flags & QuicApi.EfPeer) != 0
                          && (e.A == H3Codes.GeneralProtocolError || e.A == 0x0c), "the client's close");
    }

    /// <summary>
    /// (Mutation testing's C4) The client offers QUIC version 2 beside version 1 (RFC 9369), against our server: one that
    /// speaks version 2 alone answers the client's version 1 Initial with Version Negotiation (RFC 9000 6), which the client
    /// follows only because version 2 is among its own - a client of version 1 alone would find no version in common and
    /// give up (-ECONNREFUSED) -; one that prefers version 2 takes the connection there by a compatible switch (RFC 9368,
    /// its version_information read). Either way the connection serves the request - an HTTP/3 server of more than one
    /// QUIC version (RFC 9369 4's SHOULD), and a client of more than one.
    /// </summary>
    /// <param name="v1Too">Whether the server takes version 1 too, after 2 (the compatible switch); else 2 alone (Version
    /// Negotiation).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9369-4-1")]
    public unsafe void OffersVersionTwo(bool v1Too)
    {
        Platform.RequireLinuxX64();
        using var tickets = new TlsTickets();
        tickets.UseRealTime();
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3, tlsSettings: tickets.ServerSettings(0), configure: c =>
        {
            c->Versions[0] = QuicApi.V2;
            c->Versions[1] = v1Too ? QuicApi.V1 : 0;
        });
        Assert.Equal(0, quic.Answer);
        using var server = new TestServer(x => x.Respond(200, "ok"u8.ToArray()), workers: 1, edit: quic.Options());
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        (AsmClient? connected, int error) = AsmClient.ConnectQuic(server.Port, config, timeoutMs: 5000);
        Assert.True(connected is not null, $"httpasm_client_connect_quic: {error}");
        using AsmClient client = connected;
        ClientResult r = client.Send("GET", "/");
        Assert.Equal((0, 200, "ok"), (r.Result, r.Status, r.Text));
    }

    /// <summary>
    /// (M4 step 9d, found by mutation testing's C4) A server preferring version 2, over a real socket: it acknowledges the
    /// client's first datagram in version 1 before the second datagram of the client's first flight came - it cannot
    /// choose a version before it has the whole ClientHello - and then switches; the client switches with it (RFC 9369
    /// 4: an acknowledgment alone in the original version settles nothing; the core's QF_VERSION_SET) and the handshake
    /// completes in version 2, as the server's CONNECTED names it. Before the fix the client dropped every version 2
    /// packet after that acknowledgment, and the connect timed out.
    /// </summary>
    [Fact]
    public void FollowsAServerThatSwitchesAfterAcknowledging()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer(Ok, settings: [], versions: [QuicApi.V2, QuicApi.V1]);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config, timeoutMs: 5000);
        AssertOk(client);
        Assert.Equal(QuicApi.V2, server.Await(e => e.Kind == QuicApi.EventConnected, "the server's CONNECTED").A);
    }

    /// <summary>
    /// (Mutation testing's C11) A response head as large as the client allows (its SETTINGS_MAX_FIELD_SECTION_SIZE, 64
    /// KiB): a field of 60,000 octets is decoded into the client's room for a head's strings - made at the connect for a
    /// section of that size, and never grown on the way in - and handed back whole. A smaller room refuses such a head as
    /// too large, a refusal the server's own limit never asked for.
    /// </summary>
    [Fact]
    public void TakesAHeadAsLargeAsItAllows()
    {
        Platform.RequireLinuxX64();
        string large = new('v', 60000);
        using var server = new H3ScriptServer((s, r) => s.Write(r.Stream,
            [.. s.Head(r.Stream, (":status", "200"), ("x-large", large), ("content-length", "2")), .. H3Wire.Frame(H3.Data, "ok"u8)]),
            settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        ClientResult r = client.Send("GET", "/large");
        Assert.Equal((0, 200, "ok"), (r.Result, r.Status, r.Text));
        Assert.Equal(large, r.Field("x-large"));
    }

    /// <summary>
    /// (Mutation testing's F1, F2) A client freed while its connection is sound closes it first (httpasm_client_free):
    /// its CONNECTION_CLOSE - H3_NO_ERROR, an application's close - is flushed before the client's memory goes, so the
    /// server learns of the end at once, not from its idle timeout (30 s) - which, as the close would come from the server
    /// itself, would not carry the peer's flag this waits for.
    /// </summary>
    [Fact]
    public void ClosesItsConnectionWhenFreed()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer(Ok, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        AsmClient client = Connect(server, config);
        AssertOk(client);
        client.Dispose();
        AssertClosedWith(server, H3Codes.NoError);
    }

    /// <summary>
    /// (Mutation testing's SL5) The call returns as its last request settles: a request's outcome ends the exchange's wait
    /// itself (qc_slot_settle's QC_PROGRESS), not the next event that happens to come. An answer of 100,000 octets spans
    /// many packets; the server acknowledges the request with the first, so the packet that completes the answer brings
    /// no acknowledgment of ours - nothing else would end the wait before the connect's per-wait bound (10 s here) ran out,
    /// and the call must return well within it.
    /// </summary>
    [Fact]
    public void ReturnsOnceItsLastAnswerCame()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            byte[] body = new byte[100000];
            s.Write(r.Stream, [.. s.Head(r.Stream, (":status", "200"), ("content-length", "100000")), .. H3Wire.Frame(H3.Data, body)]);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config, timeoutMs: 10000);
        Assert.Equal(0, client.Send("GET", "/warm").Result);                 // (the handshake's own work out of the way)
        var clock = Stopwatch.StartNew();
        ClientResult r = client.Send("GET", "/big");
        Assert.Equal((0, 200, 100000), (r.Result, r.Status, r.Body.Length));
        Assert.True(clock.ElapsedMilliseconds < 3000, $"the call took {clock.ElapsedMilliseconds} ms");
    }

    /// <summary>
    /// (Written for mutation testing's D12, which it does not reach: see client_quic.asm's note at qc_request_data's
    /// settled check.) A request settled is read no more: what its stream brings after - here a valid head and body
    /// behind the malformed head that failed it, in datagrams of their own - is dropped (the stream stopped and reset at
    /// the failure, the core drops its octets after), so it can neither settle the request twice - one fewer to wait for
    /// than there are - nor fail the connection for frames after the end. The other request of the call, answered after
    /// those frames came, is answered as itself.
    /// </summary>
    [Fact]
    public void ReadsASettledRequestNoMore()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            if (r.Path == "/bad")
            {
                s.Write(r.Stream, s.Head(r.Stream, ("x-only", "1")), fin: false);       // no :status: malformed
                s.Flush();
                s.Write(r.Stream, [.. s.Head(r.Stream, (":status", "200"), ("content-length", "2")), .. H3Wire.Frame(H3.Data, "no"u8)]);
                s.Flush();
                return;
            }

            Ok(s, r);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        (string, string)[] none = [];
        (int result, ClientResult[] answers) = client.SendMany([("GET", "/bad", 0u, none), ("GET", "/ok", 0u, none)]);
        Assert.Equal([-(Rule + 35), 0], answers.Select(a => a.Result));
        Assert.Equal(-(Rule + 35), result);
        Assert.Equal((200, "ok"), (answers[1].Status, answers[1].Text));
        AssertOk(client);
    }

    /// <summary>
    /// (Mutation testing's D9) httpasm_client_limit's max_response bounds an answer that names no content-length too:
    /// each frame's payload is counted as it begins (qc_request_data's .count) - a head of :status alone, then DATA
    /// frames of 600 octets -, and the second DATA, which takes the answer past 1,000 octets, fails the request
    /// (-EMSGSIZE, its stream cancelled) before its octets are kept; the connection serves the next request.
    /// </summary>
    [Fact]
    public void BoundsAnAnswerThatNamesNoLength()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            if (r.Path == "/long")
            {
                byte[] data = H3Wire.Frame(H3.Data, new byte[600]);
                s.Write(r.Stream, [.. s.Head(r.Stream, (":status", "200")), .. data, .. data, .. data]);
                return;
            }

            Ok(s, r);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        client.Limit(1000, 0);
        Assert.Equal(-90, client.Send("GET", "/long").Result);              // -EMSGSIZE
        AssertOk(client);
    }

    /// <summary>
    /// (Mutation testing's B8) An answer whose content-length passes max_response fails at its head (qc_section_done:
    /// -EMSGSIZE, its stream cancelled) - before any of its octets is sent, not when its first DATA begins: here the
    /// server sends the head alone and never the body, and the call answers at once, well within total_ms (2 s), which a
    /// client that waited for the body to count it would spend whole and answer -ETIMEDOUT.
    /// </summary>
    [Fact]
    public void RefusesAnAnswerAtItsHeadWhenItsLengthIsPastTheBound()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            if (r.Path == "/promise")
            {
                s.Write(r.Stream, s.Head(r.Stream, (":status", "200"), ("content-length", "5000")), fin: false);
                return;
            }

            Ok(s, r);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        client.Limit(1000, 2000);
        var clock = Stopwatch.StartNew();
        Assert.Equal(-90, client.Send("GET", "/promise").Result);           // -EMSGSIZE
        Assert.True(clock.ElapsedMilliseconds < 1000, $"the refusal took {clock.ElapsedMilliseconds} ms");
        client.Limit(0, 0);
        AssertOk(client);
    }

    /// <summary>
    /// (Mutation testing's FA4) A request that asks to close (HTTPASM_REQUEST_CLOSE) closes the connection once its answer
    /// came, at once (qc_goodbye: H3_NO_ERROR, flushed before the call returns): the server learns of the end while the
    /// client is still held - not when it is freed, nor from its idle timeout.
    /// </summary>
    [Fact]
    public void ClosesAtOnceWhenARequestAsksTo()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer(Ok, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = Connect(server, config);
        ClientResult r = client.Send("GET", "/ok", "", 0x0080);                 // HTTPASM_REQUEST_CLOSE
        Assert.Equal((0, 200, "ok"), (r.Result, r.Status, r.Text));
        AssertClosedWith(server, H3Codes.NoError);
        Assert.Equal(Enotconn, client.Send("GET", "/ok").Result);
    }
}
