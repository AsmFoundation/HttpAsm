using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 9) The C client over QUIC held to HTTP/3's rules against what a sound server never sends
/// (<see cref="H3ScriptServer"/>: a scripted server on the library's own QUIC connection): malformed answers refused as
/// stream errors (H3_MESSAGE_ERROR, the connection going on), frames out of order and broken critical streams closing the
/// connection with their codes, the server's resets, GOAWAYs and early answers followed, and its own unidirectional
/// streams taken - QPACK's, reserved types', and its stream credit waited for.
/// </summary>
public sealed class H3ClientRulesTests
{
    /// <summary>HTTPASM_ERROR_RULE.</summary>
    private const int Rule = H3ClientTests.Rule;

    /// <summary>-ENOTCONN: every send after the connection's end.</summary>
    private const int Enotconn = -107;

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

    /// <summary>The client's CONNECTION_CLOSE as the server took it: an application's close (HTTP/3's codes) or a
    /// transport's.</summary>
    /// <param name="server">The server.</param>
    /// <param name="code">The code.</param>
    private static void AssertClosedWith(H3ScriptServer server, int code) =>
        server.Await(e => e.Kind == QuicApi.EventClosed && e.A == (ulong)code && (e.Flags & QuicApi.EfPeer) != 0,
            $"the client's close with 0x{code:x}");

    /// <summary>
    /// A malformed head (RFC 9114 4.1.2) is refused as the stream's error - its reading stopped with H3_MESSAGE_ERROR, the
    /// send answering the rule it broke - and the connection goes on: no :status, one that is not three digits of a
    /// status, a request's pseudo-field, :status twice, a connection-specific field, an upper-case name, a content-length
    /// that is no number, and 101 (HTTP/3 has no Upgrade). Each head comes without its FIN, so the client's STOP_SENDING
    /// has a stream to reach.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1.2-4#2")]
    [Requirement("RFC9114-4.1.2-5#2")]
    public void RefusesMalformedHeads()
    {
        Platform.RequireLinuxX64();
        (string Path, (string, string)[] Fields, int Rule)[] heads =
        [
            ("/no-status", [("x-only", "1")], 35),
            ("/letters", [(":status", "abc")], 25),
            ("/two-digits", [(":status", "99")], 25),
            ("/request-pseudo", [(":path", "/"), (":status", "200")], 34),
            ("/status-twice", [(":status", "200"), (":status", "200")], 34),
            ("/connection", [(":status", "200"), ("connection", "close")], 36),
            ("/upper", [(":status", "200"), ("X-Upper", "1")], 10),
            ("/length", [(":status", "200"), ("content-length", "x")], 18),
            ("/switching", [(":status", "101")], 25),
        ];
        using var server = new H3ScriptServer((s, r) =>
        {
            (string _, (string, string)[] fields, int _) = heads.FirstOrDefault(h => h.Path == r.Path);
            if (fields is null)
            {
                Ok(s, r);
                return;
            }

            s.Write(r.Stream, s.Head(r.Stream, fields), fin: false);
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        ulong stream = 0;
        foreach ((string path, _, int rule) in heads)
        {
            Assert.Equal(-(Rule + rule), client.Send("GET", path).Result);
            ulong refused = stream;
            server.Await(e => e.Kind == QuicApi.EventStopSending && e.A == refused && e.B == H3Codes.MessageError,
                $"{path}'s STOP_SENDING");
            AssertOk(client);
            stream += 8;
        }
    }

    /// <summary>
    /// A malformed body refused likewise - DATA past content-length, DATA short of it at the FIN, DATA in a 204 or in
    /// HEAD's answer (none may come), a pseudo-field in the trailers - and what a sound answer may hold taken: trailers
    /// (returned apart from the head), an interim answer before the final one (103 dropped), empty DATA frames, a frame
    /// of a reserved type (skipped), a body without content-length. (M4 step 12a) A second response after the final one
    /// is RFC 9114 4.1-3's malformed message: a HEADERS frame after the final answer's head is its trailers, and a
    /// :status there is the pseudo-field the trailers may not hold.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1.2-4#2")]
    [Requirement("RFC9114-4.1-12")]
    [Requirement("RFC9114-4.1-3")]
    public void JudgesBodiesAndTrailers()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            ulong id = r.Stream;
            byte[] ok200 = s.Head(id, (":status", "200"));
            switch (r.Path)
            {
                case "/past":
                    s.Write(id, [.. s.Head(id, (":status", "200"), ("content-length", "3")), .. H3Wire.Frame(H3.Data, "abcd"u8)], fin: false);
                    break;
                case "/short":
                    s.Write(id, [.. s.Head(id, (":status", "200"), ("content-length", "5")), .. H3Wire.Frame(H3.Data, "abc"u8)]);
                    break;
                case "/no-content":
                    s.Write(id, [.. s.Head(id, (":status", "204")), .. H3Wire.Frame(H3.Data, "x"u8)], fin: false);
                    break;
                case "/head-data":
                    s.Write(id, [.. s.Head(id, (":status", "200"), ("content-length", "2")), .. H3Wire.Frame(H3.Data, "ok"u8)], fin: false);
                    break;
                case "/trailer-pseudo":
                    s.Write(id, [.. ok200, .. H3Wire.Frame(H3.Data, "ok"u8), .. s.Head(id, (":status", "200"))], fin: false);
                    break;
                case "/trailers":
                    s.Write(id, [.. ok200, .. H3Wire.Frame(H3.Data, "ok"u8), .. s.Head(id, ("x-trailer", "yes"))]);
                    break;
                case "/early-hints":
                    s.Write(id, [.. s.Head(id, (":status", "103"), ("link", "</a>")), .. ok200, .. H3Wire.Frame(H3.Data, "ok"u8)]);
                    break;
                case "/empty-data":
                    s.Write(id, [.. ok200, .. H3Wire.Frame(H3.Data, []), .. H3Wire.Frame(H3.Data, "ok"u8), .. H3Wire.Frame(H3.Data, [])]);
                    break;
                case "/reserved-frame":
                    s.Write(id, [.. ok200, .. H3Wire.Frame(0x21, "zz"u8), .. H3Wire.Frame(H3.Data, "ok"u8)]);
                    break;
                case "/no-length":
                    s.Write(id, [.. ok200, .. H3Wire.Frame(H3.Data, "o"u8), .. H3Wire.Frame(H3.Data, "k"u8)]);
                    break;
                default:
                    Ok(s, r);
                    break;
            }
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        Assert.Equal(-(Rule + 18), client.Send("GET", "/past").Result);
        server.Await(e => e.Kind == QuicApi.EventStopSending && e.A == 0 && e.B == H3Codes.MessageError, "/past's STOP_SENDING");
        Assert.Equal(-(Rule + 18), client.Send("GET", "/short").Result);
        Assert.Equal(-(Rule + 18), client.Send("GET", "/no-content").Result);
        Assert.Equal(-(Rule + 18), client.Send("HEAD", "/head-data").Result);
        Assert.Equal(-(Rule + 34), client.Send("GET", "/trailer-pseudo").Result);
        ClientResult trailers = client.Send("GET", "/trailers");
        Assert.Equal((0, "ok"), (trailers.Result, trailers.Text));
        ParsedField trailer = Assert.Single(trailers.Trailers);
        Assert.Equal(("x-trailer", "yes"), (trailer.Name, trailer.Value));
        Assert.Null(trailers.Field("x-trailer"));                         // apart from the head
        foreach (string path in new[] { "/early-hints", "/empty-data", "/reserved-frame", "/no-length" })
        {
            ClientResult r = client.Send("GET", path);
            Assert.True(r.Result == 0, $"{path}: {r.Result}");
            Assert.Equal((200, "ok"), (r.Status, r.Text));
        }

        AssertOk(client);
    }

    /// <summary>
    /// What breaks the connection closes it, the client's CONNECTION_CLOSE carrying the code, and the client takes no
    /// more: frames out of HTTP/3's order (DATA before HEADERS, a frame after the trailers: H3_FRAME_UNEXPECTED,
    /// RFC9114-4.1-7), a PUSH_PROMISE where no MAX_PUSH_ID allowed one (H3_ID_ERROR), a stream that ends inside a frame
    /// (H3_FRAME_ERROR), a field section whose Required Insert Count no encoder of an empty table could send
    /// (QPACK_DECOMPRESSION_FAILED).
    /// </summary>
    /// <param name="name">The case.</param>
    /// <param name="code">The code the client closes with.</param>
    [Theory]
    [InlineData("data-first", H3Codes.FrameUnexpected)]
    [InlineData("after-trailers", H3Codes.FrameUnexpected)]
    [InlineData("push-promise", H3Codes.IdError)]
    [InlineData("inside-a-frame", H3Codes.FrameError)]
    [InlineData("insert-count", H3Codes.QpackDecompressionFailed)]
    [Requirement("RFC9114-4.1-7")]
    [Requirement("RFC9114-7.2.5-5#2")]
    [Requirement("RFC9204-4.5.1.1-8")]
    public void ClosesTheConnectionForABrokenAnswer(string name, int code)
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            ulong id = r.Stream;
            byte[] ok200 = s.Head(id, (":status", "200"));
            byte[] octets = name switch
            {
                "data-first" => [.. H3Wire.Frame(H3.Data, "ok"u8), .. ok200],
                "after-trailers" => [.. ok200, .. s.Head(id, ("x-trailer", "1")), .. H3Wire.Frame(H3.Data, "ok"u8)],
                "push-promise" => [.. H3Wire.Promise(0, s.Head(id, (":method", "GET"))[2..]), .. ok200],
                "inside-a-frame" => [.. ok200, .. H3Wire.Head(H3.Data, 10), .. "abc"u8],
                _ => H3Wire.Frame(H3.Headers, [0x01, 0x00, 0xD9]),     // Required Insert Count 1, then :status 200
            };
            s.Write(id, octets, fin: name == "inside-a-frame");
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        Assert.Equal(CodeError.Broken((ulong)code), client.Send("GET", "/").Result);
        AssertClosedWith(server, code);
        Assert.Equal(Enotconn, client.Send("GET", "/").Result);
    }

    /// <summary>
    /// A server's unidirectional streams that break HTTP/3 or QPACK close the connection with their codes, which the call that
    /// met them answers - the connect, or the first request: a control stream that does not
    /// begin with SETTINGS (H3_MISSING_SETTINGS), a second one (H3_STREAM_CREATION_ERROR), one that ends
    /// (H3_CLOSED_CRITICAL_STREAM), a CANCEL_PUSH or a push stream where no MAX_PUSH_ID allowed a push, a GOAWAY whose ID
    /// rises (H3_ID_ERROR), a second QPACK encoder stream (H3_STREAM_CREATION_ERROR), an insertion into our table of 0
    /// octets or a capacity past it (QPACK_ENCODER_STREAM_ERROR), an acknowledgment of a section that referenced nothing
    /// or an Insert Count Increment of 0 (QPACK_DECODER_STREAM_ERROR), a QPACK stream that ends.
    /// </summary>
    /// <param name="name">The case.</param>
    /// <param name="code">The code the client closes with.</param>
    [Theory]
    [InlineData("missing-settings", H3Codes.MissingSettings)]
    [InlineData("second-control", H3Codes.StreamCreationError)]
    [InlineData("control-fin", H3Codes.ClosedCriticalStream)]
    [InlineData("cancel-push", H3Codes.IdError)]
    [InlineData("push-stream", H3Codes.IdError)]
    [InlineData("goaway-rising", H3Codes.IdError)]
    [InlineData("second-encoder", H3Codes.StreamCreationError)]
    [InlineData("encoder-insert", H3Codes.QpackEncoderStreamError)]
    [InlineData("encoder-capacity", H3Codes.QpackEncoderStreamError)]
    [InlineData("decoder-ack", H3Codes.QpackDecoderStreamError)]
    [InlineData("decoder-increment", H3Codes.QpackDecoderStreamError)]
    [InlineData("encoder-fin", H3Codes.ClosedCriticalStream)]
    [Requirement("RFC9114-6.2.1-2#2")]
    [Requirement("RFC9114-6.2.1-2#3")]
    [Requirement("RFC9114-6.2.1-2#6")]
    [Requirement("RFC9114-7.2.3-7")]
    [Requirement("RFC9114-4.6-3#2")]
    [Requirement("RFC9114-5.2-7#3")]
    [Requirement("RFC9204-4.2-3#2")]
    [Requirement("RFC9204-4.2-4#3")]
    [Requirement("RFC9204-4.3.1-3#2")]
    [Requirement("RFC9204-4.4.1-4")]
    [Requirement("RFC9204-4.4.3-3")]
    public void ClosesTheConnectionForABrokenStreamOfTheServers(string name, int code)
    {
        Platform.RequireLinuxX64();
        byte[] control = [.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Settings()];
        using var server = new H3ScriptServer(Ok, settings: null, connected: s =>
        {
            switch (name)
            {
                case "missing-settings":
                    s.OpenUni([.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Value(H3.Goaway, 0)]);
                    break;
                case "second-control":
                    s.OpenUni(control);
                    s.OpenUni(control);
                    break;
                case "control-fin":
                    s.OpenUni(control, fin: true);
                    break;
                case "cancel-push":
                    s.OpenUni([.. control, .. H3Wire.Value(H3.CancelPush, 0)]);
                    break;
                case "push-stream":
                    s.OpenUni(control);
                    s.OpenUni([.. H3Wire.Varint(H3.PushStream), .. H3Wire.Varint(0)]);
                    break;
                case "goaway-rising":
                    s.OpenUni([.. control, .. H3Wire.Value(H3.Goaway, 4), .. H3Wire.Value(H3.Goaway, 8)]);
                    break;
                case "second-encoder":
                    s.OpenUni(control);
                    s.OpenUni(H3Wire.Varint(H3.EncoderStream));
                    s.OpenUni(H3Wire.Varint(H3.EncoderStream));
                    break;
                case "encoder-insert":
                    s.OpenUni(control);
                    s.OpenUni([.. H3Wire.Varint(H3.EncoderStream), 0x41, (byte)'a', 0x01, (byte)'b']);    // insert a: b
                    break;
                case "encoder-capacity":
                    s.OpenUni(control);
                    s.OpenUni([.. H3Wire.Varint(H3.EncoderStream), 0x21]);                               // capacity 1
                    break;
                case "decoder-ack":
                    s.OpenUni(control);
                    s.OpenUni([.. H3Wire.Varint(H3.DecoderStream), 0x80]);                               // ack stream 0
                    break;
                case "decoder-increment":
                    s.OpenUni(control);
                    s.OpenUni([.. H3Wire.Varint(H3.DecoderStream), 0x00]);                               // increment 0
                    break;
                default:
                    s.OpenUni(control);
                    s.OpenUni(H3Wire.Varint(H3.EncoderStream), fin: true);
                    break;
            }
        });
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        (AsmClient? client, int error) = AsmClient.ConnectQuic(server.Port, config);
        using (client)
        {
            if (client is null)
            {
                Assert.Equal(CodeError.Broken((ulong)code), error);         // found with the handshake's last flight
            }
            else
            {
                Assert.Equal(CodeError.Broken((ulong)code), client.Send("GET", "/").Result);
                Assert.Equal(Enotconn, client.Send("GET", "/").Result);
            }
        }

        AssertClosedWith(server, code);
    }

    /// <summary>
    /// The server's own streams the client takes and goes on: SETTINGS of every kind (QPACK's table and blocked streams,
    /// a field section limit the requests then keep, a reserved setting: ignored, RFC9114-7.2.4.1-3#2), a stream of a
    /// reserved type (stopped with H3_STREAM_CREATION_ERROR, no connection error: RFC9114-6.2-7), QPACK streams whose
    /// instructions are allowed against our empty table and static encoder (a capacity of 0; a Stream Cancellation),
    /// delivered an octet at a time across datagrams, and a stream that ends before its type (tolerated: RFC9114-6.2-10).
    /// (M4 step 12a) The requests keep the server's field section limit from its SETTINGS on: RFC 9114 7.2.4.2-1 (nothing
    /// the peer's settings make invalid is sent) and 7.2.4.2-6#4 (the server's new settings complied with).
    /// </summary>
    [Fact]
    [Requirement("RFC9114-6.2-7#1")]
    [Requirement("RFC9114-6.2-7#2")]
    [Requirement("RFC9114-6.2-7#3")]
    [Requirement("RFC9114-6.2-10")]
    [Requirement("RFC9114-7.2.4.1-3#2")]
    [Requirement("RFC9204-4.2-7")]
    [Requirement("RFC9114-7.2.4.2-1", "RFC9114-7.2.4.2-6#4")]
    public void TakesTheServersOwnStreams()
    {
        Platform.RequireLinuxX64();
        ulong reserved = 0;
        using var server = new H3ScriptServer(Ok, settings:
            [(H3.QpackMaxTableCapacity, 4096), (H3.QpackBlockedStreams, 16), (H3.MaxFieldSectionSize, 300), (0x21 + 0x1f * 7, 99)],
            connected: s =>
            {
                reserved = s.OpenUni([.. H3Wire.Varint(0x21 + 0x1f * 3), .. "junk"u8]);
                ulong encoder = s.OpenUni(H3Wire.Varint(H3.EncoderStream));
                s.Write(encoder, [0x20], fin: false);                      // Set Dynamic Table Capacity 0
                ulong decoder = s.OpenUni(H3Wire.Varint(H3.DecoderStream));
                s.Write(decoder, [0x40], fin: false);                      // Stream Cancellation of stream 0
                s.OpenUni([], fin: true);                                  // ends before its type
            });
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        AssertOk(client);
        server.Await(e => e.Kind == QuicApi.EventStopSending && e.A == reserved && e.B == H3Codes.StreamCreationError,
            "the reserved stream's STOP_SENDING");
        Assert.Equal(ErrorRule.Of(ParseError.PeerFieldLimit), client.Send("GET", "/", "", 0, ("x-big", new string('v', 300))).Result);
        AssertOk(client);
    }

    /// <summary>
    /// The server's resets and refusals: H3_REQUEST_REJECTED (not processed: -EAGAIN, safe to retry, RFC 9114 4.1.1),
    /// another code (which the call answers), a stream ended with no final answer - none at all, or an interim one alone
    /// (-ECONNRESET); a GOAWAY that leaves the request in flight past it (-EAGAIN at once), after which the client
    /// closes the connection (H3_NO_ERROR) and sends nothing more (-ENOTCONN: RFC9114-5.2-3#1); each request's failure
    /// before it leaving the connection to the next. (M4 step 12a) A response the server's reset cut short - after an
    /// interim answer alone - is never used (RFC 9114 4.1.1-6#2); a reset with an error code HTTP/3 does not define is
    /// taken as one with H3_NO_ERROR (RFC 9114 8-5): the request's end alone,
    /// nothing more - the connection serves the next. (C5) The call answers such a code as it is; one of 0x7FFF or more, as that.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-5.2-3#1")]
    [Requirement("RFC9114-4.1.1-6#2", "RFC9114-8-5")]
    public void FollowsTheServersResetsAndGoaway()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            switch (r.Path)
            {
                case "/rejected":
                    s.Connection.ResetStream(r.Stream, H3Codes.RequestRejected);
                    break;
                case "/internal":
                    s.Connection.ResetStream(r.Stream, H3Codes.InternalError);
                    break;
                case "/no-error":
                    s.Connection.ResetStream(r.Stream, 0x100);                  // H3_NO_ERROR
                    break;
                case "/unknown":
                    s.Connection.ResetStream(r.Stream, 0x7f7f);                 // no code of HTTP/3's, nor a reserved one
                    break;
                case "/first-past":
                    s.Connection.ResetStream(r.Stream, 0x8000);
                    break;
                case "/largest":
                    s.Connection.ResetStream(r.Stream, (1UL << 62) - 1);
                    break;
                case "/fin-only":
                    s.Write(r.Stream, []);
                    break;
                case "/interim-only":
                    s.Write(r.Stream, s.Head(r.Stream, (":status", "103")));
                    break;
                case "/goaway":
                    s.Write(s.Control!.Value, H3Wire.Value(H3.Goaway, r.Stream), fin: false);     // this one is not processed
                    break;
                default:
                    Ok(s, r);
                    break;
            }
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        Assert.Equal(-11, client.Send("GET", "/rejected").Result);       // -EAGAIN
        AssertOk(client);
        Assert.Equal(CodeError.Reset(H3Codes.InternalError), client.Send("GET", "/internal").Result);
        Assert.Equal(CodeError.Reset(H3Codes.NoError), client.Send("GET", "/no-error").Result);
        Assert.Equal(CodeError.Reset(0x7f7f), client.Send("GET", "/unknown").Result);
        Assert.Equal(CodeError.Reset(CodeError.Other), client.Send("GET", "/first-past").Result);
        Assert.Equal(CodeError.Reset(CodeError.Other), client.Send("GET", "/largest").Result);
        AssertOk(client);
        Assert.Equal(-104, client.Send("GET", "/fin-only").Result);      // -ECONNRESET: no code was given
        Assert.Equal(-104, client.Send("GET", "/interim-only").Result);
        AssertOk(client);
        Assert.Equal(-11, client.Send("GET", "/goaway").Result);
        Assert.Equal(Enotconn, client.Send("GET", "/").Result);          // closed: the server takes no more
        AssertClosedWith(server, H3Codes.NoError);
    }

    /// <summary>
    /// (M4 step 9b) httpasm_client_send_many's outcomes, each its own and in its response's result: answered, a malformed
    /// head (its rule), rejected (-EAGAIN), reset (its code), refused before it was sent (a Host field: its rule - the
    /// requests after it still find their streams), a request the time left unanswered (-ETIMEDOUT, its stream cancelled
    /// with H3_REQUEST_CANCELLED) - and the call's answer the first failure in the requests' order; the connection goes
    /// on to the next call. (M4 step 12a) The client's own cancellation (RFC 9114 4.1.1-1#1's MAY) with the code 4.1.1-5#1
    /// asks for.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1.1-1#1", "RFC9114-4.1.1-5#1")]
    public void AnswersEachRequestOfMany()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            switch (r.Path)
            {
                case "/malformed":
                    s.Write(r.Stream, s.Head(r.Stream, ("x-only", "1")), fin: false);
                    break;
                case "/rejected":
                    s.Connection.ResetStream(r.Stream, H3Codes.RequestRejected);
                    break;
                case "/reset":
                    s.Connection.ResetStream(r.Stream, H3Codes.InternalError);
                    break;
                case "/stuck":
                    break;                                                  // never answered
                default:
                    Ok(s, r);
                    break;
            }
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        client.Limit(0, 1000);
        (string, string)[] none = [];
        (int result, ClientResult[] answers) = client.SendMany(
        [
            ("GET", "/ok", 0u, none), ("GET", "/malformed", 0u, none), ("GET", "/ok", 0u, none), ("GET", "/rejected", 0u, none),
            ("GET", "/ok", 0u, [("Host", "elsewhere")]), ("GET", "/reset", 0u, none), ("GET", "/stuck", 0u, none),
            ("GET", "/ok", 0u, none),
        ]);
        Assert.Equal([0, -(Rule + 35), 0, -11, -(Rule + 24), CodeError.Reset(H3Codes.InternalError), -110, 0], answers.Select(a => a.Result));
        Assert.Equal(-(Rule + 35), result);
        Assert.All(answers.Where(a => a.Result == 0), a => Assert.Equal((200, "ok"), (a.Status, a.Text)));
        // /stuck took the sixth stream (the Host request opened none): 4 * 5
        server.Await(e => e.Kind == QuicApi.EventStopSending && e.A == 20 && e.B == H3Codes.RequestCancelled,
            "/stuck's STOP_SENDING");
        client.Limit(0, 0);
        AssertOk(client);
    }

    /// <summary>
    /// (M4 step 9b) A GOAWAY in the middle of an exchange: the requests below its ID are answered, the one at it and those
    /// past it fail at once with -EAGAIN (not processed: RFC 9114 5.2), the call answers the first of them, and the client
    /// closes the connection after (H3_NO_ERROR) and sends nothing more (-ENOTCONN).
    /// </summary>
    [Fact]
    [Requirement("RFC9114-5.2-3#1")]
    public void LeavesWhatAGoawayPassesUnprocessed()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            if (r.Path == "/c")
            {
                s.Write(s.Control!.Value, H3Wire.Value(H3.Goaway, r.Stream), fin: false);
            }
            else if (r.Path is "/a" or "/b")
            {
                Ok(s, r);
            }
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        (string, string)[] none = [];
        (int result, ClientResult[] answers) = client.SendMany(
            [.. new[] { "/a", "/b", "/c", "/d", "/e", "/f" }.Select(p => ("GET", p, 0u, none))]);
        Assert.Equal([0, 0, -11, -11, -11, -11], answers.Select(a => a.Result));
        Assert.Equal(-11, result);
        Assert.Equal(Enotconn, client.Send("GET", "/").Result);
        AssertClosedWith(server, H3Codes.NoError);
    }

    /// <summary>
    /// A server's early answer (RFC 9114 4.1): it stops reading a large request at its head (STOP_SENDING with
    /// H3_NO_ERROR) and answers it whole; the client keeps the complete answer (RFC9114-4.1-15#3) - its own sending of the
    /// body abandoned, the block it was written from freed - and the next request is answered. (M4 step 12a) Its stream
    /// cancelled after a complete response, the client uses the response (RFC 9114 4.1.1-6#1's MAY, taken).
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1-15#3", "RFC9114-4.1.1-6#1")]
    public void KeepsAnEarlyAnswer()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            if (r.Path == "/upload")
            {
                s.Connection.StopStream(r.Stream, H3Codes.NoError);
                s.Write(r.Stream, [.. s.Head(r.Stream, (":status", "413"), ("content-length", "4")), .. H3Wire.Frame(H3.Data, "full"u8)]);
                return;
            }

            Ok(s, r);
        }, settings: [], early: true);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        ClientResult early = client.Send("POST", "/upload", new byte[4 << 20]);
        Assert.Equal((0, 413, "full"), (early.Result, early.Status, early.Text));
        AssertOk(client);
    }

    /// <summary>
    /// A server that lets one request stream open at a time (initial_max_streams_bidi 1): each request after the first
    /// waits for the credit the server gives as the one before ends (MAX_STREAMS: the client's STREAMS event), within its
    /// time, and is answered - one call at a time, and (9b) five in one httpasm_client_send_many, which opens each as the
    /// one before frees its stream.
    /// </summary>
    [Fact]
    public void WaitsForTheServersStreamCredit()
    {
        Platform.RequireLinuxX64();
        QuicParams one = QuicSide.DefaultParams();
        one.InitialMaxStreamsBidi = 1;
        using var server = new H3ScriptServer(Ok, settings: [], parameters: one);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        for (int i = 0; i < 4; i++)
        {
            AssertOk(client);
        }

        (string, string)[] none = [];
        (int result, ClientResult[] answers) = client.SendMany([.. Enumerable.Range(0, 5).Select(i => ("GET", $"/{i}", 0u, none))]);
        Assert.Equal(0, result);
        Assert.All(answers, a => Assert.Equal((0, 200, "ok"), (a.Result, a.Status, a.Text)));
    }

    /// <summary>
    /// The connection's end mid-request: the server's close instead of an answer (its code), and the idle timeout of a
    /// server that never answers (its max_idle_timeout 1.5 s: -ETIMEDOUT from the connection's end, not from a wait's
    /// bound - so the client is closed after it, -ENOTCONN). (M4 step 12a) A connection that ends without a GOAWAY leaves
    /// its requests as ones that may have been processed (RFC 9114 5.4-2): the close's code, never -EAGAIN's safe to retry.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-5.4-2")]
    public void ReportsTheConnectionsEnd()
    {
        Platform.RequireLinuxX64();
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using (var closing = new H3ScriptServer((s, r) =>
        {
            s.Connection.Close(H3Codes.NoError, application: true);
            Pause.AtLeast(200);
        }, settings: []))
        {
            // The server is held up behind its close for longer than three of its probe timeouts, some 80 ms, by which its closing period was over before its next call, and it hears nothing of its client meanwhile: what it sent behind the
            // handshake is lost, so there is nothing to acknowledge, and its first word was slow, so the client's own probe timeout is long. (Until 2026-12-27 the close never left then, and the client waited out its ten seconds: -110.)
            int sent = 0;
            closing.LoseSent = _ =>
            {
                Pause.AtLeast(sent++ == 0 ? 100 : 0);
                return closing.Connection.State == QuicApi.StateConnected;
            };
            using AsmClient client = H3ClientTests.Connect(closing.Port, config);
            int ended = client.Send("GET", "/").Result;
            Assert.True(ended == CodeError.Ended(H3Codes.NoError), $"it ended with {ended}: {closing.Describe()}");
            Assert.Equal(Enotconn, client.Send("GET", "/").Result);
        }

        QuicParams brief = QuicSide.DefaultParams();
        brief.MaxIdleTimeout = 1_500;                                   // (the handshake has to be done within it, on a busy machine too)
        using var silent = new H3ScriptServer((s, r) => { }, settings: [], parameters: brief);
        using AsmClient quiet = H3ClientTests.Connect(silent.Port, config);
        Assert.Equal(-110, quiet.Send("GET", "/").Result);              // the idle timeout: the connection's end
        Assert.Equal(Enotconn, quiet.Send("GET", "/").Result);
    }

    /// <summary>
    /// (M5's client, C5) The interim answers before one final answer have one section's bound together, 64 KiB as RFC 9114 4.2.2 counts them: eight of 8 KiB pass, for every request anew; with one
    /// octet more the request ends as one whose head is too large (H3_EXCESSIVE_LOAD), and the connection goes on.
    /// </summary>
    [Fact]
    public void BoundsInterimAnswersTogether()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) =>
        {
            for (int i = 0; i < 8; i++)
            {
                // ":status" and its three digits are 42 octets as counted, "x-h" is 35 and its value's.
                s.Write(r.Stream, s.Head(r.Stream, (":status", "103"), ("x-h", new string('v', 8192 - 42 - 35 + (r.Path == "/past" && i == 7 ? 1 : 0)))), fin: false);
            }

            if (r.Path != "/past")
            {
                Ok(s, r);
            }
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        AssertOk(client);
        AssertOk(client);
        Assert.Equal(-(Rule + 13), client.Send("GET", "/past").Result);
        server.Await(e => e.Kind == QuicApi.EventStopSending && e.A == 8 && e.B == H3Codes.ExcessiveLoad, "the STOP_SENDING");
        AssertOk(client);
    }

    /// <summary>
    /// Field sections past what the client takes, refused as the request's error (H3_EXCESSIVE_LOAD: the connection goes
    /// on): a HEADERS frame larger than its 64 KiB room (refused unread), a head of more records than HTTP/1.1's client
    /// keeps (128 fields and :status: TOO_MANY_FIELDS), one whose decoded size passes our SETTINGS_MAX_FIELD_SECTION_SIZE
    /// (RFC 9114 4.2.2: HEAD_TOO_LARGE) - and an integer QPACK cannot hold, the stream's error alone (RFC 9204 7.4:
    /// QPACK_DECOMPRESSION_FAILED, QPACK_TOO_LARGE).
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.2.2-1")]
    public void RefusesFieldSectionsPastItsLimits()
    {
        Platform.RequireLinuxX64();
        using var huffman = new QpackEncoder(0, 0, Abi.QpackHuffman);
        using var server = new H3ScriptServer((s, r) =>
        {
            ulong id = r.Stream;
            switch (r.Path)
            {
                case "/huge-frame":
                    s.Write(id, H3Wire.Head(H3.Headers, 70_000), fin: false);
                    break;
                case "/many-fields":
                    s.Write(id, s.Head(id, [(":status", "200"), .. Enumerable.Range(0, 130).Select(i => ($"x-{i}", "v"))]), fin: false);
                    break;
                case "/decoded-large":
                    // 70,000 'a's Huffman-coded (5 bits each): a section of some 43 KiB - within the frame's room - that
                    // decodes past our 64 KiB limit
                    byte[] section = huffman.Encode(id, [new(":status", "200"), new("x-a", new string('a', 70_000))]);
                    s.Write(id, H3Wire.Frame(H3.Headers, section), fin: false);
                    break;
                case "/integer":
                    // :status 200, then a literal with a static name whose index's prefix integer runs past 62 bits
                    s.Write(id, H3Wire.Frame(H3.Headers, [0x00, 0x00, 0xD9, 0x5F, .. Enumerable.Repeat((byte)0xFF, 10), 0x01, 0x01, (byte)'x']),
                        fin: false);
                    break;
                default:
                    Ok(s, r);
                    break;
            }
        }, settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        using AsmClient client = H3ClientTests.Connect(server.Port, config);
        (string Path, int Rule, int Code)[] cases =
        [
            ("/huge-frame", 13, H3Codes.ExcessiveLoad),
            ("/many-fields", 14, H3Codes.ExcessiveLoad),
            ("/decoded-large", 13, H3Codes.ExcessiveLoad),
            ("/integer", 42, H3Codes.QpackDecompressionFailed),
        ];
        ulong stream = 0;
        foreach ((string path, int rule, int code) in cases)
        {
            Assert.Equal(-(Rule + rule), client.Send("GET", path).Result);
            ulong refused = stream;
            server.Await(e => e.Kind == QuicApi.EventStopSending && e.A == refused && e.B == (ulong)code, $"{path}'s STOP_SENDING");
            AssertOk(client);
            stream += 8;
        }
    }
}
