using System.Diagnostics;
using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// <see cref="UpstreamH3Tests"/>, the protocol's rules: what the client sends octet by octet, answers cut anywhere, the
/// server's settings, limits, resets, stops and GOAWAY, and every way a server can break HTTP/3 or QPACK - each against a
/// <see cref="RawH3Origin"/> that does it on purpose.
/// </summary>
public sealed unsafe partial class UpstreamH3Tests
{
    /// <summary>HTTPASM_ERROR_RULE: a rule's failure is -(this + the rule).</summary>
    private const int Rule = H3ClientTests.Rule;

    /// <summary>Runs a test against an origin with an upstream of its own - its QUIC configuration the library's choices,
    /// changed as asked - and fails with what the origin's thread met, if anything did.</summary>
    /// <param name="origin">The origin.</param>
    /// <param name="test">The test, given the upstream.</param>
    /// <param name="change">Changes the upstream's options (null: as they are).</param>
    /// <param name="configure">Changes the client's QUIC configuration (null: as it is).</param>
    private static void Against(RawH3Origin origin, Action<nint> test, Func<UpstreamOptions, UpstreamOptions>? change = null,
        QuicConfigSetter? configure = null)
    {
        using var client = new H3UpstreamConfig(configure);
        nint upstream = client.Upstream(origin.Port, change);
        try
        {
            test(upstream);
            origin.AssertNoFailure();
        }
        catch (Exception e) when (origin.Failure is not null)
        {
            throw new InvalidOperationException($"the origin's thread met: {origin.Failure}", e);  // the cause, not its echo
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>Waits until a condition holds, or fails the test.</summary>
    /// <param name="condition">The condition.</param>
    /// <param name="what">What was awaited, for the failure.</param>
    /// <param name="seconds">How long; more where much has to come through a path that loses, which on a busy machine takes its time.</param>
    private static void Until(Func<bool> condition, string what, int seconds = 10) =>
        Assert.True(SpinWait.SpinUntil(condition, seconds * 1000), $"waited {seconds} s for {what}");

    /// <summary>One request answered whole.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <returns>The call, done.</returns>
    private static H2Call Get(H2Engine engine, nint upstream, string target = "/")
    {
        H2Call call = engine.Send(upstream, "GET", target);
        call.Wait();
        return call;
    }

    /// <summary>
    /// A request on the wire (RFC 9114 4.1-4.3.1): HEADERS - the pseudo-fields first, :scheme https, :authority from Host,
    /// names lower-cased, HTTP/1.1's connection-specific fields left behind - then the body in one DATA frame, then the
    /// FIN, on the client's first bidirectional stream, the next request on a stream of its own; a request without content is
    /// its HEADERS alone, one without an authority conveys none. The client's control stream carries SETTINGS -
    /// MAX_FIELD_SECTION_SIZE 65,536 and one reserved setting - once and nothing else, and no QPACK stream opens: neither side of
    /// ours ever says anything there.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1-1", "RFC9114-4.1-13#1", "RFC9114-4.1-13#2", "RFC9114-4.1-11", "RFC9114-4.2-3#1")]
    [Requirement("RFC9114-3.2-4", "RFC9114-6.2.1-2#1", "RFC9114-7.2.4-2#2", "RFC9114-7.2.4.1-3#1", "RFC9204-4.2-3#1")]
    public void SendsARequestAsHttp3HasIt()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "ok"u8.ToArray()));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call post = engine.Send(upstream, "POST", "/a?b=c", "content"u8.ToArray(),
                fields: [("X-Mixed-Case", "Kept As It Is"), ("accept", "*/*")], authority: "Origin.Test:8443");
            post.Wait();
            Assert.Equal((0, 200, "ok"), (post.Error, post.Status, post.BodyText));
            H2Call bare = engine.Send(upstream, "GET", "/none", authority: null, requestFlags: 0x0080);   // CLOSE: h1's alone
            bare.Wait();
            Assert.Equal((0, 200), (bare.Error, bare.Status));
            H3Peer peer = Assert.Single(origin.Peers());
            H3ScriptRequest sent = peer.Requests[0];
            Assert.Equal(0UL, sent.Stream);
            Assert.Equal([":method=POST", ":scheme=https", ":authority=Origin.Test:8443", ":path=/a?b=c"],
                sent.Fields.Take(4).Select(f => $"{f.Name}={f.Value}"));
            Assert.Equal("Kept As It Is", sent.Field("x-mixed-case"));
            Assert.Equal("*/*", sent.Field("accept"));
            Assert.Equal("7", sent.Field("content-length"));
            Assert.DoesNotContain(sent.Fields, f => f.Name is "host" or "connection" or "transfer-encoding" || f.Name != f.Name.ToLowerInvariant());
            Assert.Equal("content", Encoding.ASCII.GetString(sent.Body));
            Assert.Equal([H3.Headers, H3.Data], Frames(peer.Raw(0)).Select(f => f.Type));
            Assert.Equal(4UL, peer.Requests[1].Stream);
            Assert.Equal([":method=GET", ":scheme=https", ":path=/none"], peer.Requests[1].Fields.Select(f => $"{f.Name}={f.Value}"));
            Assert.Equal([H3.Headers], Frames(peer.Raw(4)).Select(f => f.Type));
            List<QuicSeen> seen = peer.Seen();
            byte[] control = [.. seen.Where(e => e.Kind == QuicApi.EventStream && e.A == 2).SelectMany(e => e.Data ?? [])];
            Assert.Equal((byte)H3.ControlStream, control[0]);
            (ulong type, byte[] payload) = Assert.Single(Frames(control[1..]));
            Assert.Equal(H3.Settings, type);
            Assert.Equal(H3Wire.Varint(H3.MaxFieldSectionSize).Concat(H3Wire.Varint(65536)), payload.Take(5));
            Assert.DoesNotContain(seen, e => e.Kind == QuicApi.EventStream && e.A is 6 or 10);
        });
    }

    /// <summary>
    /// An answer cut anywhere: every octet in a datagram of its own - an interim 103, the final head, a frame of a reserved
    /// type, content in two DATA frames with an empty one between, trailers, the FIN alone -, taken whole and streamed: the
    /// fields, the body and the trailers as sent, the interim head and the unknown frame dropped (RFC 9114 4.1, 9).
    /// </summary>
    /// <param name="stream">The answer streamed, or taken whole.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9114-4.1-9", "RFC9114-4.1-12", "RFC9114-9-4#1")]
    public void ReadsAnAnswerCutAnywhere(bool stream)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            ulong id = request.Stream;
            byte[] answer =
            [
                .. peer.Head(id, (":status", "103"), ("link", "</a.css>")),
                .. peer.Head(id, (":status", "200"), ("x-one", "1"), ("x-long", new string('v', 300))),
                .. H3Wire.Frame(H3.Grease(3), "ignored"u8), .. H3Peer.Data([1, 2, 3]), .. H3Peer.Data(), .. H3Peer.Data([4, 5]),
                .. peer.Head(id, ("x-trailer", "t")),
            ];
            foreach (byte octet in answer)
            {
                peer.Write(id, [octet], fin: false);
                peer.Flush();
            }

            peer.Write(id, [], fin: true);
        }, settings: RawH3Origin.NoSettings);
        Against(origin, upstream =>
        {
            if (stream)
            {
                using var streams = new StreamEngine(1);
                StreamCall call = streams.Post(upstream, "/", pull: true);
                call.WaitHead();
                Assert.Equal((0, 200), (call.HeadError, call.Status));
                Assert.Equal(1, call.ReadToEnd(100));
                Assert.Equal([1, 2, 3, 4, 5], call.Body);
                Assert.Equal(1, call.WaitEnd());
                Assert.Equal(["x-trailer: t"], call.Trailers!);
                return;
            }

            using var engine = new H2Engine();
            H2Call whole = Get(engine, upstream);
            Assert.Equal((0, 200), (whole.Error, whole.Status));
            Assert.Equal(["x-one: 1", "x-long: " + new string('v', 300)], whole.Fields);
            Assert.Equal([1, 2, 3, 4, 5], whole.Body);
            Assert.Equal(["x-trailer: t"], whole.Trailers);
        });
    }

    /// <summary>
    /// A streamed post whose whole answer came in one datagram is answered whole, in one callback (C3e's rule) - with a
    /// content-length and without, and with no content at all -; one whose DATA is in two frames, or whose end is not in the
    /// datagram, streams. (C5) Trailers may be behind the one DATA frame, or behind none, and are in the response then; with a frame between or
    /// behind them, or in their place, of a kind that nobody knows and everybody passes over (RFC 9114 9), it streams. A post held whole takes each alike.
    /// </summary>
    /// <param name="target">The answer's shape.</param>
    /// <param name="whole">Whether head() hears it whole.</param>
    [Theory]
    [InlineData("/length", true)]
    [InlineData("/no-length", true)]
    [InlineData("/empty", true)]
    [InlineData("/empty-data", true)]
    [InlineData("/two-frames", false)]
    [InlineData("/end-later", false)]
    [InlineData("/trailers", true)]
    [InlineData("/empty-trailers", true)]
    [InlineData("/trailers-later", false)]
    [InlineData("/trailers-reserved-between", false)]
    [InlineData("/trailers-reserved-behind", false)]
    [InlineData("/reserved-last", false)]
    public void AnswersWholeWhatCameInOneDatagram(string target, bool whole)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            ulong id = request.Stream;
            byte[] head = peer.Head(id, (":status", "200"));
            switch (request.Path)
            {
                case "/length":
                    peer.Answer(id, "body"u8.ToArray(), 200, ("content-length", "4"));
                    break;
                case "/no-length":
                    peer.Answer(id, "body"u8.ToArray());
                    break;
                case "/empty":
                    peer.Write(id, head);
                    break;
                case "/empty-data":
                    peer.Write(id, [.. head, .. H3Peer.Data()]);
                    break;
                case "/two-frames":
                    peer.Write(id, [.. head, .. H3Peer.Data("bo"u8.ToArray()), .. H3Peer.Data("dy"u8.ToArray())]);
                    break;
                case "/trailers":
                    peer.Write(id, [.. head, .. H3Peer.Data("body"u8.ToArray()), .. peer.Head(id, ("x-t", "1"))]);
                    break;
                case "/empty-trailers":
                    peer.Write(id, [.. head, .. peer.Head(id, ("x-t", "1"))]);
                    break;
                case "/trailers-later":
                    peer.Write(id, [.. head, .. H3Peer.Data("body"u8.ToArray()), .. peer.Head(id, ("x-t", "1"))], fin: false);
                    peer.Flush();
                    peer.Write(id, [], fin: true);
                    break;
                case "/trailers-reserved-between":
                    peer.Write(id, [.. head, .. H3Peer.Data("body"u8.ToArray()), 0x21, 2, 7, 7, .. peer.Head(id, ("x-t", "1"))]);
                    break;
                case "/trailers-reserved-behind":
                    peer.Write(id, [.. head, .. H3Peer.Data("body"u8.ToArray()), .. peer.Head(id, ("x-t", "1")), 0x21, 2, 7, 7]);
                    break;
                case "/reserved-last":
                    peer.Write(id, [.. head, .. H3Peer.Data("body"u8.ToArray()), 0x21, 2, 7, 7]);
                    break;
                default:
                    peer.Write(id, [.. head, .. H3Peer.Data("body"u8.ToArray())], fin: false);
                    peer.Flush();
                    peer.Write(id, [], fin: true);
                    break;
            }
        });
        string body = target.StartsWith("/empty", StringComparison.Ordinal) ? "" : "body";
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.Post(upstream, target, pull: true);
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            Assert.Equal(whole, call.Stream == 0);
            if (whole)
            {
                Assert.Equal(body, call.WholeBody);
            }
            else
            {
                Assert.Equal(1, call.ReadToEnd(100));
                Assert.Equal(body, Encoding.ASCII.GetString(call.Body));
            }

            if (target.Contains("trailers", StringComparison.Ordinal))
            {
                Assert.Equal(["x-t: 1"], call.Trailers!);
            }

            using var engine = new H2Engine();
            H2Call held = Get(engine, upstream, target);
            Assert.Equal((0, 200, body), (held.Error, held.Status, held.BodyText));
        });
    }

    /// <summary>HEAD's answer, a 204 and a 304 have no content whatever their fields say (RFC 9110 9.3.2, 15.3.5, 15.4.5): a
    /// content-length on them binds nothing, and the stream's end is the answer's - with its head, or later.</summary>
    /// <param name="method">The method.</param>
    /// <param name="status">The status.</param>
    /// <param name="later">The FIN apart from the head.</param>
    [Theory]
    [InlineData("HEAD", 200, false)]
    [InlineData("HEAD", 200, true)]
    [InlineData("GET", 204, true)]
    [InlineData("GET", 304, false)]
    public void TakesAnswersWithoutContent(string method, int status, bool later)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            peer.Write(request.Stream, peer.Head(request.Stream, (":status", $"{status}"), ("content-length", "1000")), fin: !later);
            if (later)
            {
                peer.Flush();
                peer.Write(request.Stream, [], fin: true);
            }
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call whole = engine.Send(upstream, method, "/");
            whole.Wait();
            Assert.Equal((0, status, ""), (whole.Error, whole.Status, whole.BodyText));
            using var streams = new StreamEngine(1);
            StreamCall call = streams.Post(upstream, "/", pull: false, method: method);
            call.WaitHead();
            Assert.Equal((0, status), (call.HeadError, call.Status));
            Assert.Equal((nint)0, call.Stream);                                 // whole: nothing streams
        });
    }

    /// <summary>
    /// A malformed answer ends its own request with the rule it broke, its stream H3_MESSAGE_ERROR (RFC 9114 4.1.2) both
    /// ways, and the connection serves the next: no :status, a request's pseudo-field, a pseudo-field after a field, an
    /// upper-case name, a connection-specific field, a bad :status, 101, an interim head that ends the stream, content past
    /// the content-length and short of it, content where none may come, a trailer with a pseudo-field.
    /// </summary>
    /// <param name="answer">The answer's name.</param>
    /// <param name="rule">The rule: HTTPASM_ERROR_*.</param>
    [Theory]
    [InlineData("no-status", (int)ParseError.H2Missing)]
    [InlineData("request-pseudo", (int)ParseError.H2Pseudo)]
    [InlineData("pseudo-after", (int)ParseError.H2Pseudo)]
    [InlineData("upper-case", (int)ParseError.FieldName)]
    [InlineData("connection", (int)ParseError.H2ConnectionField)]
    [InlineData("bad-status", (int)ParseError.Status)]
    [InlineData("switching", (int)ParseError.Status)]
    [InlineData("interim-end", (int)ParseError.Status)]
    [InlineData("past-length", (int)ParseError.ContentLength)]
    [InlineData("short-length", (int)ParseError.ContentLength)]
    [InlineData("short-later", (int)ParseError.ContentLength)]
    [InlineData("no-content", (int)ParseError.ContentLength)]
    [InlineData("trailer-pseudo", (int)ParseError.H2Pseudo)]
    [Requirement("RFC9114-4.1.2-4#2", "RFC9114-4.1.2-5#2", "RFC9114-4.2-2#2", "RFC9114-4.3-3#2", "RFC9114-4.1-3")]
    public void FailsAMalformedAnswerAlone(string answer, int rule)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            ulong id = request.Stream;
            byte[] ok = peer.Head(id, (":status", "200"));
            if (request.Path == "/next")
            {
                peer.Answer(id, "next"u8.ToArray());
                return;
            }

            (byte[] octets, bool fin) = answer switch
            {
                "no-status" => (peer.Head(id, ("x-a", "1")), true),
                "request-pseudo" => (peer.Head(id, (":status", "200"), (":path", "/")), true),
                "pseudo-after" => (peer.Head(id, ("x-a", "1"), (":status", "200")), true),
                "upper-case" => (peer.Head(id, (":status", "200"), ("X-A", "1")), true),
                "connection" => (peer.Head(id, (":status", "200"), ("connection", "close")), true),
                "bad-status" => (peer.Head(id, (":status", "2x0")), true),
                "switching" => (peer.Head(id, (":status", "101")), false),
                "interim-end" => (peer.Head(id, (":status", "100")), true),
                "past-length" => ([.. peer.Head(id, (":status", "200"), ("content-length", "3")), .. H3Peer.Data([1, 2, 3, 4])], false),
                "short-length" => ([.. peer.Head(id, (":status", "200"), ("content-length", "9")), .. H3Peer.Data([1, 2, 3])], true),
                "short-later" => ([.. peer.Head(id, (":status", "200"), ("content-length", "9")), .. H3Peer.Data([1, 2, 3])], false),
                "no-content" => ([.. peer.Head(id, (":status", "204")), .. H3Peer.Data([1])], false),
                _ => ([.. ok, .. H3Peer.Data([1]), .. peer.Head(id, (":status", "200"))], true),
            };
            peer.Write(id, octets, fin);
            if (answer == "short-later")
            {
                peer.Flush();
                peer.Write(id, [], fin: true);
            }
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(-(Rule + rule), Get(engine, upstream).Error);
            Assert.Equal("next", Get(engine, upstream, "/next").BodyText);
            using var streams = new StreamEngine(1);
            StreamCall call = streams.Post(upstream, "/", pull: true);
            call.WaitHead();
            int heard = call.HeadError != 0 ? call.HeadError : call.ReadToEnd(100);
            Assert.Equal(-(Rule + rule), heard);
            if (answer is "switching" or "past-length" or "no-content")
            {
                // The server's side still open: asked to stop with the same code our side was reset with, or alone.
                Assert.Equal((ulong)H3Codes.MessageError, origin.Await(e => e.Kind == QuicApi.EventStopSending, "STOP_SENDING").B);
            }
        });
    }

    /// <summary>
    /// A request's strings are Huffman-coded where that is shorter (RFC 9204 4.1.2) and sent as they are where it is not: a path of 1,000 'a's, five
    /// bits each, takes 625 octets, and one of 1,000 '~'s, thirteen each, its 1,000.
    /// </summary>
    /// <param name="character">What the path repeats.</param>
    /// <param name="octets">What the path takes.</param>
    [Theory]
    [InlineData('a', 625)]
    [InlineData('~', 1_000)]
    public void CodesItsStringsWhereThatIsShorter(char character, int octets)
    {
        Platform.RequireLinuxX64();
        int came = 0;
        using var origin = new RawH3Origin((peer, request) =>
        {
            came = peer.Raw(request.Stream).Length;
            peer.Answer(request.Stream, "ok"u8.ToArray());
        }, RawH3Origin.NoSettings);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("ok", Ask(engine, upstream, "/" + new string(character, 1_000)));
            Assert.InRange(came, octets, octets + 60);              // (the frame's head, the method, the scheme and the authority)
        });
    }

    /// <summary>
    /// What one server does wrong ends its own connection and nobody else's. A QPACK stream or a field section that a connection's codecs refuse
    /// leaves them taking nothing more (the encoder encodes nothing more either): another server's open connection goes on, a new one to
    /// it opens, and so does the next to the server that failed. (Fuzzing found the connections of a worker sharing one pair of codecs,
    /// 2026-12-23: one such server ended HTTP/3 to every other for as long as the process ran.)
    /// </summary>
    /// <param name="breach">What it does: an instruction on its QPACK encoder stream or its decoder stream, a section that does not decode, or one
    /// that refers to a table there is none of.</param>
    [Theory]
    [InlineData("encoder")]
    [InlineData("decoder")]
    [InlineData("section")]
    [InlineData("reference")]
    public void KeepsOneServersFaultFromTheOthers(string breach)
    {
        Platform.RequireLinuxX64();
        bool broken = true;
        using var bad = new RawH3Origin((peer, request) =>
        {
            if (!broken)
            {
                peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{peer.Number} {request.Path}"));
            }
            else if (breach is "encoder" or "decoder")
            {
                peer.OpenUni(breach == "encoder" ? [.. H3Wire.Varint(H3.EncoderStream), 0x3F, 0xE1, 0x1F] : [.. H3Wire.Varint(H3.DecoderStream), 0x80]);
            }
            else
            {
                peer.Write(request.Stream, H3Wire.Frame(H3.Headers, breach == "section" ? [0x00, 0x00, 0xFF, 0xFF, 0xFF] : [0x02, 0x00, 0x80]));
            }
        }, RawH3Origin.NoSettings);
        using RawH3Origin good = Numbering();
        using var client = new H3UpstreamConfig();
        nint toBad = client.Upstream(bad.Port), toGood = client.Upstream(good.Port);
        try
        {
            using var engine = new H2Engine();
            Assert.Equal("1 /before", Ask(engine, toGood, "/before"));
            Assert.Equal(CodeError.Broken(breach switch { "encoder" => H3Codes.QpackEncoderStreamError, "decoder" => H3Codes.QpackDecoderStreamError, _ => H3Codes.QpackDecompressionFailed }),
                Get(engine, toBad).Error);
            Assert.Equal("1 /after", Ask(engine, toGood, "/after"));
            End(good, 1);
            Assert.Equal("2 /new", Ask(engine, toGood, "/new"));
            bad.Do(_ => broken = false);
            Assert.Equal("2 /mended", Ask(engine, toBad, "/mended"));
            bad.AssertNoFailure();
            good.AssertNoFailure();
        }
        finally
        {
            Native.UpstreamDestroy(toBad);
            Native.UpstreamDestroy(toGood);
        }
    }

    /// <summary>
    /// A server that breaks HTTP/3's framing, its streams' rules or QPACK's ends the connection with the code RFC 9114 or
    /// 9204 gives it - the origin reads it in the client's CONNECTION_CLOSE -, and the request hears the same.
    /// </summary>
    /// <param name="breach">What the server does.</param>
    /// <param name="code">The code.</param>
    [Theory]
    [InlineData("data-first", H3Codes.FrameUnexpected)]
    [InlineData("data-after-interim", H3Codes.FrameUnexpected)]
    [InlineData("data-after-trailers", H3Codes.FrameUnexpected)]
    [InlineData("headers-after-trailers", H3Codes.FrameUnexpected)]
    [InlineData("settings-on-request", H3Codes.FrameUnexpected)]
    [InlineData("goaway-on-request", H3Codes.FrameUnexpected)]
    [InlineData("reserved-frame", H3Codes.FrameUnexpected)]
    [InlineData("push-promise", H3Codes.IdError)]
    [InlineData("fin-in-frame", H3Codes.FrameError)]
    [InlineData("fin-in-data", H3Codes.FrameError)]
    [InlineData("fin-in-head", H3Codes.FrameError)]
    [InlineData("bad-section", 0x200)]
    [InlineData("empty-section", 0x200)]
    [InlineData("dynamic-section", 0x200)]
    [InlineData("control-without-settings", H3Codes.MissingSettings)]
    [InlineData("control-ends", H3Codes.ClosedCriticalStream)]
    [InlineData("control-reset", H3Codes.ClosedCriticalStream)]
    [InlineData("second-control", H3Codes.StreamCreationError)]
    [InlineData("second-settings", H3Codes.FrameUnexpected)]
    [InlineData("http2-setting", H3Codes.SettingsError)]
    [InlineData("data-on-control", H3Codes.FrameUnexpected)]
    [InlineData("push-stream", H3Codes.IdError)]
    [InlineData("cancel-push", H3Codes.IdError)]
    [InlineData("goaway-rises", H3Codes.IdError)]
    [InlineData("goaway-not-ours", H3Codes.IdError)]
    [InlineData("encoder-inserts", 0x201)]
    [InlineData("decoder-acknowledges", 0x202)]
    [InlineData("encoder-ends", H3Codes.ClosedCriticalStream)]
    [InlineData("stops-our-control", H3Codes.ClosedCriticalStream)]
    [Requirement("RFC9114-4.1-7", "RFC9114-7.1-5#2", "RFC9114-7.2.4-2#3", "RFC9114-6.2.1-2#2", "RFC9114-6.2.1-2#3", "RFC9114-6.2.1-2#6")]
    [Requirement("RFC9114-7.2.8-3#2")]
    public void EndsTheConnectionOnWhatHttp3Forbids(string breach, int code)
    {
        Platform.RequireLinuxX64();
        byte[] control = [.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Settings()];
        void Connected(H3Peer peer)
        {
            switch (breach)
            {
                case "control-without-settings":
                    peer.OpenUni([.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Value(H3.Goaway, 0)]);
                    break;
                case "control-ends":
                    peer.OpenUni(control, fin: true);
                    break;
                case "control-reset":
                    ulong stream = peer.OpenUni(control);
                    peer.Flush();
                    peer.Connection.ResetStream(stream, H3Codes.NoError);
                    break;
                case "second-control":
                    peer.OpenUni(control);
                    peer.OpenUni(control);
                    break;
                case "second-settings":
                    peer.OpenUni([.. control, .. H3Wire.Settings()]);
                    break;
                case "http2-setting":
                    peer.OpenUni([.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Frame(H3.Settings, [0x02, 0x01])]);
                    break;
                case "data-on-control":
                    peer.OpenUni([.. control, .. H3Peer.Data([1])]);
                    break;
                case "push-stream":
                    peer.OpenUni([.. H3Wire.Varint(H3.PushStream), .. H3Wire.Varint(0)]);
                    break;
                case "cancel-push":
                    peer.OpenUni([.. control, .. H3Wire.Value(H3.CancelPush, 0)]);
                    break;
                case "goaway-rises":
                    peer.OpenUni([.. control, .. H3Wire.Value(H3.Goaway, 400), .. H3Wire.Value(H3.Goaway, 800)]);
                    break;
                case "goaway-not-ours":
                    peer.OpenUni([.. control, .. H3Wire.Value(H3.Goaway, 3)]);
                    break;
                case "encoder-inserts":
                    peer.OpenUni([.. H3Wire.Varint(H3.EncoderStream), 0x3F, 0xE1, 0x1F]);       // a capacity of 4,096
                    break;
                case "decoder-acknowledges":
                    peer.OpenUni([.. H3Wire.Varint(H3.DecoderStream), 0x80]);                   // a section of stream 0
                    break;
                case "encoder-ends":
                    peer.OpenUni(H3Wire.Varint(H3.EncoderStream), fin: true);
                    break;
                case "stops-our-control":
                    peer.Connection.StopStream(2, H3Codes.NoError);
                    break;
                default:
                    peer.OpenUni(control);
                    break;
            }
        }

        using var origin = new RawH3Origin((peer, request) =>
        {
            ulong id = request.Stream;
            byte[] ok = peer.Head(id, (":status", "200"));
            byte[]? octets = breach switch
            {
                "data-first" => H3Peer.Data([1]),
                "data-after-interim" => [.. peer.Head(id, (":status", "103")), .. H3Peer.Data([1])],
                "data-after-trailers" => [.. ok, .. peer.Head(id, ("x-t", "1")), .. H3Peer.Data([1])],
                "headers-after-trailers" => [.. ok, .. peer.Head(id, ("x-t", "1")), .. peer.Head(id, ("x-u", "1"))],
                "settings-on-request" => H3Wire.Settings(),
                "goaway-on-request" => H3Wire.Value(H3.Goaway, 0),
                "reserved-frame" => H3Wire.Frame(0x06, []),
                "push-promise" => H3Wire.Promise(0, peer.Section(id, (":method", "GET"))),
                "fin-in-frame" => [.. ok, .. H3Wire.Head(H3.Data, 10)],
                "fin-in-data" => [.. ok, .. H3Wire.Head(H3.Data, 10), 1, 2, 3],
                "fin-in-head" => ok[..^1],
                "bad-section" => H3Wire.Frame(H3.Headers, [0x00, 0x00, 0xFF, 0xFF, 0xFF]),
                "empty-section" => H3Wire.Frame(H3.Headers, []),
                "dynamic-section" => H3Wire.Frame(H3.Headers, [0x02, 0x00, 0x80]),
                _ => null,
            };
            if (octets is not null)
            {
                peer.Write(id, octets);
            }
        }, connected: Connected);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(CodeError.Broken((ulong)code), Get(engine, upstream).Error);
            QuicSeen closed = origin.Await(e => e.Kind == QuicApi.EventClosed, "the close", 1);
            Assert.Equal((ulong)code, closed.A);
            Assert.NotEqual(0u, closed.Flags & QuicApi.EfApplication);
        });
    }

    /// <summary>What a server may do on its unidirectional streams changes nothing: a stream of a reserved type is asked to
    /// stop (H3_STREAM_CREATION_ERROR) and forgotten, a reserved frame and a setting nobody knows are skipped, QPACK streams
    /// that say nothing stay open.</summary>
    [Fact]
    [Requirement("RFC9114-6.2-7#1", "RFC9114-7.2.4.1-3#2", "RFC9114-9-4#1", "RFC9114-9-4#2")]
    public void IgnoresWhatHttp3LeavesToOthers()
    {
        Platform.RequireLinuxX64();
        ulong odd = 0;
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "ok"u8.ToArray()), connected: peer =>
        {
            peer.OpenUni([.. H3Wire.Varint(H3.ControlStream), .. H3Wire.Settings((H3.Grease(7), 9)), .. H3Wire.Frame(H3.Grease(9), [1, 2])]);
            odd = peer.OpenUni([.. H3Wire.Varint(H3.Grease(2)), 1, 2, 3]);
            peer.OpenUni(H3Wire.Varint(H3.EncoderStream));
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            Assert.Equal((ulong)H3Codes.StreamCreationError,
                origin.Await(e => e.Kind == QuicApi.EventStopSending && e.A == Volatile.Read(ref odd), "STOP_SENDING").B);
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// The server's SETTINGS_MAX_FIELD_SECTION_SIZE (RFC 9114 4.2.2): a head past it is not sent - the request fails with
    /// PEER_FIELD_LIMIT, nothing reaching the origin -, one within it goes; and a head of 20 KB, past a pool block's room,
    /// travels whole when the server sets no limit. (C5) The next connection begins without one (7.2.4.2), so the same head goes before its
    /// own SETTINGS come. httpasm_upstream_field_limit tells what a server said last: nothing, once those named none.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.2.2-2")]
    public void KeepsToTheServersFieldSectionLimit()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes($"{request.Field("x-big")?.Length}")),
            settings: [(H3.MaxFieldSectionSize, 1000)]);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(0, Get(engine, upstream).Error);                       // the SETTINGS came with its answer at the latest
            H2Call big = engine.Send(upstream, "GET", "/big", fields: [("x-big", new string('b', 1000))]);
            big.Wait();
            Assert.Equal(-(Rule + (int)ParseError.PeerFieldLimit), big.Error);
            H2Call fits = engine.Send(upstream, "GET", "/fits", fields: [("x-big", new string('b', 700))]);
            fits.Wait();
            Assert.Equal((0, "700"), (fits.Error, fits.BodyText));
            Assert.DoesNotContain(origin.Peers()[0].Requests, r => r.Path == "/big");
            Assert.Equal(1000UL, Native.UpstreamFieldLimit(upstream, 0));
            origin.Do(peer =>
            {
                origin.Settings = null;                                         // (the second connection's are told below)
                peer.Connection.Close(H3Codes.NoError, application: true);
            });
            Assert.True(SpinWait.SpinUntil(() => Native.UpstreamInUse(upstream) == 0, 10_000), "the connection was kept");
            Assert.Equal((0, "1000"), Sized(engine, upstream, 1000));           // over the second connection, whose server says nothing yet
            Assert.Equal(1000UL, Native.UpstreamFieldLimit(upstream, 0));
            origin.Do(peer => peer.Tell(RawH3Origin.NoSettings), 2);
            Assert.True(SpinWait.SpinUntil(() => Native.UpstreamFieldLimit(upstream, 0) == ulong.MaxValue, 10_000), "the SETTINGS were not heard");
        });
        static (int Error, string Body) Sized(H2Engine engine, nint upstream, int octets)
        {
            H2Call call = engine.Send(upstream, "GET", "/sized", fields: [("x-big", new string('b', octets))]);
            call.Wait();
            return (call.Error, call.BodyText);
        }

        using var open = new RawH3Origin((peer, request) => peer.Answer(request.Stream, Encoding.ASCII.GetBytes($"{request.Field("x-big")?.Length}")));
        Against(open, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 0; i < 3; i++)
            {
                H2Call big = engine.Send(upstream, "GET", "/big", fields: [("x-big", new string('b', 20_000))]);
                big.Wait();
                Assert.Equal((0, "20000"), (big.Error, big.BodyText));
            }
        });
    }

    /// <summary>An answer's head past what we take ends its request alone, the stream cancelled: more fields than our
    /// records, a list past our SETTINGS_MAX_FIELD_SECTION_SIZE (in one frame, and as trailers) - by its octets, and by the 32
    /// each field counts beside them (RFC 9114 4.2.2) -, a HEADERS frame past any such list's encoding.</summary>
    /// <param name="head">The head's shape.</param>
    /// <param name="rule">The rule.</param>
    [Theory]
    [InlineData("fields", (int)ParseError.TooManyFields)]
    [InlineData("list", (int)ParseError.HeadTooLarge)]
    [InlineData("overhead", (int)ParseError.HeadTooLarge)]
    [InlineData("trailers", (int)ParseError.HeadTooLarge)]
    [InlineData("frame", (int)ParseError.HeadTooLarge)]
    [Requirement("RFC9114-4.2.2-1")]
    public void RefusesAHeadPastItsLimits(string head, int rule)
    {
        Platform.RequireLinuxX64();
        (string, string)[] many = [(":status", "200"), .. Enumerable.Range(0, 700).Select(i => ($"x-{i}", "1"))];
        (string, string)[] large = [(":status", "200"), .. Enumerable.Range(0, 7).Select(i => ($"x-{i}", new string('v', 10_000)))];
        (string, string)[] overhead = [(":status", "200"), .. Enumerable.Range(0, 100).Select(i => ($"x-{i}", new string('v', 640)))];
        using var origin = new RawH3Origin((peer, request) =>
        {
            ulong id = request.Stream;
            if (request.Path == "/next")
            {
                peer.Answer(id, "next"u8.ToArray());
                return;
            }

            peer.Write(id, head switch
            {
                "fields" => peer.Head(id, many),
                "list" => peer.Head(id, large),
                "overhead" => peer.Head(id, overhead),
                "trailers" => [.. peer.Head(id, (":status", "200")), .. peer.Head(id, large[1..])],
                _ => [.. H3Wire.Head(H3.Headers, 200_000), .. new byte[1000]],
            }, fin: false);
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(-(Rule + rule), Get(engine, upstream).Error);
            Assert.Equal((ulong)H3Codes.RequestCancelled, origin.Await(e => e.Kind == QuicApi.EventStopSending, "STOP_SENDING").B);
            Assert.Equal("next", Get(engine, upstream, "/next").BodyText);
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// The server's stream limit (MAX_STREAMS): requests past it wait for a stream and go as the server raises it - it does
    /// as streams end -, all on one connection; with HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS they open others, one after
    /// another, within max_connections.
    /// </summary>
    /// <param name="multiple">The flag.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9114-3.3-4#1")]
    public void WaitsForAStreamOrOpensAnotherConnection(bool multiple)
    {
        Platform.RequireLinuxX64();
        var held = new List<(H3Peer Peer, ulong Stream)>();
        using var origin = new RawH3Origin((peer, request) => held.Add((peer, request.Stream)),
            parameters: p => p with { InitialMaxStreamsBidi = 2 });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.True(WarmUp(engine, upstream, origin, held));
            H2Call[] calls = [.. Enumerable.Range(0, 7).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            int answered = 0;
            Until(() =>
            {
                origin.Do(_ =>
                {
                    foreach ((H3Peer peer, ulong stream) in held)
                    {
                        peer.Answer(stream, "ok"u8.ToArray());
                        peer.Flush();
                        answered++;
                    }

                    held.Clear();
                });
                return answered == 7;
            }, "every request at the origin");
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal((0, "ok"), (call.Error, call.BodyText));
            }

            Assert.InRange(origin.Peers().Count, multiple ? 2 : 1, multiple ? 3 : 1);   // (as many as were needed before streams ended)
        }, o => o with { Flags = o.Flags | (multiple ? UpstreamAbi.MultipleHttp3Connections : 0), MaxConnections = 3 });
    }

    /// <summary>
    /// Requests that all came before the first connection opened, when its server's limit was not known: with the flag what the limit
    /// leaves waiting goes on to another connection when each opens, two streams each here, up to max_connections; without it they
    /// wait, each answered as a stream ends.
    /// </summary>
    /// <param name="multiple">The flag.</param>
    /// <param name="most">max_connections.</param>
    /// <param name="connections">The connections at the origin while none of the seven is answered.</param>
    [Theory]
    [InlineData(true, 64, 4)]
    [InlineData(true, 3, 3)]
    [InlineData(true, 1, 1)]
    [InlineData(false, 64, 1)]
    public void SpreadsWhatWaitedForTheFirstConnection(bool multiple, uint most, int connections)
    {
        Platform.RequireLinuxX64();
        var held = new List<(H3Peer Peer, ulong Stream)>();
        bool released = false;
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (Volatile.Read(ref released))
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
            }
            else
            {
                held.Add((peer, request.Stream));
            }
        }, parameters: p => p with { InitialMaxStreamsBidi = 2 });
        origin.Asleep = true;
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call[] calls = [.. Enumerable.Range(0, 7).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            Pause.AtLeast(50);
            origin.Asleep = false;
            int streams = Math.Min(7, connections * 2);
            Until(() => origin.Peers().Sum(p => p.Requests.Count) == streams, $"{streams} streams");
            Pause.AtLeast(100);
            Assert.Equal((connections, streams), (origin.Peers().Count, origin.Peers().Sum(p => p.Requests.Count)));
            origin.Do(_ =>
            {
                Volatile.Write(ref released, true);
                foreach ((H3Peer peer, ulong stream) in held)
                {
                    peer.Answer(stream, "ok"u8.ToArray());
                    peer.Flush();
                }
            });
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal((0, "ok"), (call.Error, call.BodyText));
            }

            Assert.Equal(connections, origin.Peers().Count);
        }, o => o with
        {
            Flags = o.Flags | (multiple ? UpstreamAbi.MultipleHttp3Connections : 0), MaxConnections = most, ConnectTimeoutMs = 9_000,
            TryDurationMs = 20,                                 // (past when they are placed again: they were tried nowhere yet)
        });
    }

    /// <summary>A server that allows no stream at first is not asked for one over another connection: its requests wait, though the
    /// flag is there, those that came during its handshake and, (C5) for which each had dialled one more, those that come behind it.</summary>
    [Fact]
    public void DialsNoOtherWhereNoStreamIsAllowed()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((_, _) => { }, RawH3Origin.NoSettings, p => p with { InitialMaxStreamsBidi = 0 });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call first = engine.Send(upstream, "GET", "/0");
            Until(() => origin.Peers() is [{ Control: not null }, ..], "the handshake");
            H2Call[] calls = [first, .. Enumerable.Range(1, 2).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            Pause.AtLeast(150);
            Assert.Single(origin.Peers());
            foreach (H2Call call in calls)
            {
                Assert.Equal(0, engine.Cancel(call));
                call.Wait();
                Assert.Equal(-125, call.Error);
            }
        }, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections });
    }

    /// <summary>
    /// A connection more that its server will not have - no answer to its handshake within connect_timeout_ms, 300 ms here - costs
    /// the request nothing: it waits for a stream on the one that serves, and is answered there. Nor does the member rest for it: a
    /// request that comes after goes there too, a dial of its own refused likewise.
    /// </summary>
    /// <param name="failFast">HTTPASM_UPSTREAM_FAIL_FAST, a client's; else a proxy's, whose member rests for a failed dial.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WaitsWhereItIsServedWhenOneMoreIsRefused(bool failFast)
    {
        Platform.RequireLinuxX64();
        var held = new List<(H3Peer Peer, ulong Stream)>();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/held")
            {
                held.Add((peer, request.Stream));
            }
            else
            {
                peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{peer.Number} {request.Path}"));
            }
        }, parameters: p => p with { InitialMaxStreamsBidi = 1 });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call first = engine.Send(upstream, "GET", "/held");
            Until(() => origin.Peers() is [{ Requests.Count: 1 }], "the only stream");
            origin.Only = origin.Peers()[0].Client;                 // every other client is met with silence
            H2Call more = engine.Send(upstream, "GET", "/more");
            Pause.AtLeast(500);
            H2Call after = engine.Send(upstream, "GET", "/after");
            Pause.AtLeast(500);
            Assert.Equal((-1, -1), (more.Status, after.Status));    // (both wait: neither failed)
            origin.Do(_ => held[0].Peer.Answer(held[0].Stream, "last"u8.ToArray()));
            foreach ((H2Call call, string body) in new[] { (first, "last"), (more, "1 /more"), (after, "1 /after") })
            {
                call.Wait();
                Assert.Equal((0, body), (call.Error, call.BodyText));
            }

            Assert.Single(origin.Peers());
        }, o => o with { Flags = (failFast ? UpstreamAbi.FailFast : 0) | UpstreamAbi.MultipleHttp3Connections, ConnectTimeoutMs = 300, TryDurationMs = 100 });
    }

    /// <summary>
    /// Past max_connections, two here of one stream each, a request waits on one of them, but for either: the first stream that ends takes it,
    /// though the one it waits behind goes on. (An answer may stream for hours.) And where the other connection closes instead, its
    /// request lost with it, one is dialled in its place.
    /// </summary>
    /// <param name="closes">The second connection closes.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TakesWhatWaitsBehindAnotherConnectionsStream(bool closes)
    {
        Platform.RequireLinuxX64();
        var held = new Dictionary<string, (H3Peer Peer, ulong Stream)>();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path is "/1" or "/2")
            {
                held[request.Path] = (peer, request.Stream);
            }
            else
            {
                peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{peer.Number} {request.Path}"));
            }
        }, parameters: p => p with { InitialMaxStreamsBidi = 1 });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call one = engine.Send(upstream, "GET", "/1");
            Until(() => origin.Peers() is [{ Requests.Count: 1 }], "the first connection's stream");
            H2Call two = engine.Send(upstream, "GET", "/2");
            Until(() => origin.Peers() is [_, { Requests.Count: 1 }], "the second's");
            H2Call[] wait = [.. Enumerable.Range(3, 3).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            Pause.AtLeast(100);
            Assert.All(wait, call => Assert.Equal(-1, call.Status));
            origin.Do(_ =>
            {
                (H3Peer peer, ulong stream) = held["/2"];
                if (closes)
                {
                    peer.Connection.Close(H3Codes.InternalError, application: true);
                }
                else
                {
                    peer.Answer(stream, "2 /2"u8.ToArray());
                }

                peer.Flush();
            });
            two.Wait();
            Assert.Equal(closes ? (CodeError.Ended(H3Codes.InternalError), "") : (0, "2 /2"), (two.Error, two.BodyText));
            for (int i = 0; i < 3; i++)
            {
                wait[i].Wait();
                Assert.Equal((0, $"{(closes ? 3 : 2)} /{i + 3}"), (wait[i].Error, wait[i].BodyText));
            }

            Assert.Equal((-1, closes ? 3 : 2), (one.Status, origin.Peers().Count));
            origin.Do(_ => held["/1"].Peer.Answer(held["/1"].Stream, "last"u8.ToArray()));
            one.Wait();
            Assert.Equal((0, "last"), (one.Error, one.BodyText));
        }, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections, MaxConnections = 2 });
    }

    /// <summary>A first request answered, so the connection is open and its limit known.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="origin">The origin.</param>
    /// <param name="held">What its script holds.</param>
    /// <returns>Whether it was answered.</returns>
    private static bool WarmUp(H2Engine engine, nint upstream, RawH3Origin origin, List<(H3Peer Peer, ulong Stream)> held)
    {
        H2Call first = engine.Send(upstream, "GET", "/first");
        Until(() =>
        {
            bool came = false;
            if (origin.Peers().Count > 0)
            {
                origin.Do(_ =>
                {
                    came = held.Count > 0;
                    foreach ((H3Peer peer, ulong stream) in held)
                    {
                        peer.Answer(stream, "ok"u8.ToArray());
                    }

                    held.Clear();
                });
            }

            return came;
        }, "the first request");
        first.Wait();
        return first.Error == 0;
    }

    /// <summary>(M5's client, C5) What waited for a stream while GOAWAY came was tried nowhere, however long that took: it goes over the next connection, though it waited longer than the try window.</summary>
    [Fact]
    [Requirement("RFC9114-5.2-3#1")]
    public void MovesWhatWaitedToTheNextConnection()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path != "/held")
            {
                peer.Answer(request.Stream, Encoding.ASCII.GetBytes($"{peer.Number} {request.Path}"));
            }
        }, RawH3Origin.NoSettings, p => p with { InitialMaxStreamsBidi = 1 });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call held = engine.Send(upstream, "GET", "/held");
            Until(() => origin.Peers() is [{ Requests.Count: 1 }], "the first request");
            H2Call waits = engine.Send(upstream, "POST", "/waits", "content"u8.ToArray());
            Pause.AtLeast(300);
            origin.Do(peer =>
            {
                peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 4), fin: false);
                peer.Answer(0, "held"u8.ToArray());
            });
            held.Wait();
            waits.Wait();
            Assert.Equal((0, "held", 0, "2 /waits"), (held.Error, held.BodyText, waits.Error, waits.BodyText));
        }, o => o with { TryDurationMs = 100 });
    }

    /// <summary>
    /// (M5's client, C5) A server sends its connection away (GOAWAY) with an answer on it that lasts, and the member may have one connection: the next request is answered over another meanwhile, and does not wait for that answer's end.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-5.2-3#1")]
    public void WaitsForNoAnswerOfAConnectionThatWasSentAway()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/held")
            {
                peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 4), fin: false);
            }
            else if (peer.Number > 1)                               // (what came behind the GOAWAY on the first goes again)
            {
                peer.Answer(request.Stream, Encoding.ASCII.GetBytes($"{peer.Number} {request.Path}"));
            }
        }, RawH3Origin.NoSettings);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call held = engine.Send(upstream, "GET", "/held");
            Until(() => origin.Peers() is [{ Requests.Count: 1 }], "the first request");
            H2Call next = engine.Send(upstream, "GET", "/next"), after = engine.Send(upstream, "GET", "/after");
            next.Wait();
            after.Wait();
            Assert.Equal((0, "2 /next", 0, "2 /after", -1), (next.Error, next.BodyText, after.Error, after.BodyText, held.Status));
            origin.Do(peer => peer.Answer(0, "held"u8.ToArray()));
            held.Wait();
            Assert.Equal((0, "held", 2), (held.Error, held.BodyText, origin.Peers().Count));
        }, o => o with { MaxConnections = 1 });
    }

    /// <summary>
    /// (M5's client, C5) A server whose connections take no request and end is not dialled for ever: what only waited there counts an attempt each time, for no stream was ever opened, and fails when its try window is over.
    /// </summary>
    [Fact]
    public void GivesUpAServerWhoseConnectionsTakeNothing()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((_, _) => { }, RawH3Origin.NoSettings, p => p with { InitialMaxStreamsBidi = 0 },
            connected: peer => peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 0), fin: false));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            var clock = Stopwatch.StartNew();
            H2Call call = Get(engine, upstream);
            Assert.Equal(Econnreset, call.Error);
            Assert.InRange(clock.ElapsedMilliseconds, 290, 5_000);
            Assert.True(origin.Peers().Count > 1, "one connection alone was tried");
        }, o => o with { TryDurationMs = 300 });
    }

    /// <summary>
    /// GOAWAY (RFC 9114 5.2): the requests at or past its stream were not processed and go again on another connection, the
    /// ones below finish on this one, a second lower GOAWAY takes back more, and no new request uses the connection.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-5.2-3#1", "RFC9114-5.2-1")]
    public void SendsAgainWhatGoawayLeftUntaken()
    {
        Platform.RequireLinuxX64();
        var held = new List<ulong>();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (peer.Number > 1)
            {
                peer.Answer(request.Stream, Encoding.ASCII.GetBytes("again " + request.Path));
                return;
            }

            held.Add(request.Stream);
            if (held.Count == 4)
            {
                // Streams 0, 4, 8, 12: 12 not taken, then 8 neither; 0 and 4 answered.
                peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 12), fin: false);
                peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 8), fin: false);
                peer.Flush();
                peer.Answer(0, "first"u8.ToArray());
                peer.Answer(4, "first"u8.ToArray());
            }
        }, settings: RawH3Origin.NoSettings);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call[] calls = [.. Enumerable.Range(0, 4).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            foreach (H2Call call in calls)
            {
                call.Wait();
            }

            Assert.Equal(["first", "first", "again /2", "again /3"], calls.Select(c => c.BodyText));
            Assert.Equal("again /new", Get(engine, upstream, "/new").BodyText);
            Assert.Equal(2, origin.Peers().Count);
            Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode());            // it carried nothing any more
        });
    }

    /// <summary>
    /// (M5's client, C5) A GOAWAY that leaves out a stream whose answer had begun: what the server did of that request nobody can say, so it does not go again. HTTP/3's GOAWAY has no code to tell: -ECONNRESET, to a request whose answer
    /// was to come whole and to the reader of a streamed one. What comes next goes over a new connection.
    /// </summary>
    /// <param name="streamed">The answer streams.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EndsWhatAGoawayLeavesOutInItsAnswer(bool streamed)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (peer.Number > 1)
            {
                peer.Answer(request.Stream, "again"u8.ToArray());
                return;
            }

            peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "200")), .. H3Peer.Data([1, 2, 3])], fin: false);
            peer.Flush();
            peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 0), fin: false);
        }, settings: RawH3Origin.NoSettings);
        Against(origin, upstream =>
        {
            using var engine = new StreamEngine(1);
            StreamCall begun = streamed ? engine.Post(upstream, "/begun", pull: true) : engine.PostWhole(upstream, "/begun");
            begun.WaitHead();
            Assert.Equal(Econnreset, begun.HeadError == 0 ? begun.ReadToEnd(100) : begun.HeadError);
            StreamCall next = engine.PostWhole(upstream, "/next");
            next.WaitHead();
            Assert.Equal("again", next.WholeBody);
            Assert.Equal(["/begun", "/next"], origin.Peers().SelectMany(p => p.Requests).Select(r => r.Path));
        });
    }

    /// <summary>
    /// A stream the server resets (RFC 9114 4.1.1): H3_REQUEST_REJECTED was not processed and goes again - a POST with its
    /// body too -; any other code ends the request with it, a GET's and a POST's alike, neither sent a second time: before its
    /// head, and in the middle of a streamed body, whose reader first gets what came. (C5) One sent back to TCP
    /// (H3_VERSION_FALLBACK), which this member does not speak, ends with an error of its own, for its caller to ask over HTTP/1.1 -
    /// unless its answer had begun. And one whose answer had begun is not sent again for a rejection either, streamed or not.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1.1-6#2", "RFC9114-4.1.1-6#3")]
    public void SendsARejectedRequestAgain()
    {
        Platform.RequireLinuxX64();
        int refused = 0;
        using var origin = new RawH3Origin((peer, request) =>
        {
            ulong id = request.Stream;
            switch (request.Path)
            {
                case "/rejected" when refused++ < 2:
                    peer.Connection.ResetStream(id, H3Codes.RequestRejected);
                    break;
                case "/rejected":
                    peer.Answer(id, request.Body);
                    break;
                case "/reset":
                    peer.Connection.ResetStream(id, H3Codes.InternalError);
                    break;
                case "/lower":
                    peer.Connection.ResetStream(id, UpstreamRaceTests.VersionFallback);
                    break;
                case "/past":
                    peer.Connection.ResetStream(id, (1UL << 62) - 1);           // (no room: told as the largest that has)
                    break;
                case "/late":
                    peer.Write(id, [.. peer.Head(id, (":status", "200")), .. H3Peer.Data([1, 2, 3])], fin: false);
                    peer.Flush();
                    peer.Connection.ResetStream(id, UpstreamRaceTests.VersionFallback);
                    break;
                default:
                    peer.Write(id, [.. peer.Head(id, (":status", "200")), .. H3Peer.Data([1, 2, 3])], fin: false);
                    peer.Flush();
                    peer.Connection.ResetStream(id, H3Codes.RequestRejected);   // after its head: no second one may come
                    break;
            }
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call post = engine.Send(upstream, "POST", "/rejected", "kept"u8.ToArray());
            post.Wait();
            Assert.Equal((0, "kept"), (post.Error, post.BodyText));
            Assert.Equal(CodeError.Reset(H3Codes.InternalError), Get(engine, upstream, "/reset").Error);
            H2Call once = engine.Send(upstream, "POST", "/reset", "once"u8.ToArray());
            once.Wait();
            Assert.Equal(CodeError.Reset(H3Codes.InternalError), once.Error);
            Assert.Equal(-UpstreamPinTests.Http11Required, Get(engine, upstream, "/lower").Error);
            Assert.Equal(CodeError.Reset(CodeError.Other), Get(engine, upstream, "/past").Error);
            Assert.Equal(CodeError.Reset(UpstreamRaceTests.VersionFallback), Get(engine, upstream, "/late").Error);
            Assert.Equal(CodeError.Reset(H3Codes.RequestRejected), Get(engine, upstream, "/held").Error);
            using var streams = new StreamEngine(1);
            StreamCall call = streams.Post(upstream, "/middle", pull: true);
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            Assert.Equal(CodeError.Reset(H3Codes.RequestRejected), call.ReadToEnd(100));
            Assert.Equal(["/rejected", "/rejected", "/rejected", "/reset", "/reset", "/lower", "/past", "/late", "/held", "/middle"],
                origin.Peers().SelectMany(p => p.Requests).Select(r => r.Path));     // (a connection for each engine's worker)
        });
    }

    /// <summary>
    /// (M5's client, C5) A server that rejects a request each time it comes (H3_REQUEST_REJECTED): it goes again three times, as HTTP/2's does, its content whole, and then ends with -EAGAIN; the
    /// connection serves the next.
    /// </summary>
    [Fact]
    public void GivesUpARequestTheServerKeepsRejecting()
    {
        Platform.RequireLinuxX64();
        var asked = new List<string>();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/next")
            {
                peer.Answer(request.Stream, "served"u8.ToArray());
                return;
            }

            asked.Add(Encoding.Latin1.GetString(request.Body));
            peer.Connection.ResetStream(request.Stream, H3Codes.RequestRejected);
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call never = engine.Send(upstream, "POST", "/never", "kept"u8.ToArray());
            never.Wait();
            Assert.Equal(-11, never.Error);
            Assert.Equal(["kept", "kept", "kept", "kept"], asked);
            Assert.Equal("served", Get(engine, upstream, "/next").BodyText);
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// (M5's client, C5) -EAGAIN promises that no server did anything with a request, and the one whose connection ended under it may have: rejected by every connection after that it ends with -ECONNRESET, as over HTTP/2.
    /// (The fuzzer h3_client found it told -EAGAIN.)
    /// </summary>
    [Fact]
    public void PromisesNothingForAServerThatLeft()
    {
        Platform.RequireLinuxX64();
        int asked = 0;
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/first")
            {
                peer.Answer(request.Stream, "served"u8.ToArray());
            }
            else if (++asked == 1)
            {
                peer.Connection.Close(H3Codes.NoError, application: true);
            }
            else
            {
                peer.Connection.ResetStream(request.Stream, H3Codes.RequestRejected);
            }
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("served", Get(engine, upstream, "/first").BodyText);
            Assert.Equal((Econnreset, 5), (Get(engine, upstream, "/again").Error, asked));
        });
    }

    /// <summary>
    /// (M5's client, C5) The interim answers before one final answer have one section's bound together, 64 KiB as SETTINGS_MAX_FIELD_SECTION_SIZE counts them (RFC 9114 4.2.2): eight of 8 KiB
    /// pass, for every request anew; with one octet more the request ends (HEAD_TOO_LARGE), its stream given up, and the connection serves the next.
    /// </summary>
    [Fact]
    public void BoundsInterimAnswersTogether()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            ulong id = request.Stream;
            bool past = request.Path == "/past";
            for (int i = 0; i < 8; i++)
            {
                // ":status" and its three digits are 42 octets as counted, "x-h" is 35 and its value's.
                peer.Write(id, peer.Head(id, (":status", "103"), ("x-h", new string('v', 8192 - 42 - 35 + (past && i == 7 ? 1 : 0)))), fin: false);
            }

            if (!past)
            {
                peer.Answer(id, "final"u8.ToArray());
            }
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal((0, "final"), (Get(engine, upstream, "/a").Error, Get(engine, upstream, "/b").BodyText));
            Assert.Equal(-(Rule + 13), Get(engine, upstream, "/past").Error);
            Assert.Equal((ulong)H3Codes.RequestCancelled, origin.Await(e => e.Kind == QuicApi.EventStopSending, "STOP_SENDING").B);
            Assert.Equal("final", Get(engine, upstream, "/c").BodyText);
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// A server that answers before the request's content ended and asks the rest to stop (STOP_SENDING H3_NO_ERROR, RFC 9114
    /// 4.1): the answer is taken whole all the same - a client must not discard it.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1-15#3")]
    public void TakesTheAnswerOfAServerThatStoppedTheRequest()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            peer.Connection.StopStream(request.Stream, H3Codes.NoError);
            peer.Flush();
            Pause.AtLeast(20);
            peer.Answer(request.Stream, "early"u8.ToArray());
        }, early: true);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call call = engine.Send(upstream, "POST", "/", UpstreamH2Tests.Pattern(3 << 20), borrowed: true);
            call.Wait();
            Assert.Equal((0, 200, "early"), (call.Error, call.Status, call.BodyText));
            Assert.Equal("early", Get(engine, upstream).BodyText);
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>A body past max_response_bytes ends an answer held whole (-EMSGSIZE, the stream cancelled) - by its
    /// content-length before any octet, or as the octets come -, never a streamed one.</summary>
    /// <param name="length">Whether the head gives the length.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void BoundsAnAnswerHeldWhole(bool length)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
            peer.Answer(request.Stream, new byte[5000], 200, length ? [("content-length", "5000")] : []));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(Emsgsize, Get(engine, upstream).Error);
            using var streams = new StreamEngine(1);
            StreamCall call = streams.Post(upstream, "/", pull: true);
            Assert.Equal(1, call.ReadToEnd(1000));
            Assert.Equal(5000, call.Body.Length);
        }, o => o with { MaxResponse = 4096 });
    }

    /// <summary>The frames in octets: each one's type and payload.</summary>
    /// <param name="octets">Whole frames.</param>
    /// <returns>The frames.</returns>
    private static List<(ulong Type, byte[] Payload)> Frames(byte[] octets)
    {
        List<(ulong, byte[])> frames = [];
        int at = 0;
        while (at < octets.Length)
        {
            ulong type = Varint(octets, ref at);
            int length = (int)Varint(octets, ref at);
            frames.Add((type, octets[at..(at + length)]));
            at += length;
        }

        return frames;
    }

    /// <summary>A whole variable-length integer.</summary>
    /// <param name="octets">The octets.</param>
    /// <param name="at">Where it begins; past it after.</param>
    /// <returns>Its value.</returns>
    private static ulong Varint(byte[] octets, ref int at)
    {
        int length = 1 << (octets[at] >> 6);
        ulong value = (ulong)(octets[at] & 0x3F);
        for (int i = 1; i < length; i++)
        {
            value = (value << 8) | octets[at + i];
        }

        at += length;
        return value;
    }
}
