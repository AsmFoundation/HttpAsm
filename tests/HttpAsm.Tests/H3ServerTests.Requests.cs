using System.Collections.Concurrent;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>(M4 step 7c) The engine's request streams: what it refuses and how (RFC 9114 4.1-4.4, 8), interim answers,
/// bodies and trailers cut every way, answers of every shape, resets and stops from either side.</summary>
public sealed partial class H3ServerTests
{
    /// <summary>A head that breaks HTTP/3's request rules (the core's httpasm_h3_request: an upper-case name, a missing
    /// :path, a connection-specific field, TE other than "trailers", an http URI naming no authority) is answered 400 -
    /// a whole answer with the FIN (RFC9114-4.1.2-5#1) - and, when the client's side is still open, its reading stopped
    /// with H3_MESSAGE_ERROR (RFC9114-4.1.2-4#2); the handler never sees it.</summary>
    /// <param name="flaw">The head's flaw.</param>
    /// <param name="ended">Whether the client's side ended with the head (its FIN).</param>
    [Theory]
    [InlineData("upper", true)]
    [InlineData("upper", false)]
    [InlineData("no-path", true)]
    [InlineData("connection", false)]
    [InlineData("te", true)]
    [InlineData("no-authority", false)]
    [Requirement("RFC9114-4.1.2-4#2")]
    [Requirement("RFC9114-4.1.2-5#1")]
    [Requirement("RFC9114-4.2-2#2")]
    [Requirement("RFC9114-4.2-3#2")]
    [Requirement("RFC9114-4.2-4#2")]
    [Requirement("RFC9114-4.3.1-3")]
    [Requirement("RFC9114-4.3.1-4#1")]
    public void AnswersAMalformedHeadWith400(string flaw, bool ended)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        int calls = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref calls);
            x.Respond(200);
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        List<HpackField> fields = flaw switch
        {
            "upper" => H3Client.Request("GET", "/", ("X-Upper", "1")),
            "no-path" => [new(":method", "GET"), new(":scheme", "https"), new(":authority", "localhost")],
            "connection" => H3Client.Request("GET", "/", ("connection", "close")),
            "te" => H3Client.Request("GET", "/", ("te", "gzip")),
            _ => [new(":method", "GET"), new(":scheme", "http"), new(":path", "/")],
        };
        ulong stream = client.NewStream();
        client.Write(stream, client.Headers(stream, fields), fin: ended);
        H3Answer answer = client.Await(stream);
        Assert.Equal(400, answer.Code);
        Assert.Equal("Bad Request", answer.Text);
        Assert.True(answer.Fin);
        if (!ended)
        {
            client.Quic.Pump(() => client.Answer(stream).Stopped is not null, what: "the STOP_SENDING");
        }

        Assert.Equal(ended ? null : (ulong)H3Codes.MessageError, client.Answer(stream).Stopped);
        Assert.Equal(0, calls);
        // The connection serves on.
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/next")).Code);
    }

    /// <summary>The server's own early answers: an expectation it cannot meet (417), a declared body past max_body (413 at
    /// the head), a body that passes max_body as it comes (413 at the DATA frame that would), a HEADERS frame past twice
    /// max_head (431, unread), a decoded head past max_fields (431) - each a whole answer explaining itself, and the
    /// request's reading stopped with H3_NO_ERROR (RFC9114-4.1-15#1, #2) while the client's side is open.</summary>
    /// <param name="flaw">What the request does.</param>
    /// <param name="status">The answer's status.</param>
    [Theory]
    [InlineData("expect", 417)]
    [InlineData("declared", 413)]
    [InlineData("data", 413)]
    [InlineData("section", 431)]
    [InlineData("fields", 431)]
    [InlineData("trailers", 431)]
    [Requirement("RFC9114-4.1-15#1")]
    [Requirement("RFC9114-4.1-15#2")]
    [Requirement("RFC9114-4.2.2-1")]
    public void RefusesEarlyAndStopsTheRequest(string flaw, int status)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        int calls = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref calls);
            x.Respond(200);
        }, workers: 1, maxBody: 1000, limits: new H1Limits { MaxHead = 2048, MaxFields = 8 }, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        ulong stream = client.NewStream();
        byte[] octets = flaw switch
        {
            "expect" => client.Headers(stream, H3Client.Request("POST", "/", ("expect", "magic"))),
            "declared" => client.Headers(stream, H3Client.Request("POST", "/", ("content-length", "1001"))),
            "data" => H3Wire.Join(client.Headers(stream, H3Client.Request("POST", "/")), H3Wire.Frame(H3.Data, new byte[600]),
                H3Wire.Frame(H3.Data, new byte[401])),
            "section" => H3Wire.Join(H3Wire.Head(H3.Headers, 4097), new byte[4097]),
            "fields" => client.Headers(stream, H3Client.Request("GET", "/", [.. Enumerable.Range(0, 8).Select(i => ($"f{i}", "v"))])),
            _ => H3Wire.Join(client.Headers(stream, H3Client.Request("POST", "/")), H3Wire.Frame(H3.Data, "x"u8),
                H3Wire.Head(H3.Headers, 4097), new byte[4097]),
        };
        client.Write(stream, octets);                               // the client's side stays open
        H3Answer answer = client.Await(stream);
        Assert.Equal(status, answer.Code);
        Assert.True(answer.Fin);
        client.Quic.Pump(() => client.Answer(stream).Stopped is not null, what: "the STOP_SENDING");
        Assert.Equal((ulong)H3Codes.NoError, client.Answer(stream).Stopped);
        Assert.Equal(0, calls);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/next")).Code);
    }

    /// <summary>QPACK's decoding limits are what the server is configured to accept (RFC9204-7.4-2): the decoder writes a
    /// section's fields into the worker's scratch of max_head octets - the limit the field section is held to, and the
    /// MAX_FIELD_SECTION_SIZE the server sends - so a field near max_head (1,900 octets of 2,048, beside the pseudo-fields)
    /// is decoded and reaches the handler whole, Huffman-coded ('a') or literal ('~', whose code is longer than the
    /// octet), and one past it is refused as a head too large (431), never as a decoding failure.</summary>
    /// <param name="length">The field's value's octets.</param>
    /// <param name="octet">The octet it repeats.</param>
    /// <param name="status">The answer's status.</param>
    [Theory]
    [InlineData(1900, 'a', 200)]
    [InlineData(1900, '~', 200)]
    [InlineData(2100, 'a', 431)]
    [InlineData(2100, '~', 431)]
    [Requirement("RFC9204-7.4-2")]
    public void DecodesTheLargestFieldItsLimitAllows(int length, char octet, int status)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, $"{x.Field("x-big")?.Length}"), workers: 1,
            limits: new H1Limits { MaxHead = 2048 }, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        H3Answer answer = client.Exchange(H3Client.Request("GET", "/", ("x-big", new string(octet, length))));
        Assert.Equal(status, answer.Code);
        if (status == 200)
        {
            Assert.Equal($"{length}", answer.Text);
        }

        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/next")).Code);   // the connection serves on
    }

    /// <summary>A body and its declared content-length must agree (RFC 9114 4.1.2): DATA past it, or a FIN short of it,
    /// is malformed - the stream reset with H3_MESSAGE_ERROR (and, still being read, its reading stopped); trailers with
    /// a pseudo-field are malformed alike (RFC9114-4.3-3#3). A body exactly at max_body is taken.</summary>
    /// <param name="flaw">What the request does.</param>
    [Theory]
    [InlineData("past")]
    [InlineData("short")]
    [InlineData("pseudo-trailer")]
    [Requirement("RFC9114-4.1.2-4#2")]
    [Requirement("RFC9114-4.3-3#3")]
    public void ResetsAMalformedBody(string flaw)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, $"{x.Body.Length}"), workers: 1, maxBody: 1000, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        ulong stream = client.NewStream();
        (byte[] octets, bool fin) = flaw switch
        {
            "past" => (H3Wire.Join(client.Headers(stream, H3Client.Request("POST", "/", ("content-length", "5"))),
                H3Wire.Frame(H3.Data, "123456"u8)), false),
            "short" => (H3Wire.Join(client.Headers(stream, H3Client.Request("POST", "/", ("content-length", "5"))),
                H3Wire.Frame(H3.Data, "1234"u8)), true),
            _ => (H3Wire.Join(client.Headers(stream, H3Client.Request("POST", "/")), H3Wire.Frame(H3.Data, "1"u8),
                client.Headers(stream, [new(":path", "/")])), true),
        };
        client.Write(stream, octets, fin);
        H3Answer answer = client.Await(stream);
        Assert.Equal((ulong)H3Codes.MessageError, answer.Reset);
        Assert.Equal(0, answer.Code);
        if (!fin)
        {
            client.Quic.Pump(() => client.Answer(stream).Stopped is not null, what: "the STOP_SENDING");
            Assert.Equal((ulong)H3Codes.MessageError, client.Answer(stream).Stopped);
        }

        // A body of exactly max_body, its length declared, in two frames: taken.
        H3Answer full = client.Exchange(H3Client.Request("POST", "/", ("content-length", "1000")), new byte[1000]);
        Assert.Equal("1000", full.Text);
    }

    /// <summary>HTTP/3's frame order on a request stream (RFC9114-4.1-7: HEADERS, DATA any number, trailers once, nothing
    /// after) - DATA before the head, DATA or HEADERS after the trailers - and a frame the reader refuses there (SETTINGS:
    /// RFC9114-7.2.4-3#2), and a stream ending inside a frame (RFC9114-7.1-6), each close the connection with its code.</summary>
    /// <param name="flaw">The sequence's flaw.</param>
    /// <param name="code">The connection error.</param>
    [Theory]
    [InlineData("data-first", H3Codes.FrameUnexpected)]
    [InlineData("data-after-trailers", H3Codes.FrameUnexpected)]
    [InlineData("third-headers", H3Codes.FrameUnexpected)]
    [InlineData("settings", H3Codes.FrameUnexpected)]
    [InlineData("cut", H3Codes.FrameError)]
    [Requirement("RFC9114-4.1-7")]
    [Requirement("RFC9114-7.1-6")]
    [Requirement("RFC9114-7.2.4-3#2")]
    public void ClosesTheConnectionOnFramesOutOfOrder(string flaw, int code)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        ulong stream = client.NewStream();
        byte[] head = client.Headers(stream, H3Client.Request("POST", "/"));
        byte[] trailers = client.Headers(stream, [new("x-t", "1")]);
        byte[] octets = flaw switch
        {
            "data-first" => H3Wire.Join(H3Wire.Frame(H3.Data, "x"u8), head),
            "data-after-trailers" => H3Wire.Join(head, trailers, H3Wire.Frame(H3.Data, "x"u8)),
            "third-headers" => H3Wire.Join(head, trailers, client.Headers(stream, [new("x-u", "2")])),
            "settings" => H3Wire.Join(head, H3Wire.Settings()),
            _ => H3Wire.Join(head, H3Wire.Head(H3.Data, 10), "12345"u8.ToArray()),
        };
        client.Write(stream, octets, fin: true);
        QuicSeen closed = client.AwaitClose();
        Assert.Equal((ulong)code, closed.A);
        Assert.NotEqual(0u, closed.Flags & QuicApi.EfApplication);
    }

    /// <summary>A request stream that ends before a whole head - at once, or after frames of unknown types only (which
    /// the reader skips: RFC9114-9-4#1) - is answered by our side's reset with H3_REQUEST_INCOMPLETE (RFC9114-4.1-14#2);
    /// the connection goes on.</summary>
    /// <param name="unknownFrames">Whether frames of unknown and reserved types come before the FIN.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9114-4.1-14#2")]
    [Requirement("RFC9114-4.1-9")]
    [Requirement("RFC9114-9-4#1")]
    public void ResetsAStreamThatEndsBeforeItsHead(bool unknownFrames)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        byte[] octets = unknownFrames ? H3Wire.Join(H3Wire.Frame(H3.Grease(7), "grease"u8), H3Wire.Frame(0x2fff, []))
            : [];
        ulong stream = client.Open(octets, fin: true);
        H3Answer answer = client.Await(stream);
        Assert.Equal((ulong)H3Codes.RequestIncomplete, answer.Reset);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/next")).Code);
    }

    /// <summary>Expect: 100-continue gets 100 (Continue) once the head came and before the body began (RFC 9110 10.1.1),
    /// then the final answer; none when the body began in the head's own octets, nor when the head came with the
    /// FIN.</summary>
    [Fact]
    [Requirement("RFC9114-4.1-12")]
    public void AnswersAnExpectationWithContinue()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, Encoding.ASCII.GetString(x.Body)), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        // The head alone: 100 comes, then the body is sent and the final answer follows.
        ulong waiting = client.NewStream();
        client.Write(waiting, client.Headers(waiting, H3Client.Request("POST", "/", ("expect", "100-continue"))));
        client.Quic.Pump(() => client.Answer(waiting).Heads.Count > 0, what: "100 (Continue)");
        Assert.Equal([100], client.Answer(waiting).Interim);
        client.Write(waiting, H3Wire.Frame(H3.Data, "body"u8), fin: true);
        H3Answer answer = client.Await(waiting);
        Assert.Equal([100], answer.Interim);
        Assert.Equal(200, answer.Code);
        Assert.Equal("body", answer.Text);
        // The body began with the head: no 100. The head with the FIN: no 100.
        ulong eager = client.NewStream();
        client.Write(eager, H3Wire.Join(client.Headers(eager, H3Client.Request("POST", "/", ("expect", "100-continue"))),
            H3Wire.Frame(H3.Data, "eager"u8)));
        client.Write(eager, [], fin: true);
        H3Answer eagerAnswer = client.Await(eager);
        Assert.Empty(eagerAnswer.Interim);
        Assert.Equal("eager", eagerAnswer.Text);
        H3Answer ended = client.Exchange(H3Client.Request("GET", "/", ("expect", "100-continue")));
        Assert.Empty(ended.Interim);
        Assert.Equal(200, ended.Code);
    }

    /// <summary>A request written an octet at a time - every frame header, varint and section cut at every octet, each a
    /// STREAM event of its own - is read exactly as one written whole, its FIN coming alone after it.</summary>
    [Fact]
    [Requirement("RFC9114-4.1-14#1")]
    public unsafe void ReadsARequestFedAnOctetAtATime()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        Exchange? seen = null;
        using var server = new TestServer(x =>
        {
            seen = x;
            x.Respond(200, "ok");
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port, configure: c => c->Segments = 4096);   // a write an octet: hundreds unacknowledged
        Assert.True(client.Connect());
        ulong stream = client.NewStream();
        byte[] octets = H3Wire.Join(
            client.Headers(stream, H3Client.Request("PUT", "/octets", ("content-length", "300"), ("x-a", new string('a', 70)))),
            H3Wire.Frame(H3.Data, new byte[200]),
            H3Wire.Frame(H3.Data, Enumerable.Repeat((byte)7, 100).ToArray()),
            client.Headers(stream, [new("x-trailer", "t")]));
        foreach (byte b in octets)
        {
            client.Write(stream, [b]);
            client.Quic.Flush();                                    // one STREAM frame each
        }

        client.Write(stream, [], fin: true);                        // the FIN alone
        H3Answer answer = client.Await(stream);
        Assert.Equal(200, answer.Code);
        Assert.NotNull(seen);
        Assert.Equal("PUT", seen!.Method);
        Assert.Equal(300, seen.Body.Length);
        Assert.Equal(7, seen.Body[^1]);
        Assert.Equal("t", seen.Trailers.Single().Value);
        Assert.Equal(new string('a', 70), seen.Field("x-a"));
    }

    /// <summary>Under ring delivery an HTTP/3 request is deferred by the worker and published into its ring, taken and
    /// answered by the taker thread (ha_h3_post, the worker writing it).</summary>
    [Fact]
    public void DeliversRequestsThroughTheRing()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = DeliveryServer.Ringed(16, edit: quic.Options());
        Thread taker = server.StartTaker(x => x.Respond(200, $"ring {x.Version} {x.Target}"));
        using (var client = new H3Client(server.Port))
        {
            Assert.True(client.Connect());
            ulong[] streams = [.. Enumerable.Range(0, 10).Select(i => client.Send(H3Client.Request("GET", $"/r{i}")))];
            client.Quic.Pump(() => streams.All(client.Answered), what: "10 answers");
            for (int i = 0; i < streams.Length; i++)
            {
                Assert.Equal($"ring 30 /r{i}", client.Answer(streams[i]).Text);
            }
        }

        server.Stop();
        Assert.True(taker.Join(5000));
    }

    /// <summary>The answer's checks, inside the handler and from another thread alike (ha_h3_post checks before it posts):
    /// a status outside 200-599, a 205 with a body and a field HTTP/1.1's writer refuses are refused with the rule's code
    /// and nothing sent - the exchange may be answered again; a handler that gives no answer gets 500; a 2xx to CONNECT is
    /// refused (no tunnels before M6). The caller's Date is kept (no second one), its names lower-cased.</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-4.2-2#1")]
    public async Task ChecksTheAnswerOnEitherThread()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        var later = new BlockingCollection<Exchange>();
        var codes = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            switch (x.Target)
            {
                case "/silent":
                    break;
                case "/later":
                    Assert.Equal(0, x.Defer());
                    later.Add(x);
                    break;
                default:
                    if (x.Method == "CONNECT")
                    {
                        codes.Enqueue(x.Respond(200));
                        x.Respond(501);
                        return;
                    }

                    codes.Enqueue(x.Respond(99));
                    codes.Enqueue(x.Respond(600));
                    codes.Enqueue(x.Respond(205, "not empty"));
                    codes.Enqueue(x.Respond(200, "", ("bad name", "v")));
                    codes.Enqueue(x.Respond(200, "now", ("Date", "Mon, 01 Jan 2024 00:00:00 GMT"), ("X-Mixed-Case", "v")));
                    break;
            }
        }, workers: 1, edit: quic.Options());
        Task answering = Task.Run(() =>
        {
            foreach (Exchange x in later.GetConsumingEnumerable())
            {
                codes.Enqueue(x.Respond(99));
                codes.Enqueue(x.Respond(205, "not empty"));
                codes.Enqueue(x.Respond(200, "", ("bad name", "v")));
                codes.Enqueue(x.Respond(201, "later"));
            }
        }, TestContext.Current.CancellationToken);
        using (var client = new H3Client(server.Port))
        {
            Assert.True(client.Connect());
            H3Answer now = client.Exchange(H3Client.Request("GET", "/now"));
            Assert.Equal(200, now.Code);
            Assert.Equal("now", now.Text);
            Assert.Equal("Mon, 01 Jan 2024 00:00:00 GMT", Assert.Single(now.Head!, f => f.Name == "date").Value);
            Assert.Equal("v", now.Field("x-mixed-case"));
            int status = Rule((int)ParseError.Status);
            int fieldName = Rule((int)ParseError.FieldName);
            Assert.Equal([status, status, status, fieldName, 0], codes.ToArray());
            codes.Clear();
            Assert.Equal(500, client.Exchange(H3Client.Request("GET", "/silent")).Code);
            H3Answer deferred = client.Exchange(H3Client.Request("GET", "/later"));
            Assert.Equal(201, deferred.Code);
            Assert.Equal([status, status, fieldName, 0], codes.ToArray());
            codes.Clear();
            H3Answer connect = client.Exchange([new(":method", "CONNECT"), new(":authority", "example.com:443")]);
            Assert.Equal(501, connect.Code);
            Assert.Equal([status], codes.ToArray());
        }

        later.CompleteAdding();
        await answering;
    }

    /// <summary>An answer whose field section is past the client's SETTINGS_MAX_FIELD_SECTION_SIZE is refused to the
    /// handler (RFC9114-4.2.2-2: the client would refuse it) with HEAD_TOO_LARGE's rule code, and a smaller one goes; from
    /// another thread - which cannot judge the client's limit - the worker answers 500 in its place; and when even the
    /// server's own answer cannot fit (a limit of a few octets), the stream is reset (H3_INTERNAL_ERROR).</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-4.2.2-2")]
    public async Task KeepsAnswersWithinTheClientsFieldSectionLimit()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        var later = new BlockingCollection<Exchange>();
        var codes = new ConcurrentQueue<int>();
        string big = new('v', 300);
        using var server = new TestServer(x =>
        {
            if (x.Target == "/later")
            {
                Assert.Equal(0, x.Defer());
                later.Add(x);
                return;
            }

            codes.Enqueue(x.Respond(200, "big", ("x-big", big)));
            codes.Enqueue(x.Respond(200, "small"));
        }, workers: 1, limits: new H1Limits { MaxHead = 2048 }, edit: quic.Options());
        Task answering = Task.Run(() =>
        {
            foreach (Exchange x in later.GetConsumingEnumerable())
            {
                codes.Enqueue(x.Respond(200, "big", ("x-big", big)));   // posted: the worker finds it too large
            }
        }, TestContext.Current.CancellationToken);
        using (var client = new H3Client(server.Port))
        {
            Assert.True(client.Connect((H3.MaxFieldSectionSize, 250)));
            client.AwaitSettings();
            client.Quic.Run(50);                                    // the client's SETTINGS reach the server first
            H3Answer small = client.Exchange(H3Client.Request("GET", "/"));
            Assert.Equal("small", small.Text);
            Assert.Equal([Rule((int)ParseError.HeadTooLarge), 0], codes.ToArray());
            H3Answer replaced = client.Exchange(H3Client.Request("GET", "/later"));
            Assert.Equal(500, replaced.Code);
        }

        using (var tiny = new H3Client(server.Port))
        {
            Assert.True(tiny.Connect((H3.MaxFieldSectionSize, 10)));
            tiny.Quic.Run(50);
            ulong stream = tiny.NewStream();
            tiny.Write(stream, H3Wire.Join(H3Wire.Head(H3.Headers, 5000), new byte[5000]), fin: true);
            H3Answer reset = tiny.Await(stream);
            Assert.Equal((ulong)H3Codes.InternalError, reset.Reset);
        }

        later.CompleteAdding();
        await answering;
    }

    /// <summary>A large answer (1 MiB) goes whole: the core reads the engine's block again until the FIN is acknowledged,
    /// its first octets acknowledged in pieces before that (ACKED events without the FIN).</summary>
    [Fact]
    public void SendsALargeAnswerWhole()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        byte[] body = [.. Enumerable.Range(0, 1 << 20).Select(i => (byte)(i * 7))];
        using var server = new TestServer(x => x.Respond(200, body), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        H3Answer answer = client.Await(client.Send(H3Client.Request("GET", "/big")), 20000);
        Assert.Equal(200, answer.Code);
        Assert.Equal(body, answer.Body);
    }

    /// <summary>A client's reset of a request still being read is answered by our side's reset with H3_REQUEST_REJECTED
    /// (nothing was processed: RFC9114-4.1.1-5#2); a stream reset before its first octet holds nothing to answer; the
    /// handler never sees either.</summary>
    [Fact]
    [Requirement("RFC9114-4.1.1-5#2")]
    [Requirement("RFC9114-4.1.1-2")]
    public void RejectsARequestTheClientResets()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        int calls = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref calls);
            x.Respond(200);
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        ulong stream = client.NewStream();
        client.Write(stream, client.Headers(stream, H3Client.Request("POST", "/")));
        client.Quic.Run(50);                                        // the head reaches the server
        Assert.Equal(0, client.Quic.Connection.ResetStream(stream, H3Codes.RequestCancelled));
        H3Answer answer = client.Await(stream);
        Assert.Equal((ulong)H3Codes.RequestRejected, answer.Reset);
        ulong empty = client.NewStream();
        Assert.Equal(0, client.Quic.Connection.ResetStream(empty, H3Codes.RequestCancelled));
        client.Quic.Run(50);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/next")).Code);
        Assert.Equal(1, calls);
    }

    /// <summary>A client's STOP_SENDING (RFC 9000 3.5: the core reset our side with its code) - while its request is still
    /// being read, the request is abandoned too: its reading stopped with H3_REQUEST_CANCELLED; while an answer is owed by
    /// another thread, that answer is dropped when it comes; after the answer went, nothing more happens.</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-4.1.1-4#2")]
    public async Task AbandonsARequestTheClientStops()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        var later = new BlockingCollection<Exchange>();
        var answered = new ConcurrentQueue<int>();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/later")
            {
                Assert.Equal(0, x.Defer());
                later.Add(x);
                return;
            }

            x.Respond(200, new byte[200_000]);
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        // Still being read.
        ulong reading = client.NewStream();
        client.Write(reading, client.Headers(reading, H3Client.Request("POST", "/")));
        client.Quic.Run(50);
        Assert.Equal(0, client.Quic.Connection.StopStream(reading, H3Codes.RequestCancelled));
        client.Quic.Pump(() => client.Answer(reading).Stopped is not null, what: "the server's STOP_SENDING");
        Assert.Equal((ulong)H3Codes.RequestCancelled, client.Answer(reading).Stopped);
        // Owed by another thread: stopped, then answered - the answer goes nowhere.
        ulong owed = client.Send(H3Client.Request("GET", "/later"));
        client.Quic.Pump(() => later.Count > 0, what: "the deferral");
        Assert.Equal(0, client.Quic.Connection.StopStream(owed, H3Codes.RequestCancelled));
        client.Quic.Run(100);
        Exchange x = later.Take(TestContext.Current.CancellationToken);
        answered.Enqueue(x.Respond(200, "late"));
        client.Quic.Run(100);
        Assert.Equal(0, client.Answer(owed).Code);
        // In flight: a large answer stopped as it comes.
        ulong flowing = client.Send(H3Client.Request("GET", "/big"));
        client.Quic.Pump(() => client.Answer(flowing).Heads.Count > 0, what: "the answer's head");
        Assert.Equal(0, client.Quic.Connection.StopStream(flowing, H3Codes.RequestCancelled));
        client.Quic.Run(200);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/next"), [1]).Code);
        Assert.Equal([0], answered.ToArray());
        await Task.CompletedTask;
    }

    /// <summary>Fifty requests at once on one connection, answered in any order: the engine's list of streams takes them
    /// all and lets each go as its answer is acknowledged, from anywhere in the list.</summary>
    [Fact]
    [Requirement("RFC9114-6.1-2#2")]
    public void AnswersManyStreamsAtOnce()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        ulong[] streams = [.. Enumerable.Range(0, 50).Select(i => client.Send(H3Client.Request("GET", $"/s{i}")))];
        client.Quic.Pump(() => streams.All(client.Answered), 10000, "50 answers");
        for (int i = 0; i < streams.Length; i++)
        {
            Assert.Equal($"/s{i}", client.Answer(streams[i]).Text);
        }
    }

    /// <summary>The exchange's TLS state over HTTP/3 is the QUIC connection's own (httpasm_exchange_tls): its protocol
    /// "h3".</summary>
    [Fact]
    public unsafe void GivesTheExchangeTheQuicConnectionsTls()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        string? alpn = null;
        using var server = new TestServer(x =>
        {
            nint tls = Native.ExchangeTls(x.Pointer);
            if (tls != 0)
            {
                byte* name = null;
                nuint n = Native.Tls13Alpn((TlsConnection*)tls, &name);
                alpn = Encoding.ASCII.GetString(name, (int)n);
            }

            x.Respond(200);
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/")).Code);
        Assert.Equal("h3", alpn);
    }

    /// <summary>The rule's code as httpasm_exchange_respond returns it: -(HTTPASM_ERROR_RULE + the rule).</summary>
    /// <param name="rule">The rule (HTTPASM_ERROR_*).</param>
    /// <returns>The code.</returns>
    private static int Rule(int rule) => -(0x3000 + rule);
}
