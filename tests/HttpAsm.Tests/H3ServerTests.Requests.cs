using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>(M4 step 7c) The engine's request streams: what it refuses and how (RFC 9114 4.1-4.4, 8), interim answers,
/// bodies and trailers cut every way, answers of every shape, resets and stops from either side.</summary>
public sealed partial class H3ServerTests
{
    /// <summary>A head that breaks HTTP/3's request rules (the core's httpasm_h3_request: an upper-case name, a missing
    /// :path, a connection-specific field, TE other than "trailers", an http URI naming no authority) is a stream error
    /// of type H3_MESSAGE_ERROR (RFC9114-4.1.2-4#2): the server resets its side with it - no answer, the handler never
    /// sees the request - and, when the client's side is still open, stops its reading with it too; the connection
    /// serves on. (M4 step 12b: a 400 first, RFC9114-4.1.2-5#1's MAY, is no longer taken - it ended the stream, and with
    /// the client's side ended too no error reached the client at all, as h3spec found.) (M4 step 12a) The upper-case
    /// name is RFC 9114 10.3-1's invalid field name.</summary>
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
    [Requirement("RFC9114-4.2-2#2")]
    [Requirement("RFC9114-4.2-3#2")]
    [Requirement("RFC9114-10.3-1")]
    [Requirement("RFC9114-4.2-4#2")]
    [Requirement("RFC9114-4.3.1-3")]
    [Requirement("RFC9114-4.3.1-4#1")]
    public void ResetsAMalformedHead(string flaw, bool ended)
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
        Assert.Equal((ulong)H3Codes.MessageError, answer.Reset);
        Assert.Equal(0, answer.Code);
        Assert.False(answer.Fin);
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
    /// max_head (431, unread), a decoded head past max_fields (431) - each a whole answer explaining itself (its reason
    /// phrase as text/plain, RFC9110-15.5-1#1), and the request's reading stopped with H3_NO_ERROR (RFC9114-4.1-15#1, #2)
    /// while the client's side is open - its reading abandoned, the stream cancelled for the client's encoder on the
    /// server's decoder stream (RFC 9204 4.4.2; mutation testing's SR2 of step 7c dropped it).</summary>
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
        Assert.Equal(status switch
        {
            417 => "Expectation Failed",
            413 => "Content Too Large",
            _ => "Request Header Fields Too Large",
        }, answer.Text);
        Assert.Equal("text/plain", answer.Field("content-type"));
        Assert.True(answer.Fin);
        client.Quic.Pump(() => client.Answer(stream).Stopped is not null, what: "the STOP_SENDING");
        Assert.Equal((ulong)H3Codes.NoError, client.Answer(stream).Stopped);
        AwaitCancellation(client, stream);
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

    /// <summary>A HEADERS frame's section is gathered whole before it is decoded, and held to twice max_head (RFC9204-7.4-2:
    /// the limits are what the server accepts): Huffman can make a section longer than the fields it decodes to (a '\'
    /// is 19 bits), so the section's own cap allows twice what the decoded fields may use. A section of exactly 4,096
    /// octets - twice the 2,048 of max_head - whose fields decode within max_head reaches the handler whole; one octet
    /// more is refused unread (431). (Mutation testing's RF10 of step 7c capped the section at max_head, RF11 refused
    /// exactly twice it.)</summary>
    /// <param name="size">The section's octets.</param>
    /// <param name="status">The answer's status.</param>
    [Theory]
    [InlineData(4096, 200)]
    [InlineData(4097, 431)]
    [Requirement("RFC9204-7.4-2")]
    public void TakesASectionUpToTwiceItsMaxHead(int size, int status)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, $"{x.Field("x-big")?.Length}"), workers: 1,
            limits: new H1Limits { MaxHead = 2048 }, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        byte[] section = SectionOfLength(size, out int bigLength);
        ulong stream = client.NewStream();
        client.Write(stream, H3Wire.Frame(H3.Headers, section), fin: true);
        H3Answer answer = client.Await(stream);
        Assert.Equal(status, answer.Code);
        if (status == 200)
        {
            Assert.Equal($"{bigLength}", answer.Text);
        }

        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/next")).Code);   // the connection serves on
    }

    /// <summary>A GET's field section of exactly the octets asked, built by hand: the static table's :method GET, :scheme
    /// https and :path /, :authority localhost by its static name, then "x-big" - as many '\' as fit, Huffman-coded (19
    /// bits each: the encoding 2.375 times the value) - and "x-fill", whose plain value of a few octets makes the length
    /// exact.</summary>
    /// <param name="size">The section's length.</param>
    /// <param name="bigLength">The x-big value's octets.</param>
    /// <returns>The section.</returns>
    /// <exception cref="InvalidOperationException">No filler length hits the size (it cannot: each filler octet adds one).</exception>
    private static byte[] SectionOfLength(int size, out int bigLength)
    {
        byte[] start = H3Wire.Join(QpackWire.Prefix(0, false, 0), QpackWire.Indexed(true, 17), QpackWire.Indexed(true, 23),
            QpackWire.Indexed(true, 1), QpackWire.LiteralNameReference(false, true, 0, "localhost"));
        const int leastFill = 8;                                    // its first octet, "x-fill", an empty value's length
        int n = 0;
        while (start.Length + QpackWire.LiteralLiteralName(false, "x-big", new string('\\', n + 1), huffmanValue: true).Length + leastFill <= size)
        {
            n++;
        }

        byte[] big = QpackWire.LiteralLiteralName(false, "x-big", new string('\\', n), huffmanValue: true);
        for (int k = 0; k < 64; k++)
        {
            byte[] section = H3Wire.Join(start, big, QpackWire.LiteralLiteralName(false, "x-fill", new string('f', k)));
            if (section.Length == size)
            {
                bigLength = n;
                return section;
            }
        }

        throw new InvalidOperationException($"no section of {size} octets");
    }

    /// <summary>A body and its declared content-length must agree (RFC 9114 4.1.2): DATA past it, or a FIN short of it,
    /// is malformed - the stream reset with H3_MESSAGE_ERROR (and, still being read, its reading stopped); trailers with
    /// a pseudo-field are malformed alike (RFC9114-4.3-3#3). A body exactly at max_body is taken. The reset stream is
    /// over on both sides, so it holds no stop: the connection closes as soon as its GOAWAY is acknowledged (mutation
    /// testing's SF1 of step 7c left a stream error's stream counted, the stop waiting out its grace).</summary>
    /// <param name="flaw">What the request does.</param>
    /// <returns>A task.</returns>
    [Theory]
    [InlineData("past")]
    [InlineData("short")]
    [InlineData("pseudo-trailer")]
    [Requirement("RFC9114-4.1.2-4#2")]
    [Requirement("RFC9114-4.3-3#3")]
    public async Task ResetsAMalformedBody(string flaw)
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
        await StopPromptly(server, client, TestContext.Current.CancellationToken);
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
    /// then the final answer - and once: an event between them that neither ends the request nor begins its body (a
    /// reserved frame, ignored: RFC 9114 9) sends no second one (mutation testing's CO2 of step 7c sent one each such
    /// event). None when the body began in the head's own octets - those octets an event of their own, no FIN with them,
    /// so the server judges a request whose body began (RF3's mutant forgot the body began and sent 100; written with the
    /// FIN, the case never reached that judgement) - nor when the head came with the FIN, nor without the expectation
    /// (CO3's mutant sent 100 to any head that came alone).</summary>
    [Fact]
    [Requirement("RFC9114-4.1-12")]
    [Requirement("RFC9114-9-4#1")]
    public void AnswersAnExpectationWithContinue()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, Encoding.ASCII.GetString(x.Body)), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        // The head alone: 100 comes; a reserved frame alone changes nothing; then the body is sent and the final answer
        // follows.
        ulong waiting = client.NewStream();
        client.Write(waiting, client.Headers(waiting, H3Client.Request("POST", "/", ("expect", "100-continue"))));
        client.Quic.Pump(() => client.Answer(waiting).Heads.Count > 0, what: "100 (Continue)");
        Assert.Equal([100], client.Answer(waiting).Interim);
        client.Write(waiting, H3Wire.Frame(H3.Grease(2), "nothing"u8));
        client.Quic.Flush();
        client.Quic.Run(30);
        client.Write(waiting, H3Wire.Frame(H3.Data, "body"u8), fin: true);
        H3Answer answer = client.Await(waiting);
        Assert.Equal([100], answer.Interim);
        Assert.Equal(200, answer.Code);
        Assert.Equal("body", answer.Text);
        // The body began with the head, in an event without the FIN: no 100. The head with the FIN: no 100.
        ulong eager = client.NewStream();
        client.Write(eager, H3Wire.Join(client.Headers(eager, H3Client.Request("POST", "/", ("expect", "100-continue"))),
            H3Wire.Frame(H3.Data, "eager"u8)));
        client.Quic.Flush();
        client.Quic.Run(30);
        client.Write(eager, [], fin: true);
        H3Answer eagerAnswer = client.Await(eager);
        Assert.Empty(eagerAnswer.Interim);
        Assert.Equal("eager", eagerAnswer.Text);
        H3Answer ended = client.Exchange(H3Client.Request("GET", "/", ("expect", "100-continue")));
        Assert.Empty(ended.Interim);
        Assert.Equal(200, ended.Code);
        // No expectation, the head alone, then its body: no 100.
        ulong unasked = client.NewStream();
        client.Write(unasked, client.Headers(unasked, H3Client.Request("POST", "/")));
        client.Quic.Flush();
        client.Quic.Run(30);
        client.Write(unasked, H3Wire.Frame(H3.Data, "plain"u8), fin: true);
        H3Answer plain = client.Await(unasked);
        Assert.Empty(plain.Interim);
        Assert.Equal("plain", plain.Text);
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
        Assert.Empty(answer.Interim);                               // no expectation: no 100, though the head came alone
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

    /// <summary>A field name of every kind of token character (RFC 9110 5.6.2's tchar): upper-case letters at both ends
    /// of A-Z, lower-case ones, digits, and every symbol a token allows - among them '^', '_' and '`', the three just past
    /// 'Z' in ASCII.</summary>
    private const string MixedName = "X-AZaz09!#$%&'*+-.^_`|~";

    /// <summary>The answer's checks, inside the handler and from another thread alike (ha_h3_post checks before it posts):
    /// a status outside 200-599 - 99 and 600 on both threads (mutation testing's PO1 of step 7c let a posted 600 through)
    /// - a 205 with a body and a field HTTP/1.1's writer refuses are refused with the rule's code and nothing sent - the
    /// exchange may be answered again; a handler that gives no answer gets 500, explaining itself (text/plain); a 2xx to
    /// CONNECT is refused (no tunnels before M6). The caller's Date is kept (no second one), its names lower-cased: a name
    /// of every kind of token character, both ends of A-Z among them (AN13 left a 'Z'), and '^', '_' and '`' just past
    /// 'Z', which stay as they are. (The answering thread records the 201's own result after its Respond returns - by
    /// then the worker may have written the answer and the client read it, as CI's io_uring runs did at every tier, run
    /// 48053362150 - so the test waits for that result before it judges them.)</summary>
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
                    codes.Enqueue(x.Respond(200, "now", ("Date", "Mon, 01 Jan 2024 00:00:00 GMT"), (MixedName, "v")));
                    break;
            }
        }, workers: 1, edit: quic.Options());
        Task answering = OwnThread.Run(() =>
        {
            foreach (Exchange x in later.GetConsumingEnumerable())
            {
                codes.Enqueue(x.Respond(99));
                codes.Enqueue(x.Respond(600));
                codes.Enqueue(x.Respond(205, "not empty"));
                codes.Enqueue(x.Respond(200, "", ("bad name", "v")));
                codes.Enqueue(x.Respond(201, "later"));
            }
        });
        using (var client = new H3Client(server.Port))
        {
            Assert.True(client.Connect());
            H3Answer now = client.Exchange(H3Client.Request("GET", "/now"));
            Assert.Equal(200, now.Code);
            Assert.Equal("now", now.Text);
            Assert.Equal("Mon, 01 Jan 2024 00:00:00 GMT", Assert.Single(now.Head!, f => f.Name == "date").Value);
            Assert.Equal("v", now.Field(MixedName.ToLowerInvariant()));
            Assert.Equal("x-azaz09!#$%&'*+-.^_`|~", MixedName.ToLowerInvariant());
            int status = Rule((int)ParseError.Status);
            int fieldName = Rule((int)ParseError.FieldName);
            Assert.Equal([status, status, status, fieldName, 0], codes.ToArray());
            codes.Clear();
            H3Answer silent = client.Exchange(H3Client.Request("GET", "/silent"));
            Assert.Equal(500, silent.Code);
            Assert.Equal("Internal Server Error", silent.Text);
            Assert.Equal("text/plain", silent.Field("content-type"));
            H3Answer deferred = client.Exchange(H3Client.Request("GET", "/later"));
            Assert.Equal(201, deferred.Code);
            Assert.True(SpinWait.SpinUntil(() => codes.Count == 5, 5000), "the answering thread's last result");
            Assert.Equal([status, status, status, fieldName, 0], codes.ToArray());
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
    /// server's own answer cannot fit (a limit of a few octets), the stream is reset (H3_INTERNAL_ERROR). At the edge, by
    /// RFC 9114 4.2.2's count (name + value + 32 a field): "small" with no fields of the caller's is :status 42, date 65
    /// and content-length 47 - 154 octets - which a limit of 154 takes and one of 153 refuses (mutation testing's AN16 of
    /// step 7c refused an answer exactly at the limit, AN23 counted 31 a field).</summary>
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

            if (x.Target == "/edge")
            {
                codes.Enqueue(x.Respond(200, "small"));             // refused: no answer, the 500 does not fit either
                return;
            }

            codes.Enqueue(x.Respond(200, "big", ("x-big", big)));
            codes.Enqueue(x.Respond(200, "small"));
        }, workers: 1, limits: new H1Limits { MaxHead = 2048 }, edit: quic.Options());
        Task answering = OwnThread.Run(() =>
        {
            foreach (Exchange x in later.GetConsumingEnumerable())
            {
                codes.Enqueue(x.Respond(200, "big", ("x-big", big)));   // posted: the worker finds it too large
            }
        });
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

        foreach ((ulong limit, bool fits) in new[] { (154UL, true), (153UL, false) })
        {
            codes.Clear();
            using var edge = new H3Client(server.Port);
            Assert.True(edge.Connect((H3.MaxFieldSectionSize, limit)));
            edge.AwaitSettings();
            edge.Quic.Run(50);                                      // the client's SETTINGS reach the server first
            H3Answer answer = edge.Exchange(H3Client.Request("GET", "/edge"));
            if (fits)
            {
                Assert.Equal("small", answer.Text);
                Assert.Equal([0], codes.ToArray());
            }
            else
            {
                Assert.Equal((ulong)H3Codes.InternalError, answer.Reset);
                Assert.Equal([Rule((int)ParseError.HeadTooLarge)], codes.ToArray());
            }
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
    /// (nothing was processed: RFC9114-4.1.1-5#2) and cancelled for the client's encoder (RFC 9204 4.4.2: a stream reset
    /// before its sections were all processed - mutation testing's RR2 of step 7c dropped it); a stream reset before its
    /// first octet holds nothing to answer; the handler never sees either. The reset stream is over, so it holds no stop
    /// (RR1 left it unmarked done, RR4 never settled it: either way the stop waited out its grace).</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-4.1.1-5#2")]
    [Requirement("RFC9114-4.1.1-2")]
    public async Task RejectsARequestTheClientResets()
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
        AwaitCancellation(client, stream);
        ulong empty = client.NewStream();
        Assert.Equal(0, client.Quic.Connection.ResetStream(empty, H3Codes.RequestCancelled));
        client.Quic.Run(50);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/next")).Code);
        Assert.Equal(1, calls);
        await StopPromptly(server, client, TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// (M4 step 8c, for CI run 48189454009) A client whose request streams take 16 KiB of an answer before the server needs
    /// more credit (initial_max_stream_data_bidi_local; the harness's default is 256 KiB, past a 200,000-octet answer): such
    /// an answer cannot all arrive in the pump that brings its head, so a stop as it comes is a stop of a stream still
    /// receiving - which the core takes (0). With the default window the whole answer, its FIN included, could come in
    /// that one pump on a fast machine, and the core then refuses the stop of a stream it has read whole (-1): CI's v2
    /// io_uring suite met that once in eight runs.
    /// </summary>
    /// <param name="port">The server's port.</param>
    /// <returns>The client (not connected).</returns>
    private static unsafe H3Client NarrowWindowClient(int port) =>
        new(port, configure: c => c->Params.InitialMaxStreamDataBidiLocal = 1 << 14);

    /// <summary>A client's STOP_SENDING (RFC 9000 3.5: the core reset our side with its code) - while its request is still
    /// being read, the request is abandoned too: its reading stopped with H3_REQUEST_CANCELLED; while an answer is owed by
    /// another thread, the stream is detached and that answer dropped when it comes - another request being read meanwhile
    /// is served whole (mutation testing's ST7 and CM3 of step 7c settled the detached stream when its answer came,
    /// unlinking it from no list: the list lost, the other request's next octets read as a new stream's); after the
    /// answer went, nothing more happens. Every stream the client stopped is over for the server - one whose answer is
    /// still owed too (the client wants none) - so none holds the stop (ST1 left a stopped stream unmarked done; ST5 kept
    /// the owed one listed, the stop waiting out its grace).</summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9114-4.1.1-4#2")]
    public async Task AbandonsARequestTheClientStops()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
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
        using var client = NarrowWindowClient(server.Port);         // the large answer below always still coming
        Assert.True(client.Connect());
        // Still being read.
        ulong reading = client.NewStream();
        client.Write(reading, client.Headers(reading, H3Client.Request("POST", "/")));
        client.Quic.Run(50);
        Assert.Equal(0, client.Quic.Connection.StopStream(reading, H3Codes.RequestCancelled));
        client.Quic.Pump(() => client.Answer(reading).Stopped is not null, what: "the server's STOP_SENDING");
        Assert.Equal((ulong)H3Codes.RequestCancelled, client.Answer(reading).Stopped);
        // Owed by another thread: stopped, then answered while another request is being read - the answer goes nowhere,
        // and the other request, its head taken and its body coming after the answer, is served.
        ulong owed = client.Send(H3Client.Request("GET", "/later"));
        client.Quic.Pump(() => later.Count > 0, what: "the deferral");
        Assert.Equal(0, client.Quic.Connection.StopStream(owed, H3Codes.RequestCancelled));
        client.Quic.Run(100);
        ulong pending = client.NewStream();
        client.Write(pending, client.Headers(pending, H3Client.Request("POST", "/pending")));
        client.Quic.Flush();
        client.Quic.Run(50);                                        // its head read, its body still to come
        Exchange x = later.TakeSoon("the deferred request");
        answered.Enqueue(x.Respond(200, "late"));
        client.Quic.Run(100);
        Assert.Equal(0, client.Answer(owed).Code);
        client.Write(pending, H3Wire.Frame(H3.Data, "its body"u8), fin: true);
        Assert.Equal(200, client.Await(pending).Code);
        Assert.Null(client.Closed);
        // In flight: a large answer stopped as it comes.
        ulong flowing = client.Send(H3Client.Request("GET", "/big"));
        client.Quic.Pump(() => client.Answer(flowing).Heads.Count > 0, what: "the answer's head");
        Assert.Equal(0, client.Quic.Connection.StopStream(flowing, H3Codes.RequestCancelled));
        client.Quic.Run(200);
        Assert.Equal(200, client.Exchange(H3Client.Request("GET", "/next"), [1]).Code);
        Assert.Equal([0], answered.ToArray());
        // Owed again and stopped, its answer not come yet: the stop closes the connection all the same, the answer's
        // coming afterwards releasing the zombie the connection became for it - which the stop itself waits for.
        ulong unwanted = client.Send(H3Client.Request("GET", "/later"));
        client.Quic.Pump(() => later.Count > 0, what: "the second deferral");
        Assert.Equal(0, client.Quic.Connection.StopStream(unwanted, H3Codes.RequestCancelled));
        client.Quic.Run(100);
        Exchange stillOwed = later.TakeSoon("the second deferred request");
        await StopPromptly(server, client, ct, () => Assert.Equal(0, stillOwed.Respond(200, "after the close")));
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

    /// <summary>A client's certificate can be read for as long as its connection lives (httpasm_exchange_tls,
    /// httpasm_tls13_peer_certificates), not only while its handshake does. The chain lies in the memory that the worker lends to a
    /// handshake, so this connection keeps it, where one whose client gave none returns it as the handshake ends. Five clients with another
    /// certificate come between two requests of the first: had that memory gone back, their chain would lie where the first
    /// one's was, and the handler would take the one client for the other. (Clients without a certificate would not show it:
    /// their handshakes write nothing there.)</summary>
    [Fact]
    public unsafe void KeepsTheClientsCertificateBeyondItsHandshake()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential mine = TlsClientTests.Credential("p384"), theirs = TlsClientTests.Credential("p256");
        string first = Convert.ToHexString(SHA256.HashData(mine.Certificate)), others = Convert.ToHexString(SHA256.HashData(theirs.Certificate));
        using var quic = new QuicServerConfig(protocols: H3Client.Alpn, tlsSettings: c => c->Flags |= TlsEngine.ClientAuthRequest);
        using var server = new TestServer(HttpsServerTests.Who, workers: 1, edit: quic.Options());
        using var named = new H3Client(server.Port, credential: mine);
        Assert.True(named.Connect());
        Assert.Equal(first, Told(named));
        for (int i = 0; i < 5; i++)
        {
            using var other = new H3Client(server.Port, credential: theirs);
            Assert.True(other.Connect());
            Assert.Equal(others, Told(other));
        }

        Assert.Equal(first, Told(named));
        using var anonymous = new H3Client(server.Port);
        Assert.True(anonymous.Connect());
        Assert.Equal("none", Told(anonymous));

        // What the handler read of this client's certificate: its SHA-256, or "none".
        static string Told(H3Client client) => client.Exchange(H3Client.Request("GET", "/")).Head!.Single(f => f.Name == "x-client").Value;
    }

    /// <summary>A field the handler flags HTTPASM_FIELD_FLAG_NEVER_INDEXED keeps QPACK's 'N' bit in the answer (RFC 9204
    /// 4.5.4: never to be put in a dynamic table - an intermediary passing it on keeps it a literal), which the client's
    /// decoder reports as the same flag; a field without the flag comes without it. (Mutation testing's AN15 of step 7c
    /// dropped the caller's flags.)</summary>
    [Fact]
    [Requirement("RFC9204-4.5.4-3#1")]
    public void KeepsTheNeverIndexedFlag()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.RespondFlagged(200, "ok"u8.ToArray(),
            ("X-Secret", "s3cr3t", (ushort)Abi.FieldNeverIndexed), ("X-Plain", "plain", (ushort)0)), workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        H3Answer answer = client.Exchange(H3Client.Request("GET", "/"));
        Assert.Equal(200, answer.Code);
        HpackField secret = Assert.Single(answer.Head!, f => f.Name == "x-secret");
        HpackField plain = Assert.Single(answer.Head!, f => f.Name == "x-plain");
        Assert.Equal("s3cr3t", secret.Value);
        Assert.Equal(Abi.FieldNeverIndexed, secret.Flags & Abi.FieldNeverIndexed);
        Assert.Equal(0, plain.Flags & Abi.FieldNeverIndexed);
    }

    /// <summary>An answer posted from another thread is copied before httpasm_exchange_respond returns (httpasm.h: "The
    /// fields and body are copied before it returns"), so the caller may reuse its memory at once. The worker is held in
    /// another request's handler meanwhile - it takes the posted answer only once the test has overwritten every octet it
    /// passed - and the client still gets the answer as it was given. (Mutation testing's PO5 and PO6 of step 7c left the
    /// posted field's name and value pointing at the caller's memory.)</summary>
    [Fact]
    public unsafe void CopiesAPostedAnswerBeforeItReturns()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        var deferred = new ConcurrentQueue<Exchange>();
        using var entered = new ManualResetEventSlim(false);
        using var gate = new ManualResetEventSlim(false);
        using var server = new TestServer(x =>
        {
            if (x.Target == "/later")
            {
                Assert.Equal(0, x.Defer());
                deferred.Enqueue(x);
                return;
            }

            entered.Set();                                          // the worker waits here until the gate opens
            Assert.True(gate.Wait(10_000));
            x.Respond(200, "held");
        }, workers: 1, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        ulong later = client.Send(H3Client.Request("GET", "/later"));
        client.Quic.Pump(() => !deferred.IsEmpty, what: "the deferral");
        Assert.True(deferred.TryPeek(out Exchange? owed));
        ulong held = client.Send(H3Client.Request("GET", "/hold"));
        client.Quic.Pump(() => entered.IsSet, what: "the worker inside the held handler");
        // Posted while the worker cannot take it, from this test's own memory - every octet of which is overwritten as soon
        // as the call returns.
        using (var fields = new NativeFields(("X-Posted", "posted value")))
        {
            byte[] text = "posted body"u8.ToArray();
            byte* body = (byte*)NativeMemory.Alloc((nuint)text.Length);
            try
            {
                text.CopyTo(new Span<byte>(body, text.Length));
                Assert.Equal(0, Native.ExchangeRespond(owed.Pointer, 200, fields.Pointer, fields.Count, body, (nuint)text.Length));
                new Span<byte>(body, text.Length).Fill((byte)'Q');
                for (int i = 0; i < fields.Count; i++)
                {
                    new Span<byte>(fields.Pointer[i].Name, (int)fields.Pointer[i].NameLength).Fill((byte)'Q');
                    new Span<byte>(fields.Pointer[i].Value, (int)fields.Pointer[i].ValueLength).Fill((byte)'Q');
                }
            }
            finally
            {
                NativeMemory.Free(body);
            }
        }

        gate.Set();
        H3Answer answer = client.Await(later);
        Assert.Equal(200, answer.Code);
        Assert.Equal("posted body", answer.Text);
        Assert.Equal("posted value", answer.Field("x-posted"));
        Assert.Equal("held", client.Await(held).Text);
    }

    /// <summary>A body past both of the flow control windows the server gives - 256 KiB a stream and 1 MiB the connection
    /// (the tests' transport parameters) - comes whole: every octet the engine takes is consumed at once
    /// (httpasm_quic_stream_consumed), so the core keeps returning credit as it goes - MAX_STREAM_DATA and MAX_DATA (RFC
    /// 9000 4.1, 4.2). (Mutation testing's E1 of step 7c consumed nothing: the upload stalled at the stream's first 256
    /// KiB.)</summary>
    [Fact]
    public void TakesABodyPastTheFlowControlWindows()
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, $"{x.Body.Length} {x.Body[^1]}"), workers: 1, maxBody: 4 << 20,
            edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        byte[] body = [.. Enumerable.Range(0, (1 << 20) + 1).Select(i => (byte)(i * 13))];
        H3Answer answer = client.Await(client.Send(H3Client.Request("POST", "/up", ("content-length", $"{body.Length}")), body), 20000);
        Assert.Equal(200, answer.Code);
        Assert.Equal($"{body.Length} {body[^1]}", answer.Text);
    }

    /// <summary>
    /// The same upload with every <paramref name="every"/>th datagram lost one way or both - the server's
    /// acknowledgments and the credit its MAX_STREAM_DATA and MAX_DATA frames carry, the client's data: a limit lost is
    /// sent again (RFC 9000 13.3: the current one, in a new frame), lost data too, and the upload comes whole. (CI run
    /// 48148525124 saw TakesABodyPastTheFlowControlWindows stall once in eight suite runs: the client got 202 datagrams,
    /// then nothing for 20 s.)
    /// </summary>
    /// <param name="every">Which datagrams are lost: every this many.</param>
    /// <param name="ways">"in" (the server's), "out" (the client's) or "both".</param>
    [Theory]
    [InlineData(2, "in")]
    [InlineData(3, "in")]
    [InlineData(7, "in")]
    [InlineData(31, "in")]
    [InlineData(3, "out")]
    [InlineData(7, "out")]
    [InlineData(31, "out")]
    [InlineData(5, "both")]
    [InlineData(17, "both")]
    public void TakesABodyPastTheFlowControlWindowsThroughLosses(int every, string ways)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, $"{x.Body.Length} {x.Body[^1]}"), workers: 1, maxBody: 4 << 20,
            edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        int seenIn = 0, seenOut = 0;
        if (ways != "out")
        {
            client.Quic.DropIncoming = _ => ++seenIn % every == 0;
        }

        if (ways != "in")
        {
            client.Quic.DropOutgoing = _ => ++seenOut % every == 0;
        }

        byte[] body = [.. Enumerable.Range(0, (1 << 20) + 1).Select(i => (byte)(i * 13))];
        H3Answer answer = client.Await(client.Send(H3Client.Request("POST", "/up", ("content-length", $"{body.Length}")), body), 30000);
        Assert.Equal(200, answer.Code);
        Assert.Equal($"{body.Length} {body[^1]}", answer.Text);
    }

    /// <summary>
    /// The same upload through a burst of losses - <paramref name="count"/> datagrams in a row, from the
    /// <paramref name="from"/>th on, one way: a receive buffer overflowing under load (CI's runner: four CPUs, the suite's
    /// classes in parallel) drops such a run, whole flights of the client's data or a stretch of the server's
    /// acknowledgments and credit. Recovery declares them lost and the upload comes whole.
    /// </summary>
    /// <param name="ways">"in" (the server's datagrams) or "out" (the client's).</param>
    /// <param name="from">The first lost datagram's number, counted from the first after the handshake (1).</param>
    /// <param name="count">How many are lost in a row.</param>
    [Theory]
    [InlineData("out", 1, 4)]
    [InlineData("out", 1, 8)]
    [InlineData("out", 1, 16)]
    [InlineData("in", 1, 4)]
    [InlineData("in", 1, 8)]
    [InlineData("in", 1, 16)]
    public void TakesABodyPastTheFlowControlWindowsThroughABurstOfLosses(string ways, int from, int count)
    {
        Platform.RequireLinuxX64();
        using var quic = H3Config();
        using var server = new TestServer(x => x.Respond(200, $"{x.Body.Length} {x.Body[^1]}"), workers: 1, maxBody: 4 << 20,
            edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        int seen = 0;
        bool Lost(byte[] _)
        {
            seen++;
            return seen >= from && seen < from + count;
        }

        if (ways == "in")
        {
            client.Quic.DropIncoming = Lost;
        }
        else
        {
            client.Quic.DropOutgoing = Lost;
        }

        byte[] body = [.. Enumerable.Range(0, (1 << 20) + 1).Select(i => (byte)(i * 13))];
        H3Answer answer = client.Await(client.Send(H3Client.Request("POST", "/up", ("content-length", $"{body.Length}")), body), 30000);
        Assert.Equal(200, answer.Code);
        Assert.Equal($"{body.Length} {body[^1]}", answer.Text);
    }

    /// <summary>The rule's code as httpasm_exchange_respond returns it: -(HTTPASM_ERROR_RULE + the rule).</summary>
    /// <param name="rule">The rule (HTTPASM_ERROR_*).</param>
    /// <returns>The code.</returns>
    private static int Rule(int rule) => -(0x3000 + rule);
}
