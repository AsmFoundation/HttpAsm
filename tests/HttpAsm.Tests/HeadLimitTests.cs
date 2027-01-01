using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The limits on a part of a request's head, which are Kestrel's and not a part of any RFC: the request-line as a whole (httpasm_h1_limits' max_line, 414 beyond), the field lines together (max_section, 431 beyond)
/// and, over HTTP/2 and HTTP/3, a single name or value (max_h2_field and max_h3_field, 431 beyond). Each is held to the octet, over every version, and the answer is the same however a request is cut into packets.
/// </summary>
public sealed class HeadLimitTests
{
    /// <summary>A request of HTTP/1.1's whose parts have exactly the octets that are asked for, the CRLF behind each line counted.</summary>
    /// <param name="line">The request-line's octets: 16 at the least.</param>
    /// <param name="section">The field lines': 9 (Host alone), or 14 and more.</param>
    /// <returns>The head, its empty line behind it.</returns>
    private static string Head(int line, int section) =>
        $"GET /{new string('a', line - 16)} HTTP/1.1\r\nHost: t\r\n{(section == 9 ? "" : $"X: {new string('x', section - 14)}\r\n")}\r\n";

    /// <summary>What a request over HTTP/2 or HTTP/3 comes to: the octets of its names and values.</summary>
    /// <param name="scheme">Its :scheme.</param>
    /// <param name="authority">Its :authority.</param>
    /// <param name="path">Its :path's octets.</param>
    /// <returns>The sum for a GET without any other field.</returns>
    private static int Section(string scheme, string authority, int path) =>
        ":method".Length + "GET".Length + ":scheme".Length + scheme.Length + ":authority".Length + authority.Length + ":path".Length + path;

    /// <summary>As much of a head as has come, and behind it what a buffer may still have there of its last use. Nothing that is said of the one may come of the other: a parser that looks a few octets too far finds no line's end there, where the rest
    /// of the head itself would have one.</summary>
    /// <param name="octets">The head.</param>
    /// <param name="count">How many of its octets have come.</param>
    /// <returns>The buffer.</returns>
    private static byte[] Arrived(byte[] octets, int count) => [.. octets.AsSpan(0, count), .. Enumerable.Repeat((byte)'a', 100)];

    /// <summary>
    /// Every combination of a request-line and field lines one octet below their limits, at them and one past them, by small limits and by Kestrel's own: what is within both is taken, a line that is too long is 414, and
    /// field lines that are too many 431. Empty lines before the request-line count for neither.
    /// </summary>
    /// <param name="maxLine">max_line.</param>
    /// <param name="maxSection">max_section.</param>
    /// <param name="before">How many empty lines come first.</param>
    [Theory]
    [InlineData(100, 200, 0)]
    [InlineData(100, 200, 2)]
    [InlineData(300, 20, 0)]
    [InlineData(8_192, 32_768, 0)]
    public void HoldsEachPartToItsLimit(int maxLine, int maxSection, int before)
    {
        Platform.RequireLinuxX64();
        var limits = new H1Limits { MaxLine = (uint)maxLine, MaxSection = (uint)maxSection };
        for (int line = maxLine - 1; line <= maxLine + 1; line++)
        {
            for (int section = maxSection - 1; section <= maxSection + 1; section++)
            {
                string head = string.Concat(Enumerable.Repeat("\r\n", before)) + Head(line, section);
                ParsedRequest r = H1Parsing.Parse(head + "GET", limits);
                (long, ParseError) expected = line > maxLine ? (-414, ParseError.LineTooLong) : section > maxSection ? (-431, ParseError.HeadTooLarge) : (head.Length, ParseError.None);
                Assert.True(expected == (r.Result, r.Error), $"line {line}, field lines {section}: {r.Result} {r.Error}");
            }
        }

        // Each by itself: the other part has no limit then but the whole head's.
        Assert.True(H1Parsing.Parse(Head(maxLine, maxSection + 500), limits with { MaxSection = 0 }).Result > 0);
        Assert.Equal(ParseError.LineTooLong, H1Parsing.Parse(Head(maxLine + 1, maxSection), limits with { MaxSection = 0 }).Error);
        Assert.True(H1Parsing.Parse(Head(maxLine + 500, maxSection), limits with { MaxLine = 0, MaxTarget = 10_000 }).Result > 0);
        Assert.Equal(ParseError.HeadTooLarge, H1Parsing.Parse(Head(maxLine, maxSection + 1), limits with { MaxLine = 0 }).Error);
    }

    /// <summary>
    /// Nobody waits for a head that is too long already: with octets that come one at a time, a line is refused once as many came as it may have and its end is not among them, and field lines with the first octet that cannot
    /// be the empty line's. At the limits exactly the head is waited for, and taken.
    /// </summary>
    [Fact]
    public void RefusesALengthAsSoonAsItCame()
    {
        Platform.RequireLinuxX64();
        var limits = new H1Limits { MaxLine = 100, MaxSection = 200 };
        Assert.Equal((100, -414L, ParseError.LineTooLong), First("GET /" + new string('a', 300), limits));
        Assert.Equal((4 + 100, -414L, ParseError.LineTooLong), First("\r\n\r\nGET /" + new string('a', 300), limits));
        Assert.Equal((16 + 200 + 3, -431L, ParseError.HeadTooLarge), First(Head(16, 300), limits));
        Assert.Equal((302, 302L, ParseError.None), First(Head(100, 200), limits));
        // (One octet alone says nothing, for it may be an empty line's CR. Two that are none are more than a line of one or two may have.)
        Assert.Equal((2, -414L, ParseError.LineTooLong), First("GET / HTTP/1.1\r\n", new H1Limits { MaxLine = 1 }));
        Assert.Equal((2, -414L, ParseError.LineTooLong), First("GET / HTTP/1.1\r\n", new H1Limits { MaxLine = 2 }));
        Assert.Equal((3, -414L, ParseError.LineTooLong), First("GET / HTTP/1.1\r\n", new H1Limits { MaxLine = 3 }));

        // The first outcome that is one: after how many octets, and which.
        static (int, long, ParseError) First(string text, H1Limits limits)
        {
            byte[] octets = Encoding.Latin1.GetBytes(text);
            nuint scanFrom = 0;
            for (int count = 0; count <= octets.Length; count++)
            {
                ParsedRequest r = H1Parsing.Parse(Arrived(octets, count), count, ref scanFrom, limits);
                if (r.Result != 0)
                {
                    return (count, r.Result, r.Error);
                }
            }

            return (-1, 0, ParseError.None);
        }
    }

    /// <summary>
    /// A request has one outcome, and how it was cut has no part in it: each head here is parsed whole, in two pieces for every place between its octets, and octet by octet. A length that is past its limit comes before whatever
    /// else is wrong, for nobody would have read as far otherwise. (The first head has 40 and 60 octets, the next two one more in either part, and the two behind them no end: the one is too long already, and the other may
    /// still become one that is taken. The last three have a limit that no request can keep, and a first piece that is a CR alone: it may be an empty line's, which comes before the request-line and counts for nothing. A fuzzer found the second.)
    /// </summary>
    /// <param name="head">The head, or the beginning of one.</param>
    /// <param name="maxHead">max_head (0: the default), beside a max_section of 60.</param>
    /// <param name="result">What comes of it: a status below zero, 0 for a head that is not whole, 1 for one that is taken.</param>
    /// <param name="error">The rule.</param>
    /// <param name="maxLine">max_line.</param>
    [Theory]
    [InlineData("GET /aaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\nX: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n\r\n", 0, 1, ParseError.None)]
    [InlineData("GET /aaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\n\r\n", 0, -414, ParseError.LineTooLong)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nX: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n\r\n", 0, -431, ParseError.HeadTooLarge)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nX: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 0, -431, ParseError.HeadTooLarge)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nX: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", 0, 0, ParseError.None)]
    [InlineData("G@T /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\n\r\n", 0, -414, ParseError.LineTooLong)]
    [InlineData("G@T / HTTP/1.1\r\nHost: t\r\n\r\n", 0, -400, ParseError.Method)]
    [InlineData("GET /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\nHost: t\r\n\r\n", 0, -414, ParseError.LineTooLong)]
    [InlineData("GET /aaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\nHost: t\r\n\r\n", 0, -400, ParseError.BareLf)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nX: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n\r\n", 0, -431, ParseError.HeadTooLarge)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nX: xxxxxxxxxx\nY: y\r\n\r\n", 0, -400, ParseError.BareLf)]
    [InlineData("\nGET / HTTP/1.1\r\nHost: t\r\n\r\n", 0, -400, ParseError.BareLf)]
    [InlineData("GET / HTTP/1.1\r\nHost : t\r\nX: xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n\r\n", 0, -431, ParseError.HeadTooLarge)]
    [InlineData("GET / HTTP/1.1\r\nHost : t\r\n\r\n", 0, -400, ParseError.WhitespaceBeforeColon)]
    [InlineData("\r\n\r\nGET /aaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\n\r\n", 0, -414, ParseError.LineTooLong)]
    [InlineData("\r\n\r\nGET /aaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\n\r\n", 0, 1, ParseError.None)]
    [InlineData("GET /aaaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\nX: xxxxxxxxxxxxxxxxxxxxxxxx\r\n\r\n", 50, -414, ParseError.LineTooLong)]
    [InlineData("GET /aaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\nX: xxxxxxxxxxxxxxxxxxxxxxxx\r\n\r\n", 50, -431, ParseError.HeadTooLarge)]
    [InlineData("GET /aaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\nX: xxxxxxxxxxxxxxxxxxxxxxxx", 50, -431, ParseError.HeadTooLarge)]
    [InlineData("GET /aaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\n\r\n", 50, -431, ParseError.HeadTooLarge)]
    [InlineData("GET /aaaaaaaaaaaaaaaaaaaaaaaa HTTP/1.1\r\nHost: t\r\n\r\n", 51, 1, ParseError.None)]
    [InlineData("\r", 0, 0, ParseError.None, 1)]
    [InlineData("\r\n\nG/2.0\r\n\r\n", 0, -400, ParseError.BareLf, 1)]
    [InlineData("\r\nG / HTTP/1.1\r\nHost: t\r\n\r\n", 0, -414, ParseError.LineTooLong, 1)]
    public void JudgesAHeadAlikeHoweverItIsCut(string head, int maxHead, int result, ParseError error, int maxLine = 40)
    {
        Platform.RequireLinuxX64();
        var limits = new H1Limits { MaxHead = (uint)maxHead, MaxLine = (uint)maxLine, MaxSection = 60 };
        byte[] octets = Encoding.Latin1.GetBytes(head);
        (long, ParseError) expected = (result == 1 ? octets.Length : result, error);

        Assert.Equal(expected, InPieces([octets.Length]));
        for (int cut = 0; cut < octets.Length; cut++)
        {
            (long, ParseError) outcome = InPieces([cut, octets.Length]);
            Assert.True(expected == outcome, $"cut at {cut}: {outcome}");
        }

        Assert.Equal(expected, InPieces(Enumerable.Range(0, octets.Length + 1)));

        // The outcome of a head of which so many octets are there each time, as a connection's reads would have it.
        (long, ParseError) InPieces(IEnumerable<int> counts)
        {
            nuint scanFrom = 0;
            foreach (int count in counts)
            {
                ParsedRequest r = H1Parsing.Parse(Arrived(octets, count), count, ref scanFrom, limits);
                if (r.Result != 0)
                {
                    return (r.Result, r.Error);
                }
            }

            return (0, ParseError.None);
        }
    }

    /// <summary>
    /// A server's limits over the wire: at both of them a request is served, whole or in two pieces, and the connection goes on; an octet more in either part ends it with 414 or 431.
    /// </summary>
    /// <param name="line">The request-line's octets, of 64.</param>
    /// <param name="section">The field lines', of 128.</param>
    /// <param name="status">The answer.</param>
    [Theory]
    [InlineData(64, 128, 200)]
    [InlineData(65, 128, 414)]
    [InlineData(64, 129, 431)]
    [InlineData(65, 129, 414)]
    public void AServerHoldsItsRequestsToThem(int line, int section, int status)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Target), limits: new H1Limits { MaxLine = 64, MaxSection = 128 });
        string head = Head(line, section);
        foreach (int cut in new[] { 0, 20, line - 1, line + 30, head.Length - 1 })
        {
            using var c = new RawConnection(server.Port);
            if (cut > 0)
            {
                c.Send(head[..cut]);
                Thread.Sleep(20);                                   // (a read of its own for each, as far as a test can ask for it)
            }

            c.Send(head[cut..]);
            Assert.Equal(status, c.ReadResponse().Status);
            if (status == 200)
            {
                c.Send("GET /next HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal("/next", c.ReadResponse().Text);
            }
            else
            {
                Assert.True(c.ServerClosed());
            }
        }
    }

    /// <summary>A client that never ends its line, or its field lines, hears so at once, and not when its time is up.</summary>
    /// <param name="sent">What it sends.</param>
    /// <param name="status">The answer.</param>
    [Theory]
    [InlineData("GET /0123456789012345678901234567890123456789012345678901234567890123456789", 414)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nX: 012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789", 431)]
    public void AServerWaitsForNoHeadThatIsTooLong(string sent, int status)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200), limits: new H1Limits { MaxLine = 64, MaxSection = 128 });
        using var c = new RawConnection(server.Port);

        c.Send(sent);

        Assert.Equal(status, c.ReadResponse().Status);
        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// The trailer fields of a chunked request have what its header left of max_section: together at the limit they are taken, an octet more is 431, also where the header took all of it and the trailer section has one
    /// field of nothing, and as soon as that much came where the section has no end yet.
    /// </summary>
    /// <param name="header">The header's field lines, of 128 octets.</param>
    /// <param name="trailers">The trailers'; 0: none.</param>
    /// <param name="ends">Whether the trailer section's empty line comes.</param>
    /// <param name="status">The answer.</param>
    [Theory]
    [InlineData(37, 91, true, 200)]
    [InlineData(37, 92, true, 431)]
    [InlineData(100, 28, true, 200)]
    [InlineData(100, 29, true, 431)]
    [InlineData(128, 0, true, 200)]
    [InlineData(127, 5, true, 431)]
    [InlineData(128, 5, true, 431)]
    [InlineData(37, 120, false, 431)]
    public void TrailersShareTheFieldLinesLimit(int header, int trailers, bool ends, int status)
    {
        Platform.RequireLinuxX64();
        string seen = "-";
        using var server = new TestServer(x =>
        {
            seen = string.Concat(x.Trailers.Select(t => $"{t.Name}{t.Value.Length}"));
            x.Respond(200, x.Body);
        }, limits: new H1Limits { MaxLine = 64, MaxSection = 128 });
        using var c = new RawConnection(server.Port);

        // "Host: t" and "Transfer-Encoding: chunked" have 37 octets with their CRLFs, and "X: " and a CRLF have 5.
        string head = $"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n{(header == 37 ? "" : $"X: {new string('x', header - 42)}\r\n")}\r\n";
        string section = trailers == 0 ? "" : $"T: {new string('t', trailers - 5)}\r\n";
        c.Send($"{head}3\r\nabc\r\n0\r\n{section}{(ends ? "\r\n" : "")}");

        Assert.Equal(status, c.ReadResponse().Status);
        Assert.Equal(status != 200 ? "-" : trailers == 0 ? "" : $"T{trailers - 5}", seen);
        if (status == 200)
        {
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");            // (the next request's own limit is whole again)
            Assert.Equal(200, c.ReadResponse().Status);
        }
    }

    /// <summary>
    /// The same over HTTP/2, which has no request-line: the method, the scheme, the authority and the path stand for it. Each refusal is the stream's own answer, the connection goes on, and what the refused requests added to
    /// the header compression's table is there for the next one. The server announces max_section, in the place of max_head, which is larger.
    /// </summary>
    [Fact]
    public void Http2RequestsAreHeldToThemToo()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Field("x-kept") ?? "-"), limits: new H1Limits { MaxHead = 4_096, MaxTarget = 4_096, MaxLine = 64, MaxSection = 400, MaxHttp2Field = 250, MaxHttp3Field = 10 });
        using var c = new H2Connection(server.Port);
        Assert.Equal(400u, c.ServerSettings[6]);
        int stream = 1;

        int line = "GET".Length + c.Scheme.Length + c.Authority.Length;
        Assert.Equal(200, Status(64 - line));
        Assert.Equal(414, Status(65 - line));

        int section = Section(c.Scheme, c.Authority, 1);
        Assert.Equal(200, Status(1, ("x-kept", "1"), ("a", new string('a', 150)), ("b", new string('b', 400 - section - 7 - 151 - 1))));
        Assert.Equal(431, Status(1, ("x-kept", "1"), ("a", new string('a', 150)), ("b", new string('b', 401 - section - 7 - 151 - 1))));

        Assert.Equal(200, Status(1, ("v", new string('v', 250))));
        Assert.Equal(431, Status(1, ("v", new string('w', 251))));
        Assert.Equal(200, Status(1, (new string('n', 250), "")));
        Assert.Equal(431, Status(1, (new string('m', 251), "")));
        Assert.Equal(414, Status(251, ("x-new", "2")));             // (the path is a value too long by itself; but the line comes first)

        c.SendRequest(stream, extra: [("x-kept", "1"), ("x-new", "2")]);
        Assert.Equal("1", Encoding.ASCII.GetString(c.ReadResponse(stream).Body));

        // A request with a path of so many octets, and what the server says to it.
        int Status(int path, params (string Name, string Value)[] extra)
        {
            int now = stream;
            stream += 2;
            c.SendRequest(now, path: "/" + new string('p', path - 1), extra: extra);
            return c.ReadResponse(now).Status;
        }
    }

    /// <summary>The same over HTTP/3.</summary>
    [Fact]
    public void Http3RequestsAreHeldToThemToo()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: ["h3"]);
        using var server = new TestServer(x => x.Respond(200, x.Field("x-kept") ?? "-"), workers: 1,
            limits: new H1Limits { MaxHead = 4_096, MaxTarget = 4_096, MaxLine = 64, MaxSection = 400, MaxHttp2Field = 10, MaxHttp3Field = 250 }, edit: quic.Options());
        using var client = new H3Client(server.Port);
        Assert.True(client.Connect());
        client.AwaitSettings();
        Assert.Equal(400UL, client.ServerSettings()[H3.MaxFieldSectionSize]);

        int line = "GET".Length + "https".Length + "localhost".Length;
        Assert.Equal(200, Status(64 - line));
        Assert.Equal(414, Status(65 - line));

        int section = Section("https", "localhost", 1);
        Assert.Equal(200, Status(1, ("a", new string('a', 150)), ("b", new string('b', 400 - section - 151 - 1))));
        Assert.Equal(431, Status(1, ("a", new string('a', 150)), ("b", new string('b', 401 - section - 151 - 1))));

        Assert.Equal(200, Status(1, ("v", new string('v', 250))));
        Assert.Equal(431, Status(1, ("v", new string('w', 251))));
        Assert.Equal(200, Status(1, (new string('n', 250), "")));
        Assert.Equal(431, Status(1, (new string('m', 251), "")));
        Assert.Equal(414, Status(251));

        // A request with a path of so many octets, and what the server says to it.
        int Status(int path, params (string Name, string Value)[] extra) =>
            client.Exchange(H3Client.Request("GET", "/" + new string('p', path - 1), extra)).Code;
    }

    /// <summary>
    /// A trailer section over HTTP/2 and HTTP/3 is held to the same limits as the head, each by itself: all of its names and values together, and each alone. At them the request is served, an octet more is 431, and the connection serves the next
    /// request. One that has no field in it is within any limit.
    /// </summary>
    /// <param name="version">2 or 3.</param>
    /// <param name="first">The octets of the first trailer's value; its name has one.</param>
    /// <param name="second">The second's likewise; below zero: there is none.</param>
    /// <param name="status">The answer.</param>
    [Theory]
    [InlineData(2, 199, 199, 200)]
    [InlineData(2, 199, 200, 431)]
    [InlineData(2, 250, -1, 200)]
    [InlineData(2, 251, -1, 431)]
    [InlineData(2, -1, -1, 200)]
    [InlineData(3, 199, 199, 200)]
    [InlineData(3, 199, 200, 431)]
    [InlineData(3, 250, -1, 200)]
    [InlineData(3, 251, -1, 431)]
    [InlineData(3, -1, -1, 200)]
    public void TrailersOfTheLaterVersionsAreHeldToThemAsWell(int version, int first, int second, int status)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: ["h3"]);
        int seen = 0;
        using var server = new TestServer(x =>
        {
            seen = x.Trailers.Sum(static t => t.Name.Length + t.Value.Length);
            x.Respond(200, x.Body);
        }, workers: 1, limits: new H1Limits { MaxHead = 4_096, MaxSection = 400, MaxHttp2Field = version == 2 ? 250u : 10, MaxHttp3Field = version == 3 ? 250u : 10 }, edit: version == 3 ? quic.Options() : null);
        (string Name, string Value)[] trailers = [.. new[] { ("t", first), ("u", second) }.Where(static t => t.Item2 >= 0).Select(static t => (t.Item1, new string('x', t.Item2)))];
        if (version == 2)
        {
            using var c = new H2Connection(server.Port);
            c.SendRequest(1, endStream: false, method: "POST");
            c.SendFrame(H2Connection.Data, 0, 1, "abc"u8);
            c.SendFrame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, 1, c.Block(trailers));
            H2Response answer = c.ReadResponse(1);
            Assert.Equal((status, status == 200 ? "abc" : "Request Header Fields Too Large"), (answer.Status, Encoding.ASCII.GetString(answer.Body)));
            c.SendRequest(3);
            Assert.Equal(200, c.ReadResponse(3).Status);
        }
        else
        {
            using var c = new H3Client(server.Port);
            Assert.True(c.Connect());
            H3Answer answer = c.Exchange(H3Client.Request("POST", "/"), "abc"u8.ToArray(), [.. trailers.Select(static t => new HpackField(t.Name, t.Value))]);
            Assert.Equal((status, status == 200 ? "abc" : "Request Header Fields Too Large"), (answer.Code, Encoding.ASCII.GetString(answer.Body)));
            Assert.Equal(200, c.Exchange(H3Client.Request("GET", "/")).Code);
        }

        Assert.Equal(0, seen);                                      // (the last request's, which has none)
    }

    /// <summary>A limit that a server does not set is none, and one that it sets makes no other: a request line of 200 octets and a header of 2,000 are served over every version by whoever has not limited just these.</summary>
    /// <param name="which">The limit that the server sets, or none of them.</param>
    [Theory]
    [InlineData("none")]
    [InlineData("line")]
    [InlineData("section")]
    [InlineData("one field")]
    public void ALimitMakesNoOther(string which)
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: ["h3"]);
        using var server = new TestServer(x => x.Respond(200, $"{x.Target.Length} {x.Field("x")!.Length}"), workers: 1, edit: quic.Options(), limits: which switch
        {
            "line" => new H1Limits { MaxLine = 250 }, "section" => new H1Limits { MaxSection = 2_500 }, "one field" => new H1Limits { MaxHttp2Field = 2_000, MaxHttp3Field = 2_000 }, _ => default,
        });
        string path = "/" + new string('p', 199), value = new('x', 2_000);
        using var one = new RawConnection(server.Port);
        one.Send($"GET {path} HTTP/1.1\r\nHost: t\r\nX: {value}\r\n\r\n");
        RawResponse first = one.ReadResponse();
        Assert.Equal((200, "200 2000"), (first.Status, first.Text));
        using var two = new H2Connection(server.Port);
        two.SendRequest(1, path: path, extra: [("x", value)]);
        H2Response second = two.ReadResponse(1);
        Assert.Equal((200, "200 2000"), (second.Status, Encoding.ASCII.GetString(second.Body)));
        using var three = new H3Client(server.Port);
        Assert.True(three.Connect());
        H3Answer third = three.Exchange(H3Client.Request("GET", path, ("x", value)));
        Assert.Equal((200, "200 2000"), (third.Code, Encoding.ASCII.GetString(third.Body)));
    }

    /// <summary>What a client is refused for it is told, as it is for every refusal of the server's own: 414 and 431 explain themselves, over HTTP/2 as over HTTP/1.1.</summary>
    [Fact]
    public void ARefusalExplainsItself()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200), limits: new H1Limits { MaxLine = 64, MaxSection = 128 });
        using (var c = new RawConnection(server.Port))
        {
            c.Send(Head(65, 9));
            Assert.Equal("URI Too Long", c.ReadResponse().Text);
        }

        using var two = new H2Connection(server.Port);
        two.SendRequest(1, path: "/" + new string('p', 64));
        H2Response answer = two.ReadResponse(1);
        Assert.Equal((414, "URI Too Long"), (answer.Status, Encoding.ASCII.GetString(answer.Body)));
    }

    /// <summary>The options may allow a head 65,536 fields at the most: a server with a larger number is not made. (Until 2027-01-01 any number was taken, and the room for 2^27 records of 32 octets each came to none in the
    /// library's 32-bit arithmetic.)</summary>
    [Fact]
    public unsafe void CreateRefusesMoreFieldsThanAHeadCanHave()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(-22, Create(65_537));                          // EINVAL
        Assert.Equal(-22, Create(1u << 27));
        Assert.Equal(-22, Create(uint.MaxValue));
        Assert.Equal(0, Create(65_536));

        // Makes a server with this max_fields and frees it: 0, or why there was none.
        static int Create(uint fields)
        {
            var options = new ServerOptions { RingSlots = 16, Workers = 1, Limits = new H1Limits { MaxFields = fields } };
            int error = 0;
            nint server = Native.ServerCreate(&options, &error);
            if (server != 0)
            {
                Native.ServerDestroy(server);
            }

            return error;
        }
    }
}
