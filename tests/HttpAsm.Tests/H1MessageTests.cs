using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The HTTP/1.1 writers (responses, requests, chunks), the client's response parser and the
/// chunked codec, through the C ABI and with no sockets. Writers and parsers are also run
/// against each other: what one writes, the other must read back unchanged.
/// </summary>
public sealed class H1MessageTests
{
    /// <summary>The .NET copies of the new structures have the library's sizes.</summary>
    [Fact]
    public void StructuresMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((uint)Unsafe.SizeOf<HttpResponse>(), Native.StructSize(4));
        Assert.Equal((uint)Unsafe.SizeOf<ResponseHead>(), Native.StructSize(5));
        Assert.Equal((uint)Unsafe.SizeOf<ChunkedState>(), Native.StructSize(6));
        Assert.Equal(48, Unsafe.SizeOf<HttpResponse>());
        Assert.Equal(64, Unsafe.SizeOf<ResponseHead>());
        Assert.Equal(32, Unsafe.SizeOf<ChunkedState>());
    }

    /// <summary>A 200 with a known length: status-line, Date, Content-Length, the fields, CRLF.</summary>
    [Fact]
    [Requirement("RFC9112-4-2", "RFC9110-6.6.1-6#1", "RFC9110-8.6-9", "RFC9112-2.2-7", "RFC9110-5.6.3-2#1", "RFC9110-5.6.3-2#2",
        "RFC9110-5.6.3-5#1", "RFC9112-6.3-3")]
    public void WritesAResponseWithALength()
    {
        Platform.RequireLinuxX64();
        var (result, text, flags) = H1Messages.WriteResponse(200, [("Content-Type", "text/plain"), ("X-Empty", "")], length: 5);
        Assert.Equal("HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 5\r\nContent-Type: text/plain\r\nX-Empty: \r\n\r\n", text);
        Assert.Equal(text.Length, result);
        Assert.Equal(Abi.ResponseLength, flags);
    }

    /// <summary>The body's framing per request version and length; Connection as persistence needs.</summary>
    /// <param name="version">The request's version.</param>
    /// <param name="known">Whether the length is known.</param>
    /// <param name="close">Whether the connection closes.</param>
    /// <param name="framing">The framing line expected (or empty).</param>
    /// <param name="connection">The Connection line expected (or empty).</param>
    /// <param name="flags">The flags reported.</param>
    [Theory]
    [InlineData(11, true, false, "Content-Length: 3\r\n", "", 0x1u)]
    [InlineData(11, false, false, "Transfer-Encoding: chunked\r\n", "", 0x4u)]
    [InlineData(11, true, true, "Content-Length: 3\r\n", "Connection: close\r\n", 0x3u)]
    [InlineData(10, true, false, "Content-Length: 3\r\n", "Connection: keep-alive\r\n", 0x1u)]
    [InlineData(10, false, false, "", "Connection: close\r\n", 0x2u)]
    [InlineData(10, true, true, "Content-Length: 3\r\n", "Connection: close\r\n", 0x3u)]
    [Requirement("RFC9112-6.1-13#2", "RFC9112-9.6-6#2", "RFC9112-9.6-1", "RFC9112-6.3-7#1")]
    public void FramesTheBody(int version, bool known, bool close, string framing, string connection, uint flags)
    {
        Platform.RequireLinuxX64();
        var (_, text, reported) = H1Messages.WriteResponse(200, length: known ? 3 : null, version: version, close: close, date: null);
        Assert.Equal($"HTTP/1.1 200 OK\r\n{framing}{connection}\r\n", text);
        Assert.Equal(flags, reported);
    }

    /// <summary>No framing fields where a body cannot exist; HEAD keeps the length of its GET.</summary>
    /// <param name="status">The status.</param>
    /// <param name="method">The request's method.</param>
    /// <param name="expected">The head expected.</param>
    [Theory]
    [InlineData(204, "GET", "HTTP/1.1 204 No Content\r\n\r\n")]
    [InlineData(304, "GET", "HTTP/1.1 304 Not Modified\r\n\r\n")]
    [InlineData(100, "GET", "HTTP/1.1 100 Continue\r\n\r\n")]
    [InlineData(103, "GET", "HTTP/1.1 103 \r\n\r\n")]
    [InlineData(200, "CONNECT", "HTTP/1.1 200 OK\r\n\r\n")]
    [InlineData(407, "CONNECT", "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 7\r\n\r\n")]
    [InlineData(200, "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n")]
    [Requirement("RFC9110-8.6-8#1", "RFC9110-8.6-8#2", "RFC9112-6.1-10#1", "RFC9112-6.1-10#2", "RFC9110-8.6-6#1", "RFC9112-4-9#2",
        "RFC9110-8.6-7#1", "RFC9110-8.6-7#2", "RFC9112-6.1-9", "RFC9110-9.3.6-12#1")]
    public void LeavesOutImpossibleBodies(int status, string method, string expected)
    {
        Platform.RequireLinuxX64();
        var (_, text, flags) = H1Messages.WriteResponse(status, length: 7, method: Abi.Methods[method], date: null);
        Assert.Equal(expected, text);
        bool bodyless = status is < 200 or 204 or 304 || method == "HEAD" || (method == "CONNECT" && status < 300);
        Assert.Equal(bodyless, (flags & Abi.ResponseNoBody) != 0);
    }

    /// <summary>An unregistered status keeps the SP before its empty reason; out-of-range ones are refused.</summary>
    [Fact]
    [Requirement("RFC9112-4-9#2", "RFC9112-4-5", "RFC9110-15.2-1", "RFC9112-4-1")]
    public void WritesStatusLines()
    {
        Platform.RequireLinuxX64();
        Assert.StartsWith("HTTP/1.1 299 \r\n", H1Messages.WriteResponse(299, length: 0, date: null).Text);
        Assert.StartsWith("HTTP/1.1 431 Request Header Fields Too Large\r\n", H1Messages.WriteResponse(431, length: 0, date: null).Text);
        Assert.StartsWith("HTTP/1.1 413 Content Too Large\r\n", H1Messages.WriteResponse(413, length: 0, date: null).Text);
        Assert.Equal(-(long)ParseError.Status, H1Messages.WriteResponse(99).Result);
        Assert.Equal(-(long)ParseError.Status, H1Messages.WriteResponse(600).Result);
        Assert.Equal(-(long)ParseError.Status, H1Messages.WriteResponse(100, version: 10).Result);   // no 1xx to HTTP/1.0
    }

    /// <summary>
    /// 205 (Reset Content) carries no content: it goes out with Content-Length: 0, and a body,
    /// or one of unknown length, is refused before anything is written.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-15.3.6-3")]
    public void SendsResetContentEmpty()
    {
        Platform.RequireLinuxX64();
        Assert.Equal("HTTP/1.1 205 Reset Content\r\nContent-Length: 0\r\n\r\n", H1Messages.WriteResponse(205, length: 0, date: null).Text);
        Assert.Equal(-(long)ParseError.Status, H1Messages.WriteResponse(205, length: 5).Result);
        Assert.Equal(-(long)ParseError.Status, H1Messages.WriteResponse(205, length: null).Result);
    }

    /// <summary>The caller's fields must be valid and may not take over the framing.</summary>
    /// <param name="name">The field's name.</param>
    /// <param name="value">Its value.</param>
    /// <param name="error">The refusal.</param>
    [Theory]
    [InlineData("Content-Length", "5", ParseError.FramingField)]
    [InlineData("transfer-encoding", "chunked", ParseError.FramingField)]
    [InlineData("Connection", "close", ParseError.FramingField)]
    [InlineData("Keep-Alive", "timeout=5", ParseError.FramingField)]
    [InlineData("Proxy-Connection", "keep-alive", ParseError.FramingField)]
    [InlineData("TE", "trailers", ParseError.FramingField)]
    [InlineData("Bad Name", "v", ParseError.FieldName)]
    [InlineData("", "v", ParseError.FieldName)]
    [InlineData("X", "a\r\nInjected: yes", ParseError.FieldValue)]
    [InlineData("X", " leading", ParseError.FieldValue)]
    [InlineData("X", "trailing\t", ParseError.FieldValue)]
    [InlineData("X", "nul\0", ParseError.FieldValue)]
    [InlineData("X", "bare\rcr", ParseError.FieldValue)]
    [InlineData("X", "folded\r\n line", ParseError.FieldValue)]
    [Requirement("RFC9110-2.2-5#1", "RFC9112-6.2-2", "RFC9112-2.2-4#1", "RFC9112-5.2-3", "RFC9112-6.1-4#4")]
    public void RefusesFieldsItCannotSend(string name, string value, ParseError error)
    {
        Platform.RequireLinuxX64();
        var (result, _, _) = H1Messages.WriteResponse(200, [(name, value)], length: 1);
        Assert.Equal(-(long)error, result);
    }

    /// <summary>
    /// (M4 step 7d) The Alt-Svc value the writer is given - the server's HTTP/3 advertisement - goes into every final
    /// response as "Alt-Svc: value", after the writer's own fields and before the caller's, whatever the status (RFC
    /// 7838 3: any response may carry it) or the request's version; not into an interim response (100 Continue gets its
    /// status-line and the caller's fields alone); and not when the caller's fields carry an Alt-Svc of their own -
    /// theirs stands alone, so a handler's "clear" never shares a list with an alternative (RFC 7838 3: invalid). What
    /// the writer wrote, the response parser reads back.
    /// </summary>
    [Fact]
    [Requirement("RFC7838-3-p18")]
    public void WritesTheAltSvcItIsGiven()
    {
        Platform.RequireLinuxX64();
        const string Value = "h3=\":443\"; ma=86400";
        var (result, text, _) = H1Messages.WriteResponse(200, [("Content-Type", "text/plain")], length: 5, altSvc: Value);
        Assert.Equal("HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 5\r\nAlt-Svc: h3=\":443\"; ma=86400\r\n"
            + "Content-Type: text/plain\r\n\r\n", text);
        Assert.Equal(text.Length, result);
        ParsedResponse read = H1Messages.ParseResponse(text, Abi.Methods["GET"]);
        Assert.Equal(Value, read.Field("Alt-Svc"));
        foreach ((int status, int version, bool close) in new[] { (404, 11, false), (204, 11, false), (304, 11, false), (500, 10, true) })
        {
            string head = H1Messages.WriteResponse(status, length: status is 204 or 304 ? null : 0, version: version, close: close,
                altSvc: Value).Text;
            Assert.Contains("\r\nAlt-Svc: " + Value + "\r\n", head);
        }

        string interim = H1Messages.WriteResponse(100, altSvc: Value).Text;
        Assert.Equal("HTTP/1.1 100 Continue\r\n\r\n", interim);
        string own = H1Messages.WriteResponse(200, [("alt-svc", "clear")], length: 0, altSvc: Value).Text;
        Assert.Single(own.Split("\r\n"), line => line.StartsWith("alt-svc:", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("\r\nalt-svc: clear\r\n", own);
        Assert.DoesNotContain(Value, own);
        string none = H1Messages.WriteResponse(200, length: 0, altSvc: "").Text;
        Assert.DoesNotContain("Alt-Svc", none);
    }

    /// <summary>(M4 step 7d) An Alt-Svc value the writer cannot send is refused as a caller's field value is - a CTL but
    /// HTAB, whitespace at either end - and so is a length with no octets to read (a NULL value), before anything is
    /// written; also when the caller's own Alt-Svc would have stood in its place.</summary>
    /// <param name="value">The value (null: a NULL pointer with a length of 5).</param>
    /// <param name="own">The caller's fields carry an Alt-Svc of their own.</param>
    [Theory]
    [InlineData("a\r\nInjected: yes", false)]
    [InlineData(" h3=\":443\"", false)]
    [InlineData("\th3=\":443\"", false)]
    [InlineData("h3=\":443\" ", false)]
    [InlineData("h3=\":443\"\t", false)]
    [InlineData("h3=\0", false)]
    [InlineData("h3=\":443\"\x7f", true)]
    [InlineData(null, false)]
    [Requirement("RFC9110-2.2-5#1")]
    public unsafe void RefusesAnAltSvcItCannotSend(string? value, bool own)
    {
        Platform.RequireLinuxX64();
        byte[] output = new byte[512];
        Array.Fill(output, (byte)0xEE);
        long result;
        if (value is not null)
        {
            fixed (byte* o = output)
            {
                result = H1Messages.WriteResponseInto(o, output.Length, 200, out _, own ? [("Alt-Svc", "clear")] : null, 0, altSvc: value);
            }
        }
        else
        {
            var response = new HttpResponse
            {
                Status = 200,
                RequestVersion = 11,
                RequestMethod = 1,
                Flags = Abi.ResponseLength,
                AltSvc = null,
                AltSvcLength = 5,
            };
            fixed (byte* o = output)
            {
                result = Native.H1WriteResponse(o, (nuint)output.Length, &response);
            }
        }

        Assert.Equal(-(long)ParseError.FieldValue, result);
        Assert.All(output, b => Assert.Equal(0xEE, b));                // nothing written
    }

    /// <summary>The caller's own Date replaces the writer's; a full output returns 0.</summary>
    [Fact]
    public void HonorsACallersDateAndReportsAFullOutput()
    {
        Platform.RequireLinuxX64();
        string text = H1Messages.WriteResponse(200, [("Date", "Mon, 07 Nov 1994 08:49:37 GMT")], length: 0).Text;
        Assert.Equal(1, text.Split("Date:").Length - 1);
        Assert.Contains("Mon, 07 Nov", text);
        Assert.Equal(0, H1Messages.WriteResponse(200, length: 0, capacity: 10).Result);
    }

    /// <summary>What the response writer writes, the response parser reads back: status, fields, framing.</summary>
    [Fact]
    [Requirement("RFC9112-4-2", "RFC9112-5-2", "RFC9112-2.1-4")]
    public void ResponsesRoundTrip()
    {
        Platform.RequireLinuxX64();
        var random = new Random(9112);
        for (int i = 0; i < 200; i++)
        {
            int status = random.Next(200, 600);
            (string, string)[] fields = Enumerable.Range(0, random.Next(0, 8))
                .Select(j => ($"X-Field-{j}", new string('v', random.Next(0, 40)) + j)).ToArray();
            long? length = random.Next(3) == 0 ? null : random.Next(0, 100000);
            if (status == 205)
            {
                length = 0;                                         // 205 carries no content (SendsResetContentEmpty)
            }

            var (result, text, _) = H1Messages.WriteResponse(status, fields, length);
            Assert.True(result > 0);
            ParsedResponse parsed = H1Messages.ParseResponse(text + "body");
            Assert.Equal(text.Length, parsed.Result);
            Assert.Equal(status, parsed.Status);
            foreach ((string name, string value) in fields)
            {
                Assert.Equal(value, parsed.Field(name));
            }

            bool bodyless = status is 204 or 304;
            if (bodyless)
            {
                Assert.Equal(Abi.HeadNoBody, parsed.Flags & Abi.HeadNoBody);
            }
            else if (length.HasValue)
            {
                Assert.Equal((ulong)length.Value, parsed.ContentLength);
                Assert.Equal(Abi.HeadContentLength, parsed.Flags & Abi.HeadContentLength);
            }
            else
            {
                Assert.Equal(Abi.HeadChunked, parsed.Flags & Abi.HeadChunked);
            }
        }
    }

    /// <summary>The response parser's framing rules, by RFC 9112 6.3's order.</summary>
    /// <param name="head">The response head.</param>
    /// <param name="method">The request's method.</param>
    /// <param name="flags">The flags expected.</param>
    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", "HEAD", 0x28u)]
    [InlineData("HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", "GET", 0x28u)]
    [InlineData("HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\n\r\n", "GET", 0x28u)]
    [InlineData("HTTP/1.1 100 Continue\r\n\r\n", "GET", 0x28u)]
    [InlineData("HTTP/1.1 200 Connection Established\r\nContent-Length: 5\r\n\r\n", "CONNECT", 0x18u)]
    [InlineData("HTTP/1.1 407 Proxy Auth\r\nContent-Length: 5\r\n\r\n", "CONNECT", 0x21u)]
    // Found by tests/fuzz/h1_response (2026-11-26): every 2xx to CONNECT is a tunnel, 204 and
    // unregistered 2xx codes included; an invalid code below 100 is framed as a 5xx's, never
    // a tunnel; 1xx and 304 to CONNECT stay bodiless, and the connection stays HTTP.
    [InlineData("HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", "CONNECT", 0x18u)]
    [InlineData("HTTP/1.1 299 \r\nTransfer-Encoding: chunked\r\n\r\n", "CONNECT", 0x18u)]
    [InlineData("HTTP/1.1 099 Odd\r\nContent-Length: 5\r\n\r\n", "CONNECT", 0x21u)]
    [InlineData("HTTP/1.1 000 Odd\r\n\r\n", "CONNECT", 0x04u)]
    [InlineData("HTTP/1.1 304 Not Modified\r\n\r\n", "CONNECT", 0x28u)]
    [InlineData("HTTP/1.1 101 Switching Protocols\r\n\r\n", "CONNECT", 0x28u)]
    [InlineData("HTTP/1.1 300 Multiple Choices\r\nContent-Length: 5\r\n\r\n", "CONNECT", 0x21u)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "GET", 0x22u)]
    // Framed twice: the chunks count, and the connection ends with them (RFC 9112 6.3: such a message "ought to be handled as an error").
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", "GET", 0x02u)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\nKeep-Alive: timeout=9\r\nTransfer-Encoding: chunked\r\n\r\n", "GET", 0x02u)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", "GET", 0x04u)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked x\r\n\r\n", "GET", 0x04u)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunkedØ\r\n\r\n", "GET", 0x04u)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", "GET", 0x21u)]
    [InlineData("HTTP/1.1 200 OK\r\n\r\n", "GET", 0x04u)]
    [InlineData("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\n", "GET", 0x01u)]
    [InlineData("HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n", "GET", 0x01u)]
    [InlineData("HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nContent-Length: 1\r\n\r\n", "GET", 0x21u)]
    [Requirement("RFC9112-6.3-2.2", "RFC9112-9.3-6", "RFC9110-9.3.6-12#2", "RFC9110-15-6")]
    public void ReadsTheResponsesFraming(string head, string method, uint flags)
    {
        Platform.RequireLinuxX64();
        ParsedResponse r = H1Messages.ParseResponse(head, Abi.Methods[method]);
        Assert.Equal(head.Length, r.Result);
        Assert.Equal(flags, r.Flags);
    }

    /// <summary>
    /// (M5's client, C5) An answer without a reason: the space that a server must send before it all the same, and the line that ends with its code, which some servers send and browsers, curl and .NET's
    /// client read (refused until 2026-12-24). The reason is empty, the fields behind it are read as ever.
    /// </summary>
    /// <param name="line">The status line.</param>
    /// <param name="version">Its version.</param>
    /// <param name="status">Its status.</param>
    [Theory]
    [InlineData("HTTP/1.1 200 ", 11, 200)]
    [InlineData("HTTP/1.1 200", 11, 200)]
    [InlineData("HTTP/1.0 404", 10, 404)]
    [InlineData("HTTP/1.1 103", 11, 103)]
    [Requirement("RFC9112-4-3", "RFC9112-4-9#1")]
    public void ReadsAnAnswerWithoutAReason(string line, int version, int status)
    {
        Platform.RequireLinuxX64();
        foreach (string fields in new[] { "", "Content-Length: 2\r\n", "Content-Length: 2\r\nX-Folded: a\r\n b\r\n" })
        {
            string head = $"{line}\r\n{fields}\r\n";
            ParsedResponse r = H1Messages.ParseResponse(head + "ok", Abi.Methods["GET"]);
            Assert.Equal(((long)head.Length, version, status, (string?)""), (r.Result, r.Version, r.Status, r.Reason));
            Assert.Equal(fields.Split("\r\n").Count(field => field.Contains(':', StringComparison.Ordinal)), r.Fields.Count);
        }
    }

    /// <summary>Faulty framing and malformed status-lines are refused, so the client closes and discards.</summary>
    /// <param name="head">The response head.</param>
    /// <param name="error">The refusal.</param>
    [Theory]
    [InlineData("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", ParseError.TeHttp10)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\n", ParseError.ContentLength)]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n", ParseError.ContentLength)]
    [InlineData("HTTP/1.1 2000 OK\r\n\r\n", ParseError.Status)]
    [InlineData("HTTP/1.1 20 OK\r\n\r\n", ParseError.Status)]
    [InlineData("HTTP/1.1 200OK\r\n\r\n", ParseError.Status)]
    [InlineData("HTTP/1.1 200\tOK\r\n\r\n", ParseError.Status)]
    [InlineData("HTTP/1.1 20\r\n\r\n", ParseError.Status)]
    [InlineData("HTTP/1.1 \r\n\r\n", ParseError.Status)]
    [InlineData("HTTP/2.0 200 OK\r\n\r\n", ParseError.Version)]
    [InlineData("HTTP/1.1 200 O\u0001K\r\n\r\n", ParseError.Status)]
    [InlineData("HTTP/1.1 200 OK\nX: y\r\n\r\n", ParseError.BareLf)]
    [Requirement("RFC9112-6.1-16", "RFC9112-6.3-2.5#4", "RFC9112-4-2", "RFC9112-4-3", "RFC9112-4-8")]
    public void RefusesFaultyResponses(string head, ParseError error)
    {
        Platform.RequireLinuxX64();
        ParsedResponse r = H1Messages.ParseResponse(head);
        Assert.True(r.Result < 0);
        Assert.Equal(error, r.Error);
    }

    /// <summary>
    /// (M5's client, C5) A 2xx to CONNECT opens the tunnel whatever its framing fields hold: a Content-Length that is no
    /// number, that is empty, negative, too large or said twice in two ways; a Transfer-Encoding of HTTP/1.0, of an unknown coding,
    /// beside a Content-Length, folded over two lines. A client ignores them, so none of them can refuse the head (until 2026-12-24 an
    /// unreadable Content-Length did); every field is handed over as it came. The same fields refuse a GET's answer, and one
    /// to CONNECT that is no 2xx: there they frame a body.
    /// </summary>
    /// <param name="fields">The field lines.</param>
    /// <param name="count">How many fields they are.</param>
    /// <param name="error">What they are refused for where they count.</param>
    [Theory]
    [InlineData("Content-Length: x\r\n", 1, ParseError.ContentLength)]
    [InlineData("Content-Length: 5, 6\r\n", 1, ParseError.ContentLength)]
    [InlineData("Content-Length: \r\n", 1, ParseError.ContentLength)]
    [InlineData("Content-Length: -1\r\n", 1, ParseError.ContentLength)]
    [InlineData("Content-Length: 9223372036854775808\r\n", 1, ParseError.ContentLength)]
    [InlineData("Content-Length: 99999999999999999999999999\r\n", 1, ParseError.ContentLength)]
    [InlineData("Content-Length: 5\r\nContent-Length: 6\r\n", 2, ParseError.ContentLength)]
    [InlineData("Via: 1.1 p\r\nContent-Length: 0x5\r\nProxy-Agent: q\r\n", 3, ParseError.ContentLength)]
    [InlineData("Content-Length: 5\r\n 6\r\n", 1, ParseError.ContentLength)]
    [InlineData("Content-Length: 5,\r\n\t6\r\nVia: 1.1 p\r\n", 2, ParseError.ContentLength)]
    [Requirement("RFC9110-9.3.6-12#2", "RFC9112-6.3-2.2")]
    public void OpensATunnelWhateverItsFramingFieldsHold(string fields, int count, ParseError error)
    {
        Platform.RequireLinuxX64();
        foreach (string status in new[] { "200 Connection established", "204 No Content", "299 " })
        {
            string head = $"HTTP/1.1 {status}\r\n{fields}\r\n";
            ParsedResponse r = H1Messages.ParseResponse(head + "\x16\x03\x03", Abi.Methods["CONNECT"]);
            Assert.Equal(head.Length, r.Result);
            Assert.Equal(Abi.HeadTunnel | Abi.HeadNoBody, r.Flags);
            Assert.Equal(count, r.Fields.Count);
            Assert.Equal(0ul, r.ContentLength);
        }

        foreach ((string status, string method) in new[] { ("200 OK", "GET"), ("407 Proxy Authentication Required", "CONNECT"), ("300 Multiple Choices", "CONNECT"), ("199 Early", "CONNECT") })
        {
            ParsedResponse r = H1Messages.ParseResponse($"HTTP/1.1 {status}\r\n{fields}\r\n", Abi.Methods[method]);
            Assert.True(r.Result == -400 && r.Error == error, $"{status} to {method}: {r.Result}, {r.Error}");
        }
    }

    /// <summary>(M5's client, C5) A 2xx to CONNECT of HTTP/1.0, whose Transfer-Encoding is faulty anywhere else, opens the tunnel too; what is no
    /// field line, a tunnel's answer may not hold either; and a line that begins with whitespace joins the field before it, a framing field
    /// among them, but none straight after the status-line.</summary>
    [Fact]
    [Requirement("RFC9110-9.3.6-12#2", "RFC9112-6.3-2.2", "RFC9112-5.2-6")]
    public void ReadsATunnelsAnswerAsAHead()
    {
        Platform.RequireLinuxX64();
        int connect = Abi.Methods["CONNECT"];
        ParsedResponse r = H1Messages.ParseResponse("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", connect);
        Assert.Equal((Abi.HeadTunnel | Abi.HeadNoBody, 10), (r.Flags, r.Version));
        r = H1Messages.ParseResponse("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n 6\r\nX: a\r\n\tb\r\n\r\n", connect);
        Assert.Equal("5   6", r.Field("content-length"));
        Assert.Equal("a  \tb", r.Field("x"));
        Assert.Equal(ParseError.ObsFold, H1Messages.ParseResponse("HTTP/1.1 200 OK\r\n Content-Length: 5\r\n\r\n", connect).Error);
        Assert.Equal(ParseError.FieldName, H1Messages.ParseResponse("HTTP/1.1 200 OK\r\nContent(Length: x\r\n\r\n", connect).Error);
        Assert.Equal(ParseError.FieldValue, H1Messages.ParseResponse("HTTP/1.1 200 OK\r\nContent-Length: \u0001\r\n\r\n", connect).Error);
    }

    /// <summary>A response's obs-fold becomes SP in place, and the field keeps its whole value.</summary>
    [Fact]
    [Requirement("RFC9112-5.2-6", "RFC9112-5.2-2")]
    public void JoinsAResponsesObsFold()
    {
        Platform.RequireLinuxX64();
        string head = "HTTP/1.1 200 OK\r\nX-Folded: first\r\n  second\r\n\tthird \r\nContent-Length: 0\r\n\r\n";
        ParsedResponse r = H1Messages.ParseResponse(head, 1, out string joined);
        Assert.Equal(head.Length, r.Result);
        Assert.Equal("first    second  \tthird", r.Field("x-folded"));
        Assert.DoesNotContain("first\r\n", joined);
        Assert.Equal(2, r.Fields.Count);

        // Whitespace straight after the status-line continues no field: refused.
        Assert.Equal(ParseError.ObsFold, H1Messages.ParseResponse("HTTP/1.1 200 OK\r\n X: y\r\n\r\n").Error);
        Assert.Equal(ParseError.ObsFold, H1Messages.ParseResponse("HTTP/1.1 200 OK\r\n\tX: y\r\n\r\n").Error);
    }

    /// <summary>
    /// (M5's client, C5) A framing field over several lines counts by its whole value: SP goes into the fold's place "prior to interpreting the field value" (RFC 9112 5.2). So the head is the one that
    /// somebody else has unfolded before, in everything the parser says and in the buffer it leaves; and what that is, is said here too. Until 2026-12-25 such a field was refused.
    /// </summary>
    /// <param name="fields">The field lines.</param>
    /// <param name="flags">The head's flags, or 0: it is refused.</param>
    /// <param name="length">Its Content-Length; or the error where it is refused.</param>
    [Theory]
    [InlineData("Content-Length:\r\n 5\r\n", Abi.HeadContentLength | Abi.HeadKeepAlive, 5)]
    [InlineData("Content-Length: 5\r\n \t \r\n", Abi.HeadContentLength | Abi.HeadKeepAlive, 5)]
    [InlineData("Content-Length: 5,\r\n \r\n\t5\r\nX: y\r\n", Abi.HeadContentLength | Abi.HeadKeepAlive, 5)]
    [InlineData("Content-Length: 5\r\n 6\r\n", 0u, (int)ParseError.ContentLength)]
    [InlineData("Content-Length: 5,\r\n 6\r\n", 0u, (int)ParseError.ContentLength)]
    [InlineData("Content-Length: 5\r\n \u0001\r\n", 0u, (int)ParseError.FieldValue)]
    [InlineData("Transfer-Encoding: gzip,\r\n\tchunked\r\n", Abi.HeadChunked | Abi.HeadKeepAlive, 0)]
    [InlineData("Transfer-Encoding:\r\n \r\n chunked\r\nContent-Length: 3\r\n", Abi.HeadChunked, 0)]
    [InlineData("Transfer-Encoding: chunked\r\n , gzip\r\n", Abi.HeadUntilClose, 0)]
    [InlineData("Content-Length: 0\r\nConnection: x,\r\n\tclose\r\n", Abi.HeadContentLength, 0)]
    [InlineData("Content-Length: 0\r\nConnection: clo\r\n se\r\n", Abi.HeadContentLength | Abi.HeadKeepAlive, 0)]
    [Requirement("RFC9112-5.2-6")]
    public void FramesByAFoldedFieldsWholeValue(string fields, uint flags, int length)
    {
        Platform.RequireLinuxX64();
        string folded = $"HTTP/1.1 200 OK\r\nDate: now\r\n{fields}\r\n", unfolded = folded.Replace("\r\n ", "   ", StringComparison.Ordinal).Replace("\r\n\t", "  \t", StringComparison.Ordinal);
        ParsedResponse r = H1Messages.ParseResponse(folded, 1, out string joined), one = H1Messages.ParseResponse(unfolded, 1, out string same);
        Assert.Equal((flags == 0 ? -400L : folded.Length, flags, flags == 0 ? 0ul : (ulong)length, flags == 0 ? (ParseError)length : ParseError.None), (r.Result, r.Flags, r.ContentLength, r.Error));
        Assert.Equal((one.Result, one.Flags, one.ContentLength, one.Error), (r.Result, r.Flags, r.ContentLength, r.Error));
        Assert.Equal(one.Fields.Select(f => (f.Name, f.Value)), r.Fields.Select(f => (f.Name, f.Value)));
        Assert.Equal(unfolded, joined);
        Assert.Equal(unfolded, same);
    }

    /// <summary>
    /// (M5's client, C5) What an answer's Keep-Alive says of its connection, as Node and Apache write it: how long the server keeps it idle, the least of several and 65,535 seconds at
    /// most; and, by a timeout or a max of 0, that nothing follows on it. What is no name, "=" and number says nothing, and an answer that ends its connection has no time to tell.
    /// </summary>
    /// <param name="value">Keep-Alive's value.</param>
    /// <param name="keeps">Whether the connection may carry another request.</param>
    /// <param name="seconds">How long it is kept, or 0.</param>
    [Theory]
    [InlineData("timeout=5, max=100", true, 5)]
    [InlineData("max=100", true, 0)]
    [InlineData("TimeOut = 7 ,\tMAX=1", true, 7)]
    [InlineData("max\t=\t9\t,\ttimeout\t=\t5", true, 5)]
    [InlineData("timeout=1", true, 1)]
    [InlineData("timeout=9,timeout=4, timeout=6", true, 4)]
    [InlineData("timeout=0065", true, 65)]
    [InlineData("timeout=65535", true, 65_535)]
    [InlineData("timeout=65536", true, 65_535)]
    [InlineData("timeout=99999999999999999999999999", true, 65_535)]
    [InlineData("timeout=5,\r\n max=1", true, 5)]
    [InlineData("timeout=\r\n 7", true, 7)]
    [InlineData("timeout=5\r\n 0", true, 0)]
    [InlineData("max=0\r\n 5", true, 0)]
    [InlineData("timeout=0", false, 0)]
    [InlineData("timeout=5, max=000", false, 0)]
    [InlineData("timeout=5, MAX=0", false, 0)]
    [InlineData("max=0 , timeout=5", false, 0)]
    [InlineData("", true, 0)]
    [InlineData("300", true, 0)]
    [InlineData(", ,timeout=3", true, 3)]
    [InlineData("timeout", true, 0)]
    [InlineData("timeout=", true, 0)]
    [InlineData("timeout= , max", true, 0)]
    [InlineData("timeout:5", true, 0)]
    [InlineData("timeout=5s", true, 0)]
    [InlineData("timeout=-1", true, 0)]
    [InlineData("timeout=\"5\"", true, 0)]
    [InlineData("timeout=5;max=0", true, 0)]
    [InlineData("time out=5, timeou=5, timeouts=5, timeour=5, tineout=5, ma=0, maxi=0, mix=0, may=0", true, 0)]
    public void HearsHowLongAServerWaits(string value, bool keeps, int seconds)
    {
        Platform.RequireLinuxX64();
        string line = $"Keep-Alive: {value}\r\n";
        Assert.Equal((keeps ? Abi.HeadContentLength | Abi.HeadKeepAlive : Abi.HeadContentLength, seconds), Hear($"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n{line}\r\n"));

        // HTTP/1.0 keeps a connection only where it says so; an end that is said, or that ends the body, leaves nothing to wait for; a tunnel's fields are nobody's; and a request's Keep-Alive is no word of a server's.
        Assert.Equal((keeps ? Abi.HeadContentLength | Abi.HeadKeepAlive : Abi.HeadContentLength, seconds), Hear($"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n{line}Content-Length: 0\r\n\r\n"));
        foreach ((string head, string method, uint flags) in new[]
        {
            ("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n", "GET", Abi.HeadContentLength), ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n", "GET", Abi.HeadContentLength),
            ("HTTP/1.1 200 OK\r\n", "GET", Abi.HeadUntilClose), ("HTTP/1.1 200 OK\r\n", "CONNECT", Abi.HeadTunnel | Abi.HeadNoBody),
        })
        {
            Assert.Equal((flags, 0), Hear($"{head}{line}\r\n", Abi.Methods[method]));
        }

        // Over several lines the least counts, and a 0 wherever it stands.
        Assert.Equal((keeps ? Abi.HeadNoBody | Abi.HeadKeepAlive : Abi.HeadNoBody, !keeps ? 0 : seconds == 1 ? 1 : 2), Hear($"HTTP/1.1 204 No Content\r\nkeep-alive: timeout=2\r\nX: y\r\n{line}\r\n"));

        // Read whole at first sight, and as a head whose first octet had come before: the parser's two flows, each with a copy of the rule.
        static (uint Flags, int Seconds) Hear(string head, int method = 1)
        {
            ParsedResponse first = H1Messages.ParseResponse(head, method, out _);
            nuint from = 1;
            ParsedResponse later = H1Messages.ParseResponseFrom(head, ref from, method);
            Assert.Equal(((long)head.Length, first.Flags, first.IdleSeconds), (later.Result, later.Flags, later.IdleSeconds));
            return (first.Flags, first.IdleSeconds);
        }
    }

    /// <summary>
    /// A resume point past the data (a client that kept a stale scan_from for a new, shorter
    /// buffer) is ignored: the search starts at the head's first octet, and the head parses as
    /// from 0, from v2 up by the one-pass flow (response.asm's entry). Incomplete, it asks for
    /// more with a resume point inside the data again.
    /// </summary>
    [Fact]
    public void ReadsAResponseFromAStaleResumePoint()
    {
        Platform.RequireLinuxX64();
        string head = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
        nuint scanFrom = (nuint)head.Length + 100;
        ParsedResponse r = H1Messages.ParseResponseFrom(head + "hello", ref scanFrom);
        Assert.Equal(head.Length, r.Result);
        Assert.Equal(0u, (uint)scanFrom);
        Assert.Equal(200, r.Status);
        Assert.Equal(5ul, r.ContentLength);

        string part = head[..20];
        scanFrom = (nuint)head.Length;                              // past the 20 octets handed over
        Assert.Equal(0, H1Messages.ParseResponseFrom(part, ref scanFrom).Result);
        Assert.Equal((nuint)part.Length, scanFrom);
    }

    /// <summary>
    /// The writers send only what HttpAsm's own readers accept (tests/fuzz/h1_write found both
    /// gaps, 2026-11-26). A Content-Length past 2^63 - 1 is refused by both writers, as the
    /// parsers refuse it (RFC9110-8.6-10 makes recipients guard against such numerals). A
    /// request's target must have the form its method takes: the authority-form with a port of
    /// 1-65535 for CONNECT (RFC9112-3.2.3-3), "*" for OPTIONS only (RFC9112-3.2.4-3), an
    /// http(s) absolute-URI with a host and no userinfo. Its Host must follow the grammar the
    /// parser checks Host with. Each accepted head parses back whole.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-8.6-10", "RFC9112-3.2-2", "RFC9112-3.2.3-2", "RFC9112-3.2.3-3", "RFC9112-3.2.4-2", "RFC9112-3.2.4-3", "RFC9112-3.2-5#2")]
    public void WritesOnlyWhatItReads()
    {
        Platform.RequireLinuxX64();
        const uint contentLength = 0x2;
        Assert.Equal(-(long)ParseError.ContentLength, H1Messages.WriteResponse(200, length: long.MinValue).Result);   // 2^63 as the ABI's uint64
        Assert.True(H1Messages.WriteResponse(200, length: long.MaxValue).Result > 0);                                      // 2^63 - 1
        Assert.Equal(-(long)ParseError.ContentLength, H1Messages.WriteRequest("POST", "/", "h", flags: contentLength, length: 1UL << 63).Result);

        foreach ((string method, string target, string host) in new[]
                 {
                     ("PO", "S", "h"), ("GET", "*", "h"), ("CONNECT", "example.com", "example.com"), ("CONNECT", "example.com:0", "h"),
                     ("CONNECT", "/", "h"), ("GET", "http://", "h"), ("GET", "http://u@h/", "h"), ("GET", "https://:80/", "h"),
                     ("GET", "http:/x", "h"), ("GET", "1x:y", "h"),
                 })
        {
            Assert.Equal(-(long)ParseError.TargetForm, H1Messages.WriteRequest(method, target, host).Result);
        }

        foreach ((string method, string target, string host) in new[]
                 {
                     ("OPTIONS", "*", "h"), ("CONNECT", "example.com:443", "example.com:443"), ("CONNECT", "[::1]:8443", "[::1]:8443"),
                     ("GET", "http://h/x", "h"), ("GET", "urn:isbn:0451450523", "h"), ("GET", "/", "[2001:db8::1]:80"),
                 })
        {
            var (result, text) = H1Messages.WriteRequest(method, target, host);
            Assert.True(result > 0, $"{method} {target}: {result}");
            Assert.Equal(text.Length, H1Parsing.Parse(text).Result);
        }

        Assert.Equal(-(long)ParseError.Authority, H1Messages.WriteRequest("GET", "/", "a[b").Result);
        Assert.Equal(-(long)ParseError.Authority, H1Messages.WriteRequest("GET", "/", "[%:]").Result);
    }

    /// <summary>A request: Host first, one framing, the flags' fields, the caller's fields; it parses back.</summary>
    [Fact]
    [Requirement("RFC9110-7.2-4#1", "RFC9110-7.2-4#2", "RFC9112-3.2-5#1", "RFC9112-6.3-7#1", "RFC9110-10.1.1-11.2", "RFC9112-3.2-5#2",
        "RFC9112-3.2-5#3", "RFC9112-2.2-5#1", "RFC9110-6.2-5#1", "RFC9110-6.2-5#2", "RFC9110-10.1.1-11.1", "RFC9112-6.1-4#3",
        "RFC9112-3.2.2-6")]
    public void WritesRequests()
    {
        Platform.RequireLinuxX64();
        const uint contentLength = 0x2, chunked = 0x4, expect = 0x8, close = 0x80;
        var (result, text) = H1Messages.WriteRequest("POST", "/upload?x=1", "example.com:8080", [("Accept", "*/*")], contentLength | expect, 10);
        Assert.Equal("POST /upload?x=1 HTTP/1.1\r\nHost: example.com:8080\r\nContent-Length: 10\r\nExpect: 100-continue\r\nAccept: */*\r\n\r\n", text);
        Assert.Equal(text.Length, result);
        ParsedRequest parsed = H1Parsing.Parse(text);
        Assert.Equal(text.Length, parsed.Result);
        Assert.Equal(10ul, parsed.ContentLength);
        Assert.Equal(Abi.RequestExpectContinue, parsed.Flags & Abi.RequestExpectContinue);

        Assert.Contains("Transfer-Encoding: chunked\r\nConnection: close\r\n", H1Messages.WriteRequest("PUT", "/", "h", flags: chunked | close).Text);
        Assert.Equal(-(long)ParseError.FramingField, H1Messages.WriteRequest("PUT", "/", "h", flags: chunked | contentLength).Result);
        Assert.Equal(-(long)ParseError.FramingField, H1Messages.WriteRequest("GET", "/", "h", [("Host", "other")]).Result);
        Assert.Equal(-(long)ParseError.Method, H1Messages.WriteRequest("G T", "/", "h").Result);
        Assert.Equal(-(long)ParseError.Target, H1Messages.WriteRequest("GET", "/a b", "h").Result);
        Assert.Equal(-(long)ParseError.Target, H1Messages.WriteRequest("GET", "/%4", "h").Result);
        Assert.Equal(-(long)ParseError.Authority, H1Messages.WriteRequest("GET", "/", "user@h").Result);
        Assert.Equal("GET / HTTP/1.1\r\nHost: \r\n\r\n", H1Messages.WriteRequest("GET", "/", "").Text);

        // Host goes with an absolute-form target too (old HTTP/1.0 proxies forward only Host).
        Assert.Equal("GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n", H1Messages.WriteRequest("GET", "http://example.com/x", "example.com").Text);
        // Expect only ahead of content: without any (no framing, or a length of 0) it is left out.
        Assert.Equal("GET / HTTP/1.1\r\nHost: h\r\n\r\n", H1Messages.WriteRequest("GET", "/", "h", flags: expect).Text);
        Assert.DoesNotContain("Expect", H1Messages.WriteRequest("POST", "/", "h", flags: contentLength | expect, length: 0).Text);
        Assert.Contains("Expect: 100-continue", H1Messages.WriteRequest("POST", "/", "h", flags: chunked | expect).Text);
        // No transfer coding of the caller's: only the writer's chunked can frame a request.
        Assert.Equal(-(long)ParseError.FramingField, H1Messages.WriteRequest("PUT", "/", "h", [("Transfer-Encoding", "gzip")], chunked).Result);
    }

    /// <summary>
    /// (M5's client, C5) A request for a proxy names its target whole, and Host all the same: an origin-form target behind "http://" and
    /// the authority, "*" as the authority alone, of which the last proxy makes "*" again (RFC 9112 3.2.4). A target that says more than
    /// its path stays as it is: an absolute-form one, whatever Host says, and CONNECT's host and port. What is written is read back as the
    /// same request by our own parser.
    /// </summary>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="authority">The authority.</param>
    /// <param name="written">The request-line's target.</param>
    [Theory]
    [InlineData("GET", "/", "example.com", "http://example.com/")]
    [InlineData("GET", "/x/y?z=1&q=http://a/", "example.com:8080", "http://example.com:8080/x/y?z=1&q=http://a/")]
    [InlineData("GET", "/?", "[2001:db8::1]:81", "http://[2001:db8::1]:81/?")]
    [InlineData("POST", "/%C3%BC", "192.0.2.1", "http://192.0.2.1/%C3%BC")]
    [InlineData("OPTIONS", "*", "example.com:8001", "http://example.com:8001")]
    [InlineData("OPTIONS", "/", "example.com", "http://example.com/")]
    [InlineData("GET", "http://other.example/x", "example.com", "http://other.example/x")]
    [InlineData("GET", "https://other.example/x", "example.com", "https://other.example/x")]
    [InlineData("GET", "http://other.example/x", "", "http://other.example/x")]
    [InlineData("CONNECT", "example.com:443", "example.com:443", "example.com:443")]
    [Requirement("RFC9112-3.2.2-1", "RFC9112-3.2.2-6", "RFC9112-3.2.3-3")]
    public void NamesTheWholeUriToAProxy(string method, string target, string authority, string written)
    {
        Platform.RequireLinuxX64();
        var (result, text) = H1Messages.WriteRequest(method, target, authority, [("Accept", "*/*")], Abi.RequestAbsolute);
        Assert.Equal($"{method} {written} HTTP/1.1\r\nHost: {authority}\r\nAccept: */*\r\n\r\n", text);
        Assert.Equal(text.Length, result);
        ParsedRequest parsed = H1Parsing.Parse(text);
        Assert.Equal(text.Length, parsed.Result);
        Assert.Equal(method == "CONNECT" ? Abi.TargetAuthority : Abi.TargetAbsolute, parsed.TargetForm);
        if (written.StartsWith("http://" + authority, StringComparison.Ordinal) && authority.Length != 0)
        {
            Assert.Equal(authority, parsed.Authority);
        }

        // Without the flag, or with another, the target goes as it came.
        Assert.StartsWith($"{method} {target} HTTP/1.1\r\n", H1Messages.WriteRequest(method, target, authority, flags: Abi.RequestClose).Text, StringComparison.Ordinal);
    }

    /// <summary>(M5's client, C5) An http URI names a host (RFC 9110 4.2.1), so a request for a proxy whose authority has none is refused, where a
    /// server's own Host may be empty. A target that stays as it is asks nothing of the authority.</summary>
    [Fact]
    [Requirement("RFC9110-4.2.1-4#1")]
    public void NamesNoUriWithoutAHost()
    {
        Platform.RequireLinuxX64();
        foreach (string authority in new[] { "", ":80", ":" })
        {
            Assert.Equal(-(long)ParseError.Authority, H1Messages.WriteRequest("GET", "/x", authority, flags: Abi.RequestAbsolute).Result);
            Assert.Equal(-(long)ParseError.Authority, H1Messages.WriteRequest("OPTIONS", "*", authority, flags: Abi.RequestAbsolute).Result);
            Assert.True(H1Messages.WriteRequest("GET", "/x", authority).Result > 0);
            Assert.True(H1Messages.WriteRequest("GET", "http://a/x", authority, flags: Abi.RequestAbsolute).Result > 0);
            Assert.True(H1Messages.WriteRequest("CONNECT", "a:443", authority, flags: Abi.RequestAbsolute).Result > 0);
        }

        // The other checks are what they are without it.
        Assert.Equal(-(long)ParseError.Authority, H1Messages.WriteRequest("GET", "/", "user@h", flags: Abi.RequestAbsolute).Result);
        Assert.Equal(-(long)ParseError.Target, H1Messages.WriteRequest("GET", "/a b", "h", flags: Abi.RequestAbsolute).Result);
        Assert.Equal(-(long)ParseError.TargetForm, H1Messages.WriteRequest("GET", "*", "h", flags: Abi.RequestAbsolute).Result);
    }

    /// <summary>A chunked body decodes in place, whatever the read sizes, extensions ignored.</summary>
    /// <param name="piece">Octets per read.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(7)]
    [InlineData(4096)]
    [Requirement("RFC9112-7.1-2", "RFC9112-7.1-4", "RFC9112-7.1.1-2", "RFC9112-7.1.1-4", "RFC9110-5.6.4-2", "RFC9110-5.6.4-4",
        "RFC9110-5.6.3-5#2", "RFC9112-7.1-1")]
    public void DecodesChunkedBodies(int piece)
    {
        Platform.RequireLinuxX64();
        // Extensions are skipped whatever their form: BWS around ";" and "=", a quoted-string
        // holding ";", one holding a quoted-pair (an escaped DQUOTE).
        string body = "5\r\nhello\r\n1A ; name = value;quoted=\"a;b\";pair=\"x\\\"y\"\r\nabcdefghijklmnopqrstuvwxyz\r\n001\r\n!\r\n0\r\nX-Trailer: t\r\n\r\nNEXT";
        byte[]? data = H1Messages.DecodeChunked(Encoding.Latin1.GetBytes(body), piece, out ChunkedState state, out byte[] rest);
        Assert.NotNull(data);
        Assert.Equal("helloabcdefghijklmnopqrstuvwxyz!", Encoding.Latin1.GetString(data!));
        Assert.Equal(Abi.ChunkedTrailers, state.State);
        Assert.Equal(32ul, state.Total);
        Assert.Equal("X-Trailer: t\r\n\r\nNEXT", Encoding.Latin1.GetString(rest));
    }

    /// <summary>
    /// A chunk's data comes to its place whole: whatever its size, however much framing was taken out before it - they lie that far apart, a few octets as a rule, and overlap -, and wherever the input begins. A long
    /// one goes by steps, the last of which overlaps the one before. What lies behind the input stays as it is. (C5: until 2026-12-26 a long one went by rep movsb.)
    /// </summary>
    [Fact]
    [Requirement("RFC9112-7.1-1")]
    public unsafe void MovesChunksOfEverySize()
    {
        Platform.RequireLinuxX64();
        const int room = 80_000, guard = 64;
        byte[] octets = new byte[66_000];
        new Random(1).NextBytes(octets);
        byte* at = (byte*)NativeMemory.AlignedAlloc(room, 64);
        try
        {
            foreach (int size in (int[])[.. Enumerable.Range(1, 420), 511, 512, 513, 1_000, 4_095, 4_096, 4_097, 16_384, 65_535])
            {
                for (int before = 0; before < 14; before++)                 // (chunks of one octet: each puts five more between a place and what goes there)
                {
                    foreach (bool whole in (bool[])[true, false])           // (all of the chunk and its CRLF, or the data that came of a longer one)
                    {
                        string framing = $"{string.Concat(Enumerable.Repeat("1\r\nx\r\n", before))}{(whole ? size : size + 9):x}\r\n";
                        byte[] input = [.. Encoding.Latin1.GetBytes(framing), .. octets.AsSpan(0, size), .. Encoding.Latin1.GetBytes(whole ? "\r\n" : "")];
                        byte[] expected = [.. Enumerable.Repeat((byte)'x', before), .. octets.AsSpan(0, size)];
                        foreach (int start in (int[])[0, 1, 15, 16, 17, 31, 32, 33, 63])
                        {
                            var all = new Span<byte>(at, room);
                            all.Slice(start, input.Length + guard).Fill(0xA5);
                            input.CopyTo(all[start..]);
                            ChunkedState state = default;
                            nuint produced;
                            Assert.Equal(input.Length, Native.H1ChunkedDecode(&state, at + start, (nuint)input.Length, &produced));
                            Assert.Equal((nuint)expected.Length, produced);
                            if (!all.Slice(start, expected.Length).SequenceEqual(expected) || all.Slice(start + input.Length, guard).ContainsAnyExcept((byte)0xA5))
                            {
                                Assert.Fail($"{size} octets behind {before} chunks, whole {whole}, from {start}: they came to their place otherwise");
                            }
                        }
                    }
                }
            }
        }
        finally
        {
            NativeMemory.AlignedFree(at);
        }
    }

    /// <summary>Malformed framing is refused, and large numerals are refused rather than wrapped.</summary>
    /// <param name="body">The body.</param>
    [Theory]
    [InlineData("\r\nhello\r\n0\r\n\r\n")]
    [InlineData("g\r\n")]
    [InlineData("5\r\nhelloX\r\n0\r\n\r\n")]
    [InlineData("5\nhello\r\n0\r\n\r\n")]
    [InlineData("5;ext\nx\r\n")]
    [InlineData("5;a\u0001b\r\nhello\r\n")]
    [InlineData("8000000000000000\r\n")]
    [InlineData("10000000000000000\r\n")]
    [InlineData("-5\r\n")]
    [InlineData("5 x\r\n")]
    [Requirement("RFC9112-7.1-5", "RFC9112-7.1-2")]
    public void RefusesMalformedChunks(string body)
    {
        Platform.RequireLinuxX64();
        Assert.Null(H1Messages.DecodeChunked(Encoding.Latin1.GetBytes(body), 4096, out ChunkedState state, out _));
        Assert.Equal(Abi.ChunkedError, state.State);
    }

    /// <summary>
    /// (M5's client, C5) Blanks behind a chunk's size, which some servers pad to a width: no grammar has them, so they are read where the caller says so, for an answer, and refused where not - a request's framing leaves
    /// two readers no choice. Before an extension they are the grammar's own (BWS) and read either way. Whatever the reads; and past 4,096 octets no more.
    /// </summary>
    /// <param name="piece">Octets per read.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(4096)]
    [Requirement("RFC9110-5.6.3-5#2")]
    public void ReadsPaddedSizesOnlyWhereItIsTold(int piece)
    {
        Platform.RequireLinuxX64();
        const string padded = "5   \r\nhello\r\n1 \t\r\n,\r\n6\t ;x=y\r\n world\r\n0    \r\n\r\n", plain = "5\r\nhello\r\n1\r\n,\r\n6\t ;x=y\r\n world\r\n0\r\n\r\n";
        foreach ((string body, uint flags, bool read) in new[] { (padded, Abi.ChunkedPadded, true), (padded, 0u, false), (plain, Abi.ChunkedPadded, true), (plain, 0u, true) })
        {
            byte[]? data = H1Messages.DecodeChunked(Encoding.Latin1.GetBytes(body), piece, out ChunkedState state, out byte[] rest, flags);
            Assert.Equal(read ? "hello, world" : null, data == null ? null : Encoding.Latin1.GetString(data));
            Assert.Equal(read ? (Abi.ChunkedTrailers, 12ul) : (Abi.ChunkedError, 0ul), (state.State, state.Total));
            Assert.Equal(read ? "\r\n" : "", Encoding.Latin1.GetString(rest));
        }

        // What is no padding stays refused: a size of blanks alone, an octet behind them - in the carriage return's place too -, a line feed without its carriage return, and more of them than any extension may have.
        foreach (string body in new[] { " \r\n", " 5\r\nhello\r\n", "5 x\r\nhello\r\n", "5 x\nhello\r\n", "5 \nhello\r\n", "5 \r\rhello\r\n", $"5{new string(' ', 4097)}\r\nhello\r\n" })
        {
            Assert.Null(H1Messages.DecodeChunked(Encoding.Latin1.GetBytes(body), piece, out ChunkedState state, out _, Abi.ChunkedPadded));
            Assert.Equal(Abi.ChunkedError, state.State);
        }

        Assert.Equal("hello", Encoding.Latin1.GetString(H1Messages.DecodeChunked(Encoding.Latin1.GetBytes($"5{new string(' ', 4096)}\r\nhello\r\n0\r\n"), piece, out _, out _, Abi.ChunkedPadded)!));
    }

    /// <summary>The largest numeral below 2^63 is read; one more digit's worth is refused.</summary>
    [Fact]
    [Requirement("RFC9112-7.1-5")]
    public void ReadsLargeChunkSizes()
    {
        Platform.RequireLinuxX64();
        byte[] head = Encoding.ASCII.GetBytes("7fffffffffffffff\r\nabc");
        ChunkedState state = default;
        nuint produced;
        unsafe
        {
            fixed (byte* p = head)
            {
                long consumed = Native.H1ChunkedDecode(&state, p, (nuint)head.Length, &produced);
                Assert.Equal(head.Length, consumed);
            }
        }

        Assert.Equal(0x7fffffffffffffffUL - 3, state.Remaining);
        Assert.Equal(3ul, state.Total);
    }

    /// <summary>chunk-ext is bounded: past 4096 octets on one line, the body is refused.</summary>
    [Fact]
    [Requirement("RFC9112-7.1.1-4")]
    public void BoundsChunkExtensions()
    {
        Platform.RequireLinuxX64();
        string within = $"1;{new string('e', 4000)}\r\nx\r\n0\r\n\r\n";
        Assert.Equal("x", Encoding.Latin1.GetString(H1Messages.DecodeChunked(Encoding.Latin1.GetBytes(within), 4096, out _, out _)!));
        string beyond = $"1;{new string('e', 5000)}\r\nx\r\n0\r\n\r\n";
        Assert.Null(H1Messages.DecodeChunked(Encoding.Latin1.GetBytes(beyond), 4096, out _, out _));
    }

    /// <summary>Trailer sections: empty, with fields flagged TRAILER (kept apart from the header), or refused.</summary>
    [Fact]
    [Requirement("RFC9112-7.1.2-2", "RFC9112-7.1.2-3#2", "RFC9112-7.1.2-3#3", "RFC9110-6.5.1-3")]
    public void ParsesTrailerSections()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(2, H1Messages.ParseTrailers("\r\nNEXT", out uint none, out _));
        Assert.Equal(0u, none);
        Assert.Equal(0, H1Messages.ParseTrailers("X-A: 1\r\n", out _, out _));
        string section = "X-Checksum: abc\r\nX-Count: 3\r\n\r\n";
        Assert.Equal(section.Length, H1Messages.ParseTrailers(section + "NEXT", out uint count, out List<ParsedField> fields));
        Assert.Equal(2u, count);
        Assert.All(fields, f => Assert.Equal(Abi.FieldTrailer, f.Flags));
        Assert.Equal("abc", fields[0].Value);
        Assert.Equal(-400, H1Messages.ParseTrailers("X-A: 1\r\n folded\r\n\r\n", out _, out _));
        Assert.Equal(-400, H1Messages.ParseTrailers("X-A: 1\n\r\n", out _, out _));
    }

    /// <summary>
    /// (M5's client, C5) A trailer field over several lines: an answer's is joined before anything reads it, as one of its head is (RFC 9112 5.2), and a framing field's name means nothing there. In a request's
    /// section it is refused. Whitespace before the first field continues none: refused in both.
    /// </summary>
    /// <param name="section">The section.</param>
    /// <param name="first">Its first field's value, or null: refused in an answer too.</param>
    /// <param name="fields">How many fields it has.</param>
    [Theory]
    [InlineData("X-A: 1\r\n folded\r\nX-B: 2\r\n\r\n", "1   folded", 2)]
    [InlineData("X-A:\r\n \r\n\t1 \r\n\r\n", "1", 1)]
    [InlineData("Content-Length: 1\r\n ,2\r\nConnection: close\r\n\r\n", "1   ,2", 2)]
    [InlineData(" X-A: 1\r\n\r\n", null, 0)]
    [InlineData("X-A: 1\r\n \u0001\r\n\r\n", null, 0)]
    [Requirement("RFC9112-5.2-4", "RFC9112-5.2-6")]
    public void JoinsAnAnswersFoldedTrailers(string section, string? first, int fields)
    {
        Platform.RequireLinuxX64();
        long answers = H1Messages.ParseTrailers(section, new H1Limits { MaxFields = 16, Flags = Abi.JoinFolds }, out uint count, out List<ParsedField> read);
        Assert.Equal((first is null ? -400L : section.Length, first), (answers, first is null ? null : read[0].Value));
        Assert.True(first is null || (count == fields && read.All(f => f.Flags == Abi.FieldTrailer)));
        Assert.Equal(-400, H1Messages.ParseTrailers(section, out _, out _));
    }

    /// <summary>Chunks the writer makes, the decoder reads back; trailers it refuses are not written.</summary>
    [Fact]
    [Requirement("RFC9112-7.1-2", "RFC9110-6.5.1-2")]
    public unsafe void ChunksRoundTrip()
    {
        Platform.RequireLinuxX64();
        var random = new Random(7);
        var body = new List<byte>();
        var expected = new List<byte>();
        byte[] output = new byte[70000];
        fixed (byte* o = output)
        {
            for (int i = 0; i < 20; i++)
            {
                byte[] data = new byte[random.Next(1, 65536)];
                random.NextBytes(data);
                expected.AddRange(data);
                fixed (byte* d = data)
                {
                    long written = Native.H1WriteChunk(o, (nuint)output.Length, d, (nuint)data.Length);
                    Assert.True(written > data.Length);
                    body.AddRange(output.AsSpan(0, (int)written).ToArray());
                }
            }

            Assert.Equal(-(long)ParseError.Chunk, Native.H1WriteChunk(o, (nuint)output.Length, o, 0));
            using var trailers = new NativeFields(("X-Digest", "sha-256=:abc:"));
            long last = Native.H1WriteLastChunk(o, (nuint)output.Length, trailers.Pointer, trailers.Count);
            Assert.Equal("0\r\nX-Digest: sha-256=:abc:\r\n\r\n", Encoding.Latin1.GetString(o, (int)last));
            body.AddRange(output.AsSpan(0, (int)last).ToArray());

            using var framing = new NativeFields(("Content-Length", "5"));
            Assert.Equal(-(long)ParseError.FramingField, Native.H1WriteLastChunk(o, (nuint)output.Length, framing.Pointer, framing.Count));
        }

        byte[]? decoded = H1Messages.DecodeChunked(body.ToArray(), 1000, out ChunkedState state, out byte[] rest);
        Assert.Equal(expected.ToArray(), decoded);
        Assert.Equal(Abi.ChunkedTrailers, state.State);
        Assert.Equal("X-Digest: sha-256=:abc:\r\n\r\n", Encoding.Latin1.GetString(rest));
    }

    /// <summary>
    /// Every writer, at every capacity short of its message, returns 0 (the output is full)
    /// and writes nothing past the capacity it was given, wherever the end falls: the status
    /// line (a code with a phrase, one without), the request line, Host, each framing field,
    /// Expect, Connection, the Date, a caller's field, the final CRLF; a chunk's size line, its
    /// data, its CRLF; the last chunk with and without trailers. At the exact length each
    /// writes the same octets as with room to spare.
    /// </summary>
    /// <remarks>
    /// The output is placed at the end of a page whose next page is inaccessible, so one octet
    /// written past the capacity kills the test process rather than passing unnoticed. Every
    /// capacity from 0 to the message's length is tried: a writer checks its room piece by
    /// piece, and each piece's check is its own branch.
    /// </remarks>
    [Fact]
    public unsafe void WritesNothingPastItsCapacity()
    {
        Platform.RequireLinuxX64();
        const uint contentLength = 0x2, chunked = 0x4, expect = 0x8, close = 0x80;
        var writers = new (string Name, Func<nint, int, long> Write)[]
        {
            ("a 200 with a length, a field and close",
                (o, c) => H1Messages.WriteResponseInto((byte*)o, c, 200, out _, [("X-A", "1")], length: 12345, close: true)),
            ("a 299 (no phrase) with chunked framing", (o, c) => H1Messages.WriteResponseInto((byte*)o, c, 299, out _)),
            ("an HTTP/1.0 response without a length", (o, c) => H1Messages.WriteResponseInto((byte*)o, c, 200, out _, version: 10)),
            ("a 103 with a field", (o, c) => H1Messages.WriteResponseInto((byte*)o, c, 103, out _, [("Link", "</s.css>; rel=preload")])),
            ("(M4 step 7d) a 200 with an Alt-Svc value and a field: the output ending inside its name, value or CRLF",
                (o, c) => H1Messages.WriteResponseInto((byte*)o, c, 200, out _, [("X-A", "1")], length: 5, altSvc: "h3=\":443\"; ma=86400")),
            ("a POST with a length, Expect, close and a field",
                (o, c) => H1Messages.WriteRequestInto((byte*)o, c, "POST", "/upload?x=1", "example.com:8080", [("Accept", "*/*")],
                    contentLength | expect | close, 10)),
            ("a chunked PUT", (o, c) => H1Messages.WriteRequestInto((byte*)o, c, "PUT", "/", "h", flags: chunked)),
            ("(M5's client, C5) a GET with TE: the output ending inside the option it needs", (o, c) => H1Messages.WriteRequestInto((byte*)o, c, "GET", "/", "h", [("TE", "trailers")])),
            ("(C5) the same on its connection's last request", (o, c) => H1Messages.WriteRequestInto((byte*)o, c, "GET", "/", "h", [("TE", "trailers")], close)),
            ("(M5's client, C5) a GET for a proxy", (o, c) => H1Messages.WriteRequestInto((byte*)o, c, "GET", "/x", "h:81", flags: Abi.RequestAbsolute)),
            ("(C5) an OPTIONS of the server whole, for a proxy", (o, c) => H1Messages.WriteRequestInto((byte*)o, c, "OPTIONS", "*", "h", flags: Abi.RequestAbsolute)),
            ("a chunk of 0xabc octets", (o, c) => WriteChunk(o, c, 0xabc)),
            ("a chunk of 1 octet", (o, c) => WriteChunk(o, c, 1)),
            ("the last chunk with a trailer", (o, c) => WriteLastChunk(o, c, [("X-Digest", "sha-256=:abc:")])),
            ("the last chunk alone", (o, c) => WriteLastChunk(o, c, [])),
        };

        using var guard = new GuardedBuffer();
        foreach (var (name, write) in writers)
        {
            byte[] roomy = new byte[GuardedBuffer.PageSize];
            long length;
            fixed (byte* r = roomy)
            {
                length = write((nint)r, roomy.Length);
            }

            Assert.True(length > 0, $"{name}: {length} with room to spare");
            for (int capacity = 0; capacity <= length; capacity++)
            {
                // A fresh zeroed region each time, its last octet the page's last.
                byte* output = guard.AtPageEnd(new byte[capacity]);
                long result = write((nint)output, capacity);
                if (capacity < length)
                {
                    Assert.True(result == 0, $"{name}, capacity {capacity} of {length}: {result}");
                }
                else
                {
                    Assert.Equal(length, result);
                    Assert.True(roomy.AsSpan(0, (int)length).SequenceEqual(new ReadOnlySpan<byte>(output, capacity)), $"{name}: other octets at the exact length");
                }
            }
        }

        // One chunk of random data: the data's own octets cannot be mistaken for framing.
        static long WriteChunk(nint output, int capacity, int size)
        {
            byte[] data = new byte[size];
            new Random(size).NextBytes(data);
            fixed (byte* d = data)
            {
                return Native.H1WriteChunk((byte*)output, (nuint)capacity, d, (nuint)size);
            }
        }

        static long WriteLastChunk(nint output, int capacity, (string, string)[] trailers)
        {
            using var native = new NativeFields(trailers);
            return Native.H1WriteLastChunk((byte*)output, (nuint)capacity, native.Pointer, native.Count);
        }
    }

    /// <summary>
    /// The request writer owns Host, the framing, Expect (it writes "100-continue" from a flag)
    /// and Upgrade (HttpAsm's client does not switch protocols): a caller's field of any of
    /// these names is refused, never written beside the writer's own. (M5's client, C5) So is a TE that offers more than
    /// trailers - a transfer coding, alone or beside them - or that is none: whatever server took it up would answer in a coding that nothing here undoes.
    /// </summary>
    /// <param name="name">The field's name.</param>
    /// <param name="value">Its value.</param>
    [Theory]
    [InlineData("Host", "other")]
    [InlineData("expect", "100-continue")]
    [InlineData("Upgrade", "websocket")]
    [InlineData("Content-Length", "0")]
    [InlineData("Transfer-Encoding", "chunked")]
    [InlineData("Connection", "close")]
    [InlineData("Keep-Alive", "timeout=5")]
    [InlineData("Proxy-Connection", "keep-alive")]
    [InlineData("TE", "gzip")]
    [InlineData("te", "trailers, deflate;q=0.5")]
    [InlineData("TE", "trailers;q=1")]
    [InlineData("TE", "trailer")]
    [InlineData("TE", "trailery")]
    [InlineData("TE", "xrailers")]
    [InlineData("TE", "Trailerss")]
    [InlineData("TE", "")]
    public void RefusesFieldsTheRequestWriterOwns(string name, string value)
    {
        Platform.RequireLinuxX64();
        Assert.Equal(-(long)ParseError.FramingField, H1Messages.WriteRequest("POST", "/", "h", [(name, value)], 0x2, 1).Result);
        // (behind a TE that goes too: mutation testing had a writer that looked at no field after one)
        Assert.Equal(-(long)ParseError.FramingField, H1Messages.WriteRequest("POST", "/", "h", [("TE", "trailers"), (name, value)], 0x2, 1).Result);
    }

    /// <summary>
    /// (M5's client, C5) "TE: trailers" goes out as the caller wrote it, and with it the connection option that a sender of TE has to send (RFC 9110 10.1.4), in one Connection field with a close; what the writer wrote, the request
    /// parser reads back. A request without TE has no Connection field for it, and one that names it twice has the option once.
    /// </summary>
    /// <param name="name">The field's name.</param>
    /// <param name="value">Its value.</param>
    /// <param name="close">The connection's last request.</param>
    /// <param name="expected">The Connection field.</param>
    [Theory]
    [InlineData("te", "trailers", false, "TE")]
    [InlineData("TE", "Trailers", false, "TE")]
    [InlineData("Te", "TRAILERS", true, "close, TE")]
    [InlineData("Alt-Svc", "trailers", true, "close")]
    [Requirement("RFC9110-10.1.4-6")]
    public void SendsTeWithItsConnectionOption(string name, string value, bool close, string expected)
    {
        Platform.RequireLinuxX64();
        var (result, text) = H1Messages.WriteRequest("GET", "/", "h", [("Accept", "*/*"), (name, value), ("X-Last", "1")], close ? Abi.RequestClose : 0);
        Assert.Equal($"GET / HTTP/1.1\r\nHost: h\r\nConnection: {expected}\r\nAccept: */*\r\n{name}: {value}\r\nX-Last: 1\r\n\r\n", text);
        Assert.Equal(text.Length, result);
        ParsedRequest read = H1Parsing.Parse(text);
        Assert.Equal(text.Length, read.Result);
        Assert.Equal(name.Equals("te", StringComparison.OrdinalIgnoreCase), (read.Flags & Abi.RequestTeTrailers) != 0);
        Assert.Equal(close, (read.Flags & Abi.RequestClose) != 0);

        // (Date and Alt-Svc are what an answer's writer looks for in the same place)
        Assert.DoesNotContain("Connection", H1Messages.WriteRequest("GET", "/", "h", [("Date", "today"), ("Alt-Svc", "clear")]).Text);
        string twice = H1Messages.WriteRequest("GET", "/", "h", [("TE", "trailers"), ("TE", "trailers")]).Text;
        Assert.Equal("GET / HTTP/1.1\r\nHost: h\r\nConnection: TE\r\nTE: trailers\r\nTE: trailers\r\n\r\n", twice);
    }

    /// <summary>
    /// A trailer section may not carry Trailer itself, Host, framing, Expect or Upgrade (RFC
    /// 9110 6.5.1: no field that frames, routes or controls the message): the last-chunk
    /// writer refuses them as the request writer does.
    /// </summary>
    /// <param name="name">The field's name.</param>
    [Theory]
    [InlineData("Trailer")]
    [InlineData("Host")]
    [InlineData("Expect")]
    [InlineData("Upgrade")]
    [InlineData("Content-Length")]
    [InlineData("Transfer-Encoding")]
    [InlineData("TE")]
    [Requirement("RFC9110-6.5.1-2")]
    public unsafe void RefusesTrailersThatFrameOrRoute(string name)
    {
        Platform.RequireLinuxX64();
        byte[] output = new byte[256];
        using var trailers = new NativeFields((name, "x"));
        fixed (byte* o = output)
        {
            Assert.Equal(-(long)ParseError.FramingField, Native.H1WriteLastChunk(o, (nuint)output.Length, trailers.Pointer, trailers.Count));
        }
    }

    /// <summary>
    /// An absolute-form target's own authority: "http:" and "http:/" have no room for one and
    /// are refused; one ending at "?" (no path) is read up to it, so "http://example.com?q=1"
    /// is written as it is.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-4.2.1-4#1")]
    public void BoundsAnAbsoluteFormsAuthority()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(-(long)ParseError.TargetForm, H1Messages.WriteRequest("GET", "http:", "h").Result);
        Assert.Equal(-(long)ParseError.TargetForm, H1Messages.WriteRequest("GET", "http:/", "h").Result);
        Assert.Equal(-(long)ParseError.TargetForm, H1Messages.WriteRequest("GET", "https:x", "h").Result);
        Assert.Equal("GET http://example.com?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            H1Messages.WriteRequest("GET", "http://example.com?q=1", "example.com").Text);
        Assert.Equal(-(long)ParseError.TargetForm, H1Messages.WriteRequest("GET", "http://?q=1", "h").Result);
    }

    /// <summary>
    /// A response head is bounded by max_head as a request head is, wherever the limit falls:
    /// inside a field line, inside the final empty line (the last field line ends within the
    /// limit and the head's CRLF crosses it), or in a head still arriving. A head of exactly
    /// max_head octets is taken.
    /// </summary>
    [Fact]
    public void BoundsResponseHeads()
    {
        Platform.RequireLinuxX64();
        string head = $"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Pad: {new string('p', 40)}\r\n\r\n";
        Assert.Equal(head.Length, H1Messages.ParseResponse(head, new H1Limits { MaxHead = (uint)head.Length, MaxFields = 64 }).Result);
        // Short by 1 or 2: the final CRLF crosses the limit; by 3: the last field line does.
        for (int shortBy = 1; shortBy <= 3; shortBy++)
        {
            ParsedResponse over = H1Messages.ParseResponse(head, new H1Limits { MaxHead = (uint)(head.Length - shortBy), MaxFields = 64 });
            Assert.Equal(-431, over.Result);
            Assert.Equal(ParseError.HeadTooLarge, over.Error);
        }

        // Still arriving, every line so far within the limit, the octets already past it:
        // refused without waiting for the end.
        ParsedResponse endless = H1Messages.ParseResponse($"HTTP/1.1 200 OK\r\nX-Big: {new string('x', 100)}", new H1Limits { MaxHead = 40, MaxFields = 64 });
        Assert.Equal(-431, endless.Result);
        Assert.Equal(ParseError.HeadTooLarge, endless.Error);
        // Within the limit and still arriving: wait for more.
        Assert.Equal(0, H1Messages.ParseResponse("HTTP/1.1 200 OK\r\nX-Big: xx", new H1Limits { MaxHead = 40, MaxFields = 64 }).Result);
    }

    /// <summary>
    /// A trailer section is bounded by max_head as a head is, wherever the limit falls (see
    /// <see cref="BoundsResponseHeads"/>), an empty section ("\r\n") included: under a limit of
    /// one octet even it crosses.
    /// </summary>
    [Fact]
    public void BoundsTrailerSections()
    {
        Platform.RequireLinuxX64();
        string section = "X-Checksum: abc\r\nX-Count: 3\r\n\r\n";
        Assert.Equal(section.Length, H1Messages.ParseTrailers(section, new H1Limits { MaxHead = (uint)section.Length, MaxFields = 16 }, out uint count, out _));
        Assert.Equal(2u, count);
        for (int shortBy = 1; shortBy <= 3; shortBy++)
        {
            Assert.Equal(-431, H1Messages.ParseTrailers(section, new H1Limits { MaxHead = (uint)(section.Length - shortBy), MaxFields = 16 }, out _, out _));
        }

        Assert.Equal(-431, H1Messages.ParseTrailers("\r\n", new H1Limits { MaxHead = 1, MaxFields = 16 }, out _, out _));
        Assert.Equal(2, H1Messages.ParseTrailers("\r\n", new H1Limits { MaxHead = 2, MaxFields = 16 }, out _, out _));
        Assert.Equal(-431, H1Messages.ParseTrailers($"X-Big: {new string('x', 100)}", new H1Limits { MaxHead = 50, MaxFields = 16 }, out _, out _));
        Assert.Equal(0, H1Messages.ParseTrailers("X-Big: xx", new H1Limits { MaxHead = 50, MaxFields = 16 }, out _, out _));
    }

    /// <summary>
    /// A response field's short value followed by a long run of whitespace before its CR: the
    /// value is read without the whitespace (RFC 9110 5.5: OWS around a value is not part of
    /// it), and the octets the classifier reads past a short value - here only the value and
    /// spaces, no CR within them - are all valid, a case of their own in the scan.
    /// </summary>
    /// <param name="value">The value.</param>
    /// <param name="spaces">The whitespace after it.</param>
    [Theory]
    [InlineData("v", 20)]
    [InlineData("fifteen-octets!", 1)]
    [InlineData("ok", 14)]
    [Requirement("RFC9110-5.5-2")]
    public void ReadsShortResponseValuesBeforeLongWhitespace(string value, int spaces)
    {
        Platform.RequireLinuxX64();
        ParsedResponse response = H1Messages.ParseResponse($"HTTP/1.1 200 OK\r\nX-Pad: {value}{new string(' ', spaces)}\r\nContent-Length: 0\r\n\r\n");

        Assert.True(response.Result > 0, $"result {response.Result}");
        Assert.Equal(value, response.Field("X-Pad"));
    }

    /// <summary>
    /// After the last chunk the decoder takes nothing more: the trailer section that follows is
    /// httpasm_h1_parse_trailers', so a call in the TRAILERS state consumes and produces nothing,
    /// leaves the octets as they are, and keeps its state and its total.
    /// </summary>
    [Fact]
    public unsafe void TakesNothingAfterTheLastChunk()
    {
        Platform.RequireLinuxX64();
        var state = new ChunkedState { State = Abi.ChunkedTrailers, Total = 5 };
        byte[] trailers = Encoding.ASCII.GetBytes("X-T: 1\r\n\r\n");
        nuint produced = 99;
        fixed (byte* p = trailers)
        {
            Assert.Equal(0, Native.H1ChunkedDecode(&state, p, (nuint)trailers.Length, &produced));
        }

        Assert.Equal(0u, (uint)produced);
        Assert.Equal(Abi.ChunkedTrailers, state.State);
        Assert.Equal(5ul, state.Total);
        Assert.Equal("X-T: 1\r\n\r\n", Encoding.ASCII.GetString(trailers));
    }
}
