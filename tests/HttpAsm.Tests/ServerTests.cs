using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The Linux driver end to end: a real server (libhttpasm.so's workers, epoll, sockets) in this
/// process, a handler in C#, and clients on loopback. HttpClient shows that a mainstream client
/// interoperates; <see cref="RawConnection"/> sends what no polite client would (pipelined
/// bursts, smuggling attempts, a byte at a time, half-closes) and checks the answers octet by
/// octet.
/// </summary>
public sealed class ServerTests
{
    /// <summary>The .NET copy of httpasm_server_options has the library's size.</summary>
    [Fact]
    public void OptionsMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(280, Unsafe.SizeOf<ServerOptions>());         // (6a: address6; 6b: quic and its limits; 11b: xdp_ifindex; phase G: tls_select; 2026-12-31: tls_judge and connection_end, each with its context; 2027-01-01: the limits on a part of a head, HTTP/2's own, the clients' times, and how many connections there may be; 2027-01-02: event)
        Assert.Equal((uint)Unsafe.SizeOf<ServerOptions>(), Native.StructSize(7));
        Assert.Equal(32, Unsafe.SizeOf<H2Limits>());
        Assert.Equal((uint)Unsafe.SizeOf<H2Limits>(), Native.StructSize(122));
        Assert.Equal(32, Unsafe.SizeOf<ServerTimes>());
        Assert.Equal((uint)Unsafe.SizeOf<ServerTimes>(), Native.StructSize(123));
        Assert.Equal(72, Unsafe.SizeOf<AnswerPart>());
        Assert.Equal((uint)Unsafe.SizeOf<AnswerPart>(), Native.StructSize(124));
        Assert.Equal(16, Unsafe.SizeOf<RingEntry>());
        Assert.Equal((uint)Unsafe.SizeOf<RingEntry>(), Native.StructSize(125));
    }

    /// <summary>A server without a handler is refused at creation, with -EINVAL.</summary>
    [Fact]
    public unsafe void CreateRefusesAMissingHandler()
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions();
        int error = 0;
        Assert.Equal(0, Native.ServerCreate(&options, &error));
        Assert.Equal(-22, error);
    }

    /// <summary>
    /// HttpClient's GET is answered with the handler's status, fields and body, plus the Date the
    /// library adds (an origin server with a clock must) and a Content-Length.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC9110-6.6.1-6#1", "RFC9110-6.6.1-5", "RFC9110-8.6-9")]
    public async Task AnswersHttpClient()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x => x.Respond(200, "hello " + x.Target, ("Content-Type", "text/plain")));
        using var client = NewClient();

        using var response = await client.GetAsync(new Uri(server.Address, "path?q=1"), ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("hello /path?q=1", await response.Content.ReadAsStringAsync(ct));
        Assert.Equal("text/plain", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(15, response.Content.Headers.ContentLength);
        DateTimeOffset date = Assert.NotNull(response.Headers.Date);
        Assert.InRange(date, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(1));
    }

    /// <summary>
    /// Bodies reach the handler whole and decoded, framed by Content-Length, by chunked, and
    /// after an Expect: 100-continue handshake. 300 KB is far past the 16 KiB a connection's
    /// input starts with: the buffer grows (and may move) under a parsed request, whose pointers
    /// must follow it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC9112-6.1-4#1", "RFC9112-7.1-4", "RFC9110-10.1.1-14")]
    public async Task ReceivesBodiesWhole()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x => x.Respond(200, x.Body,
            ("X-Framing", (x.Flags & Abi.RequestChunked) != 0 ? "chunked" : "length")));
        using var client = NewClient();
        byte[] data = RandomBytes(300_000);

        using var byLength = await client.PostAsync(server.Address, new ByteArrayContent(data), ct);
        Assert.Equal("length", byLength.Headers.GetValues("X-Framing").Single());
        Assert.Equal(data, await byLength.Content.ReadAsByteArrayAsync(ct));

        using var chunkedRequest = new HttpRequestMessage(HttpMethod.Post, server.Address) { Content = new StreamContent(new MemoryStream(data)) };
        chunkedRequest.Headers.TransferEncodingChunked = true;
        using var chunked = await client.SendAsync(chunkedRequest, ct);
        Assert.Equal("chunked", chunked.Headers.GetValues("X-Framing").Single());
        Assert.Equal(data, await chunked.Content.ReadAsByteArrayAsync(ct));

        using var expectRequest = new HttpRequestMessage(HttpMethod.Put, server.Address) { Content = new ByteArrayContent(data) };
        expectRequest.Headers.ExpectContinue = true;
        using var expect = await client.SendAsync(expectRequest, ct);
        Assert.Equal(data, await expect.Content.ReadAsByteArrayAsync(ct));
    }

    /// <summary>
    /// 100 Continue goes out as soon as the head of a request expecting it is read, before any
    /// of the body (the client may be waiting for it), and the final answer follows the body.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-10.1.1-14", "RFC9110-10.1.1-16", "RFC9110-10.1.1-13.3")]
    public void SendsContinueBeforeTheBody()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Body));
        using var c = new RawConnection(server.Port);

        c.Send("POST /upload HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n");
        RawResponse interim = c.ReadResponse();
        Assert.Equal(100, interim.Status);
        Assert.Empty(interim.Fields);
        c.Send("hello");
        RawResponse final = c.ReadResponse();

        Assert.Equal(200, final.Status);
        Assert.Equal("hello", final.Text);
    }

    /// <summary>When the body came with the head, 100 Continue has no use and is left out.</summary>
    [Fact]
    [Requirement("RFC9110-10.1.1-13.2")]
    public void OmitsContinueWhenTheBodyIsAlreadyHere()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Body));
        using var c = new RawConnection(server.Port);

        c.Send("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\nhello");
        RawResponse final = c.ReadResponse();

        Assert.Equal(200, final.Status);
        Assert.Equal("hello", final.Text);
    }

    /// <summary>
    /// An HTTP/1.0 request's 100-continue is ignored: no 1xx goes to an HTTP/1.0 client, which
    /// would read it as the final answer. The server simply waits for the body.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-10.1.1-13.1", "RFC9110-15.2-1")]
    public void IgnoresContinueFromHttp10()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Body));
        using var c = new RawConnection(server.Port);

        c.Send("POST / HTTP/1.0\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n");
        Assert.True(c.QuietFor(300));
        c.Send("hello");
        RawResponse final = c.ReadResponse();

        Assert.Equal(200, final.Status);
        Assert.Equal("hello", final.Text);
        Assert.True(c.ServerClosed());      // HTTP/1.0 without keep-alive does not persist
    }

    /// <summary>
    /// Pipelined requests are answered in the order they came, even when the handler answers
    /// every other one later from the thread pool, after a random delay: later answers wait for
    /// earlier ones. The server supports persistent connections (all of them on one), so it
    /// never needs to close every answer as a server without that support must.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.3.2-1#2", "RFC9112-9.3.2-1#3", "RFC9112-9.3-1", "RFC9112-9.3-5")]
    public void AnswersPipelinedRequestsInOrder()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x =>
        {
            int n = int.Parse(x.Target.AsSpan(1), System.Globalization.CultureInfo.InvariantCulture);
            if (n % 2 == 0)
            {
                x.Respond(200, x.Target);
                return;
            }

            x.Defer();
            _ = Task.Run(async () =>
            {
                await Task.Delay(Random.Shared.Next(1, 20), ct);
                x.Respond(200, x.Target);
            }, ct);
        });
        using var c = new RawConnection(server.Port);
        var burst = new StringBuilder();
        for (int i = 0; i < 40; i++)
        {
            burst.Append(CultureInfoInvariant($"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n"));
        }

        c.Send(burst.ToString());

        for (int i = 0; i < 40; i++)
        {
            Assert.Equal(CultureInfoInvariant($"/{i}"), c.ReadResponse().Text);
        }

        Assert.True(c.QuietFor(100));       // and the connection stays open
    }

    /// <summary>
    /// After a request with Connection: close the server answers it with Connection: close,
    /// closes, and never runs a request pipelined behind it: a server that sends close starts
    /// the closing itself and processes nothing more on the connection.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.6-6#1", "RFC9112-9.6-6#2", "RFC9112-9.6-6#3", "RFC9112-9.6-1", "RFC9112-9.6-7#1", "RFC9112-9.6-7#2")]
    public void ClosesAfterAConnectionCloseRequest()
    {
        Platform.RequireLinuxX64();
        int handled = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref handled);
            x.Respond(200, "one");
        });
        using var c = new RawConnection(server.Port);

        c.Send("GET /1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\nGET /2 HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse response = c.ReadResponse();

        Assert.Equal("one", response.Text);
        Assert.Equal("close", response.Field("Connection"));
        Assert.True(c.ServerClosed());
        Assert.Equal(1, handled);
    }

    /// <summary>
    /// HTTP/1.0 persists only with keep-alive (answered with Connection: keep-alive); without
    /// it the connection closes after the answer. Either way the answer is HTTP/1.1, the highest
    /// version the server conforms to within the request's major version (RawConnection accepts
    /// no other status-line): the server never downgrades its responses to HTTP/1.0.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.3-1", "RFC9110-6.2-7#1", "RFC9110-6.2-7#2", "RFC9112-2.3-6#1", "RFC9112-2.3-6#2")]
    public void PersistsHttp10OnlyWithKeepAlive()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"));

        using (var c = new RawConnection(server.Port))
        {
            c.Send("GET / HTTP/1.0\r\n\r\n");
            RawResponse response = c.ReadResponse();
            Assert.Equal("close", response.Field("Connection"));
            Assert.True(c.ServerClosed());
        }

        using (var c = new RawConnection(server.Port))
        {
            c.Send("GET /a HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
            Assert.Equal("keep-alive", c.ReadResponse().Field("Connection"));
            c.Send("GET /b HTTP/1.0\r\nConnection: keep-alive\r\n\r\n");
            Assert.Equal("ok", c.ReadResponse().Text);
        }
    }

    /// <summary>
    /// Requests whose framing or head is invalid are answered with the status the rule names,
    /// with Connection: close, and the connection closes: nothing reaches the handler, neither
    /// the refused request nor a request smuggled behind it.
    /// </summary>
    /// <param name="request">The octets sent.</param>
    /// <param name="status">The status expected.</param>
    /// <remarks>
    /// The cases, in order: Content-Length with Transfer-Encoding in either order (the classic
    /// request-smuggling setup, with a request hidden behind the body); two different lengths;
    /// a length that is no plain number; chunked not the last coding (the length cannot be
    /// known); Transfer-Encoding in HTTP/1.0 (faulty framing); bare LF line ends, whitespace
    /// before the colon and obs-fold (where parsers disagree), among the trailers too; Host missing, and Host twice; a
    /// chunk-size with junk after it, and one with blanks that lead to no extension, which a client reads in an answer and
    /// nobody in a request; a coding not implemented (501), an expectation not met
    /// (417), and a version not supported (505).
    /// </remarks>
    [Theory]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: t\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: +5\r\n\r\nhello", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\nHost: t\n\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost : t\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nX: a\r\n b\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\n\r\n", 400)]
    [InlineData("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5 x\r\nhello\r\n0\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n5 \r\nhello\r\n0\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: a\r\n b\r\n\r\n", 400)]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n", 501)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nExpect: teapot\r\n\r\n", 417)]
    [InlineData("GET / HTTP/2.0\r\nHost: t\r\n\r\n", 505)]
    [Requirement("RFC9112-6.1-15#1", "RFC9112-6.1-15#2", "RFC9112-6.3-2.5#2", "RFC9112-6.3-2.4.3", "RFC9112-6.1-16",
        "RFC9112-2.2-3", "RFC9112-3.2-6", "RFC9112-6.1-11", "RFC9110-10.1.1-5", "RFC9112-3.2-4#1", "RFC9112-2.2-9")]
    public void RefusesBadRequestsAndCloses(string request, int status)
    {
        Platform.RequireLinuxX64();
        int handled = 0;
        using var server = new TestServer(x =>
        {
            Interlocked.Increment(ref handled);
            x.Respond(200);
        });
        using var c = new RawConnection(server.Port);

        c.Send(request);
        RawResponse response = c.ReadResponse();

        Assert.Equal(status, response.Status);
        Assert.Equal("close", response.Field("Connection"));
        Assert.True(c.ServerClosed());
        Assert.Equal(0, handled);
    }

    /// <summary>
    /// A first message that is no HTTP at all (no HTTP-version on its line: an HTTP/2 client's
    /// broken preface, another protocol) is not answered in HTTP/1.1: the connection closes,
    /// with not one octet sent. A broken line that does carry an HTTP-version is answered 400.
    /// </summary>
    /// <param name="request">The octets sent.</param>
    /// <param name="answered">Whether a 400 is expected before the close.</param>
    [Theory]
    [InlineData("INVALID CONNECTION PREFACE\r\n\r\n", false)]
    [InlineData("\r\nSSH-2.0-OpenSSH_9.6\r\n\r\n", false)]
    [InlineData("GET /a b HTTP/1.1\r\nHost: t\r\n\r\n", true)]
    [InlineData("\u0016\u0003\u0001\u0002\u0000\u0001\u0000\u0001ü\u0003\u0003\r\n\r\n", false)]   // binary: a TLS ClientHello's start
    [Requirement("RFC9112-2.2-9")]
    public void ClosesSilentlyOnWhatIsNotHttp(string request, bool answered)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200));
        using var c = new RawConnection(server.Port);

        c.Send(request);

        if (answered)
        {
            Assert.Equal(400, c.ReadResponse().Status);
        }

        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// The look for "HTTP/" that decides whether a refused first line is answered reads the
    /// first 8 KiB only, past the empty lines the parser skips before a request line (RFC
    /// 9112 2.2: any number). A line that only starts past 8 KiB of them is not looked at: the
    /// connection closes with nothing sent, as for anything that is not HTTP. 5,000 empty lines
    /// (10,000 octets), then a line that is not a request line.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-2.2-9")]
    public void ClosesSilentlyOnALineBeyondTheFirst8KiB()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200));
        using var c = new RawConnection(server.Port);

        c.Send(string.Concat(Enumerable.Repeat("\r\n", 5000)) + "SSH-2.0-OpenSSH_9.6\r\n\r\n");

        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// A body past max_body is refused with 413 and the connection closes (its unread body
    /// would otherwise be taken for the next request): a declared length at once, before any
    /// body octet is read, saying Connection: close so the client knows the rest will not be
    /// read; a chunked body as soon as the decoded octets pass the limit. A body of exactly the
    /// limit is accepted.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-15.5.14-1#2", "RFC9112-9.3-7#1", "RFC9110-15.5.14-1#1", "RFC9110-10.1.1-13.4")]
    public void RefusesBodiesPastTheLimit()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Body), maxBody: 1000);

        using (var c = new RawConnection(server.Port))
        {
            c.Send("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1001\r\n\r\n");
            RawResponse response = c.ReadResponse();
            Assert.Equal(413, response.Status);
            Assert.Equal("close", response.Field("Connection"));
            Assert.True(c.ServerClosed());
        }

        using (var c = new RawConnection(server.Port))
        {
            c.Send("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n3e9\r\n" + new string('a', 1001) + "\r\n0\r\n\r\n");
            Assert.Equal(413, c.ReadResponse().Status);
            Assert.True(c.ServerClosed());
        }

        using (var c = new RawConnection(server.Port))
        {
            c.Send("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1000\r\n\r\n" + new string('b', 1000));
            Assert.Equal(1000, c.ReadResponse().Body.Length);
        }
    }

    /// <summary>
    /// The heads' limits from the server's options apply: a target past max_target is 414, more
    /// fields than max_fields or a head past max_head is 431 (fields larger than the server will
    /// process get a 4xx, as the semantics require). Parsing is defensive this way: no element
    /// is trusted to fit, and none is buffered past its bound.
    /// </summary>
    /// <param name="request">The octets sent.</param>
    /// <param name="status">The status expected.</param>
    [Theory]
    [InlineData("GET /0123456789012345678901234567890123456789012345678901234567890123456789 HTTP/1.1\r\nHost: t\r\n\r\n", 414)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\n\r\n", 431)]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nX: 0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789\r\n\r\n", 431)]
    [Requirement("RFC9110-5.4-2", "RFC9110-2.3-1")]
    public void AppliesTheConfiguredLimits(string request, int status)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200), limits: new H1Limits { MaxHead = 200, MaxTarget = 64, MaxFields = 4 });
        using var c = new RawConnection(server.Port);

        c.Send(request);

        Assert.Equal(status, c.ReadResponse().Status);
        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// max_fields bounds a request's header and trailer fields together: trailers take the
    /// records the header left. With the header at the limit, a trailer section that holds a
    /// field is 431 and an empty one is fine; below it, trailers fit up to the limit and one
    /// more is 431. The first row once corrupted the server's heap: with no record left the
    /// trailer parser got the limit 1 and the array's end as its destination, and wrote the
    /// record 32 octets past the array's allocation ("free(): invalid next size", an abort;
    /// found walking the coverage gate's unrun markers, 2026-11-26). The default limit (128)
    /// is held the same way.
    /// </summary>
    /// <param name="headerFields">Header fields beside Host and Transfer-Encoding.</param>
    /// <param name="trailers">Trailer fields.</param>
    /// <param name="defaultLimit">The default max_fields (128) instead of 4.</param>
    /// <param name="status">The status expected.</param>
    [Theory]
    [InlineData(2, 1, false, 431)]
    [InlineData(2, 0, false, 200)]
    [InlineData(1, 1, false, 200)]
    [InlineData(1, 2, false, 431)]
    [InlineData(0, 2, false, 200)]
    [InlineData(126, 1, true, 431)]
    [InlineData(126, 0, true, 200)]
    [InlineData(125, 1, true, 200)]
    [Requirement("RFC9110-5.4-2", "RFC9112-7.1.2-2")]
    public void BoundsHeaderAndTrailerFieldsTogether(int headerFields, int trailers, bool defaultLimit, int status)
    {
        Platform.RequireLinuxX64();
        int seen = -1;
        using var server = new TestServer(x =>
        {
            seen = x.Trailers.Count;
            x.Respond(200);
        }, limits: defaultLimit ? default : new H1Limits { MaxFields = 4 });
        using var c = new RawConnection(server.Port);

        string header = string.Concat(Enumerable.Range(0, headerFields).Select(i => $"X-H{i}: {i}\r\n"));
        string trailer = string.Concat(Enumerable.Range(0, trailers).Select(i => $"X-T{i}: {i}\r\n"));
        c.Send($"POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n{header}\r\n3\r\nabc\r\n0\r\n{trailer}\r\n");

        Assert.Equal(status, c.ReadResponse().Status);
        Assert.Equal(status == 200 ? trailers : -1, seen);
    }

    /// <summary>
    /// HEAD is answered with GET's fields (Content-Length of the body it would have had) and no
    /// body: the next response on the connection starts right after the head. GET and HEAD,
    /// the two methods every general-purpose server must support, both work on any handler.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-9.3.2-1", "RFC9110-9.3.2-2#1", "RFC9110-8.6-6#1", "RFC9110-8.6-6#2", "RFC9110-9.1-9#1")]
    public void AnswersHeadWithoutTheBody()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "twelve bytes"));
        using var c = new RawConnection(server.Port);

        c.Send("HEAD / HTTP/1.1\r\nHost: t\r\n\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse head = c.ReadResponse(head: true);
        RawResponse get = c.ReadResponse();

        Assert.Equal("12", head.Field("Content-Length"));
        Assert.Equal("twelve bytes", get.Text);
    }

    /// <summary>
    /// CONNECT reaches the handler, but a 2xx answer, which would turn the connection into a
    /// tunnel this server cannot carry yet, is refused (-HTTPASM_ERROR_STATUS, nothing sent);
    /// the handler answers otherwise (501) - and (M4 step 12a) that rejection closes the
    /// connection (RFC 9931 8): a client may send a tunnel's octets right behind its CONNECT,
    /// before any answer, and read as the next request they would smuggle one past whoever
    /// forwarded the CONNECT. Here a request rides in the CONNECT's own write: it is never
    /// answered, the handler never sees it, and the 501 says "Connection: close" before the close.
    /// An HTTP/1.0 CONNECT asking keep-alive is closed alike. The writer itself never frames a 2xx
    /// to CONNECT (H1MessageTests.LeavesOutImpossibleBodies); this keeps the server from sending
    /// one at all. (Before step 12a the connection went on, and this test held it to that.)
    /// </summary>
    /// <param name="version">The CONNECT's HTTP version.</param>
    /// <param name="keepAlive">Its persistence field: HTTP/1.0 asks for keep-alive.</param>
    [Theory]
    [InlineData("HTTP/1.1", "")]
    [InlineData("HTTP/1.0", "Connection: keep-alive\r\n")]
    [Requirement("RFC9110-9.3.6-6", "RFC9931-8-5")]
    public void RefusesToStartATunnel(string version, string keepAlive)
    {
        Platform.RequireLinuxX64();
        int refused = 0, smuggled = 0;
        using var server = new TestServer(x =>
        {
            if (x.Method == "CONNECT")
            {
                refused = x.Respond(200);
                x.Respond(501);
                return;
            }

            Interlocked.Increment(ref smuggled);
            x.Respond(200, "after");
        });
        using var c = new RawConnection(server.Port);

        c.Send($"CONNECT example.com:443 {version}\r\nHost: example.com:443\r\n{keepAlive}\r\nGET /smuggled HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse response = c.ReadResponse();

        Assert.Equal(501, response.Status);
        Assert.Equal("close", response.Field("Connection"));
        Assert.True(c.ServerClosed(), "the connection outlived a rejected CONNECT");
        Assert.Equal(0, Volatile.Read(ref smuggled));
        Assert.Equal(ErrorRule.Of(ParseError.Status), refused);    // STATUS's rule code
    }

    /// <summary>
    /// A request inviting an upgrade (Upgrade, with the "upgrade" connection option) is
    /// answered in HTTP/1.1 as if the invitation were not there: ignoring it is the server's
    /// choice, and the only one for an HTTP/1.0 request, whose Upgrade must be ignored. No 101
    /// goes out, and the connection persists.
    /// </summary>
    /// <param name="version">The request's HTTP version.</param>
    [Theory]
    [InlineData("HTTP/1.1")]
    [InlineData("HTTP/1.0")]
    [Requirement("RFC9110-7.8-2#2", "RFC9110-7.8-14#2", "RFC9931-3-5.1")]
    public void IgnoresUpgrades(string version)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "plain"));
        using var c = new RawConnection(server.Port);
        string keepAlive = version == "HTTP/1.0" ? "keep-alive, " : "";

        c.Send($"GET / {version}\r\nHost: t\r\nUpgrade: websocket\r\nConnection: {keepAlive}Upgrade\r\n\r\n");
        RawResponse response = c.ReadResponse();
        c.Send($"GET / {version}\r\nHost: t\r\nConnection: keep-alive\r\n\r\n");

        Assert.Equal((200, "plain"), (response.Status, response.Text));
        Assert.Equal("plain", c.ReadResponse().Text);
    }

    /// <summary>
    /// Every final answer carries Date in IMF-fixdate, the one HTTP-date format a sender may
    /// generate (fixed length, GMT, single spaces), close to now; a 5xx as well (the server has
    /// a clock, and dating a 5xx is allowed).
    /// </summary>
    [Fact]
    [Requirement("RFC9110-5.6.7-2", "RFC9110-5.6.7-11", "RFC9110-5.6.7-7#2", "RFC9110-5.6.7-17", "RFC9110-6.6.1-2", "RFC9110-6.6.1-6#2")]
    public void DatesItsAnswersInImfFixdate()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(x.Target == "/fail" ? 503 : 200, "ok"));
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\nGET /fail HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse[] answers = [c.ReadResponse(), c.ReadResponse()];

        Assert.Equal(503, answers[1].Status);
        foreach (RawResponse answer in answers)
        {
            string date = Assert.IsType<string>(answer.Field("Date"));
            Assert.Matches(@"^(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) \d{4} \d{2}:\d{2}:\d{2} GMT$", date);
            DateTimeOffset when = DateTimeOffset.ParseExact(date, "r", System.Globalization.CultureInfo.InvariantCulture);
            Assert.InRange(when, DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddMinutes(1));
        }
    }

    /// <summary>
    /// A request-target of 8000 octets, the length every sender and recipient should support at
    /// least, is read whole and reaches the handler (the default limit is 8 KiB).
    /// </summary>
    [Fact]
    [Requirement("RFC9110-4.1-5")]
    public void ReadsLongTargets()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Target.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        using var c = new RawConnection(server.Port);

        c.Send($"GET /{new string('t', 7999)} HTTP/1.1\r\nHost: t\r\n\r\n");

        Assert.Equal("8000", c.ReadResponse().Text);
    }

    /// <summary>
    /// The server's own refusals explain themselves in one line of text/plain: the reason phrase
    /// (a 4xx, a 5xx), and for 505 the versions this server does speak. An answer to HEAD carries
    /// no content, a refusal included, but the same fields as GET's (Content-Type too).
    /// </summary>
    /// <param name="request">The octets sent.</param>
    /// <param name="status">The refusal expected.</param>
    /// <param name="text">The explanation expected ("" for none).</param>
    [Theory]
    [InlineData("GET / HTTP/1.1\r\nHost: t\r\nBad Name: x\r\n\r\n", 400, "Bad Request")]
    [InlineData("POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 501, "Not Implemented")]
    [InlineData("GET / HTTP/2.0\r\nHost: t\r\n\r\n", 505, "HTTP Version Not Supported: this server speaks HTTP/1.1, and HTTP/2 with prior knowledge\n")]
    [InlineData("HEAD / HTTP/1.1\r\nHost: t\r\nBad Name: x\r\n\r\n", 400, "")]
    [Requirement("RFC9110-15.5-1#1", "RFC9110-15.6-1#1", "RFC9110-15.6.6-1", "RFC9110-8.3-5#1")]
    public void ExplainsItsRefusals(string request, int status, string text)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200));
        using var c = new RawConnection(server.Port);

        c.Send(request);
        RawResponse response = c.ReadResponse(head: request.StartsWith("HEAD", StringComparison.Ordinal));

        Assert.Equal((status, text), (response.Status, response.Text));
        Assert.Equal("text/plain", response.Field("Content-Type"));
    }

    /// <summary>
    /// The workers wait and do their I/O through epoll by default, and through io_uring when
    /// the options ask for it (HTTPASM_SERVER_URING) and the kernel allows it; both serve, and a
    /// server stopped and started again comes back on the same backend. Runs that know io_uring
    /// is there (WSL, CI) set HTTPASM_REQUIRE_URING=1, so a silent fall back to epoll fails
    /// them, saying why it may have happened (the kernel and RLIMIT_MEMLOCK, which Linux 6.14
    /// to 7.2 charge rings to unless they carry upstream commit b59cabf9b4ac). In an io_uring run (HTTPASM_TEST_IO=uring) every server asks,
    /// the plain one too.
    /// </summary>
    /// <remarks>
    /// Where io_uring is not required, the asking server may also come up on
    /// <see cref="ServerIo.Epoll"/> (Docker's seccomp refuses every ring) or
    /// <see cref="ServerIo.Mixed"/> (the kernel refused some); RingBudgetTests covers the refusal
    /// itself.
    /// </remarks>
    [Fact]
    public void WaitsWithEpollUnlessAskedForIoUring()
    {
        Platform.RequireLinuxX64();
        bool required = TestServer.RequireUring;
        using var plain = new TestServer(x => x.Respond(200, "served"));
        using var asking = new TestServer(x => x.Respond(200, "served"), flags: ServerIo.AskUring);

        uint io = asking.Io;
        if (required)
        {
            Assert.True(io == ServerIo.Uring, $"HTTPASM_REQUIRE_URING=1, but httpasm_server_io says {io} ({Platform.IoUringBudget()})");
        }
        else
        {
            Assert.Contains(io, new[] { ServerIo.Uring, ServerIo.Epoll, ServerIo.Mixed });
        }

        // epoll unless asked; in an io_uring run the plain server asks too, and gets the same.
        Assert.Equal(TestServer.UringRun ? io : ServerIo.Epoll, plain.Io);
        foreach (TestServer s in new[] { plain, asking })
        {
            using var c = new RawConnection(s.Port);
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("served", c.ReadResponse().Text);
        }

        asking.Stop();
        Assert.Equal(ServerIo.None, asking.Io);
        Assert.Equal(0, asking.Start());
        Assert.Equal(io, asking.Io);
        using var again = new RawConnection(asking.Port);
        again.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("served", again.ReadResponse().Text);
    }

    /// <summary>
    /// A deferred exchange answered from another thread while its handler is still running (so
    /// the answer is posted before the worker even learns of the deferral) is delivered, and
    /// the connection carries on.
    /// </summary>
    [Fact]
    public void DeliversAnAnswerPostedBeforeTheHandlerReturns()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            x.Defer();
            var thread = new Thread(() => x.Respond(200, "early " + x.Target));
            thread.Start();
            thread.Join();
        });
        using var c = new RawConnection(server.Port);

        for (int i = 0; i < 3; i++)
        {
            c.Send(CultureInfoInvariant($"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n"));
            Assert.Equal(CultureInfoInvariant($"early /{i}"), c.ReadResponse().Text);
        }
    }

    /// <summary>
    /// A deferred exchange can be answered only once, and only after it was deferred: a second
    /// answer is refused with -EINVAL and sends nothing.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AnswersADeferredExchangeOnce()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var results = new TaskCompletionSource<(int, int, int)>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var server = new TestServer(x =>
        {
            int deferred = x.Defer();
            _ = Task.Run(() =>
            {
                int first = x.Respond(200, "once");
                int second = x.Respond(200, "twice");
                results.SetResult((deferred, first, second));
            }, ct);
        });
        using var client = NewClient();

        Assert.Equal("once", await client.GetStringAsync(server.Address, ct));
        Assert.Equal((0, 0, -22), await results.Task.WaitAsync(TimeSpan.FromSeconds(10), ct));
    }

    /// <summary>A handler that returns without answering gets 500 for it, and the connection closes.</summary>
    [Fact]
    public void AnswersAHandlerThatDidNotAnswerWith500()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(_ => { });
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse response = c.ReadResponse();

        Assert.Equal(500, response.Status);
        Assert.Equal("close", response.Field("Connection"));
        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// An answer the writer refuses (a field name that is no token, a framing field the library
    /// owns) sends nothing and returns the rule's error: the handler can answer again, properly.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-2.2-5#1")]
    public void LetsARefusedAnswerBeGivenAgain()
    {
        Platform.RequireLinuxX64();
        int badName = 0;
        int framing = 0;
        using var server = new TestServer(x =>
        {
            badName = x.Respond(200, "", ("Bad Name", "v"));
            framing = x.Respond(200, "", ("Content-Length", "99"));
            x.Respond(200, "fine");
        });
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");

        Assert.Equal("fine", c.ReadResponse().Text);
        Assert.Equal(ErrorRule.Of(ParseError.FieldName), badName);
        Assert.Equal(ErrorRule.Of(ParseError.FramingField), framing);
    }

    /// <summary>
    /// A chunked body arrives decoded (extensions dropped), and its trailer fields reach the
    /// handler apart from the header fields, whether the request comes whole or a few octets at
    /// a time (every state of the decoder is resumed across reads).
    /// </summary>
    /// <param name="piece">How many octets each send carries (0: all at once).</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(7)]
    [Requirement("RFC9112-7.1-4", "RFC9112-7.1.1-4", "RFC9112-7.1.2-3#2", "RFC9112-7.1.2-3#3", "RFC9110-6.5.1-3", "RFC9110-6.5.2-3")]
    public void DecodesChunkedBodiesAndKeepsTrailersApart(int piece)
    {
        Platform.RequireLinuxX64();
        Exchange? seen = null;
        using var server = new TestServer(x =>
        {
            seen = x;
            x.Respond(200, x.Body);
        });
        using var c = new RawConnection(server.Port);
        string request = "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n"
            + "5;name=value\r\nhello\r\n6\r\n world\r\n0\r\nX-Sum: 42\r\n\r\n";

        SendInPieces(c, request, piece);
        RawResponse response = c.ReadResponse();

        Assert.Equal("hello world", response.Text);
        Assert.NotNull(seen);
        Assert.Equal("42", Assert.Single(seen.Trailers).Value);
        Assert.DoesNotContain(seen.Fields, f => f.Name == "X-Sum");
    }

    /// <summary>
    /// A request that arrives an octet at a time is read and answered like any other: the
    /// handler runs once, on the whole request, never on a header section still arriving.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-5.3-6")]
    public void ReadsARequestSentAnOctetAtATime()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Method + " " + x.Target + " " + Encoding.ASCII.GetString(x.Body)));
        using var c = new RawConnection(server.Port);

        SendInPieces(c, "\r\nPOST /x HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc", 1);

        Assert.Equal("POST /x abc", c.ReadResponse().Text);
    }

    /// <summary>
    /// A client that half-closes after its request still gets the answer, then the close; also
    /// when the answer is deferred and comes after the half-close was seen.
    /// </summary>
    /// <param name="deferred">Whether the handler answers later, from the thread pool.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AnswersAClientThatHalfClosed(bool deferred)
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x =>
        {
            if (!deferred)
            {
                x.Respond(200, "bye");
                return;
            }

            x.Defer();
            _ = Task.Run(async () =>
            {
                await Task.Delay(200, ct);
                x.Respond(200, "bye");
            }, ct);
        });
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        c.ShutdownSend();

        Assert.Equal("bye", c.ReadResponse().Text);
        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// Connections idle past the timeout are closed without a word, and so are, behind a 408, heads
    /// that never complete (a slow-loris client cannot hold a connection by trickling octets; an
    /// error response to the incomplete request is the server's option, and tells a client whose
    /// head was lost on the way what became of it). A connection that keeps sending requests gets a
    /// full timeout after each.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.5-2#1", "RFC9112-9.5-2#2", "RFC9112-9.5-3", "RFC9112-8-1")]
    public void ClosesIdleConnections()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"), idleMs: 1000);
        using var idle = new RawConnection(server.Port);
        using var slow = new RawConnection(server.Port);
        using var busy = new RawConnection(server.Port);
        var clock = Stopwatch.StartNew();

        slow.Send("GET / HTTP/1.1\r\nHo");
        for (int i = 0; i < 5; i++)
        {
            busy.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("ok", busy.ReadResponse().Text);
            Pause.AtLeast(500);             // half the timeout: a busy machine may be late by as much
        }

        Assert.True(idle.ServerClosed());
        RawResponse late = slow.ReadResponse();
        Assert.Equal((408, "close"), (late.Status, late.Field("connection")));
        Assert.True(slow.ServerClosed());
        Assert.InRange(clock.ElapsedMilliseconds, 950, 10_000);
        Assert.True(busy.QuietFor(50));     // 2.5 s in, past the timeout, and still open
    }

    /// <summary>
    /// The idle timeout is for idleness, not for the length of a transfer. A 3 MiB answer read in
    /// 64 KiB pieces every 100 ms (at least 48 reads, so at least 4.8 s) takes nine times the 500 ms
    /// timeout, and arrives whole: each window in which it moves at least min_data_rate (100,000
    /// octets a second here, a sixth of what this client reads) earns another (RFC9112-9.5-4: the
    /// transport's flow control resolves a slow reader, not a close). What moves is what the
    /// client's kernel acknowledges. The server's own makes room on a full socket only once a third
    /// of its send buffer is free again (sk_stream_min_wspace), 0.9 to 1.4 MB over loopback, and
    /// this reader needs two windows and more for so much: there are windows in which the server
    /// can send nothing, and the client reads.
    /// </summary>
    /// <remarks>
    /// The deadline was once set as the answer was queued, and the connection closed with the answer
    /// still on its way. Until 2026-12-27 a window was judged by what the server's kernel took, and
    /// this test met that whenever a busy machine slowed its reader: it was given 300 ms, then 700,
    /// then 2 s and 16 MiB, then a reader that measured its own pace, before the server was. The
    /// reader still does: one whose own thread stood still for a window is rightly cut, and begins
    /// again.
    /// </remarks>
    [Fact]
    [Requirement("RFC9112-9.5-4")]
    public void SendsAnswersLongerThanTheIdleTimeout()
    {
        Platform.RequireLinuxX64();
        const int Timeout = 500;
        byte[] big = RandomBytes(3 << 20);
        using var server = new TestServer(x => x.Respond(200, big), idleMs: Timeout, minDataRate: 100_000);
        for (int attempt = 1; ; attempt++)
        {
            var pace = new ReadingPace();   // (from here on: a client that says nothing for a window is idle, and may be held up before its request too)
            using var c = new RawConnection(server.Port, receiveBuffer: 65536);
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");

            byte[] got = c.ReadSlowly(int.MaxValue, 65536, 100, pace.Came);   // to the close, or the timeout

            int head = got.AsSpan().IndexOf("\r\n\r\n"u8) + 4;
            long slowest = pace.Slowest(200_000);
            if (got.Length - head < big.Length)
            {
                slowest = Math.Max(slowest, pace.Latest(200_000));
                if (slowest >= Timeout && attempt < 8)
                {
                    continue;               // (this machine held the reader up, not the server the answer)
                }
            }

            Assert.True(head > 4, $"no answer to a client that was held up for {slowest} ms at the most");
            Assert.True(big.AsSpan().SequenceEqual(got.AsSpan(head)), $"{got.Length - head} of {big.Length} octets came, to a reader that needed {slowest} ms at the most for 200 KB");
            Assert.True(pace.ElapsedMs > 9 * Timeout, $"{pace.ElapsedMs} ms: the read was not slow");
            return;
        }
    }

    /// <summary>
    /// A connection is not idle while its last answer is on its way, though the server has nothing
    /// more to do for it: 2 MiB that the server's kernel took at once, read in 64 KiB pieces every
    /// 40 ms, take more than twice the 500 ms timeout, and a request that comes behind the first
    /// 1.75 MiB of them is answered as any other. Then nothing is in progress, and the timeout closes
    /// the connection, one window behind that request and not two: the quarter of a mebibyte that the client
    /// took in it is no reason to wait once all of it is there. (Until 2026-12-27 the connection
    /// closed at the first window's end: the kernel would have sent the rest by itself, but the
    /// client's next octets met a closed socket, whose reset took it.)
    /// </summary>
    /// <remarks>
    /// That quarter takes half a window. A client that this machine holds up has the last of it in the next window, and that one is the connection's last then: so what the close is held to is
    /// the window in which the client had everything. (Until 2026-12-31 it was half a mebibyte, which took a whole window, and the close was held to the first one: right at the edge, where a
    /// busy machine missed it eight times in a row.)
    /// </remarks>
    [Fact]
    [Requirement("RFC9112-9.5-4")]
    public void KeepsAConnectionWhoseAnswerIsOnItsWay()
    {
        Platform.RequireLinuxX64();
        const int Timeout = 500, Before = 7 << 18;
        byte[] big = RandomBytes(2 << 20);
        using var server = new TestServer(x => x.Respond(200, x.Target == "/big" ? big : "next"u8.ToArray()), idleMs: Timeout);
        for (int attempt = 1; ; attempt++)
        {
            using var c = new RawConnection(server.Port, receiveBuffer: 65536);
            c.Send("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
            var pace = new ReadingPace();
            byte[] first = c.ReadSlowly(Before, 65536, 40, pace.Came);
            int head = first.AsSpan().IndexOf("\r\n\r\n"u8) + 4;
            Assert.True(head > 4, "no answer");

            bool taken = TrySend(c, "GET /next HTTP/1.1\r\nHost: t\r\n\r\n");
            var window = Stopwatch.StartNew();
            byte[] rest = c.ReadSlowly(head + big.Length - Before, 65536, 40, octets => pace.Came(Before + octets));
            long had = window.ElapsedMilliseconds;
            byte[] next = c.ReadSlowly(int.MaxValue, 65536, 0);             // to the close: the timeout's
            long closed = window.ElapsedMilliseconds, slowest = pace.Slowest(200_000), last = ((had / Timeout) + 1) * Timeout;
            if ((((!taken || next.Length == 0) && slowest >= Timeout) || closed > last + (Timeout * 3 / 5)) && attempt < 8)
            {
                continue;                   // (as above; or the machine was late with the close)
            }

            byte[] body = [.. first.AsSpan(head), .. rest];
            Assert.True(big.AsSpan().SequenceEqual(body), $"{body.Length} of {big.Length} octets came, to a reader that needed {slowest} ms at the most for 200 KB");
            Assert.EndsWith("\r\n\r\nnext", Encoding.Latin1.GetString(next), StringComparison.Ordinal);
            Assert.True(pace.ElapsedMs > 2 * Timeout, $"{pace.ElapsedMs} ms: the answer was not long on its way");
            Assert.True(closed <= last + (Timeout * 3 / 5), $"closed {closed} ms behind its last request, idle since the client had all of it, {had} ms behind that request");
            return;
        }
    }

    /// <summary>
    /// Whoever took a long answer and asks for nothing more is idle as anybody else, and gets no more time for it: the
    /// connection closes as the window ends that began with the answer, however much of it the client took in that
    /// window. What it took counts only while there is more for it.
    /// </summary>
    [Fact]
    public void ClosesAConnectionThatIsIdleBehindALongAnswer()
    {
        Platform.RequireLinuxX64();
        const int Timeout = 800;
        byte[] big = HttpsServerTests.Pattern(4 << 20);
        using var server = new TestServer(x => x.Respond(200, big), idleMs: Timeout);
        long ended = long.MaxValue;
        for (int attempt = 0; attempt < 8 && ended >= 2 * Timeout; attempt++)      // (a client that this machine held up for a window took the rest in the next one)
        {
            using var c = new RawConnection(server.Port);
            var clock = Stopwatch.StartNew();
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            byte[] got = c.ReadSlowly(int.MaxValue, 1 << 20, 0);                    // to the close
            ended = clock.ElapsedMilliseconds;
            Assert.True(got.AsSpan().EndsWith(big), $"{got.Length} octets came");
        }

        Assert.InRange(ended, Timeout * 9 / 10, (2 * Timeout) - 1);
    }

    /// <summary>
    /// An answer is on its way until the client acknowledged it, though all of it left: one that the
    /// network lost, and that the server's kernel repeats for a client which is off the network for
    /// 550 ms, across the end of a 500 ms window, arrives then, and the client's next request is
    /// answered. (Until 2026-12-27 the server closed at that window's end.) What the client
    /// acknowledged of an earlier answer earns it that second window; there is no third.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.5-4")]
    public void KeepsAConnectionWhoseAnswerWasLost()
    {
        Platform.RequireLinuxX64();
        NetworkCable.Require();
        const int Timeout = 500;
        Exchange? asked = null;
        using var came = new ManualResetEventSlim();
        using var server = new TestServer(x =>
        {
            if (x.Target != "/lost")
            {
                x.Respond(200, new byte[x.Target == "/first" ? 5_000 : 5]);
                return;
            }

            asked = x;
            x.Defer();
            came.Set();
        }, idleMs: Timeout);
        for (int left = 8; ; left--)
        {
            using var c = new RawConnection(server.Port, timeoutMs: 5_000);
            c.Send("GET /first HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal(5_000, c.ReadResponse().Body.Length);
            came.Reset();
            c.Send("GET /lost HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.True(came.Wait(5_000, TestContext.Current.CancellationToken), "the request never came");
            Pause.AtLeast(50);              // (the client has the acknowledgment of its request)
            c.PullTheCable();
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, asked!.Respond(200, new byte[20_000]));
            Pause.AtLeast(Timeout + 50);
            c.PlugItIn();
            byte[] lost = c.ReadResponse().Body;
            long arrived = clock.ElapsedMilliseconds;
            bool answered = TrySend(c, "GET /next HTTP/1.1\r\nHost: t\r\n\r\n") && !c.ServerClosed(1);
            if (!answered && left > 1 && arrived > Timeout * 9 / 5)
            {
                continue;                   // (it came only with the next repetition, behind the second window: nothing had moved in that one)
            }

            Assert.Equal(20_000, lost.Length);
            Assert.True(answered, $"the connection was closed {arrived} ms behind an answer that had not come");
            Assert.Equal(5, c.ReadResponse().Body.Length);
            return;
        }
    }

    /// <summary>
    /// A client that reads as fast as any, and then stops with megabytes on their way, is cut at the
    /// end of the first window in which its kernel took nothing, so two windows behind the last octet
    /// that it did take, at the most: what it had taken before is counted once, in the window it took
    /// it in. It cannot see the close itself, behind all that it has not read; the server's own
    /// socket says when it is let go of, and until then how much of the answer waits (<see cref="OwnSocket.Waits"/>).
    /// </summary>
    /// <remarks>
    /// The last octet is not the last one read. The server's kernel asks a full one for room, 200 ms
    /// behind it, then 600, and that one finds a little more: each time a window may begin anew.
    /// (Counted from the last read, eight rounds of eight took 1.2 s and more on a machine at five
    /// times its load.) So each round stops at another place of the server's window: where the kernel's
    /// 200 ms end at its edge they do so every time, and the connection is kept for all of the next.
    /// A client that such a machine keeps from reading for a whole window is rightly cut while it
    /// reads; that round shows nothing.
    /// </remarks>
    [Fact]
    [Requirement("RFC9112-9.5-3")]
    public void CutsAReaderThatStops()
    {
        Platform.RequireLinuxX64();
        const int Timeout = 500;
        byte[] big = RandomBytes(32 << 20);
        using var server = new TestServer(x => x.Respond(200, big), idleMs: Timeout);
        long kept = long.MaxValue;
        for (int left = 12; left > 0 && kept >= 2 * Timeout; left--)
        {
            using var c = new RawConnection(server.Port, receiveBuffer: 65536);
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            var pace = new ReadingPace();
            long read = 0;
            bool reads = true;
            int socket = -1;
            int until = (Timeout * 12 / 5) - ((12 - left) * Timeout / 12);      // (another place of a window each time)
            while (reads && pace.ElapsedMs < until)
            {
                int come = c.ReadSlowly(1 << 18, 65536, 5, octets => pace.Came(read + octets)).Length;
                read += come;
                reads = come == 1 << 18;
                socket = socket >= 0 ? socket : OwnSocket.Find(c.LocalPort, server.Port);       // (it was taken, for it answers)
            }

            var still = Stopwatch.StartNew();
            int? waits = OwnSocket.Waits(socket, c.LocalPort);
            if (!reads || waits is null)
            {
                long slowest = Math.Max(pace.Slowest(200_000), pace.SinceLast);
                Assert.True(slowest >= Timeout * 9 / 10, $"the connection was cut while its client read, {slowest} ms for 200 KB at the most");
                continue;
            }

            for (var clock = Stopwatch.StartNew(); waits is not null && clock.ElapsedMilliseconds < 12 * Timeout; Pause.AtLeast(2))
            {
                int? now = OwnSocket.Waits(socket, c.LocalPort);
                if (now is not null && now != waits)
                {
                    still.Restart();
                }

                waits = now;
            }

            kept = Math.Min(kept, still.ElapsedMilliseconds);
        }

        Assert.True(kept < 2 * Timeout, $"kept for {kept} ms at the least behind the last octet that moved");
    }

    /// <summary>
    /// What a client took counts once, in the window it took it in: one that reads as fast as any, and
    /// falls off the network in the middle of a window, is cut at the end of the next one, in which
    /// nothing moved. A server that does not note where a window ended whose own count was enough
    /// gives it another.
    /// </summary>
    /// <remarks>
    /// Off the network (<see cref="NetworkCable"/>), and not asleep: a sleeper's kernel is asked for
    /// room and finds a little each time, which earns windows of its own (<see cref="CutsAReaderThatStops"/>).
    /// Whenever in a window it falls off, it is kept for one window to two behind that, and for two to
    /// three where the count was not noted: one and three quarters tell them apart, and nowhere better
    /// than three quarters into a window. So the first round aims there, and each other a little
    /// before the last: on a machine that is late one of them falls where it should. A round in
    /// which it fell off in the first quarter of a window shows nothing.
    /// (Until 2026-12-27 every round aimed at the middle of a window of 600 ms, and looked for the end in
    /// the kernel's table of all connections. While four copies of the suite ran side by side at five
    /// times the machine's load, twelve runs of twelve took the best round for a window too many.)
    /// </remarks>
    [Fact]
    public void CountsWhatAClientTookOnce()
    {
        Platform.RequireLinuxX64();
        NetworkCable.Require();
        const int Timeout = 1_000;
        byte[] big = RandomBytes(32 << 20);
        using var server = new TestServer(x => x.Respond(200, big), idleMs: Timeout);
        long kept = long.MaxValue;
        for (int left = 8; left > 0 && kept >= Timeout * 7 / 4; left--)
        {
            using var c = new RawConnection(server.Port, receiveBuffer: 65536);
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            bool reads = true;
            int socket = -1;
            for (var clock = Stopwatch.StartNew(); reads && clock.ElapsedMilliseconds < Timeout * (left + 1) / 12;)      // (nine twelfths of a window first)
            {
                reads = c.ReadSlowly(1 << 16, 65536, 5).Length == 1 << 16;
                socket = socket >= 0 ? socket : OwnSocket.Find(c.LocalPort, server.Port);       // (it was taken, for it answers)
            }

            if (!reads || OwnSocket.Waits(socket, c.LocalPort) is null)
            {
                continue;                   // (the machine kept it from reading for a whole window)
            }

            c.PullTheCable();
            var silent = Stopwatch.StartNew();
            while (OwnSocket.Waits(socket, c.LocalPort) is not null && silent.ElapsedMilliseconds < 4 * Timeout)
            {
                Pause.AtLeast(2);
            }

            kept = Math.Min(kept, silent.ElapsedMilliseconds);
        }

        Assert.True(kept < Timeout * 7 / 4, kept == long.MaxValue ? "cut while it read, each time" : $"kept for {kept} ms at the least behind the last octet that went through");
    }

    /// <summary>
    /// A request body sent slowly is taken whole however long it takes, as long as it keeps
    /// moving: 2 MiB in 16 KiB pieces every 25 ms takes more than three times the 1 s timeout,
    /// and is answered. The head's deadline used to run on through the body, and closed the
    /// connection in the middle of the upload. (The timeout was 300 ms until 2026-12-27: a busy
    /// machine held the sender up for as long.)
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.5-4")]
    public void TakesBodiesLongerThanTheIdleTimeout()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, x.Body.Length.ToString(CultureInfo.InvariantCulture)), idleMs: 1000, maxBody: 4 << 20);
        using var c = new RawConnection(server.Port);
        byte[] piece = RandomBytes(16384);
        var clock = Stopwatch.StartNew();

        c.Send("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 2097152\r\n\r\n");
        for (int i = 0; i < 128; i++)
        {
            Pause.AtLeast(25);
            c.Send(piece);
        }

        Assert.Equal("2097152", c.ReadResponse().Text);
        Assert.True(clock.ElapsedMilliseconds > 3000, $"{clock.ElapsedMilliseconds} ms: the upload was not slow");
    }

    /// <summary>
    /// min_data_rate is the server's to choose. The upload the default rate keeps
    /// (<see cref="TakesBodiesLongerThanTheIdleTimeout"/>: about 0.6 MB/s) is answered 408 after its
    /// first window when the server asks for 10 MB/s, and its connection ends.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.5-3")]
    public void HoldsTransfersToTheRateItIsGiven()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "taken"), idleMs: 300, maxBody: 4 << 20, minDataRate: 10_000_000);
        using var c = new RawConnection(server.Port, timeoutMs: 5000);
        byte[] piece = RandomBytes(32768);
        var clock = Stopwatch.StartNew();

        c.Send("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 2097152\r\n\r\n");
        for (int i = 0; i < 63 && c.QuietFor(25); i++)              // (one piece is missing: it is never whole)
        {
            c.Send(piece);
        }

        RawResponse late = c.ReadResponse();
        Assert.Equal((408, "close"), (late.Status, late.Field("connection")));
        Assert.InRange(clock.ElapsedMilliseconds, 300, 2000);
        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// Slow requests are cut at the idle timeout. A head trickled an octet at a time
    /// (slowloris) makes no progress: a head must be whole within the timeout. A body sent below
    /// min_data_rate (RUDY: 200 octets a second against 240) is not progress enough to earn
    /// another window. Each is answered 408 (RFC 9110 15.5.9) within a few timeouts while its
    /// client is still sending, and its connection ends.
    /// </summary>
    /// <param name="attack">"slowloris" or "rudy".</param>
    [Theory]
    [InlineData("slowloris")]
    [InlineData("rudy")]
    [Requirement("RFC9112-9.5-3")]
    public void CutsSlowRequests(string attack)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"), idleMs: 300, maxBody: 1 << 20);
        using var c = new RawConnection(server.Port, timeoutMs: 5000);
        var clock = Stopwatch.StartNew();
        c.Send(attack == "rudy" ? "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 100000\r\n\r\n" : "G");

        // Slowloris: "Gxxx..." never ends its request-line, an octet every 50 ms. RUDY: 10
        // octets of body every 50 ms. Either way the client keeps going for 4 s unless told.
        for (int i = 0; i < 80 && c.QuietFor(50); i++)
        {
            c.Send(attack == "rudy" ? "0123456789" : "x");
        }

        RawResponse late = c.ReadResponse();
        Assert.Equal((408, "close"), (late.Status, late.Field("connection")));
        Assert.InRange(clock.ElapsedMilliseconds, 300, 3000);
        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// A client that reads an answer below min_data_rate (a slow read: 200 octets a second
    /// against 240, holding the answer's memory on the server) is not progress enough to earn
    /// another window. After a second and a half of slow reading, the rest of what the server
    /// handed to the kernel arrives, then the end, far short of the 16 MiB answer. The kernel
    /// takes the first megabyte or two at once, because loopback's 64 KiB segments let it grow
    /// the server's send buffer that far. So the answer is large enough that only cutting the
    /// transfer, not any buffer, can explain a short read.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.5-3")]
    public void CutsSlowReaders()
    {
        Platform.RequireLinuxX64();
        byte[] big = RandomBytes(16 << 20);
        using var server = new TestServer(x => x.Respond(200, big), idleMs: 300);
        using var c = new RawConnection(server.Port, timeoutMs: 5000, receiveBuffer: 4096);
        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");

        byte[] slow = c.ReadSlowly(300, 10, 50);                   // 10 octets every 50 ms, 1.5 s
        byte[] rest = c.ReadSlowly(int.MaxValue, 65536, 0);        // then at once, to the end

        Assert.Equal(300, slow.Length);
        Assert.True(slow.Length + rest.Length < big.Length / 2, $"{slow.Length + rest.Length} octets came: the slow read was not cut");
    }

    /// <summary>Sends text, and says whether the connection took it (false: the server closed it).</summary>
    /// <param name="c">The connection.</param>
    /// <param name="text">The octets.</param>
    /// <returns>True when sent.</returns>
    private static bool TrySend(RawConnection c, string text)
    {
        try
        {
            c.Send(text);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    /// <summary>
    /// Stopping closes the connections between requests at once, lets an exchange in flight
    /// finish (its deferred answer is still delivered), and returns once the workers exited;
    /// the server then starts again on the same port.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task StopsGracefullyAndStartsAgain()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var started = new ManualResetEventSlim();
        using var server = new TestServer(x =>
        {
            if (x.Target != "/slow")
            {
                x.Respond(200, "quick");
                return;
            }

            x.Defer();
            started.Set();
            _ = Task.Run(async () =>
            {
                await Task.Delay(300, ct);
                x.Respond(200, "late");
            }, ct);
        });
        using var idle = new RawConnection(server.Port);
        using var busy = new RawConnection(server.Port);
        idle.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("quick", idle.ReadResponse().Text);
        busy.Send("GET /slow HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.True(started.Wait(5000, ct));

        Task stop = server.StopInBackground(ct);

        Assert.True(idle.ServerClosed());
        Assert.Equal("late", busy.ReadResponse().Text);
        await stop.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(0, server.Start());
        using var again = new RawConnection(server.Port);
        again.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("quick", again.ReadResponse().Text);
        Assert.Equal(-22, server.Start());  // already running
    }

    /// <summary>
    /// A stop that reaches a busy worker with an idle connection's next request queued right
    /// behind it: the two wait in one batch of events, the stop's wake first. The stop closes
    /// the idle connection, between requests as it closes them (nothing of the new request had
    /// been read), and the event that request raised, later in the same batch, is skipped: the
    /// connection is closed and only waits for the batch's end to be freed, so acting on the
    /// event would read and answer on a connection that is gone. The held request is answered,
    /// the stop returns, and the server starts again.
    /// </summary>
    /// <remarks>
    /// The order is the kernel's: epoll reports descriptors in the order they became ready,
    /// and the worker, held in the handler, waits on nothing meanwhile. So the wake that
    /// <see cref="TestServer.Stop"/> writes at once comes before the request sent 100 ms later.
    /// One worker, so the held handler holds the idle connection's worker. On io_uring the same
    /// story runs through the ring's completions (a closed connection's poll completion is
    /// counted off, not acted on), and the test holds there too.
    /// </remarks>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SkipsTheEventOfAConnectionTheStopClosedInTheSameWake()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/hold")
            {
                entered.Set();
                _ = release.Wait(10000, ct);   // the worker itself waits: what comes meanwhile queues
            }

            x.Respond(200, x.Target);
        }, workers: 1);
        using var idle = new RawConnection(server.Port);
        idle.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("/", idle.ReadResponse().Text);
        using var holding = new RawConnection(server.Port);
        holding.Send("GET /hold HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.True(entered.Wait(5000, ct));

        Task stop = server.StopInBackground(ct);
        await Task.Delay(100, ct);                  // the stop's wake is written (then it joins the worker)
        idle.Send("GET /late HTTP/1.1\r\nHost: t\r\n\r\n");
        await Task.Delay(100, ct);                  // the request is in the socket, ready behind the wake
        release.Set();

        Assert.Equal("/hold", holding.ReadResponse().Text);
        Assert.True(idle.ServerClosed());           // closed by the stop: its request never read nor answered
        await stop.WaitAsync(TimeSpan.FromSeconds(10), ct);
        Assert.Equal(0, server.Start());
        using var again = new RawConnection(server.Port);
        again.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("/", again.ReadResponse().Text);
    }

    /// <summary>A thousand requests from many connections at once, on four workers, are all answered right.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ServesManyConnectionsAtOnce()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x => x.Respond(200, x.Target), workers: 4);
        using var client = NewClient(maxConnections: 256);

        string[] answers = await Task.WhenAll(Enumerable.Range(0, 1000)
            .Select(i => client.GetStringAsync(new Uri(server.Address, CultureInfoInvariant($"{i}")), ct)));

        for (int i = 0; i < answers.Length; i++)
        {
            Assert.Equal(CultureInfoInvariant($"/{i}"), answers[i]);
        }
    }

    /// <summary>
    /// A client that pipelines many large requests' worth of answers and reads slowly gets them
    /// all, whole and in order: the server stops reading while its output is past the
    /// high-water mark, and resumes when the socket drains. The overload is left to TCP's flow
    /// control; the persistent connection is never dropped for it.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.5-4")]
    public void KeepsOrderAndOctetsUnderBackPressure()
    {
        Platform.RequireLinuxX64();
        byte[] big = RandomBytes(1 << 20);
        using var server = new TestServer(x => x.Respond(200, big, ("X-Target", x.Target)));
        using var c = new RawConnection(server.Port, timeoutMs: 30000);
        var burst = new StringBuilder();
        for (int i = 0; i < 24; i++)
        {
            burst.Append(CultureInfoInvariant($"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n"));
        }

        c.Send(burst.ToString());
        Pause.AtLeast(200);                  // the server fills the socket and stops

        for (int i = 0; i < 24; i++)
        {
            RawResponse response = c.ReadResponse();
            Assert.Equal(CultureInfoInvariant($"/{i}"), response.Field("X-Target"));
            Assert.True(big.AsSpan().SequenceEqual(response.Body));
        }
    }

    /// <summary>An 8 MiB answer arrives whole.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SendsLargeAnswersWhole()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        byte[] big = RandomBytes(8 << 20);
        using var server = new TestServer(x => x.Respond(200, big));
        using var client = NewClient();

        byte[] received = await client.GetByteArrayAsync(server.Address, ct);

        Assert.True(big.AsSpan().SequenceEqual(received));
    }

    /// <summary>An HttpClient for a test: HTTP/1.1, a 10 s timeout so a hang fails instead.</summary>
    /// <param name="maxConnections">The most connections to the server at once.</param>
    /// <returns>The client.</returns>
    private static HttpClient NewClient(int maxConnections = 8) =>
        new(new SocketsHttpHandler { MaxConnectionsPerServer = maxConnections })
        {
            Timeout = TimeSpan.FromSeconds(10),
            DefaultRequestVersion = HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };

    /// <summary>
    /// workers 0 asks for one worker per CPU the process may run on (its affinity mask, read
    /// with sched_getaffinity): the server starts and serves. No other test leaves the count to
    /// the library.
    /// </summary>
    [Fact]
    public void RunsOneWorkerPerCpuByDefault()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 0);
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");

        Assert.Equal("ok", c.ReadResponse().Text);
    }

    /// <summary>
    /// The life-cycle calls take what C callers may hand them: httpasm_server_create without
    /// options is -EINVAL (into *error, or nowhere when error is NULL too), and destroying or
    /// closing NULL does nothing; a client whose connect fails returns NULL with error NULL.
    /// </summary>
    [Fact]
    public unsafe void TakesNullWhereTheApiAllowsIt()
    {
        Platform.RequireLinuxX64();
        int error = 0;
        Assert.Equal(0, Native.ServerCreate(null, &error));
        Assert.Equal(-22, error);                                   // -EINVAL
        Assert.Equal(0, Native.ServerCreate(null, null));
        Native.ServerDestroy(0);
        Native.ClientClose(0);

        // A port nothing listens on: the connect is refused, and there is nowhere to say so.
        using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        probe.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        ushort closed = (ushort)((IPEndPoint)probe.LocalEndPoint!).Port;
        var address = HttpAsmAddress.Loopback(closed);
        Assert.Equal(0, Native.ClientConnect(&address, 1000, null));
    }

    /// <summary>
    /// An idle timeout past what one wait can take (epoll_wait's timeout is an int of
    /// milliseconds; uint.MaxValue is 49.7 days) is waited in pieces of at most 2^31 - 1 ms: the
    /// server starts, serves, and keeps the connection.
    /// </summary>
    [Fact]
    public void TakesIdleTimeoutsPastOneWaitsRange()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"), idleMs: uint.MaxValue);
        using var c = new RawConnection(server.Port);

        for (int i = 0; i < 3; i++)
        {
            c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("ok", c.ReadResponse().Text);
        }

        Assert.True(c.QuietFor(100));
    }

    /// <summary>
    /// A client may send its request and half-close (shutdown SHUT_WR) before the answer: it
    /// finished sending, not reading. A deferred answer that comes after the half-close is
    /// still sent whole, then the connection closes (nothing more can come on it).
    /// </summary>
    [Fact]
    public void AnswersAfterTheClientHalfClosesWhileDeferred()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            x.Defer();
            _ = Task.Run(async () =>
            {
                await Task.Delay(300);
                x.Respond(200, "after the half-close");
            });
        });
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        c.ShutdownSend();

        Assert.Equal("after the half-close", c.ReadResponse().Text);
        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// A request sent while an earlier one is deferred, then the client's half-close: the
    /// second request waits in the socket (a deferred connection reads nothing more), and the
    /// end of the stream is seen behind it (EPOLLRDHUP, or io_uring's POLLRDHUP) before it is
    /// read. That end is not the end of the requests: once the deferred answer went, the
    /// second request is read and answered, and only the end read after it closes the
    /// connection. Both answers come, in order, then the close.
    /// </summary>
    /// <remarks>
    /// Until 2026-11-26 the end seen while deferred counted as read (C_PEER_DONE): the deferred
    /// answer went, the processing found nothing more in the input, and the connection closed
    /// with the second request unread in its socket (a close over unread octets resets the
    /// connection, which may cost the client the first answer too, RFC 9112 9.6).
    /// </remarks>
    [Fact]
    public void AnswersARequestThatCameWhileDeferredBeforeTheHalfClose()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x =>
        {
            if (x.Target != "/defer")
            {
                x.Respond(200, x.Target);
                return;
            }

            x.Defer();
            _ = Task.Run(async () =>
            {
                await Task.Delay(300, ct);
                x.Respond(200, "deferred");
            }, ct);
        }, workers: 1);
        using var c = new RawConnection(server.Port);

        c.Send("GET /defer HTTP/1.1\r\nHost: t\r\n\r\n");
        Pause.AtLeast(100);                          // deferred by now: the server reads nothing more
        c.Send("GET /second HTTP/1.1\r\nHost: t\r\n\r\n");
        c.ShutdownSend();                           // the end, seen while the first is deferred

        Assert.Equal("deferred", c.ReadResponse().Text);
        Assert.Equal("/second", c.ReadResponse().Text);
        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// An answer's head larger than the room the connection's output has is written whole: the
    /// room it reserves (512 octets at first) doubles until the head fits, the output growing
    /// with it. 40 fields of 1,000 octets each, about 40 KB: past the output's first 16 KiB, so
    /// the first try does not fit. (With 20 fields of 100 octets, as this test had before, the
    /// head fit the 16 KiB the output starts with at once, and the doubling never ran: the
    /// coverage report showed it, 2026-11-26.)
    /// </summary>
    [Fact]
    public void WritesHeadsLargerThanTheirFirstRoom()
    {
        Platform.RequireLinuxX64();
        (string, string)[] fields = [.. Enumerable.Range(0, 40).Select(i => ($"X-Field-{i}", new string((char)('a' + (i % 26)), 1000)))];
        using var server = new TestServer(x => x.Respond(200, "big head", fields));
        using var c = new RawConnection(server.Port);

        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse response = c.ReadResponse();

        Assert.Equal("big head", response.Text);
        Assert.All(fields, f => Assert.Equal(f.Item2, response.Field(f.Item1)));
    }

    /// <summary>
    /// A body larger than the connection's first 16 KiB of input moves the input when it grows,
    /// and every part of the request the handler sees moves with it: the method and target
    /// always, the authority and the scheme when present (an absolute-form target names both),
    /// and nothing that is absent (an HTTP/1.0 request without Host has no authority). The
    /// body is 300,000 octets, sent in pieces so the input grows several times.
    /// </summary>
    /// <param name="request">The request's head.</param>
    /// <param name="target">The target the handler must see.</param>
    /// <param name="authority">The authority (null: none).</param>
    /// <param name="scheme">The scheme (null: none).</param>
    [Theory]
    [InlineData("POST /upload?x=1 HTTP/1.0\r\nContent-Length: 300000\r\n\r\n", "/upload?x=1", null, null)]
    [InlineData("POST http://example.com:8080/upload HTTP/1.1\r\nHost: example.com:8080\r\nContent-Length: 300000\r\n\r\n",
        "http://example.com:8080/upload", "example.com:8080", "http")]
    [InlineData("POST /plain HTTP/1.1\r\nHost: h\r\nContent-Length: 300000\r\n\r\n", "/plain", "h", null)]
    public void KeepsTheRequestWholeWhenItsInputMoves(string request, string target, string? authority, string? scheme)
    {
        Platform.RequireLinuxX64();
        Exchange? seen = null;
        using var server = new TestServer(x =>
        {
            seen = x;
            x.Respond(200, x.Body.Length.ToString(CultureInfo.InvariantCulture));
        });
        using var c = new RawConnection(server.Port);

        byte[] body = RandomBytes(300_000);
        c.Send(request);
        for (int at = 0; at < body.Length; at += 50_000)
        {
            Pause.AtLeast(5);                                        // separate reads: the input grows in steps
            c.Send(body.AsSpan(at, 50_000));
        }

        Assert.Equal("300000", c.ReadResponse().Text);
        Assert.NotNull(seen);
        Assert.Equal(("POST", target, authority, scheme), (seen!.Method, seen.Target, seen.Authority, seen.Scheme));
        Assert.True(body.AsSpan().SequenceEqual(seen.Body));
    }

    /// <summary>
    /// A server stopping finishes the requests in progress: one whose body is still arriving
    /// when the stop begins is not closed as idle (only connections between requests are), and
    /// its answer goes out once the body is whole.
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task FinishesARequestWhoseBodyIsArrivingWhenTheStopBegins()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x => x.Respond(200, x.Body));
        using var c = new RawConnection(server.Port);

        c.Send("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\nhello");
        Pause.AtLeast(100);                                          // the head is read; the body waits
        Task stop = server.StopInBackground(ct);
        Pause.AtLeast(100);
        c.Send("world");

        Assert.Equal("helloworld", c.ReadResponse().Text);
        await stop.WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    /// <summary>
    /// A peer that resets while its request is arriving, or while its answer is being sent
    /// (an 8 MiB answer it stops reading), ends its connection with an error the server meets
    /// in a receive or a send - on io_uring as an operation's failed completion - and the
    /// server serves the next client as before.
    /// </summary>
    [Fact]
    public void ServesOnAfterPeersResetMidRequestAndMidAnswer()
    {
        Platform.RequireLinuxX64();
        byte[] big = RandomBytes(8 << 20);
        using var server = new TestServer(x => x.Respond(200, x.Target == "/big" ? big : "ok"u8.ToArray()), workers: 1);

        using (var midRequest = new RawConnection(server.Port))
        {
            midRequest.Send("GET / HTTP/1.1\r\nHo");
            Pause.AtLeast(50);
            midRequest.Abort();
        }

        using (var midAnswer = new RawConnection(server.Port, receiveBuffer: 16 << 10))
        {
            midAnswer.Send("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
            midAnswer.ReadSlowly(64 << 10, 16 << 10, 10);
            midAnswer.Abort();
        }

        Pause.AtLeast(100);
        using var next = new RawConnection(server.Port);
        next.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("ok", next.ReadResponse().Text);
    }

    /// <summary>
    /// Three hundred connections on one worker, each with a request, all ready at once: the
    /// requests are sent while a handler holds the worker (300 ms asleep in it), so when it
    /// returns every one of them is waiting. On io_uring that turn of the loop wants more
    /// operations than the 256-entry submission queue holds (a RECV each), so it submits the
    /// full queue and goes on filling it. All are answered, each with its own target. (Sent
    /// while the worker was free, as this test did before, they arrived over several turns, and
    /// the queue never filled: the coverage report showed it, 2026-11-26.)
    /// </summary>
    [Fact]
    public void ServesThreeHundredConnectionsAtOnce()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/busy")
            {
                Pause.AtLeast(300);                                  // the worker's thread: nothing else runs
            }

            x.Respond(200, x.Target);
        }, workers: 1);
        var connections = Enumerable.Range(0, 300).Select(_ => new RawConnection(server.Port)).ToList();
        try
        {
            using var busy = new RawConnection(server.Port);
            Pause.AtLeast(200);                                      // every connection accepted and watched
            busy.Send("GET /busy HTTP/1.1\r\nHost: t\r\n\r\n");
            Pause.AtLeast(50);                                       // the handler holds the worker
            for (int i = 0; i < connections.Count; i++)
            {
                connections[i].Send(CultureInfoInvariant($"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n"));
            }

            Assert.Equal("/busy", busy.ReadResponse().Text);
            for (int i = 0; i < connections.Count; i++)
            {
                Assert.Equal(CultureInfoInvariant($"/{i}"), connections[i].ReadResponse().Text);
            }
        }
        finally
        {
            connections.ForEach(c => c.Dispose());
        }
    }

    /// <summary>
    /// A client that resets its connection while the handler is still working on its request:
    /// the answer's send meets the reset (on io_uring, the SEND's completion carries the error)
    /// and the connection closes; the server serves the next client.
    /// </summary>
    [Fact]
    public void ServesOnWhenAPeerResetsBeforeItsAnswerIsSent()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
        {
            if (x.Target == "/slow-handler")
            {
                Pause.AtLeast(200);                                  // the reset arrives meanwhile
            }

            x.Respond(200, "answer");
        }, workers: 1);
        using (var gone = new RawConnection(server.Port))
        {
            gone.Send("GET /slow-handler HTTP/1.1\r\nHost: t\r\n\r\n");
            Pause.AtLeast(50);
            gone.Abort();
        }

        Pause.AtLeast(300);
        using var next = new RawConnection(server.Port);
        next.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("answer", next.ReadResponse().Text);
    }

    /// <summary>
    /// A stop waits HA_STOP_GRACE_MS (5 s) for exchanges in flight; one its handler never
    /// answers is then forced closed, and the stop returns: the client sees its connection
    /// closed, with no answer. The exchange stays answerable all the same (its connection is
    /// kept as a zombie, memory without a socket, until the answer): answered after the stop,
    /// with no worker left to take it, the answer waits in the worker's queue, and destroying
    /// the server frees it and the zombie (drain_queues).
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]                                  // again under glibc's checked allocator (run_heap)
    public async Task ForcesTheStopOnceItsGraceEnds()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        Exchange? held = null;
        using var server = new TestServer(x =>                      // disposed last: frees the queued
        {                                                           // answer and the zombie
            held = x;
            x.Defer();
        }, workers: 1);
        using var c = new RawConnection(server.Port, timeoutMs: 15000);
        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Pause.AtLeast(100);                                          // the handler has deferred it
        var clock = Stopwatch.StartNew();

        await server.StopInBackground(ct).WaitAsync(TimeSpan.FromSeconds(15), ct);

        Assert.InRange(clock.ElapsedMilliseconds, 4500, 10000);
        Assert.True(c.ServerClosed(1000));
        Assert.Equal(0, held!.Respond(200, "after the stop"));       // queued for a worker that is gone
    }

    /// <summary>
    /// An HTTP/2 connection owing two answers when the stop's grace ends is closed and kept as one
    /// zombie for both streams; answered only after the stop, both answers wait in the worker's
    /// queue, and destroying the server frees each detached stream with its answer and the zombie
    /// once, after the last of them (drain_queues counts conn.deferred down, as the worker's
    /// handle_completions does).
    /// </summary>
    /// <remarks>
    /// Until 2026-12-07 drain_queues freed a TCP zombie at its first queued answer: the second
    /// answer then read the freed connection and freed it again - the process aborted on glibc's
    /// double-free check, or went on with its heap corrupted - and neither detached stream was
    /// freed. No test had left two answers of one connection to the destroy (ForcesTheStopOnce-
    /// ItsGraceEnds leaves one HTTP/1.1 answer). Found in M4 step 6b, reading drain_queues for
    /// the QUIC answers it hands to hq.asm.
    /// </remarks>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]                                  // again under glibc's checked allocator (run_heap)
    public async Task FreesAnHttp2ZombieOnceAfterItsLastAnswerAtDestroy()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var held = new System.Collections.Concurrent.ConcurrentQueue<Exchange>();
        var server = new TestServer(x =>
        {
            held.Enqueue(x);
            x.Defer();
        }, workers: 1);
        try
        {
            using var c = new H2Connection(server.Port);
            c.SendRequest(1, path: "/first");
            c.SendRequest(3, path: "/second");
            Assert.True(SpinWait.SpinUntil(() => held.Count == 2, 5000), "both streams deferred");
            Pause.AtLeast(50);                                       // their handlers' Defer returned

            await server.StopInBackground(ct).WaitAsync(TimeSpan.FromSeconds(15), ct);

            foreach (Exchange x in held)
            {
                Assert.Equal(0, x.Respond(200, "after the stop"));   // both queued: no worker runs
            }
        }
        finally
        {
            server.Dispose();                                       // drain_queues: both answers, then the zombie
        }
    }

    /// <summary>
    /// An exchange the stop forced closed (after its 5 s grace) and answered only after the
    /// stop is taken by the workers of the next start: the answer waits in its worker's queue
    /// through the restart, the new worker finds it, and its connection (a zombie since the
    /// stop) is released and freed. On io_uring that connection was counted for the ring the
    /// stop closed, and the new worker, with a ring of its own, frees it all the same (the
    /// reap tells the old ring's references from its own). The server then serves as before.
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    [Trait("Heap", "checked")]                                  // again under glibc's checked allocator (run_heap)
    public async Task ReleasesAnAnswerThatOutlivedTheStopAtTheNextStart()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        Exchange? held = null;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/held")
            {
                held = x;
                x.Defer();
                return;
            }

            x.Respond(200, "served");
        }, workers: 1);
        using (var c = new RawConnection(server.Port, timeoutMs: 15000))
        {
            c.Send("GET /held HTTP/1.1\r\nHost: t\r\n\r\n");
            Pause.AtLeast(100);                                      // the handler has deferred it
            await server.StopInBackground(ct).WaitAsync(TimeSpan.FromSeconds(15), ct);
            Assert.True(c.ServerClosed(1000));
        }

        Assert.Equal(0, held!.Respond(200, "late"));                // queued: no worker runs
        Assert.Equal(0, server.Start());
        Pause.AtLeast(200);                                          // the new worker takes the answer

        using var next = new RawConnection(server.Port);
        next.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("served", next.ReadResponse().Text);
    }

    /// <summary>
    /// Pipelined requests whose answers outgrow the output while a slow reader drains it: each
    /// answer of 100,000 octets is written when the output has room again, after what was sent
    /// is dropped from its front, and when that is still not room enough the output grows. All
    /// three answers arrive whole and in order.
    /// </summary>
    [Fact]
    public void WritesPipelinedAnswersWhileTheOutputDrains()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, RandomBytes(100_000 + x.Target.Length)), workers: 1);
        using var c = new RawConnection(server.Port, receiveBuffer: 16 << 10);

        c.Send("GET /a HTTP/1.1\r\nHost: t\r\n\r\nGET /bb HTTP/1.1\r\nHost: t\r\n\r\nGET /ccc HTTP/1.1\r\nHost: t\r\n\r\n");
        Pause.AtLeast(200);                                          // the server fills what the socket takes

        foreach (string target in new[] { "/a", "/bb", "/ccc" })
        {
            Assert.True(RandomBytes(100_000 + target.Length).AsSpan().SequenceEqual(c.ReadResponse().Body), target);
        }
    }

    /// <summary>
    /// A deferred answer larger than the connection's output, coming while the client has read
    /// nothing yet: it goes behind the inline answer before it, the output growing to hold it,
    /// and both arrive whole and in order. 500,000 octets answered inline, then a deferred
    /// request answered 200 ms later with 2 MB, to a client that reads nothing for half a
    /// second.
    /// </summary>
    /// <remarks>
    /// On loopback the kernel takes the first answer whole (a connection's send buffer
    /// autotunes to about 1.3 MB from loopback's 64 KiB MSS, more than the 1 MiB past which the
    /// processing stops for back-pressure), so the output is empty again when the deferred
    /// answer comes. An output partly sent at that moment, which would be compacted first, needs
    /// a smaller send buffer than loopback gives: see tests/coverage/unreachable.tsv
    /// (output_reserve's "rare:" entry).
    /// </remarks>
    [Fact]
    [Requirement("RFC9112-9.3.2-1#3")]
    public void AppendsALargeDeferredAnswerBehindAnInlineOne()
    {
        Platform.RequireLinuxX64();
        byte[] first = RandomBytes(500_000);
        byte[] second = RandomBytes(2_000_000);
        using var server = new TestServer(x =>
        {
            if (x.Target == "/first")
            {
                x.Respond(200, first);
                return;
            }

            x.Defer();
            _ = Task.Run(async () =>
            {
                await Task.Delay(200);
                x.Respond(200, second);
            });
        }, workers: 1);
        using var c = new RawConnection(server.Port, receiveBuffer: 16 << 10);

        c.Send("GET /first HTTP/1.1\r\nHost: t\r\n\r\nGET /second HTTP/1.1\r\nHost: t\r\n\r\n");
        Pause.AtLeast(500);                                          // the deferred answer is appended meanwhile

        Assert.True(first.AsSpan().SequenceEqual(c.ReadResponse().Body), "the first answer");
        Assert.True(second.AsSpan().SequenceEqual(c.ReadResponse().Body), "the deferred answer");
    }

    /// <summary>
    /// A client pipelines a request the handler defers behind one whose 8 MiB answer stops the
    /// processing for back-pressure, then half-closes. The deferred request is processed once
    /// the large answer drained, with the peer's end possibly already read (io_uring reads it
    /// while the output waits): it is still answered, after the first, and the connection then
    /// closes (the peer is done).
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.3.2-1#3", "RFC9112-9.5-2#2")]
    public void AnswersADeferredRequestBehindALargeAnswerAfterAHalfClose()
    {
        Platform.RequireLinuxX64();
        byte[] big = RandomBytes(8 << 20);
        using var server = new TestServer(x =>
        {
            if (x.Target == "/big")
            {
                x.Respond(200, big);
                return;
            }

            x.Defer();
            _ = Task.Run(async () =>
            {
                await Task.Delay(100);
                x.Respond(200, "deferred");
            });
        }, workers: 1);
        using var c = new RawConnection(server.Port, timeoutMs: 20000, receiveBuffer: 16 << 10);

        c.Send("GET /big HTTP/1.1\r\nHost: t\r\n\r\nGET /later HTTP/1.1\r\nHost: t\r\n\r\n");
        c.ShutdownSend();
        Pause.AtLeast(300);                                          // the end arrives while the output waits

        Assert.True(big.AsSpan().SequenceEqual(c.ReadResponse().Body), "the large answer");
        Assert.Equal("deferred", c.ReadResponse().Text);
        Assert.True(c.ServerClosed(), "the peer is done: the server closes after the last answer");
    }

    /// <summary>
    /// After a closing answer the server half-closes and lingers, reading and discarding what
    /// the client still sends (a reset then could destroy the answer in the client's receive
    /// buffer, RFC 9112 9.6), but only for HA_LINGER_MS (2 s): a client that never closes its
    /// side is closed then. Octets sent during the linger are taken quietly; once it ended, the
    /// server's socket is gone and they meet a reset.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.6-6#1")]
    public void EndsTheLingerOfAClientThatNeverCloses()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "bye"));
        using var c = new RawConnection(server.Port);
        c.Send("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        var clock = Stopwatch.StartNew();

        Assert.Equal("bye", c.ReadResponse().Text);
        Assert.True(c.ServerClosed(1000), "the server's half-close");
        Assert.True(TrySend(c, new string('x', 100_000)), "a write during the linger is taken");
        // (The kernel takes the first write whatever the server does with it. Were it left unread, or its reading an end, the
        // reset would be here long before a second one.)
        while (clock.ElapsedMilliseconds < 1000)
        {
            Pause.AtLeast(10);
        }

        Assert.True(TrySend(c, "z") || clock.ElapsedMilliseconds > 1900, "a reset during the linger");
        // Past the linger by the stopwatch itself, which reads CLOCK_MONOTONIC as the server's
        // deadlines do. One sleep of the remaining time once ended early under WSL2, whose clock
        // Hyper-V's time sync steps: the assertion below then read 1630 ms (2026-11-26).
        while (clock.ElapsedMilliseconds < 2700)
        {
            Pause.AtLeast(10);
        }

        bool reset = false;
        for (int i = 0; i < 20 && !reset; i++)
        {
            reset = !TrySend(c, new string('y', 65_536));            // the first may still go; the reset follows
            Pause.AtLeast(20);
        }

        Assert.True(reset, $"still lingering {clock.ElapsedMilliseconds} ms after the answer");
    }

    /// <summary>
    /// (M5's client, C5) A client that sends on behind its connection's last answer, as fast as it can, has a turn of its worker at a time and no longer: whoever else is on that worker is answered while it sends, and its linger ends as anybody's
    /// (HA_LINGER_MS). Until 2026-12-25 the epoll backend read such a connection until its socket was empty, which it need not be before the client says so.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.6-6#1")]
    public void KeepsNoWorkerForAClientThatSendsOnBehindItsAnswer()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "ok"), workers: 1);
        byte[] much = new byte[1 << 20];
        var clock = Stopwatch.StartNew();
        var ends = new long[3];                                  // when each sender heard that its connection is gone, ms; long.MaxValue: never, in eight seconds
        using var sending = new CountdownEvent(ends.Length);
        Thread[] senders = [.. Enumerable.Range(0, ends.Length).Select(i => new Thread(() =>
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { SendTimeout = 8_000 };
            socket.Connect(IPAddress.Loopback, server.Port);
            socket.Send("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"u8);
            byte[] answer = new byte[4096];
            while (socket.Receive(answer) > 0)
            {
                // (to the server's half-close: the linger began)
            }

            sending.Signal();
            ends[i] = long.MaxValue;
            try
            {
                while (clock.ElapsedMilliseconds < 8_000)
                {
                    socket.Send(much);
                }
            }
            catch (SocketException)
            {
                ends[i] = clock.ElapsedMilliseconds;
            }
        }) { IsBackground = true })];
        foreach (Thread sender in senders)
        {
            sender.Start();
        }

        Assert.True(sending.Wait(8_000, TestContext.Current.CancellationToken), "a closing answer did not come, or not its connection's end");
        long slowest = 0;
        int answered = 0;
        using (var c = new RawConnection(server.Port))
        {
            for (long began = clock.ElapsedMilliseconds; clock.ElapsedMilliseconds < began + 1_500; answered++)
            {
                long asked = clock.ElapsedMilliseconds;
                c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal("ok", c.ReadResponse().Text);
                slowest = Math.Max(slowest, clock.ElapsedMilliseconds - asked);
            }
        }

        foreach (Thread sender in senders)
        {
            sender.Join();
        }

        Assert.True(slowest < 1_000, $"a request waited {slowest} ms beside clients that send on, {answered} were answered");
        Assert.True(ends.Max() < 7_000, $"the clients that send on were closed after {string.Join(", ", ends)} ms");
    }

    /// <summary>Octets that are the same on every run (seeded by the length).</summary>
    /// <param name="length">How many.</param>
    /// <returns>The octets.</returns>
    private static byte[] RandomBytes(int length)
    {
        byte[] data = new byte[length];
        new Random(length).NextBytes(data);
        return data;
    }

    /// <summary>Sends text in pieces of the given size, each a separate send (the socket has no delay).</summary>
    /// <param name="c">The connection.</param>
    /// <param name="text">The octets.</param>
    /// <param name="piece">The piece size; 0 sends all at once.</param>
    private static void SendInPieces(RawConnection c, string text, int piece)
    {
        if (piece == 0)
        {
            c.Send(text);
            return;
        }

        for (int i = 0; i < text.Length; i += piece)
        {
            c.Send(text.Substring(i, Math.Min(piece, text.Length - i)));
            Pause.AtLeast(1);                // a separate segment, so the server reads it apart
        }
    }

    /// <summary>Formats with the invariant culture (the analyzers require one).</summary>
    /// <param name="text">The interpolated text.</param>
    /// <returns>The string.</returns>
    private static string CultureInfoInvariant(FormattableString text) => FormattableString.Invariant(text);
}
