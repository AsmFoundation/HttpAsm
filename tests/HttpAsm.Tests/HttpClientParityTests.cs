using System.Net;
using System.Net.Http;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1) Requests and answers ordinary .NET code meets, which the handler must serve as .NET's own
/// handler does - found by probing it on 2026-12-16: a POST asking for 100-continue (refused until then: the writer owns
/// Expect), a HEAD, an interim 103 before the final answer, a request's own Host header (dropped until then).
/// </summary>
public sealed class HttpClientParityTests
{
    /// <summary>A POST with Expect: 100-continue whose server sends 100 Continue, then 200: the final answer comes back.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task AnswersAnExpectContinuePost(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var upstream = new RawUpstream((socket, _) =>
        {
            var (head, rest) = RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray());
            RawUpstream.Drain(socket, rest, RawUpstream.ContentLength(head));
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"u8.ToArray());
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{upstream.Port}/expect") { Content = new ByteArrayContent(new byte[100]) };
        request.Headers.ExpectContinue = true;

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(200, (int)response.StatusCode);
        Assert.Equal("done", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// (C5) A known method goes out in capital letters, however a program wrote it, and any other as it is written: methods are case-sensitive (RFC 9110 9.1), so a server that is asked to "post" says that it knows no such method. (.NET's own
    /// CustomMethod_SentUppercasedIfKnown; until 2026-12-25 ours sent what was written.) And whatever looks at the method sees the known one: a redirect makes a GET of a "post", an answer to "head" has no content.
    /// </summary>
    [Fact]
    public async Task SendsAKnownMethodInCapitals()
    {
        Platform.RequireLinuxX64();
        string[] written = ["get", "Head", "pOst", "put", "Delete", "options", "patch", "query", "GET", "PrOpFiNd", "custom", "getter"];
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target == "/from"
                ? UpstreamReply.Raw("HTTP/1.1 302 Found\r\nLocation: /to\r\nContent-Length: 0\r\n\r\n")
                : request.Method == "HEAD" ? UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n") : UpstreamReply.Ok(request.Method),
            async (client, origin) =>
            {
                var said = new StringBuilder();
                foreach (string method in written)
                {
                    using var request = new HttpRequestMessage(new HttpMethod(method), origin);
                    using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
                    said.AppendLine(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
                }

                using var post = new HttpRequestMessage(new HttpMethod("post"), new Uri(origin, "/from")) { Content = new StringContent("a=1") };
                using HttpResponseMessage last = await client.SendAsync(post, TestContext.Current.CancellationToken);
                return said.Append(await last.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).ToString();
            });
        Assert.Equal(["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "QUERY", "GET", "PrOpFiNd", "custom", "getter", "POST", "GET"], run.Requests.Select(request => request.Method));
    }

    /// <summary>(C5) The same over HTTP/2 and HTTP/3, where the method is a pseudo-field.</summary>
    /// <param name="version">The version, exactly.</param>
    [Theory]
    [InlineData("2.0")]
    [InlineData("3.0")]
    public async Task SendsAKnownMethodInCapitalsOverEveryProtocol(string version)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, exchange => _ = exchange.Respond(200, $"{exchange.Version} {exchange.Method}"));
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: pki.Root);
        foreach ((string written, string sent) in ((string, string)[])[("delete", "DELETE"), ("Query", "QUERY"), ("propfind", "propfind")])
        {
            using var request = new HttpRequestMessage(new HttpMethod(written), $"https://localhost:{origin.Port}/") { Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            Assert.Equal($"{version[0]}0 {sent}", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }
    }

    /// <summary>(C5) What a Digest answer signs is the method as it went out: whoever wrote "get" gets in. (.NET's handler signs the letters that the program wrote and sends others, so its answer is refused: a defect of its own, and no departure of ours.)</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="status">What the server says in the end.</param>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, HttpStatusCode.Unauthorized)]
    [InlineData(SideBySideHandler.Workers, HttpStatusCode.OK)]
    [InlineData(SideBySideHandler.Blocking, HttpStatusCode.OK)]
    public async Task SignsTheMethodThatItSends(SideBySideHandler which, HttpStatusCode status)
    {
        Platform.RequireLinuxX64();
        ProxyCases.Guard guard = ProxyCases.Asks("Digest", isProxy: false);
        using var upstream = new ScriptedUpstream(guard.Answer);
        using HttpClient client = SideBySide.Client(which, settings => settings.Credentials = guard.Right);
        using var request = new HttpRequestMessage(new HttpMethod("get"), $"http://127.0.0.1:{upstream.Port}/");
        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(status, response.StatusCode);
        Assert.All(upstream.Requests, sent => Assert.Equal("GET", sent.Method));
    }

    /// <summary>
    /// (C5) What no handler could send fails before anything is dialled, by the same exceptions as with .NET's handler and in its order: a version that is none of HTTP's; a request that says it is chunked and has no content; HTTP/1.0 with a chunked
    /// one; no URI, or a relative one; a scheme nobody speaks. An asynchronous send answers with a failed task, a synchronous one throws.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="chunked">Whether TransferEncodingChunked is set.</param>
    /// <param name="content">Whether there is a content.</param>
    /// <param name="uri">The URI; null for none.</param>
    /// <param name="expected">The exception, and the one inside it.</param>
    [Theory]
    [InlineData("0.9", true, false, null, "NotSupportedException")]
    [InlineData("1.2", false, false, "http://127.0.0.1:1/", "NotSupportedException")]
    [InlineData("2.1", false, true, "http://127.0.0.1:1/", "NotSupportedException")]
    [InlineData("4.0", false, false, "http://127.0.0.1:1/", "NotSupportedException")]
    [InlineData("1.1.0", false, false, "http://127.0.0.1:1/", "NotSupportedException")]
    [InlineData("1.1", true, false, null, "HttpRequestException Unknown InvalidOperationException")]
    [InlineData("2.0", true, false, "ftp://127.0.0.1:1/", "HttpRequestException Unknown InvalidOperationException")]
    [InlineData("1.0", true, false, "http://127.0.0.1:1/", "HttpRequestException Unknown InvalidOperationException")]
    [InlineData("1.0", true, true, null, "NotSupportedException")]
    [InlineData("1.1", false, false, null, "InvalidOperationException")]
    [InlineData("1.1", false, true, "/relative", "InvalidOperationException")]
    [InlineData("1.1", false, false, "ftp://127.0.0.1:1/", "NotSupportedException")]
    [InlineData("1.1", true, true, "http://127.0.0.1:1/", "HttpRequestException ConnectionError SocketException")]           // (nothing is wrong with it but that nobody listens there)
    public async Task RefusesWhatCannotBeSent(string version, bool chunked, bool content, string? uri, string expected)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            // (An invoker: HttpClient would look at the URI before its handler does.)
            using HttpMessageHandler handler = which == SideBySideHandler.DotNet
                ? new SocketsHttpHandler()
                : new HttpAsmHandler(new HttpAsmClientOptions { Engine = which == SideBySideHandler.Workers ? HttpAsmClientEngine.Workers : HttpAsmClientEngine.Blocking, Workers = 1 });
            using var invoker = new HttpMessageInvoker(handler, disposeHandler: false);
            foreach (bool asynchronous in new[] { true, false })
            {
                if (!asynchronous && version is "2.0")
                {
                    continue;                                               // (.NET's handler sends nothing above 1.1 synchronously, and says so first)
                }

                using var request = new HttpRequestMessage { Version = Version.Parse(version), RequestUri = uri is null ? null : new Uri(uri, UriKind.RelativeOrAbsolute), Content = content ? new StringContent("foo") : null };
                if (chunked)
                {
                    request.Headers.TransferEncodingChunked = true;
                }

                Exception failure;
                if (asynchronous)
                {
                    Task<HttpResponseMessage> sending = invoker.SendAsync(request, TestContext.Current.CancellationToken);
                    failure = await Assert.ThrowsAnyAsync<Exception>(() => sending);
                }
                else
                {
                    failure = Assert.ThrowsAny<Exception>(() => invoker.Send(request, TestContext.Current.CancellationToken));
                }

                string got = failure is HttpRequestException e ? $"{e.GetType().Name} {e.HttpRequestError} {e.InnerException?.GetType().Name}" : failure.GetType().Name;
                Assert.Equal((which, asynchronous, expected), (which, asynchronous, got));
            }
        }
    }

    /// <summary>Fields of answers: the eleven that .NET keeps with the content (but Content-Length, which every answer here has), and of the message's own some that it knows and some that it does not, with a number in the library and without.</summary>
    private static readonly string[] s_fields =
    [
        "Allow: GET", "Content-Disposition: attachment", "Content-Encoding: nobodys", "Content-Language: en", "Content-Location: /x", "Content-MD5: AAECAwQFBgcICQoLDA0ODw==", "Content-Range: bytes 0-1/2",
        "Content-Type: text/plain", "Expires: 0", "Last-Modified: Thu, 24 Dec 2026 10:00:00 GMT", "Age: 1", "ETag: \"1\"", "TE: trailers", "X-Frame-Options: DENY", "X-Request-ID: 1", "Content-Security-Policy: none",
        "X-Forwarded-For: 10.0.0.1", "Early-Data: 1", "Purpose: none", "Nobodys-Field: 1",
    ];

    /// <summary>
    /// (C5) An answer's fields stand among the message's headers or among its content's, where .NET's handler puts them, and under the names it shows: its own for a field that .NET knows, else the server's, letter for letter, whatever another
    /// answer's server wrote before. (Until 2026-12-25 the first spelling a process met stayed for the fields that the library numbers and .NET does not know.)
    /// </summary>
    [Fact]
    public async Task ShowsFieldsWhereAndAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => UpstreamReply.Ok("ok", string.Join("\r\n", s_fields.Select(field =>
        {
            int colon = field.IndexOf(':', StringComparison.Ordinal);
            string name = request.Target switch { "/lower" => field[..colon].ToLowerInvariant(), "/upper" => field[..colon].ToUpperInvariant(), _ => field[..colon] };
            return name + field[colon..];
        }))), async (client, origin) =>
        {
            var said = new StringBuilder();
            foreach (string target in (string[])["/upper", "/lower", "/written", "/upper"])
            {
                using HttpResponseMessage response = await client.GetAsync(new Uri(origin, target), TestContext.Current.CancellationToken);
                said.AppendLine(await SideBySide.DescribeAsync(response));
            }

            return said.ToString();
        });
        // (what the case is there for: both kinds of names were among them)
        Assert.Equal(4, run.Program.Split("  X-Frame-Options: DENY").Length - 1);
        Assert.Equal((2, 1, 1), (run.Program.Split("  X-FORWARDED-FOR:").Length - 1, run.Program.Split("  x-forwarded-for:").Length - 1, run.Program.Split("  X-Forwarded-For:").Length - 1));
    }

    /// <summary>(C5) HTTP/2 and HTTP/3 bring a field's name in small letters, or as a number of their own tables: the fields are sorted the same.</summary>
    /// <param name="version">The version, exactly.</param>
    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    [InlineData("3.0")]
    public async Task SortsFieldsOverEveryProtocol(string version)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        (string, string)[] fields = [.. s_fields.Select(field => field.Split(": ", 2)).Where(field => field[0] != "TE").Select(field => (field[0].ToLowerInvariant(), field[1]))];
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, exchange => _ = exchange.Respond(200, "ok", fields));
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: pki.Root);
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{origin.Port}/") { Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal((Version.Parse(version), HttpStatusCode.OK), (response.Version, response.StatusCode));
        string[] ofContent = ["allow", "content-disposition", "content-encoding", "content-language", "content-length", "content-location", "content-md5", "content-range", "content-type", "expires", "last-modified"];
        Assert.Equal(ofContent, response.Content.Headers.NonValidated.Select(field => field.Key.ToLowerInvariant()).Order(StringComparer.Ordinal));
        string[] ofMessage = [.. fields.Select(field => field.Item1).Except(ofContent).Order(StringComparer.Ordinal)];
        Assert.Equal(ofMessage, response.Headers.NonValidated.Select(field => field.Key.ToLowerInvariant()).Intersect(ofMessage).Order(StringComparer.Ordinal));
        Assert.DoesNotContain(response.Headers.NonValidated, field => ofContent.Contains(field.Key.ToLowerInvariant()));
    }

    /// <summary>(C5) A field that a program gave several values goes out as one line, its values apart as .NET's handler writes them: a User-Agent's products by a space, cookies by "; ", all others by a comma.</summary>
    [Fact]
    public async Task JoinsTheValuesOfAField()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => UpstreamReply.Ok("ok"), SideBySide.Send(origin =>
        {
            var request = new HttpRequestMessage(HttpMethod.Get, origin);
            request.Headers.UserAgent.ParseAdd("a/1 (b; c) d/2");
            request.Headers.Accept.ParseAdd("text/html, text/plain; q=0.5");
            request.Headers.Via.ParseAdd("1.1 one, 1.1 two");
            request.Headers.Add("Cookie", ["x=1", "y=2"]);
            request.Headers.Add("X-Mine", ["1", "2"]);
            return request;
        }));
        Assert.Contains("  user-agent: a/1 (b; c) d/2\n", run.Server, StringComparison.Ordinal);
        Assert.Contains("  cookie: x=1; y=2\n", run.Server, StringComparison.Ordinal);
        Assert.Contains("  via: 1.1 one, 1.1 two\n", run.Server, StringComparison.Ordinal);
        Assert.Contains("  x-mine: 1, 2\n", run.Server, StringComparison.Ordinal);
    }

    /// <summary>What programs add to a request with blanks around it, or with nothing behind the last comma, and what a server reads: a field's value ends where its blanks begin (RFC 9110 5.5).</summary>
    private static readonly (string Name, string[] Values, string Read)[] s_blanks =
    [
        ("X-Key", ["abc "], "abc"), ("X-Tabs", ["\t a \t b \t"], "a \t b"), ("X-List", ["a", ""], "a,"), ("X-Lists", ["", ""], ","), ("X-Nothing", [" "], ""), ("Cookie", ["a=1; b=2; "], "a=1; b=2;"),
        ("User-Agent", [" a/1 "], "a/1"),
    ];

    /// <summary>(C5) A value with blanks around it goes out, as with .NET's handler, and is what it is without them. (Until 2026-12-25 the library refused every such request, "an HTTP rule was broken": a key read from a file with a space behind it was
    /// enough.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SendsAValueThatHasBlanksAroundIt()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => UpstreamReply.Ok("ok"), SideBySide.Send(origin => WithBlanks(new HttpRequestMessage(HttpMethod.Post, origin) { Content = new StringContent("content") })));
        Assert.All(s_blanks, field => Assert.Equal((field.Name, field.Read), (field.Name, run.Requests[0].Header(field.Name))));
        Assert.Equal("c", run.Requests[0].Header("X-Of-Content"));
    }

    /// <summary>(C5) The same over HTTP/2 and HTTP/3, where no value may have such blanks (RFC 9113 8.2.1, RFC 9114 4.2), and with the handler's own cookies behind the program's.</summary>
    /// <param name="version">The version, exactly.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    [InlineData("3.0")]
    public async Task SendsAValueThatHasBlanksAroundItOverEveryProtocol(string version)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, exchange => _ = exchange.Respond(200, string.Join('\n', exchange.Fields.Select(field => $"{field.Name.ToLowerInvariant()}: {field.Value}|")), ("Set-Cookie", "kept=1")));
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: pki.Root);
        string read = "";
        foreach (string kept in (string[])["", "; kept=1"])
        {
            using HttpRequestMessage request = WithBlanks(new HttpRequestMessage(HttpMethod.Post, $"https://localhost:{origin.Port}/")
            {
                Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = new StringContent("content"),
            });
            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            Assert.Equal((HttpStatusCode.OK, Version.Parse(version)), (response.StatusCode, response.Version));
            read = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            Assert.All(s_blanks.Where(field => field.Name != "Cookie"), field => Assert.Contains($"{field.Name.ToLowerInvariant()}: {field.Read}|", read, StringComparison.Ordinal));
            Assert.Contains("x-of-content: c|", read, StringComparison.Ordinal);
            Assert.Contains($"cookie: a=1; b=2;{(kept.Length == 0 ? "" : " " + kept)}|", read, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// (C5) What a program says of keeping connections, in Keep-Alive and Proxy-Connection, stays with the client, over every protocol: the request goes, its server reads everything else, and the connection is kept all the same.
    /// (.NET's handler sends both over HTTP/1.1, and Keep-Alive over HTTP/2 and 3 as well, where a server may take the request for a malformed one: RFC 9113 8.2.2.)
    /// </summary>
    /// <param name="engine">Which engine sends it.</param>
    /// <param name="version">The version, exactly.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Blocking, "1.1")]
    [InlineData(HttpAsmClientEngine.Workers, "1.1")]
    [InlineData(HttpAsmClientEngine.Workers, "2.0")]
    [InlineData(HttpAsmClientEngine.Workers, "3.0")]
    public async Task KeepsToItselfWhatIsSaidOfKeepingConnections(HttpAsmClientEngine engine, string version)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, exchange => _ = exchange.Respond(200, $"{exchange.Method} " + string.Join(' ', exchange.Fields.Select(field => field.Name.ToLowerInvariant()).Where(name => name is not "host").Order())));
        using HttpClient client = SideBySide.Client(engine == HttpAsmClientEngine.Workers ? SideBySideHandler.Workers : SideBySideHandler.Blocking, root: pki.Root);
        foreach (string method in (string[])["GET", "POST"])
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), $"https://localhost:{origin.Port}/")
            {
                Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = method == "POST" ? new StringContent("content") : null,
            };
            foreach ((string name, string value) in ((string, string)[])[("Connection", "keep-alive"), ("Keep-Alive", "timeout=5, max=100"), ("keep-alive", "300"), ("Proxy-Connection", "keep-alive"), ("X-Kept", "1")])
            {
                Assert.True(request.Headers.TryAddWithoutValidation(name, value), name);
            }

            Assert.True(request.Content?.Headers.TryAddWithoutValidation("Keep-Alive", "timeout=5") ?? true);
            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            Assert.Equal((HttpStatusCode.OK, Version.Parse(version)), (response.StatusCode, response.Version));
            Assert.Equal(method == "POST" ? "POST content-length content-type x-kept" : "GET x-kept", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }
    }

    /// <summary>
    /// (C5) A request that no rule allows, or that asks for another protocol (Upgrade: an answer without a word of it would leave the program waiting for one that nobody speaks), is refused by either engine, in the same words, and its server
    /// hears nothing; the next request goes. It is the program's mistake, and no <see cref="HttpRequestError"/> of a server's: until 2026-12-25 the blocking engine called it one, InvalidResponse, for the library has the same codes for both.
    /// </summary>
    /// <param name="engine">Which engine is asked to send it.</param>
    /// <param name="name">A field's name.</param>
    /// <param name="value">Its value.</param>
    /// <param name="why">The rule, as the message words it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, "Upgrade", "websocket", "a field that only the handler may write")]
    [InlineData(HttpAsmClientEngine.Blocking, "Upgrade", "websocket", "a field that only the handler may write")]
    [InlineData(HttpAsmClientEngine.Workers, "X-Own", "a\u0001b", "a field's value has a control character")]
    [InlineData(HttpAsmClientEngine.Blocking, "X-Own", "a\u0001b", "a field's value has a control character")]
    public async Task RefusesWhatNoRequestMayHave(HttpAsmClientEngine engine, string name, string value, string why)
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using HttpClient client = SideBySide.Client(engine == HttpAsmClientEngine.Workers ? SideBySideHandler.Workers : SideBySideHandler.Blocking);
        foreach (string? content in (string?[])[null, "content"])
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{upstream.Port}/") { Content = content is null ? null : new StringContent(content) };
            Assert.True(request.Headers.TryAddWithoutValidation(name, value));
            HttpRequestException refused = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, TestContext.Current.CancellationToken));
            Assert.Equal(HttpRequestError.Unknown, refused.HttpRequestError);
            Assert.Null(refused.InnerException);
            Assert.Contains($"refused the request: an HTTP rule was broken: {why}", refused.Message, StringComparison.Ordinal);
        }

        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/after", TestContext.Current.CancellationToken));
        Assert.Equal(["/after"], upstream.Requests.Select(request => request.Target));
    }

    /// <summary>A request with every field of <see cref="s_blanks"/>, and one of its content's.</summary>
    /// <param name="request">The request.</param>
    /// <returns>The same.</returns>
    private static HttpRequestMessage WithBlanks(HttpRequestMessage request)
    {
        foreach ((string name, string[] values, _) in s_blanks)
        {
            Assert.True(request.Headers.TryAddWithoutValidation(name, values), name);
        }

        request.Content!.Headers.Add("X-Of-Content", "\t c ");
        return request;
    }

    /// <summary>
    /// (C5) What a request says of a content that is not there, or has no octets, as .NET's handler says it: an empty one its length, whatever the method; none at all "Content-Length: 0" where the method defines content or is one that
    /// the standard does not have, which may, and nothing where it is GET, HEAD, OPTIONS or DELETE. Until 2026-12-25 ours said nothing for an empty content of DELETE's, nor for any method of a program's own.
    /// </summary>
    /// <param name="method">The method.</param>
    /// <param name="content">The content, or null.</param>
    /// <param name="length">What the server reads.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("GET", null, null)]
    [InlineData("GET", "", "0")]
    [InlineData("HEAD", null, null)]
    [InlineData("OPTIONS", null, null)]
    [InlineData("OPTIONS", "", "0")]
    [InlineData("DELETE", null, null)]
    [InlineData("DELETE", "", "0")]
    [InlineData("DELETE", "why", "3")]
    [InlineData("POST", null, "0")]
    [InlineData("PUT", "", "0")]
    [InlineData("PATCH", null, "0")]
    [InlineData("PROPFIND", null, "0")]
    [InlineData("QUERY", null, "0")]
    [InlineData("QUERY", "", "0")]
    [InlineData("a-method", null, "0")]
    public async Task SaysTheLengthOfNoContent(string method, string? content, string? length)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => UpstreamReply.Ok("ok"),
            SideBySide.Send(origin => new HttpRequestMessage(new HttpMethod(method), origin) { Content = content is null ? null : new StringContent(content) }));
        Assert.Equal(length, run.Requests[0].Header("Content-Length"));
    }

    /// <summary>(C5) A TRACE has no content by its definition (RFC 9110 9.3.8), so ours says nothing of one (8.6: "SHOULD NOT"), where .NET's handler says "Content-Length: 0".</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SaysNothingOfATracesContent()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => _ => UpstreamReply.Ok("ok"), SideBySide.Send(origin => new HttpRequestMessage(HttpMethod.Trace, origin)));
            Assert.Equal((which, which == SideBySideHandler.DotNet ? "0" : null), (which, run.Requests[0].Header("Content-Length")));
        }
    }

    /// <summary>A HEAD request: the answer's Content-Length kept among the content's headers, no body read.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task AnswersAHead(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var upstream = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out var head, out List<byte> _rest))
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n"u8.ToArray());
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
        using var request = new HttpRequestMessage(HttpMethod.Head, $"http://127.0.0.1:{upstream.Port}/head");

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(200, (int)response.StatusCode);
        Assert.Equal(1234, response.Content.Headers.ContentLength);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>An interim 103 Early Hints before the final answer: the final answer comes back.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task SkipsAnEarlyHint(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var upstream = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal"u8.ToArray());
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));

        Assert.Equal("final", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/hints", TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// A method of an extension (WebDAV's PROPFIND) with a body, a 204 answer with no body, several Set-Cookie lines kept
    /// apart, and a multipart form's body with its boundary - each as .NET's handler carries it.
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task CarriesWhatEverydayCodeSends(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        var heads = new List<string>();
        using var upstream = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out var head, out var rest))
            {
                lock (heads)
                    heads.Add(head);
                RawUpstream.Drain(socket, rest, RawUpstream.ContentLength(head));
                if (head.StartsWith("PROPFIND ", StringComparison.Ordinal))
                    socket.Send("HTTP/1.1 207 Multi-Status\r\nContent-Length: 3\r\n\r\n<a>"u8.ToArray());
                else if (head.StartsWith("DELETE ", StringComparison.Ordinal))
                    socket.Send("HTTP/1.1 204 No Content\r\n\r\n"u8.ToArray());
                else if (head.StartsWith("GET ", StringComparison.Ordinal))
                    socket.Send("HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\nSet-Cookie: b=2; Path=/\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
                else
                    socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nform"u8.ToArray());
            }
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1, MaxConnectionsPerOrigin = 1 }));
        var root = $"http://127.0.0.1:{upstream.Port}";
        var token = TestContext.Current.CancellationToken;

        using var propfind = new HttpRequestMessage(new HttpMethod("PROPFIND"), root + "/dav") { Content = new StringContent("<propfind/>") };
        using (var multi = await client.SendAsync(propfind, token))
        {
            Assert.Equal(207, (int)multi.StatusCode);
            Assert.Equal("<a>", await multi.Content.ReadAsStringAsync(token));
        }
        using (var deleted = await client.DeleteAsync(root + "/item", token))
        {
            Assert.Equal(204, (int)deleted.StatusCode);
            Assert.Empty(await deleted.Content.ReadAsByteArrayAsync(token));
        }
        using (var cookies = await client.GetAsync(root + "/cookies", token))
            Assert.Equal(["a=1; Path=/", "b=2; Path=/"], cookies.Headers.GetValues("Set-Cookie"));
        using var form = new MultipartFormDataContent("boundary-xyz") { { new StringContent("value"), "field" } };
        using (var posted = await client.PostAsync(root + "/form", form, token))
            Assert.Equal("form", await posted.Content.ReadAsStringAsync(token));

        lock (heads)
        {
            Assert.StartsWith("PROPFIND /dav HTTP/1.1", heads[0]);
            Assert.Contains("multipart/form-data; boundary=\"boundary-xyz\"", heads[3]);
        }
    }

    /// <summary>A request whose own Host header names another host (virtual hosting by address): sent as given, as
    /// .NET's handler sends it.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task SendsTheRequestsOwnHost(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        string? seen = null;
        using var upstream = new RawUpstream((socket, _) =>
        {
            var (head, _) = RawUpstream.ReadHead(socket);
            seen = head;
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
        using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{upstream.Port}/virtual");
        request.Headers.Host = "virtual.example";

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(200, (int)response.StatusCode);
        Assert.NotNull(seen);
        Assert.Contains("\r\nHost: virtual.example", "\r\n" + seen);
    }
}
