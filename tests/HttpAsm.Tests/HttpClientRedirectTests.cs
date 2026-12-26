using System.Buffers;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Redirects through <see cref="HttpAsmHandler"/>, over both engines and beside .NET's handler: where an answer leads, with which method, content and fields the next request goes, when a
/// 3xx answer is the caller's own, and what a caller sees of it all. Where ours departs from .NET's on purpose, a test holds each to its own. (What the library decides, case by case, is
/// <see cref="RedirectTests"/>'.)
/// </summary>
public sealed class HttpClientRedirectTests
{
    /// <summary>The six statuses that lead on.</summary>
    private static readonly int[] s_statuses = [300, 301, 302, 303, 307, 308];

    /// <summary>The run's token.</summary>
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>A redirect.</summary>
    /// <param name="status">Its status.</param>
    /// <param name="location">Its Location, each character an octet.</param>
    /// <param name="fields">More field lines, each with its CRLF.</param>
    /// <param name="content">Its content.</param>
    /// <returns>The reply.</returns>
    internal static UpstreamReply Moved(int status, string location, string fields = "", string content = "")
    {
        using var named = new HttpResponseMessage((HttpStatusCode)status);
        return UpstreamReply.Raw($"HTTP/1.1 {status} {named.ReasonPhrase}\r\nLocation: {location}\r\nContent-Length: {content.Length}\r\n{fields}\r\n{content}");
    }

    /// <summary>The answer at the end of a redirect.</summary>
    /// <param name="request">The request, whose method says whether content may follow.</param>
    /// <returns>The reply.</returns>
    internal static UpstreamReply There(UpstreamRequest request) => request.Method == "HEAD" ? UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n") : UpstreamReply.Ok("there");

    /// <summary>The port in a target like "/from?at=:1234", for a server that names itself in a Location (<see cref="SideBySide"/> reads it as PORT in its texts).</summary>
    /// <param name="request">The request.</param>
    /// <returns>The port.</returns>
    internal static string PortIn(UpstreamRequest request) => request.Target[(request.Target.LastIndexOf(':') + 1)..];

    // ------------------------------------------------------------------------------------------------- the next request

    /// <summary>
    /// Each status with each method, without content, with none in it and with some: the next request is the one .NET's handler makes, and so is what the caller sees. (.NET's
    /// ValidateNewMethodUsedOnRedirection, and RFC 9110's table, for a test in which both were wrong would pass. "Content-Length: 0" is not compared: .NET's handler says it of empty content whatever
    /// the method, ours where the method has a use for content, RFC 9110 8.6.)
    /// </summary>
    /// <param name="status">The answer's status.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(300)]
    [InlineData(301)]
    [InlineData(302)]
    [InlineData(303)]
    [InlineData(307)]
    [InlineData(308)]
    [Requirement("RFC9110-15.4-4", "RFC9110-15.4-5", "RFC9110-15.4.2-3.1", "RFC9110-15.4.3-3.1", "RFC9110-15.4.8-1")]
    public async Task MakesTheNextRequestAsDotNetsHandlerMakesIt(int status)
    {
        Platform.RequireLinuxX64();
        string[] methods = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "MYCUSTOMMETHOD"];
        string?[] contents = [null, "", "a=1"];
        string? theirs = null;
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/from" ? Moved(status, "/to") : There(request), async (client, origin) =>
            {
                var got = new StringBuilder();
                foreach (string method in methods)
                {
                    foreach (string? content in contents)
                    {
                        using var request = new HttpRequestMessage(new HttpMethod(method), new Uri(origin, "/from")) { Content = content is null ? null : new StringContent(content) };
                        using HttpResponseMessage response = await client.SendAsync(request, Token);
                        got.AppendLine(await SideBySide.DescribeAsync(response));
                    }
                }

                return got.ToString();
            });
            string all = run.ToString().Replace("  content-length: 0\n", "", StringComparison.Ordinal);
            theirs ??= all;
            Assert.True(theirs == all, $"{which} did not do as .NET's handler.\n--- .NET's\n{theirs}--- {which}\n{all}");

            Assert.Equal(2 * methods.Length * contents.Length, run.Requests.Count);
            for (int i = 0; i < run.Requests.Count; i += 2)
            {
                (UpstreamRequest first, UpstreamRequest second) = (run.Requests[i], run.Requests[i + 1]);
                bool turns = status == 303 ? first.Method is not ("GET" or "HEAD") : status is 300 or 301 or 302 && first.Method == "POST";
                Assert.Equal(("/from", "/to"), (first.Target, second.Target));
                Assert.Equal(turns ? "GET" : first.Method, second.Method);
                Assert.Equal(turns ? [] : first.Body, second.Body);
                Assert.Equal(turns ? null : first.Header("Content-Type"), second.Header("Content-Type"));
            }
        }
    }

    /// <summary>
    /// What the program put into the request goes along to the same origin, but for its credentials, whatever the method became; what describes content goes with the content. As .NET's handler does it.
    /// </summary>
    /// <param name="status">302, which makes the POST a GET, or 307.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(302)]
    [InlineData(307)]
    [Requirement("RFC9110-15.4-5")]
    public async Task TakesTheFieldsAlongAtTheSameOrigin(int status)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target == "/from" ? Moved(status, "/to") : There(request), SideBySide.Send(origin => Laden(new Uri(origin, "/from"))));
        UpstreamRequest second = run.Requests[1];
        Assert.Equal(["shop.example", "own=1", "https://a.example/page", "https://a.example", "s3cret"],
            (string?[])[second.Header("Host"), second.Header("Cookie"), second.Header("Referer"), second.Header("Origin"), second.Header("X-Api-Key")]);
        Assert.Equal([null, null], (string?[])[second.Header("Authorization"), second.Header("Proxy-Authorization")]);
        Assert.Equal("long", second.Header(LongName));
        Assert.Equal(status == 307 ? "text/plain; charset=utf-8" : null, second.Header("Content-Type"));
    }

    /// <summary>
    /// To another origin ours leaves behind what belongs to one - the program's own Host, Cookie, Referer and Origin (RFC 9110 15.4) -, where .NET's handler sends each there: another host gets the
    /// first one's session. A field that only the program knows to be a secret goes along with both.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    [Requirement("RFC9110-15.4-5")]
    public async Task LeavesAnOriginsFieldsBehindAtAnother(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        // One server under two names: two origins.
        SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target.StartsWith("/from", StringComparison.Ordinal) ? Moved(307, $"http://localhost:{PortIn(request)}/to") : There(request),
            SideBySide.Send(origin => Laden(new Uri(origin, $"/from?at=:{origin.Port}"))));
        Assert.Contains("200 OK to POST http://localhost:PORT/to (with content)", run.Program, StringComparison.Ordinal);
        UpstreamRequest first = run.Requests[0], second = run.Requests[1];
        string[] left = [.. first.Headers.Keys.Where(name => second.Header(name) is null).Order(StringComparer.Ordinal)];
        Assert.Equal(which == SideBySideHandler.DotNet ? ["Authorization", "Proxy-Authorization"] : ["Authorization", "Cookie", "Origin", "Proxy-Authorization", "Referer"], left);
        Assert.Equal(which == SideBySideHandler.DotNet ? "shop.example" : $"localhost:{PortIn(first)}", second.Header("Host"));
        Assert.Equal("s3cret", second.Header("X-Api-Key"));
        Assert.Equal("a=1", Encoding.ASCII.GetString(second.Body));
    }

    /// <summary>
    /// A server that names itself leads to the same origin in whatever form it writes its host: an IDN's own letters, in UTF-8 or percent-encoded, where the request said its A-labels; an address in a longer form or an older one. What belongs to
    /// that origin goes along then, the session that the program set by hand above all. Another scheme, port or name is another origin still.
    /// </summary>
    /// <param name="from">The program's URI.</param>
    /// <param name="location">The Location, each character an octet.</param>
    /// <param name="same">Whether that is the request's own origin.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http://bücher.example/from", "http://b\xC3\xBC\x63her.example/to", true)]
    [InlineData("http://bücher.example/from", "http://B\xC3\x9C\x43HER.example:80/to", true)]
    [InlineData("http://bücher.example/from", "//b%C3%BCcher.example/to", true)]
    [InlineData("http://bücher.example/from", "http://xn--bcher-kva.example/to", true)]
    [InlineData("https://xn--bcher-kva.example:444/from", "https://b\xC3\xBC\x63her.example:444/to", true)]
    [InlineData("http://127.0.0.1:81/from", "http://127.1:81/to", true)]
    [InlineData("http://[2001:db8::1]/from", "http://[2001:DB8:0:0:0:0:0:1]/to", true)]
    [InlineData("http://bücher.example/from", "http://b\xC3\xBC\x63her.example:81/to", false)]
    [InlineData("http://bücher.example/from", "https://b\xC3\xBC\x63her.example/to", false)]
    [InlineData("http://bücher.example/from", "http://b\xC3\xA4\x63her.example/to", false)]
    [InlineData("http://bucher.example/from", "http://b\xC3\xBC\x63her.example/to", false)]
    [InlineData("http://127.0.0.1/from", "http://127.2/to", false)]
    [Requirement("RFC9110-15.4-5")]
    public async Task KnowsAnOriginByAnyOfItsNames(string from, string location, bool same)
    {
        Platform.RequireLinuxX64();
        var inner = new ScriptedStage(uri => uri.AbsolutePath == "/from" ? (302, Told(location)) : (200, null));
        using HttpRequestMessage request = Laden(new Uri(from));
        using HttpResponseMessage answer = await new RedirectHandler(50, inner, disableAuthOnRedirect: false).SendAsync(request, async: true, Token);
        Assert.Equal((HttpStatusCode.OK, "/to"), (answer.StatusCode, request.RequestUri!.AbsolutePath));
        foreach (string name in (string[])["Host", "Cookie", "Referer", "Origin"])
        {
            Assert.Equal((name, same), (name, request.Headers.NonValidated.Contains(name)));
        }

        Assert.True(request.Headers.NonValidated.Contains("X-Api-Key") && !request.Headers.NonValidated.Contains("Authorization"));
    }

    /// <summary>A field name of 100 letters, longer than any known one.</summary>
    private static readonly string LongName = "X-" + new string('N', 98);

    /// <summary>A POST with a field of each kind.</summary>
    /// <param name="uri">Where it goes.</param>
    /// <returns>The request.</returns>
    private static HttpRequestMessage Laden(Uri uri)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = new StringContent("a=1") };
        request.Headers.Host = "shop.example";
        request.Headers.Authorization = new AuthenticationHeaderValue("Basic", "dTpw");
        request.Headers.ProxyAuthorization = new AuthenticationHeaderValue("Basic", "cDpw");
        request.Headers.Referrer = new Uri("https://a.example/page");
        request.Headers.Add("Cookie", "own=1");
        request.Headers.Add("Origin", "https://a.example");
        request.Headers.Add("X-Api-Key", "s3cret");
        request.Headers.Add(LongName, "long");
        request.Headers.Add("Accept", ["text/html", "*/*"]);
        request.Headers.Add("If-None-Match", "\"tag\"");
        request.Content.Headers.Add("Content-Language", "en");
        return request;
    }

    /// <summary>
    /// A POST that becomes a GET says nothing of the content it lost: not that it is chunked, which .NET's handler takes back too, nor that it expects 100 (Continue) first, which .NET's still says of a
    /// request without content.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    [Requirement("RFC9110-15.4-5")]
    public async Task AGetSaysNothingOfTheContentItLost(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/from" ? Moved(302, "/to") : There(request), SideBySide.Send(origin =>
        {
            var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, "/from")) { Content = new StringContent("a=1") };
            request.Headers.TransferEncodingChunked = true;
            request.Headers.ExpectContinue = true;
            return request;
        }), settings => settings.Expect100ContinueTimeout = TimeSpan.FromMilliseconds(20));
        UpstreamRequest second = run.Requests[1];
        Assert.Equal(("GET", null, null), (second.Method, second.Header("Transfer-Encoding"), second.Header("Content-Length")));
        Assert.Equal(which == SideBySideHandler.DotNet ? "100-continue" : null, second.Header("Expect"));
    }

    /// <summary>
    /// Content after a 307 and a 308 is written a second time by the same <see cref="HttpContent"/>, whatever it is made of; one that can be read once fails there as it fails under .NET's handler,
    /// the redirect's answer gone by then. (How a content is framed that does not know its length is not compared: ours names the length of one that fits its first piece, .NET's sends it in chunks.)
    /// </summary>
    /// <param name="content">Which content (<see cref="Contents"/>).</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("form")]
    [InlineData("multipart")]
    [InlineData("stream")]
    [InlineData("stream, chunked")]
    [InlineData("written as it comes")]
    [InlineData("large")]
    [InlineData("large stream")]
    [InlineData("read once")]
    [InlineData("read once, buffered first")]
    public async Task SendsTheContentAgain(string content)
    {
        Platform.RequireLinuxX64();
        foreach (int status in (int[])[307, 308])
        {
            string? theirs = null;
            foreach (SideBySideHandler which in SideBySide.Every)
            {
                SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/from" ? Moved(status, "/to") : There(request), async (client, origin) =>
                {
                    using var request = new HttpRequestMessage(HttpMethod.Put, new Uri(origin, "/from")) { Content = Contents(content) };
                    request.Headers.TransferEncodingChunked = content == "stream, chunked" ? true : null;
                    if (content == "read once, buffered first")
                    {
                        await request.Content.LoadIntoBufferAsync(Token);                       // (what the guide says to do)
                    }

                    using HttpResponseMessage response = await client.SendAsync(request, Token);
                    return await SideBySide.DescribeAsync(response);
                });
                theirs ??= run.Program;
                Assert.Equal((which, theirs), (which, run.Program));
                byte[] sent = await Contents(content).ReadAsByteArrayAsync(Token);
                Assert.Equal((which, content == "read once" ? 1 : 2), (which, run.Requests.Count));
                Assert.All(run.Requests, request => Assert.True(sent.AsSpan().SequenceEqual(request.Body), $"{which}: {request.Body.Length} octets of {sent.Length}"));
            }

            Assert.StartsWith(content == "read once" ? "HttpRequestException" : "HTTP/1.1 200 OK to PUT http://127.0.0.1:PORT/to (with content)", theirs!, StringComparison.Ordinal);
        }
    }

    /// <summary>A large content stays behind where a POST becomes a GET, and the GET goes over the same connection. (.NET's PostAsync_RedirectWith302_LargePayload.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC9110-15.4-5")]
    public async Task LeavesALargeContentBehind()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target == "/from" ? Moved(302, "/to") : There(request),
            SideBySide.Send(origin => new HttpRequestMessage(HttpMethod.Post, new Uri(origin, "/from")) { Content = Contents("large stream") }));
        Assert.Equal([("POST", 3_000_000), ("GET", 0)], run.Requests.Select(request => (request.Method, request.Body.Length)));
        Assert.Single(run.Requests.Select(request => request.Connection).Distinct());
    }

    /// <summary>
    /// A server that redirects before it has read the content, as one can over HTTP/2, gets it whole and in order at the next hop all the same: the first sending has let go of the program's stream before the
    /// second one touches it. Two at once would read one stream from two places, and send a mix. (Over HTTP/1.1 an answer is read once the content has left.)
    /// </summary>
    /// <param name="which">Whose handler. (.NET's sends a StreamContent to its end before it looks at an answer; the blocking engine reads a content whole before it sends any.)</param>
    /// <param name="version">The HTTP version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "1.1")]
    [InlineData(SideBySideHandler.Workers, "1.1")]
    [InlineData(SideBySideHandler.Blocking, "1.1")]
    [InlineData(SideBySideHandler.DotNet, "2.0")]
    [InlineData(SideBySideHandler.Workers, "2.0")]
    public async Task ReadsAContentFromOnePlaceAtATime(SideBySideHandler which, string version)
    {
        Platform.RequireLinuxX64();
        byte[] octets = new byte[3_000_000];
        new Random(14).NextBytes(octets);
        byte[] Verdict(List<byte> content)
        {
            byte[] got = [.. content];
            return Encoding.ASCII.GetBytes(got.AsSpan().SequenceEqual(octets) ? "whole" : $"broken after {got.AsSpan().CommonPrefixLength(octets)} of {got.Length}");
        }

        using RawH2Origin? http2 = version != "2.0" ? null : new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            var contents = new Dictionary<int, List<byte>>();
            while (peer.ReadFrame() is { } frame)
            {
                if (frame.Type == H2Peer.Headers)
                {
                    contents[frame.Stream] = [];
                    if (peer.Path(frame.Stream) == "/from")
                    {
                        peer.Respond(frame.Stream, 307, [], ("location", "/to"));
                    }
                }
                else if (frame.Type == H2Peer.Data)
                {
                    contents[frame.Stream].AddRange(frame.Payload);
                    bool ends = (frame.Flags & H2Peer.EndStream) != 0;
                    if (frame.Payload.Length > 0)
                    {
                        peer.SendU32(H2Peer.WindowUpdate, 0, (uint)frame.Payload.Length);
                        if (!ends)
                        {
                            peer.SendU32(H2Peer.WindowUpdate, frame.Stream, (uint)frame.Payload.Length);
                        }
                    }

                    if (ends && peer.Path(frame.Stream) == "/to")
                    {
                        peer.Respond(frame.Stream, 200, Verdict(contents[frame.Stream]));
                    }
                }
            }
        });
        using RawUpstream? http1 = version != "1.1" ? null : new RawUpstream((socket, _) =>
        {
            byte[] buffer = new byte[65_536];
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> content))
            {
                bool first = head.StartsWith("PUT /from ", StringComparison.Ordinal);
                if (first)
                {
                    socket.Send("HTTP/1.1 307 Temporary Redirect\r\nLocation: /to\r\nContent-Length: 0\r\n\r\n"u8);
                }

                // (No octet more than are missing: whoever has read the 307 sends the next head right behind this content, and it would be gone with the content's last piece.)
                while (content.Count < octets.Length && socket.Receive(buffer, Math.Min(buffer.Length, octets.Length - content.Count), SocketFlags.None) is > 0 and int count)
                {
                    content.AddRange(buffer.AsSpan(0, count));
                }

                if (!first)
                {
                    byte[] got = Verdict(content);
                    socket.Send([.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {got.Length}\r\n\r\n"), .. got]);
                }
            }
        });
        using HttpClient client = SideBySide.Client(which);
        for (int i = 0; i < 5; i++)
        {
            using var stream = new WatchedStream(octets);
            using var request = new HttpRequestMessage(HttpMethod.Put, $"http://127.0.0.1:{http1?.Port ?? http2!.Port}/from")
            {
                Version = Version.Parse(version),
                VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Content = new StreamContent(stream, 65_536),
            };
            using HttpResponseMessage response = await client.SendAsync(request, Token);
            Assert.Equal(("whole", 0), (await response.Content.ReadAsStringAsync(Token), stream.Overlaps));
        }

        http2?.AssertNoFailures();
    }

    /// <summary>
    /// A content whose own code does not return holds back its second sending and nothing more: the request ends at the caller's word all the same, with the exception of .NET's handler and its next hop never
    /// sent; and once that code has returned, the same content goes again. (Asked of the handler itself, for HttpClient puts an exception of its own around most.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EndsAtTheCallersWordWhileItsContentIsStillWritten()
    {
        Platform.RequireLinuxX64();
        var asked = new ConcurrentQueue<string>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadFrame() is { } frame)
            {
                if (frame.Type == H2Peer.Headers)
                {
                    string path = peer.Path(frame.Stream);
                    asked.Enqueue(path);
                    if (path == "/from")
                    {
                        peer.Respond(frame.Stream, 307, [], ("location", "/to"));
                    }
                    else
                    {
                        peer.Respond(frame.Stream, 200, "there"u8.ToArray());
                    }
                }
            }
        });
        using var client = new HttpMessageInvoker(new HttpAsmHandler());
        using var content = new StuckContent();
        HttpRequestMessage Put() => new(HttpMethod.Put, $"http://127.0.0.1:{origin.Port}/from") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = content };

        using var word = new CancellationTokenSource();
        Task<HttpResponseMessage> sending = client.SendAsync(Put(), word.Token);
        await content.Stuck.WaitAsync(TimeSpan.FromSeconds(30), Token);
        await Task.Delay(100, Token);                               // (by now the redirect is read, and its next hop waits for the content)
        Assert.False(sending.IsCompleted);
        word.Cancel();
        Exception? end = await Record.ExceptionAsync(() => sending);
        Assert.Equal((typeof(TaskCanceledException), word.Token), (end?.GetType(), (end as OperationCanceledException)?.CancellationToken));
        Assert.Equal(["/from"], asked);

        content.Release();
        using HttpResponseMessage response = await client.SendAsync(Put(), Token);
        Assert.Equal((HttpStatusCode.OK, "there"), (response.StatusCode, await response.Content.ReadAsStringAsync(Token)));
        Assert.Equal(["/from", "/from", "/to"], asked);
        origin.AssertNoFailures();
    }

    /// <summary>A content of 2 MiB (more than the engine keeps to itself before it sends a request) whose code stays where it is once it has written them, until it is let go; from then on it returns.</summary>
    private sealed class StuckContent : HttpContent
    {
        /// <summary>Set once the code has written what it writes.</summary>
        private readonly TaskCompletionSource stuck = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Set once the code may return.</summary>
        private readonly TaskCompletionSource released = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Completes once the code has written what it writes.</summary>
        public Task Stuck => stuck.Task;

        /// <summary>Lets the code return, now and whenever it is called again.</summary>
        public void Release() => released.TrySetResult();

        /// <summary>Writes, and stays.</summary>
        /// <param name="stream">Where to.</param>
        /// <param name="context">Unused.</param>
        /// <returns>A task that completes once the code is let go.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            try
            {
                await stream.WriteAsync(new byte[2 << 20]);
            }
            catch (Exception)
            {
                // The answer came first and ended the upload. This code has more to do, as a program's may.
            }

            stuck.TrySetResult();
            await released.Task;
        }

        /// <summary>Tells no length.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>A stream that takes its time, and counts the reads and seeks that came while another read was under way.</summary>
    /// <param name="octets">What it reads.</param>
    private sealed class WatchedStream(byte[] octets) : Stream
    {
        /// <summary>1 while a read is under way.</summary>
        private int reading;

        /// <summary>Where the next read begins.</summary>
        private int position;

        /// <summary>How often two were at it at once.</summary>
        private int overlaps;

        /// <summary>How often two were at it at once.</summary>
        public int Overlaps => Volatile.Read(ref overlaps);

        /// <summary>Yes.</summary>
        public override bool CanRead => true;

        /// <summary>Yes: so a content over it may be sent again.</summary>
        public override bool CanSeek => true;

        /// <summary>No.</summary>
        public override bool CanWrite => false;

        /// <summary>Its octets.</summary>
        public override long Length => octets.Length;

        /// <summary>Where the next read begins; set beside a read it counts.</summary>
        public override long Position
        {
            get => position;
            set
            {
                if (Volatile.Read(ref reading) != 0)
                {
                    Interlocked.Increment(ref overlaps);
                }

                position = (int)value;
            }
        }

        /// <summary>Reads after a moment, from where the stream stood before it.</summary>
        /// <param name="buffer">The room.</param>
        /// <param name="cancellationToken">Unused: a program's stream need not look at it.</param>
        /// <returns>The octets read.</returns>
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Interlocked.Exchange(ref reading, 1) != 0)
            {
                Interlocked.Increment(ref overlaps);
            }

            int from = position, count = Math.Min(buffer.Length, octets.Length - from);
            await Task.Delay(2, CancellationToken.None);
            octets.AsMemory(from, count).CopyTo(buffer);
            position = from + count;
            Volatile.Write(ref reading, 0);
            return count;
        }

        /// <summary>Reads.</summary>
        /// <param name="buffer">The room.</param>
        /// <param name="offset">Where in it.</param>
        /// <param name="count">Its octets.</param>
        /// <returns>The octets read.</returns>
        public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        /// <summary>Moves.</summary>
        /// <param name="offset">From the beginning.</param>
        /// <param name="origin">The beginning alone.</param>
        /// <returns>The place.</returns>
        public override long Seek(long offset, SeekOrigin origin) => Position = offset;

        /// <summary>Nothing to do.</summary>
        public override void Flush()
        {
        }

        /// <summary>Refused.</summary>
        /// <param name="value">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void SetLength(long value) => throw new NotSupportedException();

        /// <summary>Refused.</summary>
        /// <param name="buffer">Unused.</param>
        /// <param name="offset">Unused.</param>
        /// <param name="count">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>A content of each kind that programs send.</summary>
    /// <param name="kind">Which.</param>
    /// <returns>The content.</returns>
    private static HttpContent Contents(string kind)
    {
        byte[] large = new byte[3_000_000];                         // (more than the 1 MiB that the workers' engine gathers before it sends any of a stream)
        new Random(5).NextBytes(large);
        return kind switch
        {
            "form" => new FormUrlEncodedContent([new("a", "1"), new("b", "2 3")]),
            "multipart" => new MultipartFormDataContent("line") { { new StringContent("one"), "a" }, { new ByteArrayContent([1, 2, 3]), "b", "file" } },
            "stream" or "stream, chunked" => new StreamContent(new MemoryStream(Encoding.ASCII.GetBytes("from a stream"))),
            "written as it comes" => new WrittenContent("written"),
            "large" => new ByteArrayContent(large),
            "large stream" => new StreamContent(new MemoryStream(large)),
            _ => new StreamContent(new OnceStream(Encoding.ASCII.GetBytes("only once"))),
        };
    }

    /// <summary>A content of a program's own that does not know its length, and can be written any number of times.</summary>
    /// <param name="text">What it writes.</param>
    private sealed class WrittenContent(string text) : HttpContent
    {
        /// <summary>Writes it.</summary>
        /// <param name="stream">Where to.</param>
        /// <param name="context">Unused.</param>
        /// <returns>When written.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            foreach (char letter in text)
            {
                await stream.WriteAsync(new[] { (byte)letter });
            }
        }

        /// <summary>Says that nobody knows the length.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>A stream without seeking, as a network's or a pipe's: read once, it is over.</summary>
    /// <param name="octets">What it reads.</param>
    private sealed class OnceStream(byte[] octets) : MemoryStream(octets)
    {
        /// <summary>No.</summary>
        public override bool CanSeek => false;
    }

    // ------------------------------------------------------------------------------------------------- where to

    /// <summary>
    /// Every form a Location comes in leads where it leads .NET's handler: absolute, without a scheme, without a host, relative to the path, a query or a fragment alone, with the request's
    /// fragment kept where it has none of its own (.NET's RetainsOriginalFragmentIfAppropriate), with letters that no URI may hold.
    /// </summary>
    /// <param name="fragment">The request's own fragment.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("")]
    [InlineData("#here")]
    [Requirement("RFC9110-10.2.2-5", "RFC9110-10.2.2-2")]
    public async Task GoesWhereALocationLeads(string fragment)
    {
        Platform.RequireLinuxX64();
        string[] locations =
        [
            "/to", "to", "./to", "../to", "../../../../to", ".", "..", "to/", "?q=1", "/to?q=1", "#there", "/to#there", "/to?q=1#there", "//127.0.0.1:PORT/to", "http://127.0.0.1:PORT/to",
            "HTTP://127.0.0.1:PORT/to", "http://127.0.0.1:PORT", "http://127.0.0.1:PORT?q=1", "http://127.0.0.1:PORT/a/./b/../to", "/to;a=b", "/to/a:b", "/%7Eto", "/t%6F", "/to%2Fx", "/to%20x", "/to x",
            "/to?q=a b", "/to?q=\"<>\"", "/to?q={1}|2", "/to?q=100%25", "/to?q='1'", "/to?q=a+b&c=d", "/to\x09x", "  /to  ", "/\xC3\xBC?\xC3\xA9", "/to?a[]=1", "/to?q=1?2",
        ];
        SideBySideRun run = await SideBySide.AgreeAsync(
            () =>
            {
                var asked = new HashSet<string>();
                return request =>
                {
                    // (a Location that leads to the request's own place is followed once here: loops have a test of their own)
                    string[] parts = request.Target.Split('/', '?');
                    return parts is ["", "a", "b", { } number, ..] && int.TryParse(number, CultureInfo.InvariantCulture, out int i) && asked.Add(number)
                        ? Moved(302, locations[i].Replace("PORT", PortIn(request), StringComparison.Ordinal))
                        : There(request);
                };
            },
            async (client, origin) =>
            {
                var got = new StringBuilder();
                for (int i = 0; i < locations.Length; i++)
                {
                    using HttpResponseMessage response = await client.GetAsync(new Uri(origin, $"/a/b/{i}?at=:{origin.Port}{fragment}"), Token);
                    got.AppendLine(CultureInfo.InvariantCulture, $"{locations[i]} -> {(int)response.StatusCode} {response.RequestMessage!.RequestUri!.AbsoluteUri}");
                }

                return got.ToString();
            });
        Assert.Equal(2 * locations.Length, run.Requests.Count);
        Assert.Contains($"/to -> 200 http://127.0.0.1:PORT/to{fragment}\n", run.Program, StringComparison.Ordinal);
        Assert.Contains("/to#there -> 200 http://127.0.0.1:PORT/to#there\n", run.Program, StringComparison.Ordinal);
    }

    /// <summary>
    /// Where ours departs in what a Location says: a letter in Latin-1 goes back to the server as the octet it sent, as browsers send it, where .NET's handler asks for the two octets it has in UTF-8; a
    /// "\" is a "/" before the query, as in browsers; and one that names a user before its host, or a scheme that is not HTTP's, is the caller's to judge, where .NET's handler goes there.
    /// </summary>
    /// <param name="location">The Location, each character an octet.</param>
    /// <param name="theirs">What .NET's handler asks for next; null: nothing.</param>
    /// <param name="ours">What ours asks for; null: the 3xx is handed back.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("/caf\xE9", "/caf%C3%A9", "/caf%E9")]
    [InlineData("/to?q=\xFC", "/to?q=%C3%BC", "/to?q=%FC")]
    [InlineData("http://user:pw@127.0.0.1:PORT/to", "/to", null)]
    [InlineData("//user@127.0.0.1:PORT/to", "/to", null)]
    [InlineData("ftp://127.0.0.1:PORT/to", "/to", null)]
    [Requirement("RFC9110-4.2.4-4")]
    public async Task DepartsWhereItIsSafer(string location, string? theirs, string? ours)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target.StartsWith("/from", StringComparison.Ordinal) ? Moved(302, location.Replace("PORT", PortIn(request), StringComparison.Ordinal)) : There(request),
                async (client, origin) =>
                {
                    using HttpResponseMessage response = await client.GetAsync(new Uri(origin, $"/from?at=:{origin.Port}"), Token);
                    return $"{(int)response.StatusCode}";
                });
            string? next = which == SideBySideHandler.DotNet ? theirs : ours;
            Assert.Equal((which, next is null ? "302" : "200"), (which, run.Program));
            Assert.Equal((which, next), (which, run.Requests.ElementAtOrDefault(1)?.Target));
        }
    }

    /// <summary>
    /// The caller reads a Location as .NET's handler tells it, letters in UTF-8 included, which many servers write there though a field's octets are Latin-1's: a program that follows redirects itself goes to the
    /// right place.
    /// </summary>
    /// <param name="location">The Location, each character an octet.</param>
    /// <param name="text">What a program reads.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("/caf\xC3\xA9", "/café")]
    [InlineData("http://b\xC3\xBC\x63her.example/\xE2\x82\xAC", "http://bücher.example/€")]
    [InlineData("/caf\xE9", "/café")]
    [InlineData("/\xC3\xA9\xE9", "/\u00C3\u00A9\u00E9")]
    [InlineData("/plain", "/plain")]
    public async Task TellsALocationAsDotNetsHandlerTellsIt(string location, string text)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => Moved(302, location), async (client, origin) =>
        {
            using HttpResponseMessage response = await client.GetAsync(origin, Token);
            return $"{response.Headers.NonValidated["Location"]} as {response.Headers.Location}, {response.Headers.Location?.IsAbsoluteUri}";
        }, settings => settings.AllowAutoRedirect = false);
        Assert.StartsWith(text + " as ", run.Program, StringComparison.Ordinal);
    }

    /// <summary>Hosts as Locations name them, for <see cref="ReadsAHostAsDotNetsHandlerReadsIt"/>: the Location, each character an octet; and where a request goes from there, null: the 302 is handed back.</summary>
    public static TheoryData<string, string?> Hosts => new()
    {
        { "http://plain.example/to", "http://plain.example/to" },
        { "http://PLAIN.Example:80/to", "http://plain.example/to" },
        { "http://plain.example:8080/to", "http://plain.example:8080/to" },
        { "http://b\xC3\xBC\x63her.example/to", "http://xn--bcher-kva.example/to" },         // UTF-8, which servers write
        { "http://B\xC3\x9C\x43HER.example/to", "http://xn--bcher-kva.example/to" },
        { "http://xn--bcher-kva.example/to", "http://xn--bcher-kva.example/to" },
        { "http://b\xFC\x63her.example/to", "http://xn--bcher-kva.example/to" },             // Latin-1
        { "http://b%C3%BCcher.example/to", "http://xn--bcher-kva.example/to" },              // RFC 3986 3.2.2; .NET's Uri does not take it (see the test)
        { "http://a_b.example/to", "http://a_b.example/to" },
        { "http://[::1]/to", "http://[::1]/to" },
        { "http://[2001:DB8:0:0::1]:81/to", "http://[2001:db8::1]:81/to" },
        { "http://1.2.3.4/to", "http://1.2.3.4/to" },
        { "http://a.example./to", "http://a.example./to" },
        { "http://a!b.example/to", null },                                                 // nobody can look that up
    };

    /// <summary>
    /// The next request's host is the one .NET's handler connects to: an IDN's A-labels, whichever octets the server wrote it in; the letters' case aside; an address in its short form. Only a percent-encoded
    /// host is one more that ours goes to, where .NET's hands the answer back, for its Uri takes none.
    /// </summary>
    /// <param name="location">The Location.</param>
    /// <param name="next">Where the next request goes; null: there is none.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Hosts))]
    public async Task ReadsAHostAsDotNetsHandlerReadsIt(string location, string? next)
    {
        Platform.RequireLinuxX64();
        Assert.Equal(location.Contains('%', StringComparison.Ordinal) ? null : next, Asked(await TheirNextAsync("http://first.example/from", location)));

        // (The text for the Location is what ResponseBuilder would make of these octets.)
        var inner = new ScriptedStage(uri => uri.AbsolutePath == "/from" ? (302, Told(location)) : (200, null));
        using HttpResponseMessage answer = await SendAsync(inner, "http://first.example/from");
        Assert.Equal(next, Asked(answer.StatusCode == HttpStatusCode.Found ? null : answer.RequestMessage!.RequestUri));

        static string? Asked(Uri? uri) =>
            uri is null ? null : $"{uri.Scheme}://{(uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost)}{(uri.IsDefaultPort ? "" : $":{uri.Port}")}{uri.PathAndQuery}";
    }

    /// <summary>
    /// A host that has no name is no place to go to, so the redirect is the caller's, its content too, whichever octets the server wrote it in: where IDNA makes a "/" or an "@" of a letter, or nothing of all of
    /// them, and where a label is too long for one. .NET's Uri parses such a host and throws once it is asked for its name, which is at the next hop: its handler fails there with what no caller of a client expects,
    /// the redirect's answer already gone. (A percent-encoded one its Uri does not take, so that it hands that answer back too.)
    /// </summary>
    /// <param name="host">The host in its own letters: a "/" and an "@" as wide as CJK letters, a soft hyphen, and 60 letters that as an A-label would be more than 63.</param>
    /// <param name="theirs">What .NET's handler throws for one in UTF-8.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("a\uFF0Fb.example", typeof(UriFormatException))]
    [InlineData("a\uFF20b.example", typeof(UriFormatException))]
    [InlineData("\u00AD", typeof(UriFormatException))]
    [InlineData("üüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüü.example", typeof(HttpRequestException))]
    public async Task HandsBackAHostThatHasNoName(string host, Type theirs)
    {
        Platform.RequireLinuxX64();
        string raw = $"http://{Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(host))}/to", encoded = $"http://{Uri.EscapeDataString(host)}/to";
        await Assert.ThrowsAsync(theirs, () => TheirNextAsync("http://first.example/from", raw));
        Assert.Null(await TheirNextAsync("http://first.example/from", encoded));
        foreach (string location in (string[])[raw, encoded])
        {
            foreach (SideBySideHandler which in (SideBySideHandler[])[SideBySideHandler.Workers, SideBySideHandler.Blocking])
            {
                SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/from" ? Moved(302, location, content: "over there") : There(request), SideBySide.Get("/from"));
                Assert.StartsWith("HTTP/1.1 302 ", run.Program, StringComparison.Ordinal);
                Assert.EndsWith("its content: \"over there\"", run.Program, StringComparison.Ordinal);
                Assert.Single(run.Requests);
            }
        }
    }

    /// <summary>Where .NET's handler goes from a 302. It can be told where to connect: whatever host it asks for, it reaches a server of this test's. (Ours cannot, so its stage runs over one that answers from
    /// here, <see cref="ScriptedStage"/>.)</summary>
    /// <param name="from">The program's URI; its path is "/from".</param>
    /// <param name="location">The Location, each character an octet.</param>
    /// <returns>The URI it asked for then; null where it handed the 302 back.</returns>
    private static async Task<Uri?> TheirNextAsync(string from, string location)
    {
        using var upstream = new ScriptedUpstream(request => request.Target == "/from" ? Moved(302, location) : There(request));
        using var client = new HttpClient(new SocketsHttpHandler
        {
            ConnectCallback = async (context, token) =>
            {
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                await socket.ConnectAsync(IPAddress.Loopback, upstream.Port, token);
                return new NetworkStream(socket, ownsSocket: true);
            },
        });
        using HttpResponseMessage response = await client.GetAsync(from, Token);
        return response.StatusCode == HttpStatusCode.Found ? null : response.RequestMessage!.RequestUri;
    }

    /// <summary>A Location's text as a response tells it.</summary>
    /// <param name="octets">Its octets, a character each.</param>
    /// <returns>The text: UTF-8 where the octets are.</returns>
    private static string Told(string octets)
    {
        byte[] bytes = Encoding.Latin1.GetBytes(octets);
        return System.Text.Unicode.Utf8.IsValid(bytes) ? Encoding.UTF8.GetString(bytes) : octets;
    }

    /// <summary>
    /// A link-local address keeps its zone while a redirect stays there: no server can name one, and without it there is no way back. .NET's handler loses it where it puts the request's fragment behind the
    /// next URI, and where the server names itself. And a user in the program's own URI does not stay in it, where .NET's keeps it. (Neither was ever sent.)
    /// </summary>
    /// <param name="from">The program's URI.</param>
    /// <param name="location">The Location.</param>
    /// <param name="next">The next URI.</param>
    /// <param name="theirs">.NET's, where ours departs; null: the same.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http://[fe80::1%25eth0]/from", "/to", "http://[fe80::1%25eth0]/to", null)]
    [InlineData("http://[fe80::1%25eth0]:81/from#here", "to", "http://[fe80::1%25eth0]:81/to#here", "http://[fe80::1]:81/to#here")]
    [InlineData("http://[fe80::1%25eth0]/from", "http://[fe80::1]/to", "http://[fe80::1%25eth0]/to", "http://[fe80::1]/to")]
    [InlineData("http://[fe80::1%25eth0]/from", "http://[FE80:0:0:0:0:0:0:1]:80/to", "http://[fe80::1%25eth0]/to", "http://[fe80::1]/to")]
    [InlineData("http://[fe80::1%25eth0]/from", "http://[fe80::2]/to", "http://[fe80::2]/to", null)]
    [InlineData("http://[fe80::1%25eth0]/from", "http://[fe80::1]:81/to", "http://[fe80::1]:81/to", null)]
    [InlineData("http://user:pw@a.example/from", "/to", "http://a.example/to", "http://user:pw@a.example/to")]
    public async Task KeepsWhatOnlyTheProgramKnows(string from, string location, string next, string? theirs)
    {
        Platform.RequireLinuxX64();
        var inner = new ScriptedStage(uri => uri.AbsolutePath == "/from" ? (302, location) : (200, null));
        using HttpResponseMessage answer = await SendAsync(inner, from);
        Assert.Equal([Whole(new Uri(from)), Whole(new Uri(next))], inner.Asked.Select(Whole));
        Assert.Equal(Whole(new Uri(theirs ?? next)), Whole((await TheirNextAsync(from, location))!));

        // (AbsoluteUri leaves a zone out, DnsSafeHost has it)
        static string Whole(Uri uri) => $"{uri.AbsoluteUri} at {uri.DnsSafeHost}";
    }

    /// <summary>A stage that answers from a script, in the place of the connection's.</summary>
    /// <param name="answer">Says for a URI the status, and the Location or null.</param>
    private sealed class ScriptedStage(Func<Uri, (int Status, string? Location)> answer) : HttpMessageHandlerStage
    {
        /// <summary>The URIs it was asked for, in order.</summary>
        public List<Uri> Asked { get; } = [];

        /// <summary>Answers.</summary>
        /// <param name="request">The request.</param>
        /// <param name="async">Unused.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>The answer.</returns>
        internal override ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken)
        {
            Asked.Add(request.RequestUri!);
            (int status, string? location) = answer(request.RequestUri!);
            var response = new HttpResponseMessage((HttpStatusCode)status) { RequestMessage = request };
            if (location is not null)
            {
                response.Headers.TryAddWithoutValidation("Location", location);
            }

            return new(response);
        }
    }

    /// <summary>A GET through the redirects' stage alone.</summary>
    /// <param name="inner">What answers.</param>
    /// <param name="uri">The URI.</param>
    /// <returns>The answer.</returns>
    private static async Task<HttpResponseMessage> SendAsync(HttpMessageHandlerStage inner, string uri) =>
        await new RedirectHandler(50, inner, disableAuthOnRedirect: false).SendAsync(new HttpRequestMessage(HttpMethod.Get, uri), async: true, Token);

    /// <summary>A Location of 60,000 octets, which nearly fills the 64 KiB an answer's fields may take, is followed; the stage's room for it comes from the pool, not from the stack.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task FollowsAVeryLongLocation()
    {
        Platform.RequireLinuxX64();
        string query = new('q', 60_000);
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target == "/from" ? Moved(302, $"/to?{query}") : There(request), SideBySide.Get("/from"));
        Assert.Equal($"/to?{query}", run.Requests[1].Target);
    }

    /// <summary>
    /// The room that a long redirect takes from the pool goes back there: a server whose Locations are long costs no garbage. (Over a stage from a script nothing leaves the test's thread, and to one thread the
    /// pool gives the array that it gave back last, unless a collection came between: so once in a hundred tries is enough.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GivesALongRedirectsRoomBack()
    {
        Platform.RequireLinuxX64();
        string location = "/to?" + new string('x', 10_000);                         // (some 30,000 octets of room, for each may become three)
        var stages = new RedirectHandler(50, new ScriptedStage(uri => uri.AbsolutePath == "/from" ? (302, location) : (200, null)), disableAuthOnRedirect: false);
        bool cameBack = false;
        for (int i = 0; i < 100 && !cameBack; i++)
        {
            byte[] room = ArrayPool<byte>.Shared.Rent(32_768);
            room[0] = 0;
            ArrayPool<byte>.Shared.Return(room);
            ValueTask<HttpResponseMessage> sending = stages.SendAsync(new HttpRequestMessage(HttpMethod.Get, "http://a.example/from"), async: true, Token);
            Assert.True(sending.IsCompletedSuccessfully);
            byte[] next = ArrayPool<byte>.Shared.Rent(32_768);
            ArrayPool<byte>.Shared.Return(next);

            // (the request's URI, and the next one behind it: this is the array that was used)
            cameBack = room.AsSpan().StartsWith("http://a.example/fromhttp://a.example/to?xxx"u8) && ReferenceEquals(room, next);
            using HttpResponseMessage answer = await sending;
            Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        }

        Assert.True(cameBack, "the array that a redirect used was never there again");
    }

    // ------------------------------------------------------------------------------------------------- when not

    /// <summary>Answers that lead nowhere are the caller's as they came: a redirect without a Location, or with an empty one; and any other status, whatever its Location says.</summary>
    /// <param name="answer">The answer.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("HTTP/1.1 302 Found\r\nContent-Length: 2\r\n\r\nno")]
    [InlineData("HTTP/1.1 302 Found\r\nLocation:\r\nContent-Length: 2\r\n\r\nno")]
    [InlineData("HTTP/1.1 302 Found\r\nLocation:   \r\nContent-Length: 2\r\n\r\nno")]
    [InlineData("HTTP/1.1 200 OK\r\nLocation: /to\r\nContent-Length: 2\r\n\r\nno")]
    [InlineData("HTTP/1.1 201 Created\r\nLocation: /to\r\nContent-Length: 2\r\n\r\nno")]
    [InlineData("HTTP/1.1 304 Not Modified\r\nLocation: /to\r\n\r\n")]
    [InlineData("HTTP/1.1 305 Use Proxy\r\nLocation: /to\r\nContent-Length: 2\r\n\r\nno")]
    [InlineData("HTTP/1.1 306 Unused\r\nLocation: /to\r\nContent-Length: 2\r\n\r\nno")]
    [InlineData("HTTP/1.1 400 Bad Request\r\nLocation: /to\r\nContent-Length: 2\r\n\r\nno")]
    [InlineData("HTTP/1.1 401 Unauthorized\r\nLocation: /to\r\nContent-Length: 2\r\n\r\nno")]
    [InlineData("HTTP/1.1 503 Service Unavailable\r\nLocation: /to\r\nContent-Length: 2\r\n\r\nno")]
    public async Task HandsBackWhatLeadsNowhere(string answer)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => UpstreamReply.Raw(answer), SideBySide.Get("/from#here"));
        Assert.Single(run.Requests);
        Assert.StartsWith($"HTTP/1.1 {answer[9..12]}", run.Program, StringComparison.Ordinal);
    }

    /// <summary>Of several Location fields the first counts, for both; what a server means by two of them nobody knows.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TakesTheFirstOfTwoLocations()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            foreach ((string first, string next) in ((string, string)[])[("/to\xC3\xA9", "/to%C3%A9"), ("/to", "/to")])
            {
                SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/from" ? Moved(302, first, "Location: /other\xE9\r\n") : There(request), SideBySide.Get("/from"));
                Assert.Equal((which, next), (which, run.Requests.ElementAtOrDefault(1)?.Target));
            }
        }
    }

    /// <summary>As many redirects are followed as the setting says, 50 where nobody set it; past them the last 3xx is the caller's, its content too, and no exception. (.NET's
    /// MaxAutomaticRedirectionsNServerHops.)</summary>
    /// <param name="most">The setting.</param>
    /// <param name="hops">How many the server has.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(1, 1)]
    [InlineData(1, 2)]
    [InlineData(3, 2)]
    [InlineData(3, 3)]
    [InlineData(3, 4)]
    [InlineData(null, 50)]
    [InlineData(null, 51)]
    [InlineData(int.MaxValue, 60)]
    [Requirement("RFC9110-15.4-7")]
    public async Task StopsAfterSoManyRedirects(int? most, int hops)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => int.Parse(request.Target.AsSpan(1), CultureInfo.InvariantCulture) is > 0 and int n ? Moved(302, $"/{n - 1}", content: $"{n} to go") : There(request),
            SideBySide.Get($"/{hops}"), settings => settings.MaxAutomaticRedirections = most ?? settings.MaxAutomaticRedirections);
        int followed = Math.Min(hops, most ?? 50);
        Assert.Equal(followed + 1, run.Requests.Count);
        Assert.Contains(followed == hops ? "\"there\"" : $"\"{hops - followed} to go\"", run.Program, StringComparison.Ordinal);
    }

    /// <summary>With redirects off (<see cref="HttpAsmClientOptions.MaxRedirects"/> 0) each of the six is the caller's.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task FollowsNoneWhenAskedNotTo()
    {
        Platform.RequireLinuxX64();
        foreach (int status in s_statuses)
        {
            SideBySideRun run = await SideBySide.AgreeAsync(_ => Moved(status, "/to", content: "over there"), SideBySide.Get("/from"), settings => settings.AllowAutoRedirect = false);
            Assert.Single(run.Requests);
            Assert.Contains("Location: /to", run.Program, StringComparison.Ordinal);
            Assert.Contains("\"over there\"", run.Program, StringComparison.Ordinal);
        }
    }

    // ------------------------------------------------------------------------------------------------- what becomes of the answers

    /// <summary>A caller that blocks its thread (<see cref="HttpClient.Send(HttpRequestMessage)"/>) follows redirects too, content and all.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task FollowsForACallerThatBlocks()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target == "/there" ? There(request) : Moved(request.Target == "/from" ? 307 : 303, request.Target == "/from" ? "/on" : "/there"),
            (client, origin) => Task.Run(async () =>
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, "/from")) { Content = new StringContent("a=1") };
                using HttpResponseMessage response = client.Send(request, Token);
                return await SideBySide.DescribeAsync(response);
            }));
        Assert.Equal(["POST /from", "POST /on", "GET /there"], run.Requests.Select(request => $"{request.Method} {request.Target}"));
    }

    /// <summary>A redirect's own content is dropped and its connection used again, hop after hop.</summary>
    /// <param name="which">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task GoesOnOverTheSameConnection(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.RunAsync(which, () => request => int.Parse(request.Target.AsSpan(1), CultureInfo.InvariantCulture) switch
        {
            0 => There(request),
            1 => UpstreamReply.Raw("HTTP/1.1 302 Found\r\nLocation: /0\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ngone\r\n0\r\n\r\n"),
            int n => Moved(302, $"/{n - 1}", content: new string('x', n * 100)),
        }, SideBySide.Get("/20"));
        Assert.Equal(21, run.Requests.Count);
        Assert.All(run.Requests, request => Assert.Equal(1, request.Connection));
    }

    /// <summary>A redirect whose content never ends is not waited for: the next request goes on another connection, at once. (The blocking engine reads every answer whole first.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WaitsForNoRedirectsContent()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.RunAsync(SideBySideHandler.Workers, () => request => request.Target == "/from" ? UpstreamReply.Raw("HTTP/1.1 302 Found\r\nLocation: /to\r\nContent-Length: 1000\r\n\r\nand then") : There(request),
            SideBySide.Get("/from"));
        Assert.Contains("\"there\"", run.Program, StringComparison.Ordinal);
        Assert.Equal([1, 2], run.Requests.Select(request => request.Connection));
    }

    /// <summary>A failure at a later hop is the request's failure, as at the first: a server that hangs up, one that is not there. (Each handler asks again as often as it always does: .NET's three
    /// times more, ours once.)</summary>
    /// <param name="hangsUp">The next server is there and closes the connection without an answer; else nobody listens at its port.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FailsWhereALaterHopFails(bool hangsUp)
    {
        Platform.RequireLinuxX64();
        int closed = ScriptedUpstream.ClosedPort();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/from" ? Moved(302, hangsUp ? "/to" : $"http://127.0.0.1:{closed}/to") : UpstreamReply.Hangup, async (client, origin) =>
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, "/from"));
                HttpRequestException failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Token));
                return $"{SideBySide.Describe(failure)} at {request.RequestUri!.AbsolutePath}";
            });
            Assert.Equal((which, $"HttpRequestException: {(hangsUp ? HttpRequestError.ResponseEnded : HttpRequestError.ConnectionError)} at /to"), (which, run.Program));
        }
    }

    /// <summary>A token that was cancelled while the redirect came is asked before the next hop: nobody waits for that request any more, so no server carries it out.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task SendsNoHopThatNobodyWaitsFor(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(Token);
        SideBySideRun run = await SideBySide.RunAsync(which, () => request =>
        {
            if (request.Target == "/from")
            {
                source.Cancel();
                Pause.AtLeast(50);
            }

            return request.Target == "/from" ? Moved(303, "/to") : There(request);
        }, async (client, origin) =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(origin, "/from")) { Content = new StringContent("a=1") };
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.SendAsync(request, source.Token));
            await Task.Delay(100, Token);
            return "";
        });
        Assert.Equal(["/from"], run.Requests.Select(request => request.Target));

        // The same over an engine from a script, where the moment between the two is certain: through the stage as it is with credentials under it, and as it is without.
        foreach (bool alone in (bool[])[true, false])
        {
            using var between = new CancellationTokenSource();
            using var engine = new ScriptedEngine(_ =>
            {
                between.Cancel();
                return (302, "/to");
            });
            using var connection = new HttpConnectionHandler(engine, new HostResolver(), proxy: null, proxyCredentials: null);
            var redirects = new RedirectHandler(50, connection, disableAuthOnRedirect: false);
            HttpMessageHandlerStage stages = alone ? redirects : new AnswerStage(connection, redirects, new DecompressionHandler(DecompressionMethods.All, chosen: false, redirects));
            await Assert.ThrowsAsync<TaskCanceledException>(async () => await stages.SendAsync(new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1/from"), async: true, between.Token));
            Assert.Single(engine.Asked);
        }
    }

    /// <summary>An engine that answers from a script, for what the stages do between two exchanges.</summary>
    /// <param name="answer">Says for a URI the status, and the Location or null.</param>
    /// <param name="content">The answers' content; null for none.</param>
    private sealed class ScriptedEngine(Func<Uri, (int Status, string? Location)> answer, HttpContent? content = null) : EngineOfATest
    {
        /// <summary>What answers.</summary>
        private readonly ScriptedStage stage = new(answer);

        /// <summary>The URIs it was asked for, in order.</summary>
        public List<Uri> Asked => stage.Asked;

        /// <summary>Answers.</summary>
        /// <param name="request">The request.</param>
        /// <param name="origin">Unused.</param>
        /// <param name="pool">Unused.</param>
        /// <param name="hop">Unused.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>The answer.</returns>
        public override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, OriginPool pool, RequestHop? hop, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = await stage.SendAsync(request, async: true, cancellationToken);
            response.Content = content ?? response.Content;
            return response;
        }
    }

    /// <summary>A token cancelled, a timeout that passes, a client disposed while a later hop waits: the request ends then, as at the first hop.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="by">What ends it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "token")]
    [InlineData(SideBySideHandler.DotNet, "timeout")]
    [InlineData(SideBySideHandler.DotNet, "disposal")]
    [InlineData(SideBySideHandler.Workers, "token")]
    [InlineData(SideBySideHandler.Workers, "timeout")]
    [InlineData(SideBySideHandler.Workers, "disposal")]
    [InlineData(SideBySideHandler.Blocking, "token")]
    [InlineData(SideBySideHandler.Blocking, "timeout")]
    [InlineData(SideBySideHandler.Blocking, "disposal")]
    public async Task EndsAtTheCallersWordAtALaterHop(SideBySideHandler which, string by)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/from" ? Moved(302, "/to") : UpstreamReply.Quiet, async (client, origin) =>
        {
            if (by == "timeout")
            {
                client.Timeout = TimeSpan.FromMilliseconds(500);
            }

            using var source = CancellationTokenSource.CreateLinkedTokenSource(Token);
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, "/from"));
            Task<HttpResponseMessage> sending = client.SendAsync(request, source.Token);
            while (request.RequestUri!.AbsolutePath != "/to")
            {
                Assert.False(sending.IsCompleted, "it ended at the first hop");
                await Task.Delay(1, Token);
            }

            if (by == "token")
            {
                await source.CancelAsync();
            }
            else if (by == "disposal")
            {
                client.Dispose();
            }

            // (HttpClient's exception, with a TimeoutException inside where its own time ran out)
            Exception end = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
            return $"{SideBySide.Describe(end)}{(end.InnerException is TimeoutException ? ", TimeoutException" : "")}";
        });
        Assert.Equal(by == "timeout" ? "TaskCanceledException, TimeoutException" : "TaskCanceledException", run.Program);
    }

    // ------------------------------------------------------------------------------------------------- with the other stages, and TLS

    /// <summary>A redirect's content is nobody's to read, so nobody decodes it: one that is not what its Content-Encoding says stands in no request's way, and the last answer's is decoded.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task DecodesNoRedirectsContent()
    {
        Platform.RequireLinuxX64();
        byte[] coded = CodedContent.Code("gzip", Encoding.ASCII.GetBytes("there, in full"));
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target == "/from"
                ? Moved(302, "/to", "Content-Encoding: gzip\r\n", "no gzip at all")
                : new UpstreamReply([.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {coded.Length}\r\n\r\n"), .. coded]),
            SideBySide.Get("/from"), settings => settings.AutomaticDecompression = DecompressionMethods.GZip);
        Assert.Contains("its content: \"there, in full\"", run.Program, StringComparison.Ordinal);
        Assert.Equal(["gzip", "gzip"], run.Requests.Select(request => request.Header("Accept-Encoding")));
    }

    /// <summary>
    /// An answer may be a redirect and coded at once: where the program gets it, its content is decoded as any answer's is - behind the last redirect that may be followed, without a Location, where none is followed -, and the one before it was
    /// not. By .NET's rule, where a program chose the codings, and by ours, where nobody did.
    /// </summary>
    /// <param name="most">The setting; 0: none is followed.</param>
    /// <param name="target">Where the first request goes.</param>
    /// <param name="requests">What the server is asked for.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(1, "/from", "/from /again")]
    [InlineData(50, "/nowhere", "/nowhere")]
    [InlineData(0, "/from", "/from")]
    public async Task DecodesARedirectThatIsTheCallers(int most, string target, string requests)
    {
        Platform.RequireLinuxX64();
        UpstreamReply Coded(UpstreamRequest request)
        {
            byte[] coded = CodedContent.Code("gzip", Encoding.ASCII.GetBytes($"moved, says {request.Target}"));
            string location = request.Target switch { "/from" => "Location: /again\r\n", "/again" => "Location: /to\r\n", _ => "" };
            return new UpstreamReply([.. Encoding.ASCII.GetBytes($"HTTP/1.1 302 Found\r\n{location}Content-Encoding: gzip\r\nContent-Length: {coded.Length}\r\n\r\n"), .. coded]);
        }

        string last = requests.Split(' ')[^1];
        SideBySideRun run = await SideBySide.AgreeAsync(Coded, SideBySide.Get(target), settings =>
        {
            settings.AllowAutoRedirect = most > 0;
            settings.MaxAutomaticRedirections = Math.Max(most, 1);
            settings.AutomaticDecompression = DecompressionMethods.GZip;
        });
        Assert.Equal(requests, string.Join(' ', run.Requests.Select(request => request.Target)));
        Assert.Contains($"its content: \"moved, says {last}\"", run.Program, StringComparison.Ordinal);

        foreach (HttpAsmClientEngine engine in new[] { HttpAsmClientEngine.Workers, HttpAsmClientEngine.Blocking })
        {
            using var upstream = new ScriptedUpstream(Coded);
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1, MaxRedirects = most }));
            using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{upstream.Port}{target}", Token);
            Assert.Equal((HttpStatusCode.Found, $"moved, says {last}"), (response.StatusCode, await response.Content.ReadAsStringAsync(Token)));
            Assert.Equal(requests, string.Join(' ', upstream.Requests.Select(request => request.Target)));
            Assert.All(upstream.Requests, request => Assert.Contains("gzip", request.Header("Accept-Encoding"), StringComparison.Ordinal));
            Assert.False(response.Content.Headers.NonValidated.Contains("Content-Encoding"));
        }
    }

    /// <summary>
    /// The stage asks an answer's builder whether it is coded (<see cref="AnswerMessage.IsCoded"/>); of a message that no builder of ours made it knows nothing, so it reads that one's headers: coded, it is decoded, and a plain one is left as
    /// it is.
    /// </summary>
    /// <param name="coded">Whether the answer is coded.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LooksAtAMessageThatNobodyNoted(bool coded)
    {
        Platform.RequireLinuxX64();
        var content = new ByteArrayContent(coded ? CodedContent.Code("gzip", "there"u8.ToArray()) : "there"u8.ToArray());
        if (coded)
        {
            content.Headers.ContentEncoding.Add("gzip");
        }

        using var engine = new ScriptedEngine(_ => (200, null), content);
        using var connection = new HttpConnectionHandler(engine, new HostResolver(), proxy: null, proxyCredentials: null);
        var stage = new AnswerStage(connection, redirects: null, new DecompressionHandler(DecompressionMethods.All, chosen: false, connection));
        using HttpResponseMessage response = await stage.SendAsync(new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1/"), async: true, Token);
        Assert.Equal("there", await response.Content.ReadAsStringAsync(Token));
        Assert.Equal(!coded, ReferenceEquals(content, response.Content));
    }

    /// <summary>
    /// A challenge at the place a redirect led to is answered with credentials that are for that place, and with no others: whoever could redirect a request would have the password else. (.NET's
    /// CredentialIsNetworkCredentialUriRedirect and CredentialIsCredentialCacheUriRedirect.) A challenge before the redirect is answered with either.
    /// </summary>
    /// <param name="credentials">Which credentials the handler has.</param>
    /// <param name="expected">What each request was sent with, "-" for no Authorization.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NetworkCredential", "/from - /from Basic dTpw /to -")]
    [InlineData("CredentialCache", "/from - /from Basic dTpw /to - /to Basic dTpw")]
    public async Task GivesNoPasswordToAPlaceItIsNotFor(string credentials, string expected)
    {
        Platform.RequireLinuxX64();
        var user = new NetworkCredential("u", "p");
        CredentialCache? cache = null;                              // (one for each run: a run's server may get the port that the last one's had, and a cache takes a place once)
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Header("Authorization") is null
                ? UpstreamReply.Raw("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\n\r\n")
                : request.Target == "/from" ? Moved(302, "/to") : There(request),
            async (client, origin) =>
            {
                cache?.Add(origin, "Basic", user);
                using HttpResponseMessage response = await client.GetAsync(new Uri(origin, "/from"), Token);
                return await SideBySide.DescribeAsync(response);
            }, settings => settings.Credentials = credentials == "CredentialCache" ? (cache = new CredentialCache()) : user);
        Assert.Equal(expected, string.Join(" ", run.Requests.Select(request => $"{request.Target} {request.Header("Authorization") ?? "-"}")));
        Assert.StartsWith(credentials == "CredentialCache" ? "HTTP/1.1 200 OK to GET http://127.0.0.1:PORT/to" : "HTTP/1.1 401 Unauthorized to GET http://127.0.0.1:PORT/to", run.Program, StringComparison.Ordinal);
    }

    /// <summary>
    /// A credential that names no place is for the first hop alone (<see cref="RequestMarks.CredentialsWithheld"/>, .NET's disableAuthOnRedirect), whatever the redirect; one out of a <see cref="CredentialCache"/>, tied to
    /// its place, may answer at any; and a handler without credentials leaves no mark. Nor does a request that was not redirected.
    /// </summary>
    /// <param name="credentials">Which credentials the handler has.</param>
    /// <param name="withheld">Whether they are the first hop's alone.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("none", false)]
    [InlineData("NetworkCredential", true)]
    [InlineData("CredentialCache", false)]
    [InlineData("one of the program's own", true)]
    public async Task WithholdsCredentialsThatNameNoPlace(string credentials, bool withheld)
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(request => request.Target == "/from" ? Moved(302, "/to") : There(request));
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, ours: options => options.Credentials = credentials switch
        {
            "none" => null,
            "NetworkCredential" => new NetworkCredential("u", "p"),
            "CredentialCache" => new CredentialCache(),
            _ => new OwnCredentials(),
        });
        foreach (string path in (string[])["/from", "/to"])
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{upstream.Port}{path}");
            using HttpResponseMessage response = await client.SendAsync(request, Token);
            Assert.Equal(withheld && path == "/from", request.Options.TryGetValue(RequestMarks.CredentialsWithheld, out bool mark) && mark);
        }
    }

    /// <summary>Credentials that say of every place what they are.</summary>
    private sealed class OwnCredentials : ICredentials
    {
        /// <summary>The one it has.</summary>
        /// <param name="uri">Unused.</param>
        /// <param name="authType">Unused.</param>
        /// <returns>The credential.</returns>
        public NetworkCredential GetCredential(Uri uri, string authType) => new("u", "p");
    }

    /// <summary>
    /// From http to https a redirect is followed, from https to http it is handed back: what was asked for in secret is not asked for in the clear because an answer says so. As .NET's handler does
    /// it (its RedirectFromHttpToHttps and RedirectFromHttpsToHttp).
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task GoesFromHttpToHttpsAndNeverBack(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        int clearPort = 0;
        using var secure = new HttpClientHttp3Tests.Http3Origin(pki, exchange =>
        {
            _ = exchange.Target == "/back" ? exchange.Respond(302, "not this way", ("location", $"http://127.0.0.1:{clearPort}/to")) : exchange.Respond(200, "in secret");
        }, http3: false, protocols: ["http/1.1"]);
        using var clear = new ScriptedUpstream(request => request.Target == "/from" ? Moved(302, $"https://localhost:{secure.Port}/to") : UpstreamReply.Ok("in the clear"));
        clearPort = clear.Port;
        using HttpClient client = SideBySide.Client(which, root: pki.Root);

        using HttpResponseMessage there = await client.GetAsync($"http://127.0.0.1:{clear.Port}/from", Token);
        Assert.Equal((HttpStatusCode.OK, "in secret", Uri.UriSchemeHttps),
            (there.StatusCode, await there.Content.ReadAsStringAsync(Token), there.RequestMessage!.RequestUri!.Scheme));

        using HttpResponseMessage back = await client.GetAsync($"https://localhost:{secure.Port}/back", Token);
        Assert.Equal((HttpStatusCode.Found, "not this way", $"http://127.0.0.1:{clear.Port}/to"),
            (back.StatusCode, await back.Content.ReadAsStringAsync(Token), back.Headers.Location!.AbsoluteUri));
        Assert.Single(clear.Requests);
    }
}

/// <summary>
/// (M5's client, C5) What redirects leave behind, measured as the C library's heap in use (<see cref="Native.HeapInUse"/>); in the serial collection, as that is the whole process's.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientRedirectMemoryTests
{
    /// <summary>
    /// Requests led through ten hops, each answer with content that nobody reads and a cookie that takes the last one's place; requests given up while a later hop waits; and requests that a later hop fails:
    /// none leaves an answer, a stream or a connection behind.
    /// </summary>
    /// <remarks>
    /// The runtime's own memory is in the same heap and grows for a while, by hundreds of KiB a round, its compiler's above all; and blocks of a MiB come and go with single rounds. What a request leaves behind, every
    /// round adds again. So rounds are made until the middle one of the last seven is small, which a leak never lets happen.
    /// </remarks>
    /// <param name="version">The requests' version, exactly.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    public async Task LeavesNothingBehind(string version)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        int closed = ScriptedUpstream.ClosedPort();
        string octets = new('x', 20_000);
        var putOff = new System.Collections.Concurrent.ConcurrentQueue<Exchange>();
        using var server = new TestServer(exchange =>
        {
            int n = int.Parse(exchange.Target.AsSpan(exchange.Target.LastIndexOf('/') + 1), CultureInfo.InvariantCulture);
            if (n == 0 && exchange.Target.StartsWith("/wait/", StringComparison.Ordinal))
            {
                exchange.Defer();
                putOff.Enqueue(exchange);
                return;
            }

            _ = n switch
            {
                > 0 => exchange.Respond(302, octets, ("location", $"{n - 1}"), ("set-cookie", $"n={octets[..(100 + n)]}; Path=/")),
                _ when exchange.Target.StartsWith("/fail/", StringComparison.Ordinal) => exchange.Respond(302, octets, ("location", $"http://127.0.0.1:{closed}/")),
                _ => exchange.Respond(200, octets),
            };
        }, workers: 1);
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }))
        {
            BaseAddress = new Uri($"http://127.0.0.1:{server.Port}"),
            DefaultRequestVersion = Version.Parse(version),
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        async Task Round()
        {
            for (int i = 0; i < 20; i++)
            {
                Assert.Equal(octets, await client.GetStringAsync("/there/10", ct));
                await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("/fail/2", ct));
                using var source = CancellationTokenSource.CreateLinkedTokenSource(ct);
                using var request = new HttpRequestMessage(HttpMethod.Get, "/wait/2") { Version = client.DefaultRequestVersion, VersionPolicy = client.DefaultVersionPolicy };
                Task<HttpResponseMessage> waiting = client.SendAsync(request, source.Token);
                while (request.RequestUri!.OriginalString.EndsWith("/0", StringComparison.Ordinal) is false && !waiting.IsCompleted)
                {
                    await Task.Delay(1, ct);
                }

                await source.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
            }

            while (putOff.TryDequeue(out Exchange? exchange))
            {
                exchange.Respond(200);                                  // (to nobody; the server, in this process too, holds an exchange until it is answered)
            }
        }

        var grown = new List<long>();
        long last = (long)Native.HeapInUse();
        while (grown.Count < 7 || grown[^7..].Order().ElementAt(3) >= 20_000)
        {
            Assert.True(grown.Count < 60, $"the heap grew with the rounds of 20 requests led on, 20 failed and 20 given up, by {string.Join(", ", grown)} octets");
            await Round();
            long now = (long)Native.HeapInUse();
            grown.Add(now - last);
            last = now;
        }
    }
}

/// <summary>
/// (M5's client, C5) Redirects over HTTP/2 and HTTP/3, and from one protocol to another: the stage sits above them all, so what is asked here is that nothing under it stands in the way - a
/// stream left half read, content sent a second time, a version chosen anew for each origin.
/// </summary>
[Collection(nameof(OneWorkerCollection))]
public sealed class HttpClientRedirectProtocolTests
{
    /// <summary>The run's token.</summary>
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>A client that trusts the test's root.</summary>
    /// <param name="root">The root.</param>
    /// <returns>The client.</returns>
    private static HttpClient Ours(X509Certificate2 root) => SideBySide.Client(SideBySideHandler.Workers, root: root);

    /// <summary>
    /// Ten hops of a PUT, 307 and 308 in turn, over each protocol: the content arrives at each, the method stays, the answer is the last one's - and its version the one asked for.
    /// </summary>
    /// <param name="version">The version, the only one allowed.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    [InlineData("3.0")]
    [Requirement("RFC9110-15.4.8-1")]
    public async Task FollowsOverEachProtocol(string version)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        var asked = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, exchange =>
        {
            asked.Enqueue($"{exchange.Version} {exchange.Method} {exchange.Target} {exchange.Body.Length}");
            int n = int.Parse(exchange.Target.AsSpan(1), CultureInfo.InvariantCulture);
            _ = n > 0 ? exchange.Respond(n % 2 == 0 ? 307 : 308, new string('x', n * 1000), ("location", $"{n - 1}")) : exchange.Respond(200, "there");
        });
        using HttpClient client = Ours(pki.Root);
        using var request = new HttpRequestMessage(HttpMethod.Put, $"https://localhost:{origin.Port}/10#here")
        {
            Version = Version.Parse(version),
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = new ByteArrayContent(new byte[100_000]),
        };
        using HttpResponseMessage response = await client.SendAsync(request, Token);
        Assert.Equal(("there", version, $"https://localhost:{origin.Port}/0#here"),
            (await response.Content.ReadAsStringAsync(Token), response.Version.ToString(), response.RequestMessage!.RequestUri!.AbsoluteUri));
        Assert.Equal(Enumerable.Range(0, 11).Select(i => $"{version[0]}{version[2]} PUT /{10 - i} 100000"), asked);
    }

    /// <summary>From an origin that speaks HTTP/3 to one that has HTTP/1.1 alone, and back: each hop goes over what its own origin speaks.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ChoosesTheProtocolAnewAtEachOrigin()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        var asked = new System.Collections.Concurrent.ConcurrentQueue<string>();
        int secondPort = 0, firstPort = 0;
        using var first = new HttpClientHttp3Tests.Http3Origin(pki, exchange =>
        {
            asked.Enqueue($"first {exchange.Version} {exchange.Target}");
            _ = exchange.Target == "/from" ? exchange.Respond(302, "", ("location", $"https://localhost:{secondPort}/on")) : exchange.Respond(200, "there");
        });
        using var second = new HttpClientHttp3Tests.Http3Origin(pki, exchange =>
        {
            asked.Enqueue($"second {exchange.Version} {exchange.Target}");
            _ = exchange.Respond(302, "", ("location", $"https://localhost:{firstPort}/to"));
        }, http3: false, protocols: ["http/1.1"]);
        (firstPort, secondPort) = (first.Port, second.Port);
        using HttpClient client = Ours(pki.Root);

        // The first origin's HTTP/3 is raced against TCP, so it may take a request or two until it is the one that answers.
        for (int tries = 0; ; tries++)
        {
            asked.Clear();
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{first.Port}/from") { Version = HttpVersion.Version30, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower };
            using HttpResponseMessage response = await client.SendAsync(request, Token);
            Assert.Equal("there", await response.Content.ReadAsStringAsync(Token));
            if (asked.SequenceEqual(["first 30 /from", "second 11 /on", "first 30 /to"]))
            {
                Assert.Equal(HttpVersion.Version30, response.Version);
                return;
            }

            Assert.True(tries < 200, $"never over HTTP/3: {string.Join(", ", asked)}");
            await Task.Delay(5, Token);
        }
    }

    /// <summary>A redirect whose content never ends lets its stream go over HTTP/2 and HTTP/3, and the next hop takes another on the same connection.</summary>
    /// <param name="version">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("2.0")]
    [InlineData("3.0")]
    public async Task ManyRequestsAreRedirectedAtOnce(string version)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, exchange =>
        {
            int n = int.Parse(exchange.Target.AsSpan(1, 1), CultureInfo.InvariantCulture);
            _ = n > 0 ? exchange.Respond(302, new byte[50_000], ("location", $"/{n - 1}{exchange.Target[2..]}")) : exchange.Respond(200, exchange.Target);
        });
        using HttpClient client = Ours(pki.Root);
        string[] answers = await Task.WhenAll(Enumerable.Range(0, 100).Select(async i =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{origin.Port}/5/{i}") { Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            using HttpResponseMessage response = await client.SendAsync(request, Token);
            return $"{response.Version} {await response.Content.ReadAsStringAsync(Token)}";
        }));
        Assert.Equal(Enumerable.Range(0, 100).Select(i => $"{version} /0/{i}"), answers);
    }
}
