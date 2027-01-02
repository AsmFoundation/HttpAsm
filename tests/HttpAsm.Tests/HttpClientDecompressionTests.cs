using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Compression;
using System.IO.Pipelines;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) <see cref="HttpAsmHandler"/> undoing content codings by the rule it has while nobody set <see cref="HttpAsmClientOptions.Decompression"/>, and what its decoded content is as a stream
/// under any rule: every way of reading it, however it comes, whatever is wrong with it, whoever gives it up and when. What it shares with .NET's handler, and where it departs from it once the
/// option is set, is <see cref="HttpClientDecompressionParityTests"/>'; what it leaves in memory, <see cref="HttpClientDecompressionMemoryTests"/>'.
/// </summary>
public sealed class HttpClientDecompressionTests
{
    /// <summary>What a request asks for that says nothing of codings itself.</summary>
    private const string Asked = "gzip, deflate, br, zstd";

    /// <summary>A client over the handler with its defaults, one worker, that gives up after 30 s.</summary>
    /// <param name="engine">What carries its requests.</param>
    /// <param name="more">What else is set; null: nothing.</param>
    /// <param name="wrap">Puts a handler around it; null: none.</param>
    /// <returns>The client.</returns>
    private static HttpClient Client(HttpAsmClientEngine engine = HttpAsmClientEngine.Workers, Action<HttpAsmClientOptions>? more = null, Func<HttpMessageHandler, HttpMessageHandler>? wrap = null)
    {
        var options = new HttpAsmClientOptions { Engine = engine, Workers = 1 };
        more?.Invoke(options);
        HttpMessageHandler handler = new HttpAsmHandler(options);
        return new HttpClient(wrap?.Invoke(handler) ?? handler) { Timeout = TimeSpan.FromSeconds(30) };
    }

    /// <summary>Every coding with each engine.</summary>
    /// <returns>Engine, coding.</returns>
    public static TheoryData<HttpAsmClientEngine, string> EnginesAndCodings()
    {
        var data = new TheoryData<HttpAsmClientEngine, string>();
        foreach (HttpAsmClientEngine engine in new[] { HttpAsmClientEngine.Workers, HttpAsmClientEngine.Blocking })
        {
            foreach (string coding in CodedContent.Every)
            {
                data.Add(engine, coding);
            }
        }

        return data;
    }

    /// <summary>Every coding.</summary>
    /// <returns>Coding.</returns>
    public static TheoryData<string> Codings() => [.. CodedContent.Every];

    /// <summary>
    /// A plain client asks for the four codings and reads plain content, whichever comes, however its message ends, and whichever way it is read; the fields that spoke of the coded octets are gone, the
    /// others stand, and the program's own request is as it was.
    /// </summary>
    /// <param name="engine">What carries the requests.</param>
    /// <param name="coding">The coding.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EnginesAndCodings))]
    [Requirement("RFC9110-8.4.1.3-1")]
    public async Task ReadsEveryCoding(HttpAsmClientEngine engine, string coding)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        // One octet, a small page, and more than the worker hands over with a head and than a pooled array begins at.
        byte[][] contents = [CodedContent.Text(1), CodedContent.Text(12_345), CodedContent.Text(1_500_000)];
        using var server = new ScriptedUpstream(request =>
        {
            string[] target = request.Target.Split('/');
            return CodedContent.Answer(CodedContent.Code(coding, contents[int.Parse(target[2], null)]), $"Content-Encoding: {CodedContent.Name(coding)}\r\nContent-Type: text/plain\r\nETag: \"1\"", target[1]);
        });
        using HttpClient client = Client(engine);
        foreach (string framing in new[] { "length", "chunked", "close" })
        {
            for (int i = 0; i < contents.Length; i++)
            {
                var url = new Uri($"http://127.0.0.1:{server.Port}/{framing}/{i}");
                Assert.Equal(contents[i], await client.GetByteArrayAsync(url, ct));

                using (var request = new HttpRequestMessage(HttpMethod.Get, url))
                using (HttpResponseMessage response = await client.SendAsync(request, ct))
                {
                    Assert.Equal(contents[i], await response.Content.ReadAsByteArrayAsync(ct));
                    Assert.Equal(contents[i], await response.Content.ReadAsByteArrayAsync(ct));       // (buffered: as often as one likes)
                    Assert.Empty(response.Content.Headers.ContentEncoding);
                    Assert.Null(response.Content.Headers.ContentLength);
                    Assert.Equal(["Content-Type"], response.Content.Headers.NonValidated.Select(field => field.Key));
                    Assert.Equal("\"1\"", response.Headers.ETag?.Tag);
                    Assert.Same(request, response.RequestMessage);
                    Assert.Empty(request.Headers);
                }

                await using Stream stream = await client.GetStreamAsync(url, ct);
                var read = new MemoryStream();
                await stream.CopyToAsync(read, ct);
                Assert.Equal(contents[i], read.ToArray());
            }
        }

        Assert.All(server.Requests, request => Assert.Equal([Asked], request.All("Accept-Encoding")));
    }

    /// <summary>A program that names codings itself is asked for what it named, and gets its answer as it came: the coded octets, and the fields that speak of them.</summary>
    /// <param name="engine">What carries the request.</param>
    /// <param name="named">Its Accept-Encoding, an empty one too: that is an answer to the question as well.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, "gzip")]
    [InlineData(HttpAsmClientEngine.Workers, "br;q=1.0, *;q=0")]
    [InlineData(HttpAsmClientEngine.Workers, "identity")]
    [InlineData(HttpAsmClientEngine.Workers, "")]
    [InlineData(HttpAsmClientEngine.Blocking, "gzip")]
    public async Task LeavesTheAnswerOfARequestThatNamesCodings(HttpAsmClientEngine engine, string named)
    {
        Platform.RequireLinuxX64();
        byte[] coded = CodedContent.Code("gzip", CodedContent.Text(5000));
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(coded, "Content-Encoding: gzip"));
        using HttpClient client = Client(engine);
        using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{server.Port}/");
        Assert.True(request.Headers.TryAddWithoutValidation("accept-encoding", named));
        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal(coded, await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.Equal(["gzip"], response.Content.Headers.ContentEncoding);
        Assert.Equal(coded.Length, response.Content.Headers.ContentLength);
        Assert.Equal([named], Assert.Single(server.Requests).All("Accept-Encoding"));
    }

    /// <summary>HEAD asks for nothing, for its answer has nothing to decode; and what an answer without content says of the content a GET would bring stands as it came.</summary>
    /// <param name="engine">What carries the request.</param>
    /// <param name="method">The method.</param>
    /// <param name="status">The answer's status line.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, "HEAD", "200 OK")]
    [InlineData(HttpAsmClientEngine.Workers, "GET", "304 Not Modified")]
    [InlineData(HttpAsmClientEngine.Workers, "GET", "204 No Content")]
    [InlineData(HttpAsmClientEngine.Blocking, "HEAD", "200 OK")]
    [InlineData(HttpAsmClientEngine.Blocking, "GET", "304 Not Modified")]
    public async Task KeepsWhatAnAnswerWithoutContentSays(HttpAsmClientEngine engine, string method, string status)
    {
        Platform.RequireLinuxX64();
        string length = status[0] == '2' && method == "GET" ? "" : "Content-Length: 1234\r\n";              // (a 204 may have none: RFC 9110 8.6)
        using var server = new ScriptedUpstream(_ => UpstreamReply.Raw($"HTTP/1.1 {status}\r\n{length}Content-Encoding: gzip\r\nETag: \"x\"\r\n\r\n"));
        using HttpClient client = Client(engine);
        using var request = new HttpRequestMessage(new HttpMethod(method), $"http://127.0.0.1:{server.Port}/");
        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.Equal(["gzip"], response.Content.Headers.ContentEncoding);
        if (length.Length > 0)
        {
            Assert.Equal(1234, response.Content.Headers.ContentLength);
        }

        Assert.Equal(method == "HEAD" ? [] : [Asked], Assert.Single(server.Requests).All("Accept-Encoding"));
    }

    /// <summary>
    /// A request for a range asks for no coding, and a part is handed over as it came whatever it says of itself: a part of coded octets decodes to nothing. A server that sends the whole content instead,
    /// coded without having been asked, is understood.
    /// </summary>
    /// <param name="engine">What carries the request.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task AsksForNoCodingOfARange(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(5000), coded = CodedContent.Code("gzip", content);
        using var server = new ScriptedUpstream(request => request.Target == "/part"
            ? CodedContent.Answer(coded[..100], $"Content-Encoding: gzip\r\nContent-Range: bytes 0-99/{coded.Length}", status: "206 Partial Content")
            : CodedContent.Answer(coded, "Content-Encoding: gzip"));
        using HttpClient client = Client(engine);
        foreach (string target in new[] { "/part", "/whole" })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{server.Port}{target}");
            request.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(0, 99);
            using HttpResponseMessage response = await client.SendAsync(request, ct);
            Assert.Equal(target == "/part" ? coded[..100] : content, await response.Content.ReadAsByteArrayAsync(ct));
            Assert.Equal(target == "/part" ? ["gzip"] : [], response.Content.Headers.ContentEncoding);
        }

        Assert.All(server.Requests, request => Assert.Equal(["identity"], request.All("Accept-Encoding")));
    }

    /// <summary>A handler that sends its request again and again, as a policy for retries does, and hands over the last answer.</summary>
    /// <param name="times">How often it is sent.</param>
    /// <param name="cloned">Whether each time a copy of it with the same fields is sent.</param>
    /// <param name="inner">Sends it.</param>
    private sealed class Repeating(int times, bool cloned, HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        /// <summary>Sends a request several times.</summary>
        /// <param name="request">The request.</param>
        /// <param name="cancellationToken">Its token.</param>
        /// <returns>The last answer.</returns>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            for (int i = 1; i < times; i++)
            {
                (await base.SendAsync(request, cancellationToken)).Dispose();
                if (cloned)
                {
                    var next = new HttpRequestMessage(request.Method, request.RequestUri);
                    foreach (KeyValuePair<string, IEnumerable<string>> field in request.Headers)
                    {
                        next.Headers.TryAddWithoutValidation(field.Key, field.Value);
                    }

                    request = next;
                }
            }

            return await base.SendAsync(request, cancellationToken);
        }
    }

    /// <summary>A request that is sent again, or copied and sent, is still one that names no codings: its later answers are decoded as the first. (An Accept-Encoding written into the program's message would
    /// have made them look like answers to a program that decodes for itself.)</summary>
    /// <param name="engine">What carries the requests.</param>
    /// <param name="cloned">Whether each repeat is a copy.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, false)]
    [InlineData(HttpAsmClientEngine.Workers, true)]
    [InlineData(HttpAsmClientEngine.Blocking, false)]
    public async Task DecodesTheAnswersOfARequestSentAgain(HttpAsmClientEngine engine, bool cloned)
    {
        Platform.RequireLinuxX64();
        byte[] content = CodedContent.Text(3000);
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(CodedContent.Code("br", content), "Content-Encoding: br"));
        using HttpClient client = Client(engine, wrap: inner => new Repeating(3, cloned, inner));
        Assert.Equal(content, await client.GetByteArrayAsync($"http://127.0.0.1:{server.Port}/", TestContext.Current.CancellationToken));
        Assert.Equal(3, server.Requests.Count);
        Assert.All(server.Requests, request => Assert.Equal([Asked], request.All("Accept-Encoding")));
    }

    /// <summary>A request that brings a content asks for the codings as one without does, whichever way the content goes: whole, in one piece, in several, or chunked. (The workers engine writes the head in a
    /// place of its own for each of the first three.)</summary>
    /// <param name="engine">What carries the requests.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task AsksWithEveryKindOfContent(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] answer = CodedContent.Text(3000), small = CodedContent.Text(300), large = CodedContent.Text(2_500_000);
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(CodedContent.Code("zstd", answer), "Content-Encoding: zstd"));
        using HttpClient client = Client(engine);
        (HttpContent Content, byte[] Octets)[] sent =
        [
            (new ByteArrayContent(small), small),
            (new StreamContent(new MemoryStream(small)), small),
            (new StreamContent(new MemoryStream(large)), large),
            // (A decoder's stream is one whose length nobody knows: the workers send its octets in chunks, the blocking engine reads it whole first.)
            (new StreamContent(new GZipStream(new MemoryStream(CodedContent.Code("gzip", large)), CompressionMode.Decompress)), large),
        ];
        foreach ((HttpContent content, _) in sent)
        {
            using HttpResponseMessage response = await client.PostAsync($"http://127.0.0.1:{server.Port}/", content, ct);
            Assert.Equal(answer, await response.Content.ReadAsByteArrayAsync(ct));
        }

        Assert.Equal(sent.Select(one => one.Octets), server.Requests.Select(request => request.Body));
        Assert.Equal([null, null, null, engine == HttpAsmClientEngine.Workers ? "chunked" : null], server.Requests.Select(request => request.Header("Transfer-Encoding")));
        Assert.All(server.Requests, request => Assert.Equal([Asked], request.All("Accept-Encoding")));
    }

    /// <summary>Of a chain of answers the last alone is decoded, the one the program gets. What comes with a challenge or a redirect is nobody's to read, and one that is not what its Content-Encoding says stands in
    /// no request's way. Every request of the chain asks for the codings, and the program's own message is none the wiser.</summary>
    /// <param name="engine">What carries the requests.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task UndoesTheLastAnswerAlone(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(3000), nothing = CodedContent.Latin("no gzip at all");
        using var server = new ScriptedUpstream(request => (request.Target, request.Header("Authorization")) switch
        {
            ("/from", null) => CodedContent.Answer(nothing, "Content-Encoding: gzip\r\nWWW-Authenticate: Basic realm=\"here\"", status: "401 Unauthorized"),
            ("/from", _) => CodedContent.Answer(nothing, "Content-Encoding: gzip\r\nLocation: /to", status: "302 Found"),
            _ => CodedContent.Answer(CodedContent.Code("gzip", content), "Content-Encoding: gzip"),
        });
        using HttpClient client = Client(engine, options => options.Credentials = new NetworkCredential("user", "password"));
        using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{server.Port}/from");
        using HttpResponseMessage response = await client.SendAsync(request, ct);
        Assert.Equal(content, await response.Content.ReadAsByteArrayAsync(ct));
        Assert.Equal(["/from", "/from", "/to"], server.Requests.Select(sent => sent.Target));
        Assert.All(server.Requests, sent => Assert.Equal([Asked], sent.All("Accept-Encoding")));
        Assert.False(request.Headers.Contains("Accept-Encoding"));
    }

    /// <summary>With <see cref="DecompressionMethods.None"/> nothing is asked for and nothing undone, as by .NET's handler, whose default that is; so too with a bit that stands for no coding.</summary>
    /// <param name="methods">The option.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    public async Task UndoesNothingWhenToldSo(int methods)
    {
        Platform.RequireLinuxX64();
        byte[] coded = CodedContent.Code("gzip", CodedContent.Text(3000));
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(coded, "Content-Encoding: gzip"));
        using HttpClient client = Client(more: options => options.Decompression = (DecompressionMethods)methods);
        using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}/", TestContext.Current.CancellationToken);
        Assert.Equal(coded, await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.Equal(["gzip"], response.Content.Headers.ContentEncoding);
        Assert.Empty(Assert.Single(server.Requests).All("Accept-Encoding"));
    }

    /// <summary>Codings one over another are undone whole, whether one line names them or several, from the last on: up to one that nobody can undo here, or the fourth. What is left stays in the field.</summary>
    /// <param name="applied">The codings in the order they were applied; "secret" is one nobody knows.</param>
    /// <param name="lines">The field's lines.</param>
    /// <param name="left">What the field names afterwards; null: it is gone.</param>
    /// <returns>The test.</returns>
    [Theory]
    [Requirement("RFC9110-8.4-2")]
    [InlineData("gzip br", "Content-Encoding: gzip, br", null)]
    [InlineData("br gzip", "Content-Encoding: br\r\nContent-Encoding: gzip", null)]
    [InlineData("zstd deflate x-gzip", "Content-Encoding: ,ZSTD ,, Deflate,X-GZIP,", null)]
    [InlineData("secret gzip", "Content-Encoding: secret, gzip", "secret")]
    [InlineData("gzip secret", "Content-Encoding: gzip, secret", "gzip, secret")]
    [InlineData("gzip secret br", "Content-Encoding: gzip, secret, br", "gzip, secret")]
    [InlineData("gzip gzip gzip gzip gzip gzip", "Content-Encoding: gzip, gzip, gzip, gzip, gzip, gzip", "gzip, gzip")]
    [InlineData("gzip", "Content-Encoding: gzip, identity", "gzip, identity")]
    public async Task UndoesAListOfCodings(string applied, string lines, string? left)
    {
        Platform.RequireLinuxX64();
        byte[] content = CodedContent.Text(200_000);
        // What a layer of codings leaves of the content, the undone ones taken off the end.
        byte[] Coded(IEnumerable<string> codings) => codings.Aggregate(content, (octets, coding) => coding == "secret" ? [.. octets.Reverse()] : CodedContent.Code(coding, octets));
        string[] all = applied.Split(' '), rest = left?.Split(", ").Where(name => name != "identity").ToArray() ?? [];
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(Coded(all), lines));
        using HttpClient client = Client();
        using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}/", TestContext.Current.CancellationToken);
        Assert.Equal(Coded(rest), await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.Equal(left ?? "", string.Join(", ", response.Content.Headers.ContentEncoding));
    }

    /// <summary>A Content-Encoding that is no name of a coding known here, or no name at all, is the program's to read: the content comes as it was sent.</summary>
    /// <param name="value">The field's value.</param>
    /// <returns>The test.</returns>
    [Theory]
    [Requirement("RFC9110-8.4.1-2")]
    [InlineData("compress")]
    [InlineData("identity")]
    [InlineData("gzip;q=1")]
    [InlineData("\"gzip\"")]
    [InlineData("gzip gzip")]
    [InlineData("g\u00FFip")]
    [InlineData("gzipgzipgzip")]
    [InlineData("")]
    public async Task LeavesACodingNobodyKnows(string value)
    {
        Platform.RequireLinuxX64();
        byte[] coded = CodedContent.Code("gzip", CodedContent.Text(3000));
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(coded, $"Content-Encoding: {value}"));
        using HttpClient client = Client();
        using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}/", TestContext.Current.CancellationToken);
        Assert.Equal(coded, await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.Equal(coded.Length, response.Content.Headers.ContentLength);
        Assert.Equal(value, response.Content.Headers.NonValidated["Content-Encoding"].ToString());
    }

    /// <summary>An answer whose message holds not one octet is an empty content, whatever coding it names; and so is a coded stream of nothing.</summary>
    /// <param name="engine">What carries the requests.</param>
    /// <param name="coding">The coding.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EnginesAndCodings))]
    public async Task ReadsAnEmptyContent(HttpAsmClientEngine engine, string coding)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] nothing = coding switch
        {
            "gzip" or "x-gzip" => [0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            "deflate" => [0x78, 0x9C, 3, 0, 0, 0, 0, 1],
            "raw deflate" => [3, 0],
            "br" => [0x3B],
            _ => SystemZstd.Compress([], 1, 0, checksum: true, contentSize: true, longDistance: false),
        };
        using var server = new ScriptedUpstream(request => CodedContent.Answer(request.Target.StartsWith("/coded", StringComparison.Ordinal) ? nothing : [], $"Content-Encoding: {CodedContent.Name(coding)}",
            request.Target.Split('/')[2]));
        using HttpClient client = Client(engine);
        foreach (string target in new[] { "/none/length", "/none/chunked", "/none/close", "/coded/length", "/coded/chunked", "/coded/close" })
        {
            using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}{target}", HttpCompletionOption.ResponseHeadersRead, ct);
            await using Stream stream = await response.Content.ReadAsStreamAsync(ct);
            Assert.Equal(0, await stream.ReadAsync(new byte[10], ct));
            Assert.Equal(0, await stream.ReadAsync(new byte[10], ct));
            Assert.Empty(response.Content.Headers.ContentEncoding);
        }
    }

    /// <summary>
    /// The decoded content as a stream, read in every way there is and in pieces of every size, asynchronously and not: the same octets, then the end again and again. What a stream off the network does not
    /// do - seek, tell its length, be written - it refuses.
    /// </summary>
    /// <param name="engine">What carries the request.</param>
    /// <param name="coding">The coding.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EnginesAndCodings))]
    public async Task ReadsInPiecesOfEverySize(HttpAsmClientEngine engine, string coding)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(400_000), coded = CodedContent.Code(coding, content);
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(coded, $"Content-Encoding: {CodedContent.Name(coding)}", "chunked"));
        using HttpClient client = Client(engine);
        foreach (int size in new[] { 1, 7, 4096, 81_920, 1_000_000 })
        {
            // (by single octets the beginning is enough)
            int length = size == 1 ? 20_000 : content.Length;
            foreach (string way in (string[])["ReadAsync", "Read", "array ReadAsync", "array Read", "CopyToAsync", "CopyTo", .. size == 1 ? ["ReadByte"] : Array.Empty<string>()])
            {
                using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}/", HttpCompletionOption.ResponseHeadersRead, ct);
                Stream stream = await response.Content.ReadAsStreamAsync(ct);
                var got = new MemoryStream();
                byte[] buffer = new byte[size + 3];
                if (way == "CopyToAsync")
                {
                    // Part of it read, then the rest copied: the copy begins where the read ended.
                    got.Write(buffer, 0, await stream.ReadAsync(buffer.AsMemory(0, size), ct));
                    await stream.CopyToAsync(got, size, ct);
                    length = content.Length;
                }
                else if (way == "CopyTo")
                {
                    got.Write(buffer, 0, stream.Read(buffer, 0, size));
                    stream.CopyTo(got, size);
                    length = content.Length;
                }
                else
                {
                    while (got.Length < length)
                    {
                        int n = way switch
                        {
                            "ReadAsync" => await stream.ReadAsync(buffer.AsMemory(3, size), ct),
                            "Read" => stream.Read(buffer.AsSpan(3, size)),
                            "array ReadAsync" => await stream.ReadAsync(buffer, 3, size, ct),
                            "array Read" => stream.Read(buffer, 3, size),
                            _ => stream.ReadByte() is int octet and >= 0 ? Put(buffer, (byte)octet) : 0,
                        };
                        Assert.InRange(n, 1, size);
                        got.Write(buffer, 3, n);
                    }
                }

                Assert.True(content.AsSpan(0, length).SequenceEqual(got.ToArray()), $"{way} of {size}");
                if (length < content.Length)
                {
                    continue;
                }

                Assert.Equal(0, await stream.ReadAsync(buffer, ct));
                Assert.Equal(0, stream.Read(buffer));
                Assert.Equal(-1, stream.ReadByte());
                await stream.CopyToAsync(got, ct);
                Assert.Equal(content.Length, got.Length);
            }
        }

        using HttpResponseMessage last = await client.GetAsync($"http://127.0.0.1:{server.Port}/", HttpCompletionOption.ResponseHeadersRead, ct);
        Stream refusing = await last.Content.ReadAsStreamAsync(ct);
        Assert.Equal((true, false, false), (refusing.CanRead, refusing.CanSeek, refusing.CanWrite));
        Assert.Equal(0, await refusing.ReadAsync(Memory<byte>.Empty, ct));
        Assert.Equal(0, refusing.Read([]));
        refusing.Flush();
        Assert.Throws<NotSupportedException>(() => refusing.Length);
        Assert.Throws<NotSupportedException>(() => refusing.Position);
        Assert.Throws<NotSupportedException>(() => refusing.Position = 1);
        Assert.Throws<NotSupportedException>(() => refusing.Seek(0, SeekOrigin.Begin));
        Assert.Throws<NotSupportedException>(() => refusing.SetLength(1));
        Assert.Throws<NotSupportedException>(() => refusing.Write([1], 0, 1));
        Assert.Throws<ArgumentNullException>(() => refusing.Read(null!, 0, 1));
        Assert.Throws<ArgumentOutOfRangeException>(() => { _ = refusing.ReadAsync(new byte[3], 2, 2, ct); });
        Assert.Throws<ArgumentNullException>(() => { _ = refusing.CopyToAsync(null!, 1, ct); });
        Assert.Throws<ArgumentOutOfRangeException>(() => refusing.CopyTo(new MemoryStream(), 0));
        Assert.Throws<NotSupportedException>(() => refusing.CopyTo(new MemoryStream([], writable: false)));

        static int Put(byte[] buffer, byte octet)
        {
            buffer[3] = octet;
            return 1;
        }
    }

    /// <summary>What was sent and flushed is read before the next piece is sent: a decoded content streams as an uncoded one does, by reads, by lines and by a copy.</summary>
    /// <param name="coding">The coding.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Codings))]
    public async Task HandsOverWhatCameBeforeMoreComes(string coding)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[][] lines = [.. Enumerable.Range(0, 20).Select(i => Encoding.ASCII.GetBytes($"data: event {i} {new string((char)('a' + i), i * 40)}\n"))];
        byte[][] coded = CodedContent.Flushed(coding, lines);
        using var next = new SemaphoreSlim(0);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send(CodedContent.Latin($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: {CodedContent.Name(coding)}\r\n\r\n"));
            foreach (byte[] piece in coded)
            {
                Assert.True(next.Wait(20_000), "nobody read what came");
                socket.Send(CodedContent.Chunked(piece));
            }

            socket.Send("0\r\n\r\n"u8);
            return StreamOrigin.Next.Serve;
        });
        using HttpClient client = Client();
        var url = new Uri($"http://127.0.0.1:{origin.Port}/");

        using (var reader = new StreamReader(await client.GetStreamAsync(url, ct)))
        {
            foreach (byte[] line in lines)
            {
                next.Release();
                Assert.Equal(Encoding.ASCII.GetString(line).TrimEnd('\n'), await reader.ReadLineAsync(ct));
            }

            Assert.Null(await reader.ReadLineAsync(ct));
        }

        // A copy hands on what it has before it waits for more.
        await using Stream stream = await client.GetStreamAsync(url, ct);
        var target = new Watched();
        Task copy = stream.CopyToAsync(target, ct);
        int sent = 0;
        foreach (byte[] line in lines)
        {
            next.Release();
            sent += line.Length;
            await target.Holds(sent, ct);
        }

        await copy;
        Assert.Equal(lines.SelectMany(line => line), target.Octets);
        Assert.Equal(1, origin.Connections);
    }

    /// <summary>A stream that is written, and tells who waits for it how much it holds.</summary>
    private sealed class Watched : MemoryStream
    {
        /// <summary>Released at each write.</summary>
        private readonly SemaphoreSlim written = new(0);

        /// <summary>What was written.</summary>
        internal byte[] Octets => ToArray();

        /// <summary>Waits until so much was written.</summary>
        /// <param name="length">The octets.</param>
        /// <param name="ct">Ends the wait.</param>
        /// <returns>When it was.</returns>
        internal async Task Holds(int length, CancellationToken ct)
        {
            while (Length < length)
            {
                Assert.True(await written.WaitAsync(20_000, ct), $"{Length} of {length} octets came");
            }
        }

        /// <summary>Writes octets.</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>When written.</returns>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            written.Release();
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>
    /// Coded streams back to back are one content where the format has it so - gzip's members, zstd's frames -, in one piece, in several, and one octet at a time; octets behind the coded stream that are
    /// no part of it are dropped, and cost the connection nothing.
    /// </summary>
    /// <param name="engine">What carries the requests.</param>
    /// <param name="coding">The coding.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EnginesAndCodings))]
    public async Task ReadsWhatStandsBehindTheFirstStream(HttpAsmClientEngine engine, string coding)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        bool members = coding is "gzip" or "x-gzip" or "zstd";
        byte[] first = CodedContent.Text(700, 1), second = CodedContent.Text(900, 2);
        byte[] one = CodedContent.Code(coding, first), two = CodedContent.Code(coding, second);
        byte[] behind = [0x20, 0x21, 0x22, 0x23, 0x24];
        using var origin = new StreamOrigin((socket, request) =>
        {
            (byte[][] pieces, int length) = request.Target switch
            {
                "/two" => ((byte[][])[[.. one, .. two]], one.Length + two.Length),
                "/apart" => ([one, two], one.Length + two.Length),
                "/octets" => ([.. one.Concat(two).Select(octet => new[] { octet })], one.Length + two.Length),
                "/behind" => ([[.. one, .. behind]], one.Length + behind.Length),
                "/later" => ([one, behind], one.Length + behind.Length),
                _ => ([one], one.Length),
            };
            socket.Send(CodedContent.Latin($"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nContent-Encoding: {CodedContent.Name(coding)}\r\n\r\n"));
            foreach (byte[] piece in pieces)
            {
                if (request.Target != "/octets")
                {
                    Pause.AtLeast(20);                              // (so that the pieces are read one by one)
                }

                socket.Send(piece);
            }

            return StreamOrigin.Next.Serve;
        });
        using HttpClient client = Client(engine);
        foreach (string target in new[] { "/one", "/behind", "/later", "/two", "/apart", "/one", "/octets" })
        {
            // Other codings have one stream only: what is behind it is not looked at.
            byte[] expected = members && target is "/two" or "/apart" or "/octets" ? [.. first, .. second] : first;
            byte[] read = await client.GetByteArrayAsync($"http://127.0.0.1:{origin.Port}{target}", ct);
            Assert.True(expected.AsSpan().SequenceEqual(read), $"{target}: {read.Length} octets of {expected.Length}");
        }

        // (What is dropped of the last one is still being sent when its content is over, so it stands at the end.)
        Assert.Equal(1, origin.Connections);
    }

    /// <summary>What is wrong with a content, and how the handler says so.</summary>
    /// <param name="coding">The coding.</param>
    /// <param name="content">The content that was coded.</param>
    /// <param name="fault">What becomes of it.</param>
    /// <returns>The octets sent.</returns>
    /// <exception cref="ArgumentException">No such fault.</exception>
    internal static byte[] Broken(string coding, byte[] content, string fault)
    {
        byte[] coded = CodedContent.Code(coding, content);
        switch (fault)
        {
            case "cut":
                return coded[..(coded.Length / 2)];
            case "cut in its last octet":
                return coded[..^1];
            case "another format":
                // (raw DEFLATE and br have no beginning of their own: the first octet is a block of the reserved type to the one, a window HTTP does not allow to the other)
                return [(byte)(coding == "br" ? 0x11 : 0x07), .. "not coded at all, but plain text"u8];
            case "garbled":
                // The middle of the compressed data turned over: what follows reads as something else, or not at all, and a checksum tells the rest.
                for (int i = coded.Length / 2; i < (coded.Length / 2) + 40; i++)
                {
                    coded[i] ^= 0xFF;
                }

                return coded;
            case "wrong check":
                // gzip: its CRC-32; ZLIB: its Adler-32; zstd: its checksum. The rest has none.
                coded[^(coding is "gzip" or "x-gzip" ? 8 : 4)] ^= 1;
                return coded;
            default:
                throw new ArgumentException($"no fault {fault}", nameof(fault));
        }
    }

    /// <summary>
    /// A content that cannot be decoded, or that stops in the middle, fails as any broken answer does: an <see cref="HttpRequestException"/> from HttpClient's methods that says which, with the
    /// <see cref="InvalidDataException"/> innermost; and from its stream an <see cref="HttpIOException"/>, after every octet that came before the fault, again at each later read. The connection is
    /// not at fault: the next request goes on it.
    /// </summary>
    /// <param name="engine">What carries the requests.</param>
    /// <param name="coding">The coding.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EnginesAndCodings))]
    public async Task FailsWhatCannotBeDecoded(HttpAsmClientEngine engine, string coding)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(100_000);
        using var server = new ScriptedUpstream(request => request.Target == "/whole"
            ? UpstreamReply.Ok("ok")
            : CodedContent.Answer(Broken(coding, content, request.Target[1..].Replace('-', ' ')), $"Content-Encoding: {CodedContent.Name(coding)}"));
        using HttpClient client = Client(engine);
        string origin = $"http://127.0.0.1:{server.Port}";
        // (br and raw DEFLATE have no checksum: what was garbled is another content, or an error, as the octets fall)
        string[] faults = coding is "br" or "raw deflate" ? ["cut", "cut in its last octet", "another format"] : ["cut", "cut in its last octet", "another format", "garbled", "wrong check"];
        foreach (string fault in faults)
        {
            HttpRequestError expected = fault.StartsWith("cut", StringComparison.Ordinal) ? HttpRequestError.ResponseEnded : HttpRequestError.InvalidResponse;
            var url = new Uri($"{origin}/{fault.Replace(' ', '-')}");
            foreach (Func<Task> whole in new Func<Task>[] { () => client.GetByteArrayAsync(url, ct), () => client.GetStringAsync(url, ct), () => client.GetAsync(url, ct) })
            {
                var failure = await Assert.ThrowsAsync<HttpRequestException>(whole);
                Assert.True(expected == failure.HttpRequestError, $"{fault}: {failure}");
                var inner = Assert.IsType<HttpIOException>(failure.InnerException);
                Assert.Equal(expected, inner.HttpRequestError);
                Assert.Contains($"\"{CodedContent.Name(coding).Replace("x-", "", StringComparison.Ordinal)}\"", Assert.IsType<InvalidDataException>(inner.InnerException).Message, StringComparison.Ordinal);
            }

            using (HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
            {
                Stream stream = await response.Content.ReadAsStreamAsync(ct);
                var read = new MemoryStream();
                byte[] buffer = new byte[1000];
                HttpIOException? failure = null;
                while (failure is null)
                {
                    try
                    {
                        int n = await stream.ReadAsync(buffer, ct);
                        Assert.True(n > 0, $"{fault}: the end, where nothing was whole");
                        read.Write(buffer, 0, n);
                    }
                    catch (HttpIOException e)
                    {
                        failure = e;
                    }
                }

                Assert.Equal(expected, failure.HttpRequestError);
                Assert.Equal(expected, (await Assert.ThrowsAsync<HttpIOException>(() => stream.ReadAsync(buffer, ct).AsTask())).HttpRequestError);
                Assert.Equal(expected, Assert.Throws<HttpIOException>(() => stream.Read(buffer)).HttpRequestError);
                Assert.Equal(expected, (await Assert.ThrowsAsync<HttpIOException>(() => stream.CopyToAsync(read, ct))).HttpRequestError);
                if (fault != "garbled")
                {
                    Assert.True(content.AsSpan(0, (int)read.Length).SequenceEqual(read.ToArray()), $"{fault}: other octets than were sent came before the fault");
                }

                if (fault is "wrong check" or "cut in its last octet")
                {
                    Assert.True(read.Length > content.Length - 1000, $"{fault}: {read.Length} of {content.Length} octets came before the fault");
                }
            }

            Assert.Equal("ok", await client.GetStringAsync(origin + "/whole", ct));
        }

        Assert.Equal(1, server.Connections);
    }

    /// <summary>A coded content that asks for what HTTP does not allow - a window past 8 MiB in zstd, past 16 MiB in br, a dictionary - is refused at once, before any memory is given for it.</summary>
    /// <param name="coding">The coding.</param>
    /// <param name="what">What the message says of it.</param>
    /// <param name="octets">The content's first octets.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("zstd", "window", new byte[] { 0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x70, 0x01, 0x00, 0x00 })]
    [InlineData("br", "window", new byte[] { 0x11, 0x3C, 0x00 })]
    [InlineData("zstd", "dictionary", new byte[] { 0x28, 0xB5, 0x2F, 0xFD, 0x01, 0x50, 0x07, 0x01, 0x00, 0x00 })]
    [InlineData("deflate", "dictionary", new byte[] { 0x78, 0xBB, 0x01, 0x02, 0x03, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01 })]
    public async Task RefusesWhatHttpDoesNotAllow(string coding, string what, byte[] octets)
    {
        Platform.RequireLinuxX64();
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(octets, $"Content-Encoding: {coding}"));
        using HttpClient client = Client();
        var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetByteArrayAsync($"http://127.0.0.1:{server.Port}/", TestContext.Current.CancellationToken));
        Assert.Equal(HttpRequestError.InvalidResponse, failure.HttpRequestError);
        Assert.Contains(what, failure.InnerException?.Message, StringComparison.Ordinal);
    }

    /// <summary>A message that is cut short is told as such, whatever its coding, and although the coded stream in it had come whole: the origin closed where its framing promised more.</summary>
    /// <param name="engine">What carries the requests.</param>
    /// <param name="coding">The coding.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EnginesAndCodings))]
    public async Task TellsAMessageCutShort(HttpAsmClientEngine engine, string coding)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(20_000), coded = CodedContent.Code(coding, content);
        string fields = $"Content-Encoding: {CodedContent.Name(coding)}\r\n\r\n";
        using var server = new ScriptedUpstream(request => new UpstreamReply(request.Target switch
        {
            "/length" => [.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nContent-Length: {coded.Length}\r\n{fields}"), .. coded[..^20]],
            "/length-behind" => [.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nContent-Length: {coded.Length + 1}\r\n{fields}"), .. coded],
            "/chunked" => [.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{fields}"), .. CodedContent.Chunked(coded[..^20])],
            _ => [.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{fields}"), .. CodedContent.Chunked(coded)],
        }, Close: true));
        using HttpClient client = Client(engine);
        foreach (string target in new[] { "/length", "/length-behind", "/chunked", "/chunked-behind" })
        {
            var url = new Uri($"http://127.0.0.1:{server.Port}{target}");
            await Assert.ThrowsAsync<HttpRequestException>(() => client.GetByteArrayAsync(url, ct));
            if (engine == HttpAsmClientEngine.Blocking)
            {
                continue;                                               // (it reads the message whole before it answers)
            }

            await using Stream stream = await client.GetStreamAsync(url, ct);
            var read = new MemoryStream();
            var failure = await Assert.ThrowsAsync<HttpIOException>(() => stream.CopyToAsync(read, ct));
            Assert.Equal(HttpRequestError.ResponseEnded, failure.HttpRequestError);
            Assert.True(content.AsSpan(0, (int)read.Length).SequenceEqual(read.ToArray()), target);
            if (target.EndsWith("-behind", StringComparison.Ordinal))
            {
                Assert.Equal(content.Length, read.Length);
            }
        }
    }

    /// <summary>A token wakes a read that waits for more of the body, and a copy; the connection is closed, as without a coding, and the next request goes on another one.</summary>
    /// <param name="copy">Whether a copy waits, not a read.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ATokenWakesWhoeverWaits(bool copy)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(50_000);
        byte[][] pieces = CodedContent.Flushed("gzip", content[..10_000], content[10_000..]);
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/next")
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8);
                return StreamOrigin.Next.Serve;
            }

            socket.Send([.. CodedContent.Latin("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"), .. CodedContent.Chunked(pieces[0])]);
            return StreamOrigin.Next.Hold;
        });
        using HttpClient client = Client();
        using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead, ct);
        Stream stream = await response.Content.ReadAsStreamAsync(ct);
        byte[] read = new byte[10_000];
        await stream.ReadExactlyAsync(read, ct);
        Assert.Equal(content[..10_000], read);

        using var cancelled = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stream.ReadAsync(read, new CancellationToken(canceled: true)).AsTask());      // (before it began: nothing is lost)
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stream.CopyToAsync(Stream.Null, new CancellationToken(canceled: true)));
        Task waiting = copy ? stream.CopyToAsync(Stream.Null, cancelled.Token) : stream.ReadAsync(read, cancelled.Token).AsTask();
        await Task.Delay(50, ct);
        Assert.False(waiting.IsCompleted);
        cancelled.CancelAfter(1);
        var failure = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting.WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.Equal(cancelled.Token, failure.CancellationToken);
        await Assert.ThrowsAsync<HttpIOException>(() => stream.ReadAsync(read, ct).AsTask());                       // (the body is gone: it does not go on as if nothing were missing)
        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{origin.Port}/next", ct));
        Assert.Equal(2, origin.Connections);
    }

    /// <summary>Frames back to back that stand for 128 GiB of zeros in a few megabytes: nobody waits for the end of that.</summary>
    /// <returns>The coded octets.</returns>
    private static byte[] Bomb()
    {
        byte[] frame = SystemZstd.Compress(new byte[16 << 20], level: 1, windowLog: 20, checksum: false, contentSize: false, longDistance: false);
        return [.. Enumerable.Repeat(frame, 8192).SelectMany(octets => octets)];
    }

    /// <summary>A target that takes everything and looks at no token, as the buffer does that <see cref="HttpClient"/> fills.</summary>
    private sealed class Unhearing : MemoryStream
    {
        /// <summary>Takes the octets, and keeps none.</summary>
        /// <param name="buffer">The octets.</param>
        /// <param name="cancellationToken">Not looked at.</param>
        /// <returns>At once.</returns>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => ValueTask.CompletedTask;
    }

    /// <summary>One broken coding of two fails the content as if it stood alone, whichever of the two it is: by the handler's own rule, and by its own name.</summary>
    /// <param name="applied">The two codings, in the order they were applied.</param>
    /// <param name="broken">The one whose checksum is wrong.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("gzip, br", "gzip")]
    [InlineData("gzip, zstd", "zstd")]
    public async Task FailsAListAsOneCoding(string applied, string broken)
    {
        Platform.RequireLinuxX64();
        byte[] coded = CodedContent.Text(20_000);
        foreach (string coding in applied.Split(", "))
        {
            coded = coding == broken ? Broken(coding, coded, "wrong check") : CodedContent.Code(coding, coded);
        }

        using var server = new ScriptedUpstream(_ => CodedContent.Answer(coded, $"Content-Encoding: {applied}"));
        using HttpClient client = Client();
        var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetByteArrayAsync($"http://127.0.0.1:{server.Port}/", TestContext.Current.CancellationToken));
        Assert.Equal(HttpRequestError.InvalidResponse, failure.HttpRequestError);
        Assert.Contains($"\"{broken}\"", Assert.IsType<InvalidDataException>(failure.InnerException?.InnerException).Message, StringComparison.Ordinal);
    }

    /// <summary>A token that is cancelled already is heard before anything is done, though the rest of the content is at hand and nothing would wait: no octet is taken, and the next reader finds them all.
    /// (Where a read has to go to the body first, the body's stream hears the token too.)</summary>
    /// <param name="engine">What carries the request.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task HearsATokenBeforeItBegins(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(3000);
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(CodedContent.Code("br", content), "Content-Encoding: br"));
        using HttpClient client = Client(engine);
        using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}/", HttpCompletionOption.ResponseHeadersRead, ct);
        Stream stream = await response.Content.ReadAsStreamAsync(ct);
        await stream.ReadExactlyAsync(new byte[10], ct);
        var over = new CancellationToken(canceled: true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stream.ReadAsync(new byte[10], over).AsTask());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stream.CopyToAsync(new Unhearing(), over));
        var read = new MemoryStream();
        await stream.CopyToAsync(read, ct);
        Assert.Equal(content[10..], read.ToArray());
    }

    /// <summary>
    /// A few megabytes that stand for a hundred gigabytes stop where somebody says so, although the decoder never waits for anything: at the limit of what HttpClient buffers, at a token, at HttpClient's own
    /// timeout, at a disposal from another thread, and at the place where the reader has read enough.
    /// </summary>
    /// <param name="engine">What carries the requests.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task ABombStopsWhereItIsTold(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] bomb = Bomb();
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(bomb, "Content-Encoding: zstd"));
        var url = new Uri($"http://127.0.0.1:{server.Port}/");
        var clock = Stopwatch.StartNew();

        using (HttpClient client = Client(engine))
        {
            client.MaxResponseContentBufferSize = 10_000_000;
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetByteArrayAsync(url, ct));
            Assert.Equal(HttpRequestError.ConfigurationLimitExceeded, failure.HttpRequestError);
            failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync(url, ct));
            Assert.Equal(HttpRequestError.ConfigurationLimitExceeded, failure.HttpRequestError);
        }

        using (HttpClient client = Client(engine))
        {
            using HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            using var enough = new CancellationTokenSource(200);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => response.Content.CopyToAsync(new Unhearing(), enough.Token));

            using HttpResponseMessage blocked = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            using var soon = new CancellationTokenSource(200);
            Assert.ThrowsAny<OperationCanceledException>(() => blocked.Content.CopyTo(Stream.Null, null, soon.Token));

            using HttpResponseMessage given = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            Stream endless = await given.Content.ReadAsStreamAsync(ct);
            Task copy = Task.Run(() => endless.CopyToAsync(Stream.Null, ct), ct);
            await Task.Delay(100, ct);
            Assert.False(copy.IsCompleted);
            given.Dispose();
            await Assert.ThrowsAsync<HttpIOException>(() => copy.WaitAsync(TimeSpan.FromSeconds(10), ct));

            await using Stream stream = await client.GetStreamAsync(url, ct);
            byte[] zeros = new byte[1 << 20];
            await stream.ReadExactlyAsync(zeros, ct);
            Assert.Equal(-1, zeros.AsSpan().IndexOfAnyExcept((byte)0));             // (at once: a million assertions had taken more of the time below than all the rest)
        }

        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(25), $"it took {clock.Elapsed}");
    }

    /// <summary>
    /// A disposal from another thread wakes a read or a copy that waits for the body, which fails with an <see cref="IOException"/> as with .NET's handler, whether the response is disposed or its stream; after it nothing can be read,
    /// and that is an <see cref="ObjectDisposedException"/>; a second disposal does nothing.
    /// </summary>
    /// <param name="how">What waits.</param>
    /// <param name="response">Whether the response is disposed, not the stream.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("ReadAsync", false)]
    [InlineData("ReadAsync", true)]
    [InlineData("Read", false)]
    [InlineData("Read", true)]
    [InlineData("CopyToAsync", true)]
    [InlineData("CopyTo", false)]
    public async Task ADisposalWakesWhoeverWaits(string how, bool response)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(5000);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. CodedContent.Latin("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: br\r\n\r\n"), .. CodedContent.Chunked(CodedContent.Flushed("br", content, content)[0])]);
            return StreamOrigin.Next.Hold;
        });
        using HttpClient client = Client();
        HttpResponseMessage answer = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead, ct);
        Stream stream = await answer.Content.ReadAsStreamAsync(ct);
        byte[] read = new byte[5000];
        await stream.ReadExactlyAsync(read, ct);
        Thread? reader = null;
        Task waiting = how switch
        {
            "ReadAsync" => stream.ReadAsync(read, ct).AsTask(),
            "Read" => Task.Factory.StartNew(() => { Volatile.Write(ref reader, Thread.CurrentThread); return stream.Read(read); }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default),
            "CopyToAsync" => stream.CopyToAsync(Stream.Null, ct),
            _ => Task.Factory.StartNew(() => { Volatile.Write(ref reader, Thread.CurrentThread); stream.CopyTo(Stream.Null); }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default),
        };
        // (Who reads first is the one that waits. Until 2027-01-02 a thread of its own had 50 ms to get there, which a busy machine did not give it once: then it was this one that waited, for good.)
        if (how is "Read" or "CopyTo")
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref reader) is { } thread && (thread.ThreadState & System.Threading.ThreadState.WaitSleepJoin) != 0, 20_000), "nobody waits");
        else
            await Task.Delay(50, ct);
        Assert.False(waiting.IsCompleted);
        Assert.Throws<InvalidOperationException>(() => stream.Read(read));                                          // (one at a time)
        await Assert.ThrowsAsync<InvalidOperationException>(() => stream.CopyToAsync(Stream.Null, ct));
        IDisposable end = response ? answer : stream;
        end.Dispose();
        await Assert.ThrowsAsync<HttpIOException>(() => waiting.WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.False(stream.CanRead);
        Assert.Throws<ObjectDisposedException>(() => stream.Read(read));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.ReadAsync(read, ct).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.CopyToAsync(Stream.Null, ct));
        stream.Dispose();
        answer.Dispose();
    }

    /// <summary>While a copy waits for its target, nothing reads the body, so nothing below would refuse a second reader: the decoded stream does, and the copy loses no octet.</summary>
    /// <param name="engine">What carries the request.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task LetsNobodyReadBesideACopy(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(400_000);
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(CodedContent.Code("gzip", content), "Content-Encoding: gzip"));
        using HttpClient client = Client(engine);
        using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}/", HttpCompletionOption.ResponseHeadersRead, ct);
        Stream stream = await response.Content.ReadAsStreamAsync(ct);
        // (A pipe with room for nothing: who writes into it waits until somebody took it.)
        var pipe = new Pipe(new PipeOptions(pauseWriterThreshold: 1, resumeWriterThreshold: 1));
        Task copy = stream.CopyToAsync(pipe.Writer.AsStream(), ct);
        ReadResult first = await pipe.Reader.ReadAsync(ct);
        Assert.False(copy.IsCompleted);
        Assert.Throws<InvalidOperationException>(() => stream.ReadByte());
        await Assert.ThrowsAsync<InvalidOperationException>(() => stream.ReadAsync(new byte[10], ct).AsTask());
        await Assert.ThrowsAsync<InvalidOperationException>(() => stream.CopyToAsync(Stream.Null, ct));
        pipe.Reader.AdvanceTo(first.Buffer.Start);
        var copied = new MemoryStream();
        Task rest = pipe.Reader.CopyToAsync(copied, ct);
        await copy;
        await pipe.Writer.CompleteAsync();
        await rest;
        Assert.Equal(content, copied.ToArray());
    }

    /// <summary>
    /// A disposal in the middle of a read takes nothing away that the read still uses. The coded octets of an answer that came whole lie in a pooled array, and whoever rents next would get it, write into it, and
    /// be decoded in its place. So the read ends as if nobody had disposed anything, and the one after it is refused.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ADisposalLeavesAReadItsOctets()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        // Forty megabytes in one read, so that the decoder is at it for long after the array would have changed hands.
        byte[] text = CodedContent.Text(1_000_000), content = new byte[40 * text.Length];
        for (int i = 0; i < content.Length; i += text.Length)
        {
            text.CopyTo(content, i);
        }

        byte[] coded = CodedContent.Code("gzip", content);
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(coded, "Content-Encoding: gzip"));
        using HttpClient client = Client(HttpAsmClientEngine.Blocking);
        bool inTheMiddle = false;
        for (int i = 0; i < 20 && !inTheMiddle; i++)
        {
            HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}/", HttpCompletionOption.ResponseHeadersRead, ct);
            Stream stream = await response.Content.ReadAsStreamAsync(ct);
            byte[] room = new byte[content.Length];
            Task<int> reading = Task.Factory.StartNew(() => stream.Read(room), ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            // (The decoder writes into the reader's own buffer: its first octet says that it is under way.)
            SpinWait.SpinUntil(() => Volatile.Read(ref room[0]) != 0 || reading.IsCompleted);
            response.Dispose();
            // What this thread gave back to the pool is what it gets first.
            byte[] taken = ArrayPool<byte>.Shared.Rent(coded.Length);
            taken.AsSpan().Fill(0xFF);
            inTheMiddle = !reading.IsCompleted;
            int read = await reading;
            ArrayPool<byte>.Shared.Return(taken);
            Assert.Equal(content.Length, read);
            Assert.True(room.AsSpan().SequenceEqual(content), "the read gave other octets than the content's");
            Assert.Throws<ObjectDisposedException>(() => stream.Read(room));
        }

        Assert.True(inTheMiddle, "twenty reads of forty megabytes were each over before a disposal");
    }

    /// <summary>
    /// A content given up in the middle, or before its first octet, lets its connection go as without a coding: a rest that is small is read by the worker, and the connection carries the next request; a
    /// large one closes it.
    /// </summary>
    /// <param name="length">The content's octets, which nobody can compress: 200,000, or 3,000,000, more than a worker drops (<see cref="HttpAsmClientOptions.MaxResponseDrainSize"/>).</param>
    /// <param name="read">How many of them are read.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(200_000, 1000)]
    [InlineData(200_000, 0)]
    [InlineData(3_000_000, 1000)]
    [InlineData(3_000_000, 0)]
    public async Task LetsTheConnectionGo(int length, int read)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = new byte[length];
        new Random(5).NextBytes(content);
        byte[] coded = CodedContent.Code("gzip", content);
        using var origin = new StreamOrigin((socket, request) =>
        {
            socket.Send(request.Target == "/next"
                ? "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray()
                : [.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nContent-Length: {coded.Length}\r\nContent-Encoding: gzip\r\n\r\n"), .. coded]);
            return StreamOrigin.Next.Serve;
        });
        using HttpClient client = Client();
        bool same = false;
        for (int wait = 1; wait <= 512 && !same; wait *= 2)
        {
            using (HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead, ct))
            {
                Stream stream = await response.Content.ReadAsStreamAsync(ct);
                byte[] beginning = new byte[read];
                await stream.ReadExactlyAsync(beginning, ct);
                Assert.Equal(content[..read], beginning);
            }

            // (The worker reads the rest first, as it comes: a request that is there before it is through takes another connection. So the time it has grows with each try.)
            await Task.Delay(wait, ct);
            Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{origin.Port}/next", ct));
            UpstreamRequest[] two = [.. origin.Requests.TakeLast(2)];
            same = two[0].Connection == two[1].Connection;
            Assert.False(same && length > 1 << 20, "a connection was kept that three megabytes were still to come on");
        }

        Assert.Equal(length <= 1 << 20, same);
    }

    /// <summary>A content is handed out once, as every content off the network: the same stream again to who asks again, a refusal to a second copy; once buffered it is read as often as one likes.</summary>
    /// <param name="engine">What carries the requests.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task IsReadOnce(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(3000);
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(CodedContent.Code("deflate", content), "Content-Encoding: deflate"));
        using HttpClient client = Client(engine);
        var url = new Uri($"http://127.0.0.1:{server.Port}/");
        using (HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            var first = new MemoryStream();
            await response.Content.CopyToAsync(first, ct);
            Assert.Equal(content, first.ToArray());
            await Assert.ThrowsAsync<InvalidOperationException>(() => response.Content.CopyToAsync(first, ct));
            await Assert.ThrowsAsync<InvalidOperationException>(() => response.Content.ReadAsStreamAsync(ct));
        }

        using (HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            Stream stream = await response.Content.ReadAsStreamAsync(ct);
            Assert.Same(stream, await response.Content.ReadAsStreamAsync(ct));
            await Assert.ThrowsAsync<InvalidOperationException>(() => response.Content.CopyToAsync(Stream.Null, ct));
        }

        using (HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            Stream stream = response.Content.ReadAsStream(ct);
            Assert.Same(stream, response.Content.ReadAsStream(ct));
        }

        using (HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct))
        {
            await response.Content.LoadIntoBufferAsync(ct);
            Assert.Equal(content, await response.Content.ReadAsByteArrayAsync(ct));
            Assert.Equal(Encoding.ASCII.GetString(content), await response.Content.ReadAsStringAsync(ct));
            Assert.Null(response.Content.Headers.ContentLength);
        }
    }

    /// <summary>The blocking half of HttpClient reads a decoded content too: <see cref="HttpClient.Send(HttpRequestMessage)"/>, buffered and as a stream; and its timeout ends one that waits for the body.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ServesABlockingCaller()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(300_000);
        byte[][] pieces = CodedContent.Flushed("zstd", content[..1000], content[1000..]);
        using var origin = new StreamOrigin((socket, request) =>
        {
            socket.Send(CodedContent.Latin("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: zstd\r\n\r\n"));
            socket.Send(CodedContent.Chunked(pieces[0]));
            if (request.Target == "/hold")
            {
                return StreamOrigin.Next.Hold;
            }

            socket.Send([.. CodedContent.Chunked(pieces[1]), .. "0\r\n\r\n"u8]);
            return StreamOrigin.Next.Serve;
        });
        using HttpClient client = Client();
        await Task.Factory.StartNew(() =>
        {
            using var buffered = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/");
            using (HttpResponseMessage response = client.Send(buffered, ct))
            {
                var read = new MemoryStream();
                response.Content.ReadAsStream(ct).CopyTo(read);
                Assert.Equal(content, read.ToArray());
            }

            using var streamed = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/");
            using (HttpResponseMessage response = client.Send(streamed, HttpCompletionOption.ResponseHeadersRead, ct))
            {
                var read = new MemoryStream();
                response.Content.CopyTo(read, null, ct);
                Assert.Equal(content, read.ToArray());
            }
        }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);

        using HttpClient hasty = Client();
        hasty.Timeout = TimeSpan.FromMilliseconds(300);
        await Task.Factory.StartNew(() =>
        {
            using var held = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/hold");
            Assert.IsType<TimeoutException>(Assert.Throws<TaskCanceledException>(() => hasty.Send(held, CancellationToken.None)).InnerException);
        }, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    /// <summary>What programs do with an answer above the handler works on a decoded one as on any other: JSON off the stream, a text in the charset its Content-Type names.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ServesJsonAndTexts()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        int[] numbers = [.. Enumerable.Range(0, 5000)];
        using var server = new ScriptedUpstream(request => request.Target == "/json"
            ? CodedContent.Answer(CodedContent.Code("br", Encoding.UTF8.GetBytes(System.Text.Json.JsonSerializer.Serialize(numbers))), "Content-Encoding: br\r\nContent-Type: application/json")
            : CodedContent.Answer(CodedContent.Code("gzip", CodedContent.Latin("na\u00EFve")), "Content-Encoding: gzip\r\nContent-Type: text/plain; charset=iso-8859-1"));
        using HttpClient client = Client();
        Assert.Equal(numbers, await client.GetFromJsonAsync<int[]>($"http://127.0.0.1:{server.Port}/json", ct));
        Assert.Equal("na\u00EFve", await client.GetStringAsync($"http://127.0.0.1:{server.Port}/text", ct));
    }

    /// <summary>Windows larger than the decoder begins with, up to the most HTTP allows: the decoder's memory grows on the way, and nothing of the content is lost over it.</summary>
    /// <param name="engine">What carries the request.</param>
    /// <param name="coding">br, or zstd.</param>
    /// <param name="window">The logarithm of the window; the content is longer than it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, "br", 22)]
    [InlineData(HttpAsmClientEngine.Workers, "br", 24)]
    [InlineData(HttpAsmClientEngine.Workers, "zstd", 23)]
    [InlineData(HttpAsmClientEngine.Blocking, "br", 22)]
    [InlineData(HttpAsmClientEngine.Blocking, "zstd", 23)]
    public async Task GrowsWithTheWindow(HttpAsmClientEngine engine, string coding, int window)
    {
        Platform.RequireLinuxX64();
        byte[] content = CodedContent.Text((1 << window) + 1_000_000);
        byte[] coded = coding == "br" ? BrotliTests.Encode(content, 5, window) : SystemZstd.Compress(content, 3, window, checksum: true, contentSize: false, longDistance: true);
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(coded, $"Content-Encoding: {coding}"));
        using HttpClient client = Client(engine);
        byte[] read = await client.GetByteArrayAsync($"http://127.0.0.1:{server.Port}/", TestContext.Current.CancellationToken);
        Assert.True(content.AsSpan().SequenceEqual(read), $"{read.Length} of {content.Length} octets, or others");
    }

    /// <summary>Over HTTP/2 and HTTP/3 the same: the codings are asked for, and undone.</summary>
    /// <param name="version">The version, exactly.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("2.0")]
    [InlineData("3.0")]
    public async Task ReadsEveryCodingOverTheOtherVersions(string version)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] content = CodedContent.Text(500_000);
        using var pki = new TlsTestPki();
        void Handler(Exchange x)
        {
            string coding = Uri.UnescapeDataString(x.Target[1..]);
            x.Respond(200, CodedContent.Code(coding, content), ("content-encoding", CodedContent.Name(coding)), ("asked", x.Field("accept-encoding") ?? "nothing"));
        }

        using IDisposable origin = version == "2.0" ? new TestServer(Handler, workers: 1) : new HttpClientHttp3Tests.Http3Origin(pki, Handler);
        string address = origin is TestServer plain ? $"http://127.0.0.1:{plain.Port}" : $"https://localhost:{((HttpClientHttp3Tests.Http3Origin)origin).Port}";
        using HttpClient client = Client(more: options => options.Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] });
        foreach (string coding in CodedContent.Every)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"{address}/{Uri.EscapeDataString(coding)}") { Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct);
            Assert.Equal(Version.Parse(version), response.Version);
            Assert.Equal([Asked], response.Headers.GetValues("asked"));
            Assert.Equal(content, await response.Content.ReadAsByteArrayAsync(ct));
            Assert.Empty(response.Content.Headers.ContentEncoding);
        }
    }

    /// <summary>Many answers at once, each in another coding, of another size, read in another way: the decoders are shared by all of them, one after another, and no octet of one turns up in another.</summary>
    /// <param name="engine">What carries the requests.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task ServesManyAtOnce(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        (byte[] Content, string Coding, byte[] Coded)[] pages =
        [
            .. from size in new[] { 50, 3000, 90_000, 400_000 }
               from coding in CodedContent.Every
               let content = CodedContent.Text(size, size + coding.Length + coding[0])
               select (content, coding, CodedContent.Code(coding, content)),
        ];
        using var server = new ScriptedUpstream(request =>
        {
            (_, string coding, byte[] coded) = pages[int.Parse(request.Target[1..], null)];
            return CodedContent.Answer(coded, $"Content-Encoding: {CodedContent.Name(coding)}", request.Index % 2 == 0 ? "length" : "chunked");
        });
        using HttpClient client = Client(engine);
        var failures = new ConcurrentQueue<string>();
        await Task.WhenAll(Enumerable.Range(0, 24).Select(async worker =>
        {
            var random = new Random(worker);
            for (int i = 0; i < 40; i++)
            {
                int page = random.Next(pages.Length);
                var url = new Uri($"http://127.0.0.1:{server.Port}/{page}");
                int way = random.Next(4);
                byte[] read;
                if (way == 0)
                {
                    read = await client.GetByteArrayAsync(url, ct);
                }
                else
                {
                    using HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                    await using Stream stream = await response.Content.ReadAsStreamAsync(ct);
                    byte[] buffer = new byte[random.Next(1, 20_000)];
                    var whole = new MemoryStream();
                    // (one in four is given up in its middle)
                    long enough = way == 1 ? pages[page].Content.Length / 2 : long.MaxValue;
                    int n;
                    while (whole.Length < enough && (n = await stream.ReadAsync(buffer, ct)) > 0)
                    {
                        whole.Write(buffer, 0, n);
                    }

                    read = whole.ToArray();
                    if (way == 1)
                    {
                        if (!pages[page].Content.AsSpan(0, read.Length).SequenceEqual(read))
                        {
                            failures.Enqueue($"{pages[page].Coding} of {pages[page].Content.Length}, half");
                        }

                        continue;
                    }
                }

                if (!pages[page].Content.AsSpan().SequenceEqual(read))
                {
                    failures.Enqueue($"{pages[page].Coding} of {pages[page].Content.Length}: {read.Length}");
                }
            }
        }));
        Assert.Empty(failures);
    }
}
