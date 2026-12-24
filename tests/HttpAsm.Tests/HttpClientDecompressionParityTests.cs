using System.Net;
using System.Net.Http;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) <see cref="HttpAsmHandler"/> once a program set <see cref="HttpAsmClientOptions.Decompression"/>, beside .NET's own handler with the same
/// <see cref="SocketsHttpHandler.AutomaticDecompression"/> (<see cref="SideBySide"/>): .NET's own list of tests first (its HttpClientHandlerTest.Decompression.cs, the decompression of its
/// HttpClientHandlerTest.RemoteServer.cs and SocketsHttpHandlerTest.cs), then what that list leaves out, then every place where ours departs on purpose, with .NET's side of it held too.
/// </summary>
public sealed class HttpClientDecompressionParityTests
{
    /// <summary>The three codings .NET 10's handler has. (Its <see cref="DecompressionMethods.All"/> means zstd too here: <see cref="KnowsZstdAndXGzip"/>.)</summary>
    private const DecompressionMethods DotNets = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli;

    /// <summary>A content of a page's size.</summary>
    private static readonly byte[] Text = CodedContent.Text(5000);

    /// <summary>The setting, made on .NET's handler; ours gets the same.</summary>
    /// <param name="methods">The codings.</param>
    /// <returns>What makes it.</returns>
    private static Action<SocketsHttpHandler> Set(DecompressionMethods methods) => handler => handler.AutomaticDecompression = methods;

    /// <summary>What a content turned out to be, in words two handlers can be compared by.</summary>
    /// <param name="content">The content a program read.</param>
    /// <param name="text">What it should be decoded.</param>
    /// <param name="coded">What was sent.</param>
    /// <returns>The words.</returns>
    private static string Name(byte[] content, byte[] text, byte[] coded) =>
        content.AsSpan().SequenceEqual(text) ? "the text"
        : content.AsSpan().SequenceEqual(coded) ? "as it came"
        : text.AsSpan().StartsWith(content) ? "the text's beginning"
        : $"{content.Length} octets of neither";

    /// <summary>A program that asks for one answer, reads it in some way, and says what came and which fields speak of it.</summary>
    /// <param name="text">What the content should be decoded.</param>
    /// <param name="coded">What was sent.</param>
    /// <param name="way">"bytes": GetByteArrayAsync, of whose answer nothing else is seen; "buffered": GetAsync; "stream", "copy": the content's stream, or a copy of the content, of an answer at its
    /// head; "blocking": <see cref="HttpClient.Send(HttpRequestMessage)"/> and the content's synchronous stream.</param>
    /// <param name="make">Makes the request; null: a GET.</param>
    /// <returns>The program.</returns>
    /// <exception cref="ArgumentException">No such way.</exception>
    private static Func<HttpClient, Uri, Task<string>> Read(byte[] text, byte[] coded, string way = "buffered", Func<Uri, HttpRequestMessage>? make = null) => async (client, origin) =>
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        if (way == "bytes")
        {
            return Name(await client.GetByteArrayAsync(origin, ct), text, coded);
        }

        using HttpRequestMessage request = make?.Invoke(origin) ?? new HttpRequestMessage(HttpMethod.Get, origin);
        using HttpResponseMessage response = way switch
        {
            "blocking" => await Task.Factory.StartNew(() => client.Send(request, ct), ct, TaskCreationOptions.LongRunning, TaskScheduler.Default),
            "buffered" => await client.SendAsync(request, ct),
            _ => await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct),
        };
        var read = new MemoryStream();
        switch (way)
        {
            case "stream":
                await using (Stream stream = await response.Content.ReadAsStreamAsync(ct))
                {
                    await stream.CopyToAsync(read, ct);
                }

                break;
            case "copy" or "buffered":
                await response.Content.CopyToAsync(read, ct);
                break;
            case "blocking":
                response.Content.ReadAsStream(ct).CopyTo(read);
                break;
            default:
                throw new ArgumentException($"no way {way}", nameof(way));
        }

        string fields = string.Join(", ", response.Content.Headers.NonValidated.Where(field => field.Key is "Content-Encoding" or "Content-Length").Select(field => $"{field.Key}: {field.Value}").Order());
        return $"{Name(read.ToArray(), text, coded)}; {(fields.Length == 0 ? "no fields" : fields)}";
    };

    /// <summary>Runs a case with each handler, and holds .NET's to its text and ours, over both engines, to theirs: a departure.</summary>
    /// <param name="server">The server's script.</param>
    /// <param name="program">What the program does.</param>
    /// <param name="settings">The settings.</param>
    /// <param name="dotnet">What the program gets from .NET's.</param>
    /// <param name="ours">What it gets from ours.</param>
    /// <returns>The three runs, for what else a test looks at.</returns>
    private static async Task<SideBySideRun[]> DepartAsync(Func<UpstreamRequest, UpstreamReply> server, Func<HttpClient, Uri, Task<string>> program, Action<SocketsHttpHandler> settings, string dotnet,
        string ours)
    {
        var runs = new List<SideBySideRun>();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => server, program, settings);
            Assert.True((which == SideBySideHandler.DotNet ? dotnet : ours) == run.Program, $"{which}: {run.Program}");
            runs.Add(run);
        }

        return [.. runs];
    }

    // ------------------------------------------------------------------------------------------ .NET's own list

    /// <summary>.NET's DecompressedResponse_MethodSpecified_DecompressedContentReturned: each coding, its name in either case, set alone or with the others, a content of 0, 1 and 12,345 octets, read as
    /// a stream and copied; and by HttpClient's own methods, and by a caller that blocks.</summary>
    /// <param name="compressionName">.NET's name of the case; "zlib" is deflate as the RFC has it, "deflate" as some servers do.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("gzip")]
    [InlineData("GZIP")]
    [InlineData("zlib")]
    [InlineData("ZLIB")]
    [InlineData("deflate")]
    [InlineData("DEFLATE")]
    [InlineData("br")]
    [InlineData("BR")]
    public async Task DecompressedResponse_MethodSpecified_DecompressedContentReturned(string compressionName)
    {
        Platform.RequireLinuxX64();
        (string coding, string encodingName, DecompressionMethods method) = compressionName switch
        {
            "gzip" or "GZIP" => ("gzip", compressionName, DecompressionMethods.GZip),
            "zlib" or "ZLIB" => ("deflate", "deflate", DecompressionMethods.Deflate),
            "deflate" or "DEFLATE" => ("raw deflate", compressionName, DecompressionMethods.Deflate),
            _ => ("br", compressionName, DecompressionMethods.Brotli),
        };
        foreach (int contentLength in new[] { 0, 1, 12345 })
        {
            byte[] expectedContent = new byte[contentLength];
            new Random(42).NextBytes(expectedContent);
            byte[] coded = CodedContent.Code(coding, expectedContent);
            foreach (DecompressionMethods methods in new[] { method, DotNets })
            {
                foreach (string way in new[] { "stream", "copy", "bytes", "buffered", "blocking" })
                {
                    SideBySideRun run = await SideBySide.AgreeAsync(_ => CodedContent.Answer(coded, $"Content-Encoding: {encodingName}", way == "bytes" ? "chunked" : "close"),
                        Read(expectedContent, coded, way), Set(methods));
                    Assert.Equal(way == "bytes" ? "the text" : "the text; no fields", run.Program);
                }
            }
        }
    }

    /// <summary>.NET's DecompressedResponse_MethodNotSpecified_OriginalContentReturned: a coding that is not set is the program's to undo, its field and its length with it.</summary>
    /// <param name="encodingName">The answer's coding.</param>
    /// <param name="methods">What is set instead.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("gzip", DecompressionMethods.None)]
    [InlineData("deflate", DecompressionMethods.Brotli)]
    [InlineData("br", DecompressionMethods.Deflate | DecompressionMethods.GZip)]
    public async Task DecompressedResponse_MethodNotSpecified_OriginalContentReturned(string encodingName, DecompressionMethods methods)
    {
        Platform.RequireLinuxX64();
        byte[] coded = CodedContent.Code(encodingName, Text);
        foreach (string way in new[] { "stream", "copy", "buffered" })
        {
            foreach (string framing in new[] { "close", "length" })
            {
                SideBySideRun run = await SideBySide.AgreeAsync(_ => CodedContent.Answer(coded, $"Content-Encoding: {encodingName}", framing), Read(Text, coded, way), Set(methods));
                Assert.Equal($"as it came; Content-Encoding: {encodingName}{(framing == "length" ? $", Content-Length: {coded.Length}" : "")}", run.Program);
            }
        }
    }

    /// <summary>.NET's DecompressedResponse_EmptyBody_Success: no octets at all are an empty content, in any coding and by any framing.</summary>
    /// <param name="encodingName">The coding.</param>
    /// <param name="methods">What is set.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("gzip", DecompressionMethods.GZip)]
    [InlineData("deflate", DecompressionMethods.Deflate)]
    [InlineData("br", DecompressionMethods.Brotli)]
    public async Task DecompressedResponse_EmptyBody_Success(string encodingName, DecompressionMethods methods)
    {
        Platform.RequireLinuxX64();
        foreach (string framing in new[] { "close", "length", "chunked" })
        {
            SideBySideRun run = await SideBySide.AgreeAsync(_ => CodedContent.Answer([], $"Content-Encoding: {encodingName}", framing), Read([], [], "copy"), Set(methods));
            Assert.Equal("the text; no fields", run.Program);
        }
    }

    /// <summary>.NET's GetAsync_SetAutomaticDecompression_AcceptEncodingHeaderSentWithNoDuplicates and ..._AcceptEncodingHeaderSentWithQualityWeightingsNoDuplicates, whose cases come first, and more of the
    /// kind: what a request asks for, octet for octet, and what its own message says afterwards.</summary>
    /// <param name="methods">What is set.</param>
    /// <param name="manual">The program's own Accept-Encoding; null: none.</param>
    /// <param name="expected">What is sent.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DecompressionMethods.Brotli, null, "br")]
    [InlineData(DecompressionMethods.Brotli, "br", "br")]
    [InlineData(DecompressionMethods.Brotli, "gzip", "gzip, br")]
    [InlineData(DecompressionMethods.Brotli, "gzip, deflate", "gzip, deflate, br")]
    [InlineData(DecompressionMethods.GZip, null, "gzip")]
    [InlineData(DecompressionMethods.Deflate, null, "deflate")]
    [InlineData(DecompressionMethods.GZip | DecompressionMethods.Deflate, null, "gzip, deflate")]
    [InlineData(DecompressionMethods.GZip, "gzip", "gzip")]
    [InlineData(DecompressionMethods.Deflate, "deflate", "deflate")]
    [InlineData(DecompressionMethods.GZip, "deflate", "deflate, gzip")]
    [InlineData(DecompressionMethods.GZip, "br", "br, gzip")]
    [InlineData(DecompressionMethods.Deflate, "gzip", "gzip, deflate")]
    [InlineData(DecompressionMethods.Deflate, "br", "br, deflate")]
    [InlineData(DecompressionMethods.GZip | DecompressionMethods.Deflate, "gzip, deflate", "gzip, deflate")]
    [InlineData(DotNets, "gzip; q=1.0, deflate; q=1.0, br; q=1.0", "gzip; q=1.0, deflate; q=1.0, br; q=1.0")]
    [InlineData(DecompressionMethods.GZip | DecompressionMethods.Deflate, "gzip; q=1.0, deflate; q=1.0", "gzip; q=1.0, deflate; q=1.0")]
    [InlineData(DecompressionMethods.GZip | DecompressionMethods.Deflate, "gzip; q=1.0", "gzip; q=1.0, deflate")]
    [InlineData(DotNets, null, "gzip, deflate, br")]
    [InlineData(DotNets, "GZIP", "GZIP, deflate, br")]
    [InlineData(DotNets, "gzip;q=0, *;q=0", "gzip; q=0.0, *; q=0.0, deflate, br")]
    [InlineData(DotNets, "identity", "identity, gzip, deflate, br")]
    [InlineData(DotNets, "zstd", "zstd, gzip, deflate, br")]
    [InlineData(DotNets, "", ", gzip, deflate, br")]
    [InlineData(DotNets, "a b", "a b, gzip, deflate, br")]
    [InlineData(DecompressionMethods.None, "gzip", "gzip")]
    [Requirement("RFC9110-12.5.3-5", "RFC9110-12.5.3-6")]
    public async Task GetAsync_SetAutomaticDecompression_AcceptEncodingHeaderSentWithNoDuplicates(DecompressionMethods methods, string? manual, string expected)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => UpstreamReply.Ok("ok"), async (client, origin) =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, origin);
            if (manual is not null)
            {
                Assert.True(request.Headers.TryAddWithoutValidation("Accept-Encoding", manual));
            }

            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            return request.Headers.ToString();
        }, Set(methods));
        Assert.Equal([expected], Assert.Single(run.Requests).All("Accept-Encoding"));
        Assert.Contains("Accept-Encoding: ", run.Program, StringComparison.Ordinal);
    }

    /// <summary>.NET's GetAsync_SetAutomaticDecompression_ContentDecompressed_GZip, ..._Deflate and ..._HeadersRemoved, against a server of our own: the text comes, the fields that spoke of the coded octets
    /// are gone as soon as the answer is there, and every other one stands.</summary>
    /// <param name="coding">The coding.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("gzip")]
    [InlineData("deflate")]
    [InlineData("raw deflate")]
    public async Task GetAsync_SetAutomaticDecompression_ContentDecompressed(string coding)
    {
        Platform.RequireLinuxX64();
        string fields = $"Content-Encoding: {CodedContent.Name(coding)}\r\nContent-Type: application/json\r\nContent-MD5: AAECAwQFBgcICQoLDA0ODw==\r\nContent-Language: en, fr\r\nContent-Location: /here\r\n"
            + "Last-Modified: Thu, 24 Dec 2026 10:00:00 GMT\r\nExpires: 0\r\nAllow: GET\r\nX-Two: 1\r\nX-Two: 2\r\nVary: Accept-Encoding";
        SideBySideRun run = await SideBySide.AgreeAsync(_ => CodedContent.Answer(CodedContent.Code(coding, Text), fields), async (client, origin) =>
        {
            using HttpResponseMessage response = await client.GetAsync(origin, HttpCompletionOption.ResponseHeadersRead, TestContext.Current.CancellationToken);
            string before = response.Content.Headers.ToString();
            Assert.False(response.Content.Headers.Contains("Content-Encoding"), "Content-Encoding unexpectedly found");
            Assert.False(response.Content.Headers.Contains("Content-Length"), "Content-Length unexpectedly found");
            return $"{before}\n{await SideBySide.DescribeAsync(response)}";
        }, Set(DecompressionMethods.GZip | DecompressionMethods.Deflate));
        Assert.Contains("Content-Language: en, fr", run.Program, StringComparison.Ordinal);
        Assert.Contains("5000 octets", run.Program, StringComparison.Ordinal);
    }

    /// <summary>.NET's AutomaticDecompression_GetSet_Roundtrips, on the class of ours that has .NET's names: None until it is set, and then what was set. A handler copies its options, so none refuses a
    /// change after the first request as .NET's does.</summary>
    [Fact]
    public void AutomaticDecompression_GetSet_Roundtrips()
    {
        var options = new SocketsHttpHandlerOptions();
        Assert.Equal(DecompressionMethods.None, options.AutomaticDecompression);
        foreach (DecompressionMethods methods in new[] { DecompressionMethods.GZip, DecompressionMethods.Deflate, DecompressionMethods.GZip | DecompressionMethods.Deflate, DecompressionMethods.All })
        {
            options.AutomaticDecompression = methods;
            Assert.Equal(methods, options.AutomaticDecompression);
            HttpAsmClientOptions converted = options;
            Assert.Equal((methods, true), (converted.Decompression, converted.DecompressionIsSet));
        }

        var own = new HttpAsmClientOptions();
        Assert.Equal((DecompressionMethods.All, false), (own.Decompression, own.DecompressionIsSet));
    }

    // ------------------------------------------------------------------------------------------ what that list leaves out

    /// <summary>What stands in the field beside one known coding, or in its place, and what becomes of it: the same for both handlers.</summary>
    /// <param name="lines">The answer's Content-Encoding lines.</param>
    /// <param name="expected">What the program sees; "SENT" stands for the length sent.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Content-Encoding: secret, gzip", "the text; Content-Encoding: secret")]
    [InlineData("Content-Encoding: gzip, secret", "as it came; Content-Encoding: gzip, secret, Content-Length: SENT")]
    [InlineData("Content-Encoding: gzip, identity", "as it came; Content-Encoding: gzip, identity, Content-Length: SENT")]
    [InlineData("Content-Encoding: identity", "as it came; Content-Encoding: identity, Content-Length: SENT")]
    [InlineData("Content-Encoding: compress", "as it came; Content-Encoding: compress, Content-Length: SENT")]
    [InlineData("Content-Encoding: gzip;q=1", "as it came; Content-Encoding: gzip;q=1, Content-Length: SENT")]
    [InlineData("Content-Encoding: \"gzip\"", "as it came; Content-Encoding: \"gzip\", Content-Length: SENT")]
    [InlineData("Content-Encoding: gzip gzip", "as it came; Content-Encoding: gzip gzip, Content-Length: SENT")]
    [InlineData("Content-Encoding: ", "as it came; Content-Encoding: , Content-Length: SENT")]
    [InlineData("Content-Encoding: , gzip ,,", "the text; no fields")]
    [InlineData("Content-Encoding: a b\r\nContent-Encoding: gzip", "the text; no fields")]
    [InlineData("Content-Encoding: secret\r\nContent-Encoding: gzip", "the text; Content-Encoding: secret")]
    [InlineData("X-None: 1", "as it came; Content-Length: SENT")]
    public async Task ReadsTheFieldAsDotNetDoes(string lines, string expected)
    {
        Platform.RequireLinuxX64();
        byte[] coded = CodedContent.Code("gzip", Text);
        SideBySideRun run = await SideBySide.AgreeAsync(_ => CodedContent.Answer(coded, lines), Read(Text, coded), Set(DotNets));
        Assert.Equal(expected.Replace("SENT", $"{coded.Length}", StringComparison.Ordinal), run.Program);
    }

    /// <summary>A content that is broken - of another format, or with a check that is not its own - is an <see cref="InvalidDataException"/> to every way of reading it, .NET's as well as ours: once a program
    /// chose the codings, its handlers of .NET's exceptions find the ones they know. (For br, whose stream says something else, see <see cref="SaysTheSameOfEveryCoding"/>.)</summary>
    /// <param name="coding">The coding.</param>
    /// <param name="fault">What is wrong with it (<see cref="HttpClientDecompressionTests.Broken"/>).</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("gzip", "another format")]
    [InlineData("gzip", "wrong check")]
    [InlineData("deflate", "another format")]
    [InlineData("deflate", "wrong check")]
    [InlineData("raw deflate", "another format")]
    public async Task FailsAsDotNetDoes(string coding, string fault)
    {
        Platform.RequireLinuxX64();
        byte[] coded = HttpClientDecompressionTests.Broken(coding, Text, fault);
        foreach (string way in new[] { "bytes", "buffered", "stream", "copy", "blocking" })
        {
            SideBySideRun run = await SideBySide.AgreeAsync(_ => CodedContent.Answer(coded, $"Content-Encoding: {CodedContent.Name(coding)}"), Read(Text, coded, way), Set(DotNets));
            Assert.Equal(nameof(InvalidDataException), run.Program);
        }
    }

    /// <summary>gzip members back to back are one content, octets behind a coded stream are passed over, and a message cut short is told as such, before and after the end of the coded stream in it.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ReadsBehindTheStreamAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        byte[] gzip = CodedContent.Code("gzip", Text), twice = [.. Text, .. Text];
        SideBySideRun run = await SideBySide.AgreeAsync(_ => CodedContent.Answer([.. gzip, .. gzip], "Content-Encoding: gzip", "chunked"), Read(twice, gzip), Set(DotNets));
        Assert.Equal("the text; no fields", run.Program);
        foreach (string coding in new[] { "gzip", "deflate", "raw deflate", "br" })
        {
            byte[] coded = CodedContent.Code(coding, Text);
            string field = $"Content-Encoding: {CodedContent.Name(coding)}";
            run = await SideBySide.AgreeAsync(_ => CodedContent.Answer([.. coded, .. "behind it"u8], field), Read(Text, coded), Set(DotNets));
            Assert.Equal("the text; no fields", run.Program);
            foreach (int missing in new[] { coded.Length / 2, 1 })
            {
                run = await SideBySide.AgreeAsync(
                    _ => new UpstreamReply([.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nContent-Length: {coded.Length}\r\n{field}\r\n\r\n"), .. coded[..^missing]], Close: true), Read(Text, coded, "bytes"),
                    Set(DotNets));
                Assert.Equal("HttpRequestException: ResponseEnded", run.Program);
            }
        }

        foreach (string coding in new[] { "gzip", "deflate" })
        {
            byte[] coded = CodedContent.Code(coding, Text);
            run = await SideBySide.AgreeAsync(
                _ => new UpstreamReply([.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: {coding}\r\n\r\n"), .. CodedContent.Chunked(coded)], Close: true),
                Read(Text, coded, "bytes"), Set(DotNets));
            Assert.Equal("HttpRequestException: ResponseEnded", run.Program);
        }
    }

    /// <summary>What HttpClient buffers is bounded by its own limit in decoded octets, whichever handler decodes.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task CountsDecodedOctets()
    {
        Platform.RequireLinuxX64();
        byte[] coded = CodedContent.Code("br", Text);
        foreach (int limit in new[] { Text.Length, Text.Length - 1 })
        {
            SideBySideRun run = await SideBySide.AgreeAsync(_ => CodedContent.Answer(coded, "Content-Encoding: br"), (client, origin) =>
            {
                client.MaxResponseContentBufferSize = limit;
                return Read(Text, coded, "bytes")(client, origin);
            }, Set(DotNets));
            Assert.Equal(limit == Text.Length ? "the text" : "HttpRequestException: ConfigurationLimitExceeded", run.Program);
        }
    }

    // ------------------------------------------------------------------------------------------ where ours departs

    /// <summary>zstd is decoded with the bit 8 of <see cref="DecompressionMethods"/>, which .NET 10 has in <see cref="DecompressionMethods.All"/> without a decoder behind it, and .NET 11 names; and "x-gzip" is
    /// gzip, as RFC 9110 8.4.1.3 would have a recipient take it.</summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC9110-8.4.1.3-1")]
    public async Task KnowsZstdAndXGzip()
    {
        Platform.RequireLinuxX64();
        bool eleven = Environment.Version.Major >= 11;
        byte[] zstd = CodedContent.Code("zstd", Text);
        foreach (DecompressionMethods methods in new[] { (DecompressionMethods)8, DecompressionMethods.All })
        {
            SideBySideRun[] runs = await DepartAsync(_ => CodedContent.Answer(zstd, "Content-Encoding: zstd"), Read(Text, zstd), Set(methods),
                eleven ? "the text; no fields" : $"as it came; Content-Encoding: zstd, Content-Length: {zstd.Length}", "the text; no fields");
            string[] asked = [.. runs.Select(run => string.Join("|", Assert.Single(run.Requests).All("Accept-Encoding")))];
            string ours = methods == DecompressionMethods.All ? "gzip, deflate, br, zstd" : "zstd";
            Assert.Equal([eleven ? ours : methods == DecompressionMethods.All ? "gzip, deflate, br" : "", ours, ours], asked);
        }

        byte[] gzip = CodedContent.Code("gzip", Text);
        await DepartAsync(_ => CodedContent.Answer(gzip, "Content-Encoding: x-gzip"), Read(Text, gzip), Set(DotNets), $"as it came; Content-Encoding: x-gzip, Content-Length: {gzip.Length}", "the text; no fields");
    }

    /// <summary>Several codings of one content are all undone, not the last alone, whose octets would be the program's to decode: the field that is left names what still has to be undone, for both.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task UndoesAListWhole()
    {
        Platform.RequireLinuxX64();
        byte[] gzip = CodedContent.Code("gzip", Text), coded = CodedContent.Code("br", gzip);
        await DepartAsync(_ => CodedContent.Answer(coded, "Content-Encoding: gzip, br"), Read(Text, gzip), Set(DotNets), "as it came; Content-Encoding: gzip", "the text; no fields");
        await DepartAsync(_ => CodedContent.Answer(coded, "Content-Encoding: gzip\r\nContent-Encoding: br"), Read(Text, gzip), Set(DotNets), "as it came; Content-Encoding: gzip", "the text; no fields");
        // (one that is not set stays, and what stands before it, for both)
        await SideBySide.AgreeAsync(_ => CodedContent.Answer(coded, "Content-Encoding: gzip, br"), Read(Text, coded), Set(DecompressionMethods.GZip));
        SideBySideRun same = await SideBySide.AgreeAsync(_ => CodedContent.Answer(coded, "Content-Encoding: gzip, br"), Read(Text, gzip), Set(DecompressionMethods.Brotli));
        Assert.Equal("as it came; Content-Encoding: gzip", same.Program);
    }

    /// <summary>A content that stops in the middle of its coding, in a message that is whole, fails: .NET's handler hands over the text's beginning as if it were all of it.</summary>
    /// <param name="coding">The coding.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("gzip")]
    [InlineData("deflate")]
    [InlineData("raw deflate")]
    [InlineData("br")]
    public async Task TellsAContentThatStopsInTheMiddle(string coding)
    {
        Platform.RequireLinuxX64();
        // (long enough that the half of it decodes to something in every coding)
        byte[] text = CodedContent.Text(300_000), cut = HttpClientDecompressionTests.Broken(coding, text, "cut");
        foreach (string way in new[] { "bytes", "buffered", "stream", "copy", "blocking" })
        {
            await DepartAsync(_ => CodedContent.Answer(cut, $"Content-Encoding: {CodedContent.Name(coding)}"), Read(text, cut, way), Set(DotNets),
                way == "bytes" ? "the text's beginning" : "the text's beginning; no fields", nameof(InvalidDataException));
        }
    }

    /// <summary>A broken br content is an <see cref="InvalidDataException"/> as a broken gzip one is; .NET's br stream throws <see cref="InvalidOperationException"/>, which its own page does not say.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SaysTheSameOfEveryCoding()
    {
        Platform.RequireLinuxX64();
        byte[] broken = HttpClientDecompressionTests.Broken("br", Text, "another format");
        foreach (string way in new[] { "bytes", "stream" })
        {
            await DepartAsync(_ => CodedContent.Answer(broken, "Content-Encoding: br"), Read(Text, broken, way), Set(DotNets), nameof(InvalidOperationException), nameof(InvalidDataException));
        }
    }

    /// <summary>An answer that has no content keeps what it says of the content a GET would have brought: how it is coded, and how long it is then. .NET's handler takes both fields away with nothing decoded.</summary>
    /// <param name="method">The method.</param>
    /// <param name="status">The status line.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("HEAD", "200 OK")]
    [InlineData("GET", "304 Not Modified")]
    public async Task KeepsTheFieldsOfAnAnswerWithoutContent(string method, string status)
    {
        Platform.RequireLinuxX64();
        await DepartAsync(_ => UpstreamReply.Raw($"HTTP/1.1 {status}\r\nContent-Length: 1234\r\nContent-Encoding: gzip\r\n\r\n"),
            Read([], [], make: origin => new HttpRequestMessage(new HttpMethod(method), origin)), Set(DotNets), "the text; no fields", "the text; Content-Encoding: gzip, Content-Length: 1234");
    }

    /// <summary>A request for a range asks for no coding, unless it names one itself, and a part is never decoded. .NET's handler asks for the codings, and then fails over the part, or hands over what its first
    /// octets decode to.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AsksForNoCodingOfARange()
    {
        Platform.RequireLinuxX64();
        byte[] text = CodedContent.Text(300_000), coded = CodedContent.Code("gzip", text);
        HttpRequestMessage Part(Uri origin, int from, string? named = null)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, origin);
            request.Headers.Range = new System.Net.Http.Headers.RangeHeaderValue(from, coded.Length - 1);
            if (named is not null)
            {
                request.Headers.TryAddWithoutValidation("Accept-Encoding", named);
            }

            return request;
        }

        byte[] beginning = coded[..(coded.Length / 2)], end = coded[(coded.Length / 2)..];
        UpstreamReply Partial(byte[] part, int from) => CodedContent.Answer(part, $"Content-Encoding: gzip\r\nContent-Range: bytes {from}-{from + part.Length - 1}/{coded.Length}", status: "206 Partial Content");
        SideBySideRun[] runs = await DepartAsync(_ => Partial(beginning, 0), Read(text, beginning, make: origin => Part(origin, 0)), Set(DotNets), "the text's beginning; no fields",
            $"as it came; Content-Encoding: gzip, Content-Length: {beginning.Length}");
        Assert.Equal(["gzip, deflate, br", "identity", "identity"], runs.Select(run => Assert.Single(Assert.Single(run.Requests).All("Accept-Encoding"))));
        runs = await DepartAsync(_ => Partial(end, beginning.Length), Read(text, end, make: origin => Part(origin, beginning.Length, "gzip")), Set(DotNets), nameof(InvalidDataException),
            $"as it came; Content-Encoding: gzip, Content-Length: {end.Length}");
        Assert.Equal(["gzip, deflate, br", "gzip", "gzip"], runs.Select(run => Assert.Single(Assert.Single(run.Requests).All("Accept-Encoding"))));
    }

    /// <summary>A chunked message that is cut before its last chunk fails, though the br stream in it had come whole: .NET's br stream does not read on behind its end, and the cut goes unnoticed. (Its others
    /// do: <see cref="ReadsBehindTheStreamAsDotNetDoes"/>.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsAMessageCutBehindABrStream()
    {
        Platform.RequireLinuxX64();
        byte[] coded = CodedContent.Code("br", Text);
        await DepartAsync(_ => new UpstreamReply([.. CodedContent.Latin("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: br\r\n\r\n"), .. CodedContent.Chunked(coded)], Close: true),
            Read(Text, coded, "bytes"), Set(DotNets), "the text", "HttpRequestException: ResponseEnded");
    }

    /// <summary>A second copy of a content that was copied already is refused in words that say so, an <see cref="InvalidOperationException"/> as for an uncoded one; .NET's handler trips over the stream it closed.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task RefusesASecondCopyByName()
    {
        Platform.RequireLinuxX64();
        await DepartAsync(_ => CodedContent.Answer(CodedContent.Code("gzip", Text), "Content-Encoding: gzip"), async (client, origin) =>
        {
            CancellationToken ct = TestContext.Current.CancellationToken;
            using HttpResponseMessage response = await client.GetAsync(origin, HttpCompletionOption.ResponseHeadersRead, ct);
            await response.Content.CopyToAsync(Stream.Null, ct);
            await response.Content.CopyToAsync(Stream.Null, ct);
            return "both";
        }, Set(DotNets), nameof(ArgumentException), nameof(InvalidOperationException));
    }
}
