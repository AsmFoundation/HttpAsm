using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <content>
/// What apps do that no row of the table says: apps that block their thread, clients of HTTP/1.0, apps that go on behind their answers while their connection has the next requests, and what ASP.NET Core itself streams, read by the clients that .NET programs have.
/// </content>
public sealed partial class AspNetCoreStreamingTests
{
    /// <summary>Kestrel, and every way this server runs an app, over every version.</summary>
    public static TheoryData<string, LentOver> EveryModel
    {
        get
        {
            var all = new TheoryData<string, LentOver>();
            foreach (string server in new[] { "kestrel", "inlined", "ring", "ringpool" })
                foreach (LentOver over in Enum.GetValues<LentOver>())
                    all.Add(server, over);
            return all;
        }
    }

    /// <summary>Starts an app at one endpoint. Skips the test where its server does not speak that version on this machine.</summary>
    /// <param name="server">The server, as <see cref="AspNetCoreApp.Build"/> has it.</param>
    /// <param name="over">What the endpoint speaks.</param>
    /// <param name="map">Adds the app's endpoints or middleware.</param>
    /// <param name="build">What it says to its builder besides; null: nothing.</param>
    /// <returns>The app, started, and its port.</returns>
    private async Task<(AspNetCoreApp App, int Port)> StartAsync(string server, LentOver over, Action<WebApplication> map, Action<WebApplicationBuilder>? build = null)
    {
        Platform.RequireLinuxX64();
        if (over == LentOver.Http3)
            AspNetCoreApp.RequireHttp3Of(server);
        AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            builder.WebHost.ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, listen => AspNetCoreApp.Speaks(listen, over, certificates.All.Own)));
            build?.Invoke(builder);
        }, map);
        return (app, new Uri(app.Addresses.Single()).Port);
    }

    /// <summary>The client that a .NET program has for a version: .NET's own handler, and HttpAsm's over HTTP/3, for which .NET's needs a msquic.</summary>
    /// <param name="over">The version.</param>
    /// <param name="port">The server's port.</param>
    /// <returns>The client.</returns>
    private HttpClient ClientOf(LentOver over, int port)
    {
        bool overQuic = over == LentOver.Http3;
        HttpMessageHandler handler = overQuic
            ? new HttpAsmHandler(new HttpAsmClientOptions { Tls = new HttpAsmTlsOptions { TrustedRoots = [certificates.All.Own] } })
            : new SocketsHttpHandler { SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = static (_, _, _, _) => true } };
        return new HttpClient(handler)
        {
            BaseAddress = new Uri($"{(over is LentOver.Http1 or LentOver.Http2 ? "http" : "https")}://{(overQuic ? "localhost" : "127.0.0.1")}:{port}"),
            DefaultRequestVersion = overQuic ? HttpVersion.Version30 : over is LentOver.Http2 or LentOver.Http2Tls ? HttpVersion.Version20 : HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Timeout = TimeSpan.FromSeconds(60),
        };
    }

    // ---- an app that blocks its thread -----------------------------------------------------------------------------

    /// <summary>
    /// An app flushes and goes on without waiting for anything: it computes, or blocks its thread. Its client gets what was flushed all the same, at once as on Kestrel where the app has said that it wants no buffering; and else some 10 to 20 ms later, for until then it may still be
    /// the front of a whole answer.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhatIsFlushedLeavesThoughTheAppBlocksItsThread(string server, LentOver over)
    {
        Talk talk = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            string way = context.Request.Path.Value!;
            if (way.StartsWith("/unbuffered", StringComparison.Ordinal))
                context.Features.GetRequiredFeature<IHttpResponseBodyFeature>().DisableBuffering();
            if (way == "/beside")
            {
                // (Another thread flushes and blocks, while the one that began with the request is not back from it yet: under Inlined nothing could leave at that moment.)
                using var flushed = new ManualResetEventSlim();
                Task beside = Task.Run(async () =>
                {
                    await context.Response.WriteAsync("one");
                    flushed.Set();
                    talk.Has("one").Wait(CancellationToken.None);
                }, CancellationToken.None);
                flushed.Wait(CancellationToken.None);
                await beside;
            }
            else
            {
                if (way.EndsWith("/later", StringComparison.Ordinal))
                    await Task.Yield();
                await context.Response.WriteAsync("one");
                talk.Has("one").Wait(CancellationToken.None);
            }
            await context.Response.WriteAsync("two");
            talk.Has("two").Wait(CancellationToken.None);
            talk.Told("went on");
        }));
        await using (app)
        {
            using var client = new PartsClient(over, port);
            // (An app that blocks the worker itself has nothing leave before it is done: there a client gets all of it then, and the app waits in vain.)
            foreach (string way in server == "inlined" ? ["/later", "/unbuffered/later", "/beside"] : new[] { "/", "/unbuffered", "/later", "/unbuffered/later", "/beside" })
            {
                talk = new Talk(isHead: false, patience: 10_000);
                PartsAnswer answer = client.Ask(way);
                client.Until(() =>
                {
                    talk.Sees(answer);
                    return answer.End != PartsEnd.None;
                }, way);
                Assert.Equal((way, 200, "onetwo", PartsEnd.Whole), (way, answer.Status, answer.Text, answer.End));
                Assert.Equal(["went on"], talk.All);
            }
        }
    }

    /// <summary>The same on the worker itself: what the app flushes before it has waited for anything stays until it does, or is done. All of it comes then.</summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public async Task NothingLeavesWhileTheAppBlocksTheWorker(LentOver over)
    {
        Talk talk = null!;
        (AspNetCoreApp app, int port) = await StartAsync("inlined", over, app => app.Run(async context =>
        {
            if (context.Request.Path == "/unbuffered")
                context.Features.GetRequiredFeature<IHttpResponseBodyFeature>().DisableBuffering();
            await context.Response.WriteAsync("one");
            talk.Has("one").Wait(CancellationToken.None);
            await context.Response.WriteAsync("two");
        }));
        await using (app)
        {
            using var client = new PartsClient(over, port);
            foreach (string way in new[] { "/", "/unbuffered" })
            {
                talk = new Talk(isHead: false, patience: 100);
                PartsAnswer answer = client.Ask(way);
                client.Until(() =>
                {
                    talk.Sees(answer);
                    return answer.End != PartsEnd.None;
                }, way);
                Assert.Equal((way, 200, "onetwo", PartsEnd.Whole), (way, answer.Status, answer.Text, answer.End));
                Assert.Equal(["\"one\" never came"], talk.All);
            }
        }
    }

    // ---- HTTP/1.0 --------------------------------------------------------------------------------------------------

    /// <summary>
    /// A client of HTTP/1.0 knows no chunks: an answer in parts without a length goes up to the connection's end, which comes with the last of it. One that breaks off ends in a reset here, for its client could not tell any other end from that (on Kestrel it cannot). With a length it is as over HTTP/1.1.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">In the clear, or over TLS.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">The app's own failure, which its server catches: it never reaches the test.</exception>
    [Theory]
    [MemberData(nameof(ModelsOverHttp1))]
    [Requirement("RFC9112-6.1-13#2")]
    public async Task AClientOfHttp10GetsNoChunks(string server, LentOver over)
    {
        Talk talk = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            string way = context.Request.Path.Value!;
            if (way.StartsWith("/announced", StringComparison.Ordinal))
                context.Response.ContentLength = 6;
            await talk.Say(context.Response, "one");
            await talk.Say(context.Response, "two");
            if (way.EndsWith("/fails", StringComparison.Ordinal))
                throw new InvalidOperationException("the app's own failure");
        }));
        await using (app)
        {
            foreach ((string way, string fields, string? length, PartsEnd end) in new[]
            {
                ("/", "", null, PartsEnd.Whole), ("/", "Connection: keep-alive\r\n", null, PartsEnd.Whole), ("/announced", "", "6", PartsEnd.Whole), ("/announced", "Connection: keep-alive\r\n", "6", PartsEnd.Whole),
                ("/fails", "", null, server == "kestrel" ? PartsEnd.None : PartsEnd.Reset),
            })
            {
                talk = new Talk(isHead: false, patience: 10_000);
                using var client = new PartsClient(over, port);
                PartsAnswer answer = client.Ask(way, version: "HTTP/1.0", fields: fields);
                client.Until(() =>
                {
                    talk.Sees(answer);
                    return answer.End != PartsEnd.None;
                }, way);
                Assert.Equal((way, fields, 200, length, null, "onetwo"), (way, fields, answer.Status, answer.Field("Content-Length"), answer.Field("Transfer-Encoding"), answer.Text));
                if (end != PartsEnd.None)
                    Assert.Equal((way, fields, end), (way, fields, answer.End));
                Assert.Empty(talk.All);
            }
        }
    }

    /// <summary>Every model over HTTP/1.1, in the clear and over TLS.</summary>
    public static TheoryData<string, LentOver> ModelsOverHttp1
    {
        get
        {
            var all = new TheoryData<string, LentOver>();
            foreach (string server in new[] { "kestrel", "inlined", "ring", "ringpool" })
            {
                all.Add(server, LentOver.Http1);
                all.Add(server, LentOver.Http1Tls);
            }
            return all;
        }
    }

    // ---- an app that goes on behind its answer -----------------------------------------------------------------------

    /// <summary>
    /// An app that has completed its answer goes on, and reads its request's content only then, while the same connection brings the next requests, whose contents take the place of that one in the worker's memory: each finds its own. So does an answer that is whole by its announced length.
    /// </summary>
    /// <param name="server">The server, without Kestrel: there the next request of an HTTP/1.1 connection waits until the app is done.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAppThatGoesOnKeepsItsRequestsContent(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "its next request waits for the app");
        const int requests = 12;
        var all = new SemaphoreSlim(0);
        var outcomes = new string[requests];
        int ended = 0;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            int number = int.Parse(context.Request.Path.Value![1..]);
            try
            {
                if (number % 2 == 0)
                    context.Response.ContentLength = 3;
                if (number % 3 == 0)
                    await Task.Yield();
                var first = new byte[number];
                await context.Request.Body.ReadExactlyAsync(first);
                await context.Response.WriteAsync("one");
                if (number % 2 != 0)
                    await context.Response.CompleteAsync();
                await all.WaitAsync(CancellationToken.None);
                outcomes[number] = Encoding.ASCII.GetString(first) + await new StreamReader(context.Request.Body).ReadToEndAsync(CancellationToken.None);
            }
            catch (Exception e)
            {
                outcomes[number] = e.ToString();
            }
            Interlocked.Increment(ref ended);
        }));
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int i = 0; i < requests; i++)
                Assert.Equal((200, "one", PartsEnd.Whole), client.UntilOver(client.Ask($"/{i}", "POST", content: new string((char)('a' + i), 5000))) is var answer ? (answer.Status, answer.Text, answer.End) : default);
            all.Release(requests);
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref ended) == requests, 10_000), $"{ended} of {requests} apps ended");
            Assert.Equal(Enumerable.Range(0, requests).Select(static i => new string((char)('a' + i), 5000)), outcomes);
        }
    }

    /// <summary>
    /// An app whose answer has broken off goes on, and reads on in its request's content only then, while others' contents have taken that one's place in the worker's memory: it gets nothing of any, and hears why, in Kestrel's words. Nor does its end do anything to them, whose answers are under way at that moment.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAppWhoseAnswerBrokeOffReadsNoMore(string server, LentOver over)
    {
        const int requests = 12;
        var goOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var othersGoOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var seen = Enumerable.Range(0, requests).Select(static _ => new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)).ToArray();
        var outcomes = new string[requests];
        int ended = 0;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            int number = int.Parse(context.Request.Path.Value![1..]);
            if (number >= requests)
            {
                await context.Response.WriteAsync("oth");
                await othersGoOn.Task;
                await context.Response.WriteAsync("er");
                return;
            }
            Stream content = context.Request.Body;
            try
            {
                await content.ReadExactlyAsync(new byte[number + 1], CancellationToken.None);
                await context.Response.WriteAsync("one", CancellationToken.None);
                await seen[number].Task;                                            // (so that there is an answer to break off)
                context.Response.BodyWriter.Complete(new IOException("enough"));    // (CompleteAsync takes one too, and drops it, as Kestrel's)
                await goOn.Task;
                outcomes[number] = await new StreamReader(content).ReadToEndAsync(CancellationToken.None);
            }
            catch (Exception e)
            {
                outcomes[number] = $"{e.GetType().Name}: {e.Message}";
            }
            Interlocked.Increment(ref ended);
        }));
        await using (app)
        {
            var others = new List<(PartsClient Client, PartsAnswer Answer)>();
            try
            {
                for (int i = 0; i < requests; i++)
                {
                    using var client = new PartsClient(over, port);
                    PartsAnswer answer = client.Ask($"/{i}", "POST", content: new string((char)('a' + i), 5000));
                    client.Until(() => answer.Text == "one", "the first part");
                    seen[i].SetResult();
                    Assert.NotEqual(PartsEnd.Whole, client.UntilOver(answer).End);
                }
                for (int i = 0; i < 2 * requests; i++)
                {
                    var client = new PartsClient(over, port);
                    PartsAnswer answer = client.Ask($"/{requests + i}", "POST", content: new string((char)('A' + i), 5000));
                    others.Add((client, answer));
                    client.Until(() => answer.Text == "oth", "another's first part");
                }
                goOn.SetResult();
                Assert.True(SpinWait.SpinUntil(() => app.Journal.Lines.Count(static line => line.Text.StartsWith("Request finished", StringComparison.Ordinal)) >= requests, 20_000), $"{ended} of {requests} apps ended");
                Assert.Equal(Enumerable.Repeat("ConnectionAbortedException: The connection was aborted by the application.", requests), outcomes);
                othersGoOn.SetResult();
                foreach ((PartsClient client, PartsAnswer answer) in others)
                    Assert.Equal(("other", PartsEnd.Whole), (client.UntilOver(answer).Text, answer.End));
            }
            finally
            {
                goOn.TrySetResult();                                                // (also where that failed: the server waits for its apps)
                othersGoOn.TrySetResult();
                foreach ((PartsClient client, _) in others)
                    client.Dispose();
            }
        }
    }

    /// <summary>
    /// A task that nobody awaited goes on writing behind its app's end, while the same threads serve other requests, whole answers and answers in parts: whatever it writes, to the stream or to the writer, reaches nobody. (On Kestrel it reaches the connection's next answer.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhatIsWrittenBehindTheAppsEndReachesNobody(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "it reaches the next answer");
        int strays = 0, refused = 0;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            string text = context.Request.Path.Value![1..];
            bool inParts = text.Length % 2 == 0;
            (Stream stream, System.IO.Pipelines.PipeWriter writer) = (context.Response.Body, context.Response.BodyWriter);
            await context.Response.WriteAsync(text[..1]);
            if (inParts)
                await Task.Yield();
            await context.Response.WriteAsync(text[1..]);
            _ = Task.Run(async () =>
            {
                for (int i = 0; i < 20; i++)
                {
                    Interlocked.Increment(ref strays);
                    try
                    {
                        if (i % 2 == 0)
                            await stream.WriteAsync("STRAY"u8.ToArray());
                        else
                            await writer.WriteAsync("STRAY"u8.ToArray());
                    }
                    catch (ObjectDisposedException)
                    {
                        Interlocked.Increment(ref refused);
                    }
                }
            });
        }));
        await using (app)
        {
            string?[] wrong = await Task.WhenAll(Enumerable.Range(0, 6).Select(number => OwnThread.Run(() =>
            {
                using var client = new PartsClient(over, port);
                for (int i = 0; i < 300; i++)
                {
                    string text = new((char)('a' + number), 2 + i % 7);
                    PartsAnswer answer = client.UntilOver(client.Ask("/" + text));
                    // (A stray that was in time is in its own answer, behind what the app wrote, or in its middle. In another's it would stand among other letters.)
                    if (answer.Status != 200 || answer.Text.Replace("STRAY", "", StringComparison.Ordinal) != text || answer.End == PartsEnd.None)
                        return $"{text} got {answer}: {answer.Text}";
                }
                return null;
            })));
            Assert.All(wrong, Assert.Null);
        }
        Assert.InRange(refused, strays / 2, strays);
    }

    // ---- what ASP.NET Core streams itself ------------------------------------------------------------------------------

    /// <summary>One of the things that the app below streams as JSON.</summary>
    /// <param name="N">Its number.</param>
    /// <param name="Text">Something more.</param>
    public sealed record Item(int N, string Text);

    /// <summary>Makes some of them, each once somebody has asked for it.</summary>
    /// <param name="pieces">How many.</param>
    /// <param name="next">Released for each: by the client, once it has read the one before.</param>
    /// <returns>They, as they are made.</returns>
    private static async IAsyncEnumerable<Item> Made(int pieces, SemaphoreSlim next)
    {
        for (int i = 0; i < pieces; i++)
        {
            Assert.True(await next.WaitAsync(20_000), $"the client did not get piece {i - 1}");
            yield return new Item(i, $"text {i}");
        }
    }

    /// <summary>
    /// What ASP.NET Core itself streams comes as it is made, for the clients that .NET programs have: server-sent events, JSON out of an asynchronous source, a stream that the app writes, text that the middleware compresses. Each next piece is made once the client has read the one before.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhatAspNetCoreStreamsComesAsItIsMade(string server, LentOver over)
    {
        const int pieces = 6;
        using var next = new SemaphoreSlim(0);
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app =>
        {
            app.UseResponseCompression();
            app.MapGet("/events", () => TypedResults.ServerSentEvents(Made(pieces, next), "item"));
            app.MapGet("/json", () => Made(pieces, next));
            app.MapGet("/stream", () => Results.Stream(async stream =>
            {
                await foreach (Item item in Made(pieces, next))
                {
                    await stream.WriteAsync(Encoding.ASCII.GetBytes($"{item.Text}\n"));
                    await stream.FlushAsync();
                }
            }, "application/octet-stream"));
            app.MapGet("/zipped", async context =>
            {
                context.Response.ContentType = "text/plain";
                await foreach (Item item in Made(pieces, next))
                {
                    await context.Response.WriteAsync($"{item.Text}\n");
                    await context.Response.Body.FlushAsync();
                }
            });
        }, static builder => builder.Services.AddResponseCompression(static options => options.EnableForHttps = true));
        await using (app)
        {
            using HttpClient client = ClientOf(over, port);

            next.Release();
            using (HttpResponseMessage response = await client.GetAsync("/events", HttpCompletionOption.ResponseHeadersRead, Ct))
            {
                Assert.Equal("text/event-stream", response.Content.Headers.ContentType?.MediaType);
                using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(Ct));
                for (int i = 0; i < pieces; i++)
                {
                    Assert.Equal("event: item", await reader.ReadLineAsync(Ct));
                    Assert.Equal($$"""data: {"n":{{i}},"text":"text {{i}}"}""", await reader.ReadLineAsync(Ct));
                    Assert.Equal("", await reader.ReadLineAsync(Ct));
                    next.Release();
                }
                Assert.Null(await reader.ReadLineAsync(Ct));
            }
            await next.WaitAsync(Ct);

            next.Release();
            int seen = 0;
            await foreach (Item? item in client.GetFromJsonAsAsyncEnumerable<Item>("/json", Ct))
            {
                Assert.Equal(new Item(seen, $"text {seen}"), item);
                seen++;
                next.Release();
            }
            Assert.Equal(pieces, seen);
            await next.WaitAsync(Ct);

            foreach (string way in new[] { "/stream", "/zipped" })
            {
                next.Release();
                using var request = new HttpRequestMessage(HttpMethod.Get, way) { Version = client.DefaultRequestVersion, VersionPolicy = client.DefaultVersionPolicy };
                if (way == "/zipped")
                    request.Headers.AcceptEncoding.ParseAdd("gzip");
                using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Ct);
                Stream stream = await response.Content.ReadAsStreamAsync(Ct);
                Assert.Equal(way == "/zipped" ? ["gzip"] : [], response.Content.Headers.ContentEncoding);
                using var reader = new StreamReader(way == "/zipped" ? new GZipStream(stream, CompressionMode.Decompress) : stream);
                for (int i = 0; i < pieces; i++)
                {
                    Assert.Equal($"text {i}", await reader.ReadLineAsync(Ct));
                    next.Release();
                }
                Assert.Null(await reader.ReadLineAsync(Ct));
                await next.WaitAsync(Ct);
            }
            Assert.Empty(app.Journal.Lines.Where(static line => line.Level >= LogLevel.Error).Select(static line => line.Text));
        }
    }

    /// <summary>What is large goes in parts by itself: JSON that is longer than what the framework writes at a time, a file, and ranges of one. Fields behind the content come to a .NET client, over HTTP/2 and HTTP/3.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhatIsLargeComesWhole(string server, LentOver over)
    {
        Item[] items = [.. Enumerable.Range(0, 20_000).Select(static i => new Item(i, $"something of {i}, and more of it"))];
        byte[] octets = new byte[3_000_000];
        new Random(5).NextBytes(octets);
        string path = Path.Combine(Path.GetDirectoryName(s_file)!, $"large-{Guid.NewGuid():N}");
        await File.WriteAllBytesAsync(path, octets, Ct);
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app =>
        {
            app.MapGet("/json", () => items);
            app.MapGet("/json/later", async () =>
            {
                await Task.Yield();
                return items;
            });
            app.MapGet("/file", () => Results.File(path, "application/octet-stream", enableRangeProcessing: true));
            app.MapGet("/trailers", async context =>
            {
                context.Response.DeclareTrailer("X-Hash");
                await context.Response.SendFileAsync(path);
                context.Response.AppendTrailer("X-Hash", Convert.ToHexString(SHA256.HashData(octets)));
            });
        });
        await using (app)
        {
            using HttpClient client = ClientOf(over, port);
            foreach (string way in new[] { "/json", "/json/later" })
                Assert.Equal(items, await client.GetFromJsonAsync<Item[]>(way, Ct));
            Assert.True((await client.GetByteArrayAsync("/file", Ct)).AsSpan().SequenceEqual(octets));
            foreach ((int from, int to) in new[] { (0, 0), (10, 100_000), (2_999_999, 2_999_999), (1_000_000, 2_999_999) })
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, "/file") { Version = client.DefaultRequestVersion, VersionPolicy = client.DefaultVersionPolicy };
                request.Headers.Range = new(from, to);
                using HttpResponseMessage response = await client.SendAsync(request, Ct);
                Assert.Equal((HttpStatusCode.PartialContent, $"bytes {from}-{to}/3000000"), (response.StatusCode, response.Content.Headers.ContentRange?.ToString()));
                Assert.True((await response.Content.ReadAsByteArrayAsync(Ct)).AsSpan().SequenceEqual(octets.AsSpan(from..(to + 1))), $"{from} to {to}");
            }
            if (over is not (LentOver.Http1 or LentOver.Http1Tls))
            {
                using HttpResponseMessage response = await client.GetAsync("/trailers", Ct);
                Assert.True((await response.Content.ReadAsByteArrayAsync(Ct)).AsSpan().SequenceEqual(octets));
                Assert.Equal(Convert.ToHexString(SHA256.HashData(octets)), Assert.Single(response.TrailingHeaders.GetValues("X-Hash")));
            }
            Assert.Empty(app.Journal.Lines.Where(static line => line.Level >= LogLevel.Error).Select(static line => line.Text));
        }
        File.Delete(path);
    }
}
