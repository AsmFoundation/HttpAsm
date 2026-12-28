using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipelines;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using BadHttpRequestException = Microsoft.AspNetCore.Http.BadHttpRequestException;

namespace HttpAsm.Tests;

/// <summary>
/// What a client gets of an answer on the ASP.NET Core server, beside Kestrel: a whole one, or an error that it can tell, with the
/// headers that the app gave it. One app has a path for every way there is to end an answer - more or less written than announced, a
/// failure or a cancellation before the first octet or behind it, a content where none may be, callbacks that write or fail - and for
/// headers that need a server's attention. Each is asked for with GET and with HEAD, over HTTP/1.1 and HTTP/2, on both servers.
/// </summary>
/// <remarks>
/// <see cref="AspNetCoreSideBySideTests"/> compares what an app sees and says; it leaves out Content-Length, which both servers write
/// for themselves, and its app only fails before it has begun to answer, and sets headers that are in order. All that this class holds
/// had been wrong there without a word until 2026-12-28: a HEAD said "Content-Length: 0" for whatever the app had announced, an answer
/// cut short by a failure went out as a whole one, an app whose task was cancelled, as one is that waited too long for another server,
/// answered 200 with nothing, an OnStarting callback that wrote ended the process, and a space behind a header's value made a 500.
/// Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreAnswersTests
{
    /// <summary>Every way the server runs an app, as in <see cref="AspNetCoreServerTests.Models"/>.</summary>
    public static TheoryData<string> Models => AspNetCoreServerTests.Models;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// What a client gets for each way to answer: from Kestrel over HTTP/1.1, from Kestrel over HTTP/2, and from this server over either.
    /// "=" is what the column before it has. The status; Content-Length in parentheses, "-" where there is none; the content; those of the
    /// headers that a way is about; and in brackets what the app was told on the way: the exceptions that it got, or that a call was
    /// taken. "cut": the connection or the stream ended before the answer did.
    /// </summary>
    /// <remarks>
    /// Where the columns differ, there is one of six reasons:
    /// <list type="bullet">
    /// <item>This server knows the length of what the app wrote, for it sends nothing before; Kestrel sends chunks.</item>
    /// <item>For the same reason it still can answer 500 where Kestrel has sent a head and can only cut. Both tell the client, except that
    /// for HEAD over HTTP/1.1, whose answer is over with its head, only this server's does.</item>
    /// <item>An app that fails when all that it had announced is written has answered. Over HTTP/2 Kestrel cuts that too.</item>
    /// <item>A 304 may say how long the 200 would be, or not (RFC 9110 8.6); HttpAsm's writers leave it out.</item>
    /// <item>A 205 has no content and says so, for HEAD too (15.3.6).</item>
    /// <item>The connection is the library's own to speak of, so what an app says of it is left out: Proxy-Connection here, which Kestrel
    /// sends over HTTP/1.1.</item>
    /// </list>
    /// </remarks>
    private const string Answers = """
        nothing GET                      | 200 (0)                                                      | =                          | =
        nothing HEAD                     | 200 (-)                                                      | =                          | =
        starts GET                       | 200 (-)                                                      | =                          | 200 (0)
        starts HEAD                      | 200 (-)                                                      | =                          | =
        writes GET                       | 200 (-) body                                                 | =                          | 200 (4) body
        writes HEAD                      | 200 (-)                                                      | =                          | 200 (4)
        announces GET                    | 500 (0)                                                      | =                          | =
        announces HEAD                   | 200 (1234)                                                   | =                          | =
        announces-and-writes GET         | 200 (4) body                                                 | =                          | =
        announces-and-writes HEAD        | 200 (4)                                                      | =                          | =
        short GET                        | 200 cut                                                      | =                          | 500 (0)
        short HEAD                       | 200 (10)                                                     | =                          | =
        long GET                         | 200 cut [InvalidOperation]                                   | =                          | 500 (0) [InvalidOperation]
        long HEAD                        | 200 (4) [InvalidOperation]                                   | 200 cut [InvalidOperation] | 500 (0) [InvalidOperation]
        long-later GET                   | 200 (4) body [InvalidOperation]                              | 200 cut [InvalidOperation] | 200 (4) body [InvalidOperation]
        long-later HEAD                  | 200 (4) [InvalidOperation]                                   | 200 cut [InvalidOperation] | 200 (4) [InvalidOperation]
        long-caught GET                  | 200 (4) body [InvalidOperation]                              | =                          | =
        long-caught HEAD                 | 200 (4) [InvalidOperation]                                   | =                          | =
        long-caught-in-time GET          | 200 (8) too long [InvalidOperation, not started]             | =                          | =
        long-caught-in-time HEAD         | 200 (8) [InvalidOperation, not started]                      | =                          | =
        long-advanced GET                | 200 (4) body [InvalidOperation]                              | =                          | =
        long-advanced HEAD               | 200 (4) [InvalidOperation]                                   | =                          | =
        advances-too-far GET             | 200 (-) body [ArgumentOutOfRange, ArgumentOutOfRange]        | =                          | 200 (4) body [ArgumentOutOfRange, ArgumentOutOfRange]
        advances-too-far HEAD            | 200 (-) [ArgumentOutOfRange, ArgumentOutOfRange]             | =                          | 200 (4) [ArgumentOutOfRange, ArgumentOutOfRange]
        fails GET                        | 500 (0)                                                      | =                          | =
        fails HEAD                       | 500 (0)                                                      | =                          | =
        fails-announcing-nothing GET     | 500 (0)                                                      | =                          | =
        fails-announcing-nothing HEAD    | 500 (0)                                                      | =                          | =
        fails-late GET                   | 200 cut                                                      | =                          | 500 (0)
        fails-late HEAD                  | 200 (-)                                                      | 200 cut                    | 500 (0)
        fails-whole GET                  | 200 (4) body                                                 | 200 cut                    | 200 (4) body
        fails-whole HEAD                 | 200 (4)                                                      | 200 cut                    | 200 (4)
        cancelled GET                    | 500 (0)                                                      | =                          | =
        cancelled HEAD                   | 500 (0)                                                      | =                          | =
        cancelled-by-another GET         | 500 (0)                                                      | =                          | =
        cancelled-by-another HEAD        | 500 (0)                                                      | =                          | =
        cancelled-late GET               | 200 cut                                                      | =                          | 500 (0)
        cancelled-late HEAD              | 200 (-)                                                      | 200 cut                    | 500 (0)
        bad-request GET                  | 413 (0)                                                      | =                          | =
        bad-request HEAD                 | 413 (0)                                                      | =                          | =
        204-writes GET                   | 204 (-) [InvalidOperation]                                   | =                          | =
        204-writes HEAD                  | 204 (-) [taken]                                              | =                          | =
        204-writes-nothing GET           | 204 (-) [InvalidOperation]                                   | =                          | =
        204-writes-nothing HEAD          | 204 (-) [taken]                                              | =                          | =
        204-starts-and-advances GET      | 204 (-) [InvalidOperation]                                   | =                          | =
        204-starts-and-advances HEAD     | 204 (-) [taken]                                              | =                          | =
        205 GET                          | 205 (0)                                                      | =                          | =
        205 HEAD                         | 205 (-)                                                      | =                          | 205 (0)
        205-writes GET                   | 205 (0) [InvalidOperation]                                   | =                          | =
        205-writes HEAD                  | 205 (-) [taken]                                              | =                          | 205 (0) [taken]
        304-writes GET                   | 304 (-) [InvalidOperation]                                   | =                          | =
        304-writes HEAD                  | 304 (-) [taken]                                              | =                          | =
        304-announces GET                | 304 (1234)                                                   | =                          | 304 (-)
        304-announces HEAD               | 304 (1234)                                                   | =                          | 304 (-)
        starting-writes GET              | 200 (-) before body                                          | =                          | 200 (11) before body
        starting-writes HEAD             | 200 (-)                                                      | =                          | 200 (11)
        starting-writes-alone GET        | 200 (-) only                                                 | =                          | 200 (4) only
        starting-writes-alone HEAD       | 200 (-)                                                      | =                          | 200 (4)
        starting-starts GET              | 200 (-) body                                                 | =                          | 200 (4) body
        starting-starts HEAD             | 200 (-)                                                      | =                          | 200 (4)
        starting-registers GET           | 200 (-) body X-Second: ran                                   | =                          | 200 (4) body X-Second: ran
        starting-registers HEAD          | 200 (-) X-Second: ran                                        | =                          | 200 (4) X-Second: ran
        starting-fails GET               | 500 (0) [ObjectDisposed, the first callback, ObjectDisposed] | =                          | =
        starting-fails HEAD              | 500 (0) [ObjectDisposed, the first callback, ObjectDisposed] | =                          | =
        starting-fails-once GET          | 500 (0) [ObjectDisposed]                                     | =                          | =
        starting-fails-once HEAD         | 500 (0) [ObjectDisposed]                                     | =                          | =
        starting-fails-alone GET         | 500 (0)                                                      | =                          | =
        starting-fails-alone HEAD        | 500 (0)                                                      | =                          | =
        starting-completes GET           | 200 (0) [InvalidOperation]                                   | =                          | =
        starting-completes HEAD          | 200 (-) [InvalidOperation]                                   | =                          | =
        completes GET                    | 200 (-) body [InvalidOperation, taken]                       | =                          | 200 (4) body [InvalidOperation, taken]
        completes HEAD                   | 200 (-) [InvalidOperation, taken]                            | =                          | 200 (4) [InvalidOperation, taken]
        completes-and-fails GET          | 200 (-) body                                                 | =                          | 200 (4) body
        completes-and-fails HEAD         | 200 (-)                                                      | =                          | 200 (4)
        completes-short GET              | 200 cut [InvalidOperation]                                   | =                          | 500 (0) [InvalidOperation]
        completes-short HEAD             | 200 (10) [taken]                                             | =                          | =
        writer-completes GET             | 200 (-) body [InvalidOperation]                              | =                          | 200 (4) body [InvalidOperation]
        writer-completes HEAD            | 200 (-) [InvalidOperation]                                   | =                          | 200 (4) [InvalidOperation]
        writer-completes-short GET       | 200 cut [InvalidOperation]                                   | =                          | 500 (0) [InvalidOperation]
        writer-completes-short HEAD      | 200 (10) [taken]                                             | =                          | =
        writer-completes-with-error GET  | 200 (-) body                                                 | =                          | 200 (4) body
        writer-completes-with-error HEAD | 200 (-)                                                      | =                          | 200 (4)
        header-with-spaces GET           | 200 (-) body X-Second: ran                                   | =                          | 200 (4) body X-Second: ran
        header-with-spaces HEAD          | 200 (-) X-Second: ran                                        | =                          | 200 (4) X-Second: ran
        header-refused GET               | 200 (-) body [8 refused]                                     | =                          | 200 (4) body [8 refused]
        header-refused HEAD              | 200 (-) [8 refused]                                          | =                          | 200 (4) [8 refused]
        header-upgrade GET               | 426 (-) body Upgrade: HTTP/2                                 | 426 (-) body               | 426 (4) body Upgrade: HTTP/2 and over HTTP/2 426 (4) body
        header-upgrade HEAD              | 426 (-) Upgrade: HTTP/2                                      | 426 (-)                    | 426 (4) Upgrade: HTTP/2 and over HTTP/2 426 (4)
        header-proxy-connection GET      | 200 (-) body Proxy-Connection: keep-alive                    | 200 (-) body               | 200 (4) body
        header-proxy-connection HEAD     | 200 (-) Proxy-Connection: keep-alive                         | 200 (-)                    | 200 (4)
        header-date GET                  | 200 (-) body Date: the app's                                 | =                          | 200 (4) body Date: the app's
        header-date HEAD                 | 200 (-) Date: the app's                                      | =                          | 200 (4) Date: the app's
        completed-writes GET             | 200 (-) body [ObjectDisposed]                                | =                          | 200 (4) body [ObjectDisposed]
        completed-writes HEAD            | 200 (-) [ObjectDisposed]                                     | =                          | 200 (4) [ObjectDisposed]
        completed-behind-a-failure GET   | 500 (0) [500 started]                                        | =                          | =
        completed-behind-a-failure HEAD  | 500 (0) [500 started]                                        | =                          | =
        completed-registers GET          | 200 (-) body [the second callback]                           | =                          | 200 (4) body [the second callback]
        completed-registers HEAD         | 200 (-) [the second callback]                                | =                          | 200 (4) [the second callback]
        """;

    /// <summary>Every answer is what <see cref="Answers"/> says, on both servers: so what that says of Kestrel is true, too.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    [Requirement("RFC9110-8.6-6#1", "RFC9110-8.6-6#2", "RFC9110-9.3.2-1")]
    public async Task AnswersAsKestrelDoesOrSaysWhy(string model)
    {
        Platform.RequireLinuxX64();
        await using var kestrel = await Served.StartAsync(null);
        await using var ours = await Served.StartAsync(model);
        var got = new List<string>();
        foreach (string way in s_ways.Keys)
            foreach (string method in new[] { "GET", "HEAD" })
            {
                string first = kestrel.Ask(method, way, 1), second = kestrel.Ask(method, way, 2);
                string over1 = ours.Ask(method, way, 1), over2 = ours.Ask(method, way, 2);
                string said = over1 == over2 ? over1 : $"{over1} and over HTTP/2 {over2}";
                got.Add($"{way} {method} | {first} | {(second == first ? "=" : second)} | {(said == second ? "=" : said)}");
            }
        // (The table's columns are filled up with spaces, which say nothing.)
        string[] expected = [.. Answers.ReplaceLineEndings("\n").Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(line => string.Join(' ', line.Split(' ', StringSplitOptions.RemoveEmptyEntries)))];
        List<string> wrong = [.. got.Except(expected).Select(line => "got:      " + line), .. expected.Except(got).Select(line => "expected: " + line)];
        Assert.True(wrong.Count == 0, "\n" + string.Join("\n", wrong));
    }

    /// <summary>
    /// What an OnStarting callback writes stands before what the app writes, whichever way that goes on: the response's extension starts the answer
    /// first, its stream and its writer take the octets themselves. And a callback that writes does not run itself again: it did, until the process
    /// ended.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task WhatACallbackWritesComesFirst(string model)
    {
        Platform.RequireLinuxX64();
        int ran = 0;
        await using var host = await StartAsync(model, app => app.Run(async context =>
        {
            context.Response.OnStarting(() =>
            {
                Interlocked.Increment(ref ran);
                return context.Response.WriteAsync("before ");
            });
            byte[] body = "body"u8.ToArray();
            await (context.Request.Path.Value switch
            {
                "/extension" => context.Response.WriteAsync("body"),
                "/stream" => context.Response.Body.WriteAsync(body).AsTask(),
                "/stream-old" => context.Response.Body.WriteAsync(body, 0, body.Length),
                "/writer" => context.Response.BodyWriter.WriteAsync(body).AsTask(),
                _ => Task.CompletedTask,
            });
        }));
        foreach ((string path, string text) in new[] { ("/extension", "before body"), ("/stream", "before body"), ("/stream-old", "before body"), ("/writer", "before body"), ("/nothing", "before ") })
        {
            using var connection = new RawConnection(host.Port);
            connection.Send($"GET {path} HTTP/1.1\r\nHost: t\r\n\r\nHEAD {path} HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse get = connection.ReadResponse(), head = connection.ReadResponse(head: true);
            Assert.Equal((path, 200, text), (path, get.Status, get.Text));
            Assert.Equal((path, 200, $"{text.Length}"), (path, head.Status, head.Field("Content-Length")));
            using var h2 = new H2Connection(host.Port);
            h2.SendRequest(1, true, "GET", path);
            Assert.Equal((path, text), (path, Encoding.UTF8.GetString(h2.ReadResponse(1).Body)));
        }
        Assert.Equal(15, ran);
    }

    /// <summary>
    /// Content that the app counted before its answer started, when nobody could tell yet that its status would have none: it is left out, and so is its length. A client
    /// would take it for the front of the next answer.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    [Requirement("RFC9110-8.6-8#1")]
    public async Task ContentBeforeAStatusWithoutAnyIsLeftOut(string model)
    {
        Platform.RequireLinuxX64();
        await using var host = await StartAsync(model, app => app.Run(async context =>
        {
            await Counted(context, "content"u8);
            context.Response.StatusCode = int.Parse(context.Request.Path.Value![1..], CultureInfo.InvariantCulture);
            await context.Response.BodyWriter.FlushAsync();
        }));
        foreach ((string method, int status, string? length, string text) in new[]
            { ("GET", 204, null, ""), ("GET", 304, null, ""), ("GET", 205, "0", ""), ("GET", 200, "7", "content"), ("HEAD", 204, null, ""), ("HEAD", 304, null, ""), ("HEAD", 205, "0", ""), ("HEAD", 200, "7", "") })
        {
            using var connection = new RawConnection(host.Port);
            connection.Send($"{method} /{status} HTTP/1.1\r\nHost: t\r\n\r\nGET /200 HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse first = connection.ReadResponse(head: method == "HEAD"), next = connection.ReadResponse();
            Assert.Equal((method, status, length, text), (method, first.Status, first.Field("Content-Length"), first.Text));
            Assert.Equal((200, "content"), (next.Status, next.Text));
            using var h2 = new H2Connection(host.Port);
            h2.SendRequest(1, true, method, $"/{status}");
            H2Response over2 = h2.ReadResponse(1);
            Assert.Equal((method, status, length, text), (method, over2.Status, over2.Fields.SingleOrDefault(field => field.Name == "content-length")?.Value, Encoding.UTF8.GetString(over2.Body)));
        }
    }

    /// <summary>
    /// A status that no final answer can have is a 500, and the rest of the answer is as the app made it. Behind one below 200 a client waits for the answer
    /// itself, which never comes; and beyond 599 there is none (RFC 9110 15). (Until 2026-12-28 those from 100 on were sent over HTTP/1.1.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AStatusThatIsNoneIs500()
    {
        Platform.RequireLinuxX64();
        await using var host = await StartAsync("inlined", app => app.Run(context =>
        {
            context.Response.StatusCode = int.Parse(context.Request.Query["status"]!, CultureInfo.InvariantCulture);
            return context.Response.WriteAsync("body");
        }));
        using var connection = new RawConnection(host.Port);
        using var h2 = new H2Connection(host.Port);
        int stream = 1;
        foreach ((int status, int sent) in new[] { (0, 500), (99, 500), (100, 500), (101, 500), (103, 500), (199, 500), (200, 200), (299, 299), (599, 599), (600, 500), (999, 500), (-1, 500), (65736, 500) })
        {
            connection.Send($"GET /?status={status} HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse over1 = connection.ReadResponse();
            Assert.Equal((status, sent, "body"), (status, over1.Status, over1.Text));
            h2.SendRequest(stream, true, "GET", $"/?status={status}");
            H2Response over2 = h2.ReadResponse(stream);
            Assert.Equal((status, sent, "body"), (status, over2.Status, Encoding.UTF8.GetString(over2.Body)));
            stream += 2;
        }
    }

    /// <summary>
    /// What an app does behind its answer reaches nobody: a task that nobody awaited goes on with the response's stream, its writer or its
    /// feature while the context rests, and is refused with content, a status, a header or a callback, or finds that nothing happens. The next
    /// request, which gets that very context, finds a new one. Until 2026-12-28 the octets stood at the front of the next answer, whoever's that
    /// was. (HttpContext itself is the framework's, and refuses everything once its request is over.)
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task WhatIsWrittenBehindAnAnswerReachesNobody(string model)
    {
        Platform.RequireLinuxX64();
        HttpContext? kept = null;
        Stream body = Stream.Null;
        PipeWriter writer = null!;
        IHttpResponseFeature response = null!;
        IHttpResponseBodyFeature content = null!;
        int again = 0;
        await using var host = await StartAsync(model, app => app.Run(async context =>
        {
            if (context.Request.Path == "/kept")
            {
                (kept, body, writer) = (context, context.Response.Body, context.Response.BodyWriter);
                (response, content) = (context.Features.GetRequiredFeature<IHttpResponseFeature>(), context.Features.GetRequiredFeature<IHttpResponseBodyFeature>());
                await context.Response.WriteAsync("first");
                writer.GetSpan(4);
                return;
            }
            again += ReferenceEquals(kept, context) ? 1 : 0;
            await context.Response.WriteAsync($"{context.Response.StatusCode} {context.Response.Headers.Count} plain");
        }));
        using var connection = new RawConnection(host.Port);
        for (int round = 0; round < 20; round++)
        {
            connection.Send("GET /kept HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("first", connection.ReadResponse().Text);
            // (The request is over a moment behind its answer; HttpContext says when.)
            Assert.True(SpinWait.SpinUntil(() => Outcome(() => Task.FromResult(kept!.Response.StatusCode)) != "taken", 5000));
            string[] outcomes =
            [
                Outcome(() => body.WriteAsync("LATE"u8.ToArray()).AsTask()),
                Outcome(() => writer.WriteAsync("LATE"u8.ToArray()).AsTask()),
                Outcome(() => { writer.GetSpan(4); return Task.CompletedTask; }),
                Outcome(() => { writer.Advance(4); return Task.CompletedTask; }),
                Outcome(() => { response.StatusCode = 418; return Task.CompletedTask; }),
                Outcome(() => { response.Headers["X-Late"] = "yes"; return Task.CompletedTask; }),
                Outcome(() => { response.OnStarting(_ => Task.FromException(new InvalidOperationException("late")), this); return Task.CompletedTask; }),
                Outcome(() => content.StartAsync()),
                Outcome(() => content.CompleteAsync()),
                Outcome(() => { writer.Complete(new InvalidOperationException("late")); return Task.CompletedTask; }),
            ];
            // (A refusal is in the task, for whoever looks there and not at the call.)
            Assert.True(body.WriteAsync("LATE"u8.ToArray(), Ct).IsFaulted && writer.WriteAsync("LATE"u8.ToArray(), Ct).IsFaulted);
            Assert.Equal(["ObjectDisposedException", "ObjectDisposedException", "ObjectDisposedException", "ArgumentOutOfRangeException", "InvalidOperationException",
                "InvalidOperationException", "InvalidOperationException", "taken", "taken", "taken"], outcomes);
            AsksUntil(() => again > round, () =>
            {
                connection.Send("GET /plain HTTP/1.1\r\nHost: t\r\n\r\n");
                RawResponse next = connection.ReadResponse();
                Assert.Equal((200, "200 0 plain", null), (next.Status, next.Text, next.Field("X-Late")));
            });
        }
    }

    /// <summary>
    /// Memory that an app asked its writer for and never counted is nobody else's afterwards, for the app may still write there. Here it does,
    /// while the next request answers. Until 2026-12-28 that was the same memory.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task MemoryThatWasNotCountedIsNobodysAfterwards(string model)
    {
        Platform.RequireLinuxX64();
        HttpContext? kept = null;
        Memory<byte> lent = default;
        int again = 0;
        await using var host = await StartAsync(model, app => app.Run(async context =>
        {
            if (context.Request.Path == "/lent")
            {
                kept = context;
                await context.Response.WriteAsync("ok");
                lent = context.Response.BodyWriter.GetMemory(64);
                return;
            }
            again += ReferenceEquals(kept, context) ? 1 : 0;
            await context.Response.WriteAsync(new string('a', 200));
            lent.Span.Fill((byte)'X');
        }));
        using var connection = new RawConnection(host.Port);
        for (int round = 0; round < 20; round++)
        {
            connection.Send("GET /lent HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("ok", connection.ReadResponse().Text);
            // (Its context is there for the next request once this one is over, a moment behind its answer. Under coverage's build that moment was longer than the next request took to come, twenty times
            // of twenty, and the test had proved nothing.)
            Assert.True(SpinWait.SpinUntil(() => Outcome(() => Task.FromResult(kept!.Response.StatusCode)) != "taken", 5000));
            AsksUntil(() => again > round, () =>
            {
                connection.Send("GET /plain HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal(new string('a', 200), connection.ReadResponse().Text);
            });
        }
    }

    /// <summary>
    /// A write that is under way as the app ends, in a task that nobody awaited, is in the answer that it was begun for: that one waits for it. The next
    /// request has the same context, answers with nothing, and nothing is what its client gets. Until 2026-12-28 the answer left without the write, and the
    /// context was made ready for the next request while the other thread still copied. It counted its octets then: the next answer had their number
    /// for its length and no buffer, and the process ended.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task AWriteThatIsUnderWayIsInItsOwnAnswer(string model)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = Ct;              // (the app runs where the test's context is not known)
        byte[] large = new byte[4 << 20];
        large.AsSpan().Fill((byte)'s');
        Task late = Task.CompletedTask;
        await using var host = await StartAsync(model, app => app.Run(context =>
        {
            if (context.Request.Path != "/late")
                return Task.CompletedTask;
            Stream body = context.Response.Body;
            var begun = new ManualResetEventSlim();
            late = Task.Run(() =>
            {
                begun.Set();
                return body.WriteAsync(large, 0, large.Length);
            });
            // (Copying four mebibytes takes some hundred microseconds at the least. The app ends within them.)
            begun.Wait(ct);
            Thread.SpinWait(500);
            return Task.CompletedTask;
        }));
        using var connection = new RawConnection(host.Port);
        int waited = 0;
        for (int round = 0; round < 30; round++)
        {
            connection.Send("GET /late HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse answer = connection.ReadResponse();
            string outcome = Outcome(() => late);
            // Whole where it was begun in time, and refused where the app had ended before; never taken and left out.
            Assert.Equal((200, outcome == "taken" ? large.Length : 0), (answer.Status, answer.Body.Length));
            waited += outcome == "taken" ? 1 : 0;
            connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse next = connection.ReadResponse();
            Assert.Equal((200, 0), (next.Status, next.Body.Length));
        }
        Assert.True(waited > 0, "no write was begun before its app had ended, so this proved nothing");
    }

    /// <summary>
    /// Memory that somebody was given and has not counted yet is nobody else's either as the buffer has to grow: it does not go back to the pool, whose next
    /// user would share it. And where it is counted afterwards, in the larger buffer, the client gets zeros, never what that one's last user had in it.
    /// Until 2026-12-28 it was both: the pool gave the same memory to the next who asked, and the answer had the other user's octets.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task MemoryThatIsLentIsNobodyElsesAsTheBufferGrows()
    {
        Platform.RequireLinuxX64();
        bool given = false, again = true;
        await using var host = await StartAsync("inlined", app => app.Run(context =>
        {
            // (The pool gives a thread what it gave back last, so this is the very memory that the buffer will grow into.)
            byte[] others = ArrayPool<byte>.Shared.Rent(40_000);
            others.AsSpan().Fill((byte)'P');
            ArrayPool<byte>.Shared.Return(others);
            PipeWriter writer = context.Response.BodyWriter;
            given = MemoryMarshal.TryGetArray(writer.GetMemory(64), out ArraySegment<byte> lent);
            writer.GetMemory(40_000);
            byte[] next = ArrayPool<byte>.Shared.Rent(lent.Array!.Length);
            again = ReferenceEquals(next, lent.Array);
            ArrayPool<byte>.Shared.Return(next);
            writer.Advance(64);
            return Task.CompletedTask;
        }));
        using var connection = new RawConnection(host.Port);
        connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse answer = connection.ReadResponse();
        Assert.True(given, "the memory is no array, so this proved nothing");
        Assert.False(again, "the pool gave out memory that the app was still given");
        Assert.Equal(new byte[64], answer.Body);
    }

    /// <summary>
    /// Headers that change as they are sent, which only a task can do that nobody awaited, cost that request its answer at the most, and nobody anything else: its client gets
    /// a 500, or the header as it was at one moment. The app ends on .NET's thread pool here, where nobody catches what the server throws.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task HeadersThatChangeAsTheyAreSentCostOneAnswerAtTheMost(string model)
    {
        Platform.RequireLinuxX64();
        const string Short = "short";
        string grown = new('g', 5000);
        string[] value = [Short];
        await using var host = await StartAsync(model, app => app.Run(async context =>
        {
            await Task.Yield();
            context.Response.Headers["X-A"] = new StringValues(value);
        }));
        bool over = false;
        var other = new Thread(() =>
        {
            while (!Volatile.Read(ref over))
            {
                Volatile.Write(ref value[0], grown);
                Volatile.Write(ref value[0], Short);
            }
        });
        other.Start();
        int refused = 0, sent = 0;
        try
        {
            using var connection = new RawConnection(host.Port);
            var clock = Stopwatch.StartNew();
            while ((refused < 10 || sent < 10) && clock.ElapsedMilliseconds < 10_000)
            {
                connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                RawResponse answer = connection.ReadResponse();
                if (answer.Status == 500)
                {
                    refused++;
                    continue;
                }
                sent++;
                Assert.Equal(200, answer.Status);
                Assert.True(answer.Field("X-A") is Short || answer.Field("X-A") == grown, "a header of neither value");
            }
        }
        finally
        {
            Volatile.Write(ref over, true);
            other.Join();
        }
        Assert.True(refused > 0 && sent > 0, $"{refused} refused and {sent} sent, so this proved nothing");
    }

    /// <summary>
    /// A log that cannot be written, on a full disk say, costs nobody an answer: neither the client of the app that failed, who gets the 500, nor the next one. The
    /// framework's logger throws what a provider throws, and it did so where a request ends: until 2026-12-28 the process ended with it, unless the app had
    /// failed at once in the inlined model.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task ALogThatFailsCostsNobodyAnAnswer(string model)
    {
        Platform.RequireLinuxX64();
        using var log = new FullDisk();
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.Logging.AddProvider(log);
        Use(builder, model, workers: 1);
        WebApplication app = builder.Build();
        app.Run(async context =>
        {
            if (context.Request.Path == "/")
            {
                await context.Response.WriteAsync("fine");
                return;
            }
            if (context.Request.Path == "/later")
                await Task.Delay(5);
            throw new InvalidOperationException("the app's own");
        });
        await app.StartAsync(Ct);
        await using var host = new Host(app, new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port);
        using var connection = new RawConnection(host.Port);
        foreach (string path in (string[])["/now", "/later", "/now", "/later"])
        {
            int before = log.Refused;
            connection.Send($"GET {path} HTTP/1.1\r\nHost: t\r\n\r\nGET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal((path, 500), (path, connection.ReadResponse().Status));
            Assert.Equal((path, "fine"), (path, connection.ReadResponse().Text));
            Assert.True(log.Refused > before, "nothing was logged, so this proved nothing");
        }
    }

    /// <summary>Memory that an app was given before its answer left is counted no more behind it: a callback that tries is refused, as on Kestrel, which has an
    /// ObjectDisposedException for it. What it counted would be the next request's otherwise.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task MemoryIsCountedNoMoreBehindTheAnswer(string model)
    {
        Platform.RequireLinuxX64();
        var told = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var host = await StartAsync(model, app => app.Run(async context =>
        {
            PipeWriter writer = context.Response.BodyWriter;
            context.Response.OnCompleted(() =>
            {
                told.TrySetResult(Outcome(() => { writer.Advance(4); return Task.CompletedTask; }));
                return Task.CompletedTask;
            });
            await context.Response.WriteAsync("body");
            writer.GetSpan(4);
        }));
        using var connection = new RawConnection(host.Port);
        connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("body", connection.ReadResponse().Text);
        Assert.Equal("ArgumentOutOfRangeException", await told.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct));
    }

    /// <summary>An answer has 2 GiB at the most, for it is one buffer: an app that asks for memory beyond that is told, where it had been given
    /// what was left of the buffer, less than it had asked for. And memory is counted once: what lies behind it is this process' own.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GivesNoMoreMemoryThanThereIs()
    {
        Platform.RequireLinuxX64();
        int given = 0;
        string twice = "", beyond = "";
        await using var host = await StartAsync("inlined", app => app.Run(async context =>
        {
            PipeWriter writer = context.Response.BodyWriter;
            given = Filled(writer.GetSpan(4));
            writer.Advance(given);
            twice = Outcome(() => { writer.Advance(1); return Task.CompletedTask; });
            beyond = Outcome(() => { writer.GetSpan(int.MaxValue); return Task.CompletedTask; });
            await context.Response.WriteAsync("end");
        }));
        static int Filled(Span<byte> memory)
        {
            memory.Fill((byte)'m');
            return memory.Length;
        }
        using var connection = new RawConnection(host.Port);
        connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        string got = connection.ReadResponse().Text;
        Assert.Equal(new string('m', given) + "end", got);
        Assert.Equal(("ArgumentOutOfRangeException", "OverflowException"), (twice, beyond));
    }

    /// <summary>ASP.NET Core's own files, asked for with HEAD: the answer says how long the file is and sends nothing of it, which is how a
    /// client learns what a download will be. It had said 0.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    [Requirement("RFC9110-9.3.2-1", "RFC9110-8.6-6#1")]
    public async Task SaysHowLongAFileIsForHead(string model)
    {
        Platform.RequireLinuxX64();
        DirectoryInfo folder = Directory.CreateTempSubdirectory("httpasm-head-");
        try
        {
            await File.WriteAllTextAsync(Path.Combine(folder.FullName, "file.txt"), new string('f', 3000), Ct);
            using var files = new PhysicalFileProvider(folder.FullName);
            await using var host = await StartAsync(model, app => app.UseStaticFiles(new StaticFileOptions { FileProvider = files }));
            using var connection = new RawConnection(host.Port);
            connection.Send("HEAD /file.txt HTTP/1.1\r\nHost: t\r\n\r\nGET /file.txt HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse head = connection.ReadResponse(head: true), get = connection.ReadResponse();
            Assert.Equal((200, "3000"), (head.Status, head.Field("Content-Length")));
            Assert.Equal((200, new string('f', 3000)), (get.Status, get.Text));
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    /// <summary>
    /// Asks until a request has had the context that the test is about. Which one the next request gets hangs on whether the last one was given back in
    /// time: where .NET's thread pool runs the app two of them may take turns for as long as anybody asks (on 2026-12-28 for twenty rounds on GitHub's
    /// machine, and the test had proved nothing).
    /// </summary>
    /// <param name="had">Whether one has had it.</param>
    /// <param name="ask">Asks once, and judges the answer.</param>
    private static void AsksUntil(Func<bool> had, Action ask)
    {
        var clock = Stopwatch.StartNew();
        do
            ask();
        while (!had() && clock.Elapsed < TimeSpan.FromSeconds(20));
        Assert.True(had(), "no request had the context that was kept, so this proved nothing");
    }

    // ---- the app -------------------------------------------------------------------------------------------

    /// <summary>Every way to answer, by the name that its path has. What the app is told on the way it says with <c>told</c>.</summary>
    private static readonly Dictionary<string, Func<HttpContext, Action<string>, Task>> s_ways = new()
    {
        ["nothing"] = (_, _) => Task.CompletedTask,
        ["starts"] = (context, _) => context.Response.StartAsync(),
        ["writes"] = (context, _) => context.Response.WriteAsync("body"),
        ["announces"] = (context, _) =>
        {
            context.Response.ContentLength = 1234;
            return Task.CompletedTask;
        },
        ["announces-and-writes"] = async (context, _) =>
        {
            context.Response.ContentLength = 4;
            await context.Response.WriteAsync("body");
        },
        ["short"] = async (context, _) =>
        {
            context.Response.ContentLength = 10;
            await context.Response.WriteAsync("body");
        },
        ["long"] = async (context, told) =>
        {
            context.Response.ContentLength = 4;
            await Tried(told, () => context.Response.WriteAsync("too long"), rethrow: true);
        },
        ["long-later"] = async (context, told) =>
        {
            context.Response.ContentLength = 4;
            await context.Response.WriteAsync("body");
            await Tried(told, () => context.Response.WriteAsync("more"), rethrow: true);
        },
        ["long-caught"] = async (context, told) =>
        {
            context.Response.ContentLength = 4;
            await Tried(told, () => context.Response.WriteAsync("too long"));
            await context.Response.WriteAsync("body");
        },
        ["long-caught-in-time"] = async (context, told) =>
        {
            // (Refused before the answer has started, so its headers can still be changed.)
            context.Response.ContentLength = 4;
            await Tried(told, () => context.Response.Body.WriteAsync("too long"u8.ToArray()).AsTask());
            told(context.Response.HasStarted ? "started" : "not started");
            context.Response.ContentLength = 8;
            await context.Response.Body.WriteAsync("too long"u8.ToArray());
        },
        ["long-advanced"] = async (context, told) =>
        {
            context.Response.ContentLength = 4;
            await Tried(told, () => Counted(context, "too long"u8));
            await context.Response.WriteAsync("body");
        },
        ["advances-too-far"] = async (context, told) =>
        {
            context.Response.BodyWriter.GetSpan(4);
            foreach (int count in new[] { -1, 1 << 20 })
                await Tried(told, () =>
                {
                    context.Response.BodyWriter.Advance(count);
                    return Task.CompletedTask;
                });
            await context.Response.WriteAsync("body");
        },
        ["fails"] = (_, _) => throw new InvalidOperationException("the app's own failure"),
        ["fails-announcing-nothing"] = (context, _) =>
        {
            context.Response.ContentLength = 0;
            throw new InvalidOperationException("the app's own failure");
        },
        ["fails-late"] = async (context, _) =>
        {
            await context.Response.WriteAsync("half");
            throw new InvalidOperationException("the app's own failure");
        },
        ["fails-whole"] = async (context, _) =>
        {
            context.Response.ContentLength = 4;
            await context.Response.WriteAsync("body");
            throw new InvalidOperationException("the app's own failure");
        },
        ["cancelled"] = (_, _) => Task.FromCanceled(new CancellationToken(canceled: true)),
        ["cancelled-by-another"] = async (_, _) =>
        {
            await Task.Yield();
            throw new OperationCanceledException("another server took too long");
        },
        ["cancelled-late"] = async (context, _) =>
        {
            await context.Response.WriteAsync("half");
            throw new OperationCanceledException("another server took too long");
        },
        ["bad-request"] = (_, _) => throw new BadHttpRequestException("what the client sent is no good", 413),
        ["204-writes"] = async (context, told) =>
        {
            context.Response.StatusCode = 204;
            await Tried(told, () => context.Response.WriteAsync("content"));
        },
        ["204-writes-nothing"] = async (context, told) =>
        {
            context.Response.StatusCode = 204;
            await Tried(told, () => context.Response.Body.WriteAsync(Array.Empty<byte>()).AsTask());
        },
        ["204-starts-and-advances"] = async (context, told) =>
        {
            context.Response.StatusCode = 204;
            await context.Response.StartAsync();
            await Tried(told, () => Counted(context, "content"u8));
        },
        ["205"] = (context, _) =>
        {
            context.Response.StatusCode = 205;
            return Task.CompletedTask;
        },
        ["205-writes"] = async (context, told) =>
        {
            context.Response.StatusCode = 205;
            await Tried(told, () => context.Response.WriteAsync("content"));
        },
        ["304-writes"] = async (context, told) =>
        {
            context.Response.StatusCode = 304;
            await Tried(told, () => context.Response.WriteAsync("content"));
        },
        ["304-announces"] = (context, _) =>
        {
            context.Response.StatusCode = 304;
            context.Response.ContentLength = 1234;
            return Task.CompletedTask;
        },
        ["starting-writes"] = async (context, _) =>
        {
            context.Response.OnStarting(() => context.Response.WriteAsync("before "));
            await context.Response.WriteAsync("body");
        },
        ["starting-writes-alone"] = (context, _) =>
        {
            context.Response.OnStarting(() => context.Response.WriteAsync("only"));
            return Task.CompletedTask;
        },
        ["starting-starts"] = async (context, _) =>
        {
            context.Response.OnStarting(() => context.Response.StartAsync());
            await context.Response.WriteAsync("body");
        },
        ["starting-registers"] = async (context, _) =>
        {
            context.Response.OnStarting(() =>
            {
                context.Response.OnStarting(() =>
                {
                    context.Response.Headers["X-Second"] = "ran";
                    return Task.CompletedTask;
                });
                return Task.CompletedTask;
            });
            await context.Response.WriteAsync("body");
        },
        ["starting-completes"] = async (context, told) =>
        {
            // (The stream itself: Response.WriteAsync starts the answer by a call of its own before it writes.)
            context.Response.OnStarting(() => context.Response.CompleteAsync());
            await Tried(told, () => context.Response.Body.WriteAsync("body"u8.ToArray()).AsTask());
        },
        ["starting-fails"] = async (context, told) =>
        {
            // (The app goes on as if nothing had been, and the callback registered first runs with its second attempt.)
            context.Response.OnStarting(() =>
            {
                told("the first callback");
                return Task.CompletedTask;
            });
            context.Response.OnStarting(() => throw new InvalidOperationException("the callback's own failure"));
            await Tried(told, () => context.Response.WriteAsync("body"));
            await Tried(told, () => context.Response.Body.WriteAsync("body"u8.ToArray()).AsTask());
        },
        ["starting-fails-once"] = async (context, told) =>
        {
            // (No second attempt: the callback registered first does not run.)
            context.Response.OnStarting(() =>
            {
                told("the first callback");
                return Task.CompletedTask;
            });
            context.Response.OnStarting(() => throw new InvalidOperationException("the callback's own failure"));
            await Tried(told, () => context.Response.WriteAsync("body"));
        },
        ["starting-fails-alone"] = (context, _) =>
        {
            context.Response.OnStarting(() => throw new InvalidOperationException("the callback's own failure"));
            return Task.CompletedTask;
        },
        ["completes"] = async (context, told) =>
        {
            await context.Response.WriteAsync("body");
            await context.Response.CompleteAsync();
            await Tried(told, () => context.Response.WriteAsync("more"));
            await Tried(told, () => context.Response.CompleteAsync());
        },
        ["completes-and-fails"] = async (context, _) =>
        {
            await context.Response.WriteAsync("body");
            await context.Response.CompleteAsync();
            throw new InvalidOperationException("the app's own failure");
        },
        ["completes-short"] = async (context, told) =>
        {
            context.Response.ContentLength = 10;
            await context.Response.WriteAsync("body");
            await Tried(told, () => context.Response.CompleteAsync());
        },
        ["writer-completes"] = async (context, told) =>
        {
            await context.Response.WriteAsync("body");
            await context.Response.BodyWriter.CompleteAsync();
            await Tried(told, () => context.Response.WriteAsync("more"));
        },
        ["writer-completes-short"] = async (context, told) =>
        {
            context.Response.ContentLength = 10;
            await context.Response.WriteAsync("body");
            await Tried(told, () => context.Response.BodyWriter.CompleteAsync().AsTask());
        },
        ["writer-completes-with-error"] = async (context, _) =>
        {
            await context.Response.WriteAsync("body");
            await context.Response.BodyWriter.CompleteAsync(new InvalidOperationException("the source broke off"));
        },
        ["header-with-spaces"] = (context, _) =>
        {
            // (They are no part of the value: RFC 9110 5.5.)
            context.Response.Headers["X-Second"] = " ran\t";
            return context.Response.WriteAsync("body");
        },
        ["header-refused"] = (context, told) =>
        {
            int refused = 0;
            foreach ((string name, string value) in new[] { ("X-Second", "a\r\nX-Injected: b"), ("X-Second", "a\0"), ("X-Second", "caf\u00e9"), ("X-Second", "\u05e9"), ("X Second", "a"), ("", "a"), ("Content-Length", "4 octets"), ("Content-Length", "-4") })
                try
                {
                    context.Response.Headers[name] = value;
                }
                catch (InvalidOperationException)
                {
                    refused++;
                }
            told($"{refused} refused");
            return context.Response.WriteAsync("body");
        },
        ["header-upgrade"] = (context, _) =>
        {
            // (As grpc-dotnet answers a call over HTTP/1.1. Over HTTP/2 the field must not be sent: RFC 9113 8.2.2.)
            context.Response.StatusCode = 426;
            context.Response.Headers.Upgrade = "HTTP/2";
            return context.Response.WriteAsync("body");
        },
        ["header-proxy-connection"] = (context, _) =>
        {
            context.Response.Headers["Proxy-Connection"] = "keep-alive";
            return context.Response.WriteAsync("body");
        },
        ["header-date"] = (context, _) =>
        {
            // (As one that passes on an answer it has kept, whose Age counts from this.)
            context.Response.Headers.Date = "Mon, 01 Jan 2001 00:00:00 GMT";
            return context.Response.WriteAsync("body");
        },
        ["completed-writes"] = async (context, told) =>
        {
            context.Response.OnCompleted(() => Tried(told, () => context.Response.WriteAsync("late")));
            await context.Response.WriteAsync("body");
        },
        ["completed-behind-a-failure"] = (context, told) =>
        {
            context.Response.OnCompleted(() =>
            {
                told($"{context.Response.StatusCode} {(context.Response.HasStarted ? "started" : "not started")}");
                return Task.CompletedTask;
            });
            throw new InvalidOperationException("the app's own failure");
        },
        ["completed-registers"] = async (context, told) =>
        {
            context.Response.OnCompleted(() =>
            {
                context.Response.OnCompleted(() =>
                {
                    told("the second callback");
                    return Task.CompletedTask;
                });
                return Task.CompletedTask;
            });
            await context.Response.WriteAsync("body");
        },
    };

    /// <summary>Writes content as an encoder does: into the writer's memory, and counts it.</summary>
    /// <param name="context">The request.</param>
    /// <param name="content">The content.</param>
    /// <returns>A task that is over.</returns>
    /// <exception cref="Exception">Whatever the writer refuses it with.</exception>
    private static Task Counted(HttpContext context, ReadOnlySpan<byte> content)
    {
        content.CopyTo(context.Response.BodyWriter.GetSpan(content.Length));
        context.Response.BodyWriter.Advance(content.Length);
        return Task.CompletedTask;
    }

    /// <summary>Does what may be refused, and says by what.</summary>
    /// <param name="told">Takes the exception's name, or "taken".</param>
    /// <param name="what">The attempt.</param>
    /// <param name="rethrow">Whether the app fails with it.</param>
    /// <returns>The attempt.</returns>
    /// <exception cref="Exception">What the attempt failed with, where the app fails with it.</exception>
    private static async Task Tried(Action<string> told, Func<Task> what, bool rethrow = false)
    {
        try
        {
            await what();
            told("taken");
        }
        catch (Exception e)
        {
            told(e.GetType().Name.Replace("Exception", "", StringComparison.Ordinal));
            if (rethrow)
                throw;
        }
    }

    /// <summary>What becomes of an attempt.</summary>
    /// <param name="what">The attempt, over when it returns.</param>
    /// <returns>The exception's name, or "taken".</returns>
    private static string Outcome(Func<Task> what)
    {
        try
        {
            what().GetAwaiter().GetResult();
            return "taken";
        }
        catch (Exception e)
        {
            return e.GetType().Name;
        }
    }

    /// <summary>A log that cannot be written once there is an error to write.</summary>
    private sealed class FullDisk : ILoggerProvider, ILogger
    {
        /// <summary>How many errors were not written.</summary>
        private int _refused;

        /// <summary>How many errors were not written.</summary>
        public int Refused => Volatile.Read(ref _refused);

        /// <summary>The same log for everybody.</summary>
        /// <param name="categoryName">Unused.</param>
        /// <returns>This.</returns>
        public ILogger CreateLogger(string categoryName) => this;

        /// <summary>Every level is written.</summary>
        /// <param name="logLevel">Unused.</param>
        /// <returns>True.</returns>
        public bool IsEnabled(LogLevel logLevel) => true;

        /// <summary>Scopes are not looked at.</summary>
        /// <typeparam name="TState">What the scope is made of.</typeparam>
        /// <param name="state">Unused.</param>
        /// <returns>Null.</returns>
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        /// <summary>Fails to write an error, and lets everything else go.</summary>
        /// <typeparam name="TState">What the entry is made of.</typeparam>
        /// <param name="logLevel">Its level.</param>
        /// <param name="eventId">Unused.</param>
        /// <param name="state">Unused.</param>
        /// <param name="exception">Unused.</param>
        /// <param name="formatter">Unused.</param>
        /// <exception cref="IOException">It is an error.</exception>
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel < LogLevel.Error)
                return;
            Interlocked.Increment(ref _refused);
            throw new IOException("No space left on device");
        }

        /// <summary>Nothing to let go of.</summary>
        public void Dispose()
        {
        }
    }

    // ---- the servers ---------------------------------------------------------------------------------------

    /// <summary>An app on this server, with one worker: so a request has the context that the one before it left.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Port">Its port.</param>
    private sealed record Host(WebApplication App, int Port) : IAsyncDisposable
    {
        /// <summary>Stops the app and frees its server.</summary>
        /// <returns>The stop.</returns>
        public async ValueTask DisposeAsync()
        {
            await App.StopAsync();
            await App.DisposeAsync();
        }
    }

    /// <summary>Starts an app on this server.</summary>
    /// <param name="model">The model.</param>
    /// <param name="map">Makes the app.</param>
    /// <returns>The app, started.</returns>
    /// <exception cref="Exception">Whatever starting it throws.</exception>
    private static async Task<Host> StartAsync(string model, Action<WebApplication> map)
    {
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        Use(builder, model, workers: 1);
        WebApplication app = builder.Build();
        map(app);
        await app.StartAsync(Ct);
        return new Host(app, new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port);
    }

    /// <summary>Puts this server into an app.</summary>
    /// <param name="builder">The app's builder.</param>
    /// <param name="model">The model.</param>
    /// <param name="workers">How many workers.</param>
    private static void Use(WebApplicationBuilder builder, string model, int workers) =>
        builder.WebHost.UseHttpAsm(options =>
        {
            options.Listen(IPAddress.Loopback, 0);
            options.Workers = workers;
            options.ExecutionModel = model == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
            options.OffloadToThreadPool = model == "ringpool";
        });

    /// <summary>The app with all the ways, on one of the two servers.</summary>
    private sealed class Served : IAsyncDisposable
    {
        /// <summary>The running app.</summary>
        private WebApplication _app = null!;

        /// <summary>The port for HTTP/1.1, and the one for HTTP/2 without TLS: HttpAsm's is the same one, Kestrel wants one for itself.</summary>
        private int _port, _portOfHttp2;

        /// <summary>What the app was told while it answered, by request.</summary>
        private readonly ConcurrentDictionary<string, string> _told = new();

        /// <summary>The requests whose app is over.</summary>
        private readonly ConcurrentDictionary<string, bool> _over = new();

        /// <summary>The requests asked so far, which gives each its name.</summary>
        private int _asked;

        /// <summary>Starts the app.</summary>
        /// <param name="model">HttpAsm's model, or null for Kestrel.</param>
        /// <returns>The app, started.</returns>
        /// <exception cref="Exception">Whatever starting the app throws.</exception>
        public static async Task<Served> StartAsync(string? model)
        {
            var served = new Served();
            WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
            if (model is null)
                builder.WebHost.UseKestrelCore().ConfigureKestrel(options =>
                {
                    options.Listen(IPAddress.Loopback, 0);
                    options.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2);
                });
            else
                Use(builder, model, workers: 2);
            served._app = builder.Build();
            served._app.Run(served.Answer);
            await served._app.StartAsync(Ct);
            int[] ports = [.. served._app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Select(address => new Uri(address).Port)];
            (served._port, served._portOfHttp2) = (ports[0], ports[^1]);
            return served;
        }

        /// <summary>The app: the way that the path names. Its task is handed on as it is, for how it ends is what is looked at.</summary>
        /// <param name="context">The request.</param>
        /// <returns>The way's task.</returns>
        /// <exception cref="Exception">What a way throws at once.</exception>
        private Task Answer(HttpContext context)
        {
            string request = context.Request.Query["request"]!;
            Task? way = null;
            try
            {
                way = s_ways[context.Request.Path.Value![1..]](context, what => _told.AddOrUpdate(request, what, (_, before) => before + ", " + what));
                return way;
            }
            finally
            {
                if (way is null)
                    _over[request] = true;
                else
                    _ = way.ContinueWith(_ => _over[request] = true, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }

        /// <summary>One request on a connection of its own.</summary>
        /// <param name="method">GET or HEAD.</param>
        /// <param name="way">What the app shall do.</param>
        /// <param name="version">1 for HTTP/1.1, 2 for HTTP/2.</param>
        /// <returns>What its client got, and what the app was told.</returns>
        public string Ask(string method, string way, int version)
        {
            string request = $"{++_asked}", target = $"/{way}?request={request}";
            string got = version == 1 ? OverHttp1(method, target) : OverHttp2(method, target);
            // (Kestrel's client may have the answer before the app is over, and a callback comes behind that.)
            Assert.True(SpinWait.SpinUntil(() => _over.ContainsKey(request) && (!way.StartsWith("completed-", StringComparison.Ordinal) || _told.ContainsKey(request)), 10_000), $"{way}: the app did not end");
            return got + (_told.TryGetValue(request, out string? told) ? $" [{told}]" : "");
        }

        /// <summary>One request over HTTP/1.1, and all that comes until the server closes.</summary>
        /// <param name="method">GET or HEAD.</param>
        /// <param name="target">The target.</param>
        /// <returns>What came.</returns>
        private string OverHttp1(string method, string target)
        {
            using var connection = new RawConnection(_port);
            connection.Send($"{method} {target} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
            string all = Encoding.Latin1.GetString(connection.ReadSlowly(int.MaxValue, 65536, 0));
            int end = all.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (end < 0)
                return "no answer";
            string[] lines = all[..end].Split("\r\n");
            string? Field(string name) => lines.Where(line => line.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase)).Select(line => line[(name.Length + 1)..].Trim()).SingleOrDefault();
            string? content = all[(end + 4)..], length = Field("Content-Length");
            string status = lines[0].Split(' ')[1];
            if (method != "HEAD" && status is not ("204" or "304"))
            {
                if (Field("Transfer-Encoding") == "chunked")
                    content = Joined(content);
                else if (length is not null && content.Length < int.Parse(length, CultureInfo.InvariantCulture))
                    content = null;
            }
            return Got(status, length, content, Field);
        }

        /// <summary>A chunked content, joined.</summary>
        /// <param name="chunked">The chunks as they came.</param>
        /// <returns>The content, or null when its end is missing, or when something is there that is no chunk.</returns>
        private static string? Joined(string chunked)
        {
            var content = new StringBuilder();
            while (true)
            {
                int line = chunked.IndexOf("\r\n", StringComparison.Ordinal);
                if (line < 0)
                    return null;
                if (!int.TryParse(chunked[..line], NumberStyles.HexNumber, CultureInfo.InvariantCulture, out int size) || chunked.Length < line + 2 + size + 2)
                    return null;
                if (size == 0)
                    return content.ToString();
                content.Append(chunked, line + 2, size);
                chunked = chunked[(line + 2 + size + 2)..];
            }
        }

        /// <summary>One request over HTTP/2.</summary>
        /// <param name="method">GET or HEAD.</param>
        /// <param name="target">The target.</param>
        /// <returns>What came.</returns>
        private string OverHttp2(string method, string target)
        {
            using var connection = new H2Connection(_portOfHttp2);
            connection.SendRequest(1, true, method, target);
            try
            {
                H2Response response = connection.ReadResponse(1);
                string? Field(string name) => response.Fields.Where(field => field.Name == name.ToLowerInvariant()).Select(field => field.Value).SingleOrDefault();
                return Got($"{response.Status}", Field("content-length"), Encoding.UTF8.GetString(response.Body), Field);
            }
            catch (Exception e) when (e is IOException or System.Net.Sockets.SocketException)
            {
                // (Reset, or silent for ten seconds.)
                return connection.Decoded.TryGetValue(1, out var head) ? Got(head.First(field => field.Name == ":status").Value, null, null, _ => null) : "no answer";
            }
        }

        /// <summary>An answer in <see cref="Answers"/>' words.</summary>
        /// <param name="status">Its status.</param>
        /// <param name="length">Its Content-Length, or null.</param>
        /// <param name="content">Its content, or null when the end of it did not come.</param>
        /// <param name="field">Its fields: the value of the only one with a name, or null.</param>
        /// <returns>The words.</returns>
        /// <exception cref="InvalidOperationException">One of the headers that a way is about came twice.</exception>
        private static string Got(string status, string? length, string? content, Func<string, string?> field)
        {
            if (content is null)
                return $"{status} cut";
            string shown = string.Concat(new[] { "X-Second", "Upgrade", "Proxy-Connection" }.Select(name => field(name) is { } value ? $" {name}: {value.Trim(' ', '\t')}" : ""));
            // (The server's own Date is of today.)
            string date = field("Date") is { } sent && sent.Contains("2001", StringComparison.Ordinal) ? " Date: the app's" : "";
            return $"{status} ({length ?? "-"}){(content.Length == 0 ? "" : $" {content}")}{shown}{date}";
        }

        /// <summary>Stops the app and frees its server.</summary>
        /// <returns>The stop.</returns>
        public async ValueTask DisposeAsync()
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
    }
}
