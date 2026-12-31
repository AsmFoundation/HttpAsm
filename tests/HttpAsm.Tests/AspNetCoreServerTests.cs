using System.Collections.Concurrent;
using System.Net;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// HttpAsm.AspNetCore.Kestrel end to end (docs/DESIGN.md, section 7, "M5's server, pulled
/// forward"): real ASP.NET Core apps served by libhttpasm.so's workers in this process, through each
/// execution model (Inlined; SinglethreadDecoupled on its taker or the pool), checked with HttpClient and
/// with <see cref="RawConnection"/> where a client library would rewrite what is sent.
/// </summary>
/// <remarks>
/// Run alone (<see cref="SerialCollection"/>): each test builds and starts an ASP.NET Core app, and over a
/// hundred of them beside the parallel classes took enough CPU (JIT, start-up) to starve timing tests -
/// ServerTests.ClosesIdleConnections, whose client keeps a 300 ms idle window open with a request every
/// 150 ms, failed twice in six suites of the coverage run of 2026-12-06 and never in 30 runs alone.
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreServerTests
{
    /// <summary>Every way the server runs an app: Inlined on the workers, and SinglethreadDecoupled with
    /// its worker's taker running the request ("ring") or the thread pool ("ringpool":
    /// OffloadToThreadPool) - the owner's pick of 2026-12-06 after P0's measurements.</summary>
    public static TheoryData<string> Models => new() { "inlined", "ring", "ringpool" };

    /// <summary>The running test's cancellation, passed to every call that takes one (xUnit1051).</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// A minimal-API GET over HTTP/1.1: 200, the body, the framework's text/plain, a length, the
    /// library's Date and the server's Server field - the same answer in every model.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task ServesAMinimalApi(string model)
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync(model, app => app.MapGet("/", () => "Hello, World!"));
        using HttpResponseMessage response = await host.Client.GetAsync("/", Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Hello, World!", await response.Content.ReadAsStringAsync(Ct));
        Assert.Equal("text/plain; charset=utf-8", response.Content.Headers.ContentType?.ToString());
        Assert.Equal(13, response.Content.Headers.ContentLength);
        Assert.NotNull(response.Headers.Date);
        Assert.Equal("HttpAsm", response.Headers.Server.ToString());
    }

    /// <summary>The same app over h2c (HTTP/2 with prior knowledge), which the server speaks on the same port.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task ServesHttp2(string model)
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync(model, app => app.MapGet("/", () => "Hello, World!"));
        using var request = new HttpRequestMessage(HttpMethod.Get, "/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using HttpResponseMessage response = await host.Client.SendAsync(request, Ct);
        Assert.Equal(HttpVersion.Version20, response.Version);
        Assert.Equal("Hello, World!", await response.Content.ReadAsStringAsync(Ct));
    }

    /// <summary>
    /// An endpoint that really awaits: Inlined defers the exchange in the handler and answers from the
    /// thread the await resumes on, and SinglethreadDecoupled answers from it too.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task AnswersAfterAnAwait(string model)
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync(model, app => app.MapGet("/later", async () =>
        {
            await Task.Delay(20);
            return "later";
        }));
        Assert.Equal("later", await host.Client.GetStringAsync("/later", Ct));
    }

    /// <summary>
    /// Requests that a client pipelines run side by side where the app does not run on the worker: here each of ten waits until the last one runs, which
    /// a server that takes them one at a time never lets happen. The client reads the answers in its requests' order, though the last request's was the first to be
    /// ready; and a POST behind them, which must not run beside anything, sees all ten done.
    /// </summary>
    /// <param name="model">The model: "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("ring")]
    [InlineData("ringpool")]
    public async Task RunsAPipelineSideBySide(string model)
    {
        Platform.RequireLinuxX64();
        const int Together = 10;
        var last = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int done = 0;
        await using var host = await AppHost.StartAsync(model, app =>
        {
            app.MapGet("/{n:int}", async (int n) =>
            {
                if (n == Together - 1)
                {
                    last.SetResult();
                }
                else
                {
                    await last.Task.WaitAsync(TimeSpan.FromSeconds(20), Ct);
                    await Task.Delay(Together - n, Ct);              // (the later ones first)
                }

                Interlocked.Increment(ref done);
                return $"answer {n}";
            });
            app.MapPost("/after", () => $"{Volatile.Read(ref done)} were done");
        });
        using var c = new RawConnection(host.Port, timeoutMs: 30_000);
        c.Send(string.Concat(Enumerable.Range(0, Together).Select(n => $"GET /{n} HTTP/1.1\r\nHost: t\r\n\r\n"))
            + "POST /after HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n");
        for (int n = 0; n < Together; n++)
        {
            Assert.Equal($"answer {n}", c.ReadResponse().Text);
        }

        Assert.Equal($"{Together} were done", c.ReadResponse().Text);
    }

    /// <summary>A request body reaches the app whole (100 KiB, read before the app runs) and is echoed back.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task EchoesTheRequestBody(string model)
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync(model, app => app.MapPost("/echo", async (Microsoft.AspNetCore.Http.HttpRequest request) =>
        {
            using var copy = new MemoryStream();
            await request.Body.CopyToAsync(copy, Ct);
            return Results.Bytes(copy.ToArray(), "application/octet-stream");
        }));
        byte[] body = new byte[100 * 1024];
        new Random(5).NextBytes(body);
        using HttpResponseMessage response = await host.Client.PostAsync("/echo", new ByteArrayContent(body), Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(body, await response.Content.ReadAsByteArrayAsync(Ct));
    }

    /// <summary>
    /// A task that nobody awaited goes on reading its request's content while the answer leaves and other requests take over
    /// the memory that it lay in. An app is wrong to do so on any server; here it must meet an exception, and never another
    /// client's octets. Each content is one octet over and over, its own, so a reader knows what is not its.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task AReaderBehindTheAnswerSeesNoOthersContent(string model)
    {
        Platform.RequireLinuxX64();
        const int Rounds = 40, AtOnce = 8, Length = 3000;
        long own = 0, others = 0, ended = 0;
        var readers = new ConcurrentBag<Task>();
        await using var host = await AppHost.StartAsync(model, app => app.Run(async context =>
        {
            byte mine = byte.Parse(context.Request.Headers["x-mine"]!);
            Stream body = context.Request.Body;
            var begun = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            readers.Add(Task.Run(async () =>
            {
                byte[] piece = new byte[16];
                try
                {
                    int n;
                    for (int i = 1; (n = await body.ReadAsync(piece)) > 0; i++)
                    {
                        if (piece.AsSpan(0, n).IndexOfAnyExcept(mine) < 0)
                            Interlocked.Add(ref own, n);
                        else
                            Interlocked.Add(ref others, n);
                        begun.TrySetResult();
                        if (i % 20 == 0)
                            await Task.Delay(1);        // (long enough for the next requests to come)
                    }
                }
                catch (ObjectDisposedException)
                {
                    Interlocked.Increment(ref ended);
                }
                finally
                {
                    begun.TrySetResult();
                }
            }));
            // The answer leaves from the thread that began the request, and from another.
            if (mine % 2 == 0)
                await begun.Task;
            else
                SpinWait.SpinUntil(() => begun.Task.IsCompleted);
        }));
        using (var c = new H2Connection(host.Port))
            for (int first = 0; first < Rounds * AtOnce; first += AtOnce)
            {
                for (int number = first; number < first + AtOnce; number++)
                {
                    byte[] content = new byte[Length];
                    Array.Fill(content, (byte)(1 + number % 250));
                    c.SendRequest(1 + 2 * number, false, "POST", "/", ("x-mine", content[0].ToString()));
                    c.SendFrame(H2Connection.Data, H2Connection.EndStream, 1 + 2 * number, content);
                }
                for (int number = first; number < first + AtOnce; number++)
                    Assert.Equal(200, c.ReadResponse(1 + 2 * number).Status);
            }
        await Task.WhenAll(readers);
        Assert.Equal(0, others);
        Assert.True(own > 0 && ended > 0, $"{own} octets were read, and {ended} readers met the answer: nothing was tried");
    }

    /// <summary>
    /// The answer leaves while such a task is in the middle of one long read: the worker gets the content's memory back once that
    /// copy is over, not under it. (It frees so large a buffer then, so a copy that was not waited for ends the process.)
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task TheAnswerWaitsForACopyOfTheContent(string model)
    {
        Platform.RequireLinuxX64();
        const int Length = 16 << 20, Wanted = 5;
        byte[] read = [];
        Task<int>? reader = null;
        bool underWay = false;
        await using var host = await AppHost.StartAsync(model, app => app.Run(context =>
        {
            var begun = new TaskCompletionSource();
            reader = ReadElsewhere(context.Request.Body, read = new byte[Length], begun);
            SpinWait.SpinUntil(() => begun.Task.IsCompleted);
            underWay = !reader.IsCompleted;
            return Task.CompletedTask;
        }), options => options.Limits.MaxRequestBodySize = Length);
        int met = 0;
        for (int i = 1; i <= 200 && met < Wanted; i++)
        {
            byte[] content = new byte[Length];
            Array.Fill(content, (byte)i);
            using HttpResponseMessage response = await host.Client.PostAsync("/", new ByteArrayContent(content), Ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            try
            {
                Assert.Equal(Length, await reader!);
                Assert.Equal(-1, read.AsSpan().IndexOfAnyExcept((byte)i));
                met += underWay ? 1 : 0;                // (it was not over when the app was, and it got everything)
            }
            catch (ObjectDisposedException)
            {
                // The answer was the first of the two: this once there was no copy to wait for.
            }
        }
        Assert.Equal(Wanted, met);
    }

    /// <summary>One read on another thread, for as much as the buffer takes.</summary>
    /// <param name="body">The stream.</param>
    /// <param name="buffer">Takes the octets.</param>
    /// <param name="begun">Completed right before the read.</param>
    /// <returns>How many octets it was.</returns>
    /// <exception cref="ObjectDisposedException">The stream had ended.</exception>
    private static Task<int> ReadElsewhere(Stream body, byte[] buffer, TaskCompletionSource begun) => Task.Run(async () =>
    {
        begun.SetResult();
        return await body.ReadAsync(buffer);
    });

    /// <summary>A body past MaxRequestBodySize is answered 413 by the library; the app never runs.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task RefusesABodyPastTheLimit()
    {
        Platform.RequireLinuxX64();
        int calls = 0;
        await using var host = await AppHost.StartAsync("ringpool", app => app.MapPost("/", () => Interlocked.Increment(ref calls)),
            options => options.Limits.MaxRequestBodySize = 1000);
        using HttpResponseMessage response = await host.Client.PostAsync("/", new ByteArrayContent(new byte[2000]), Ct);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, response.StatusCode);
        Assert.Equal(0, calls);
    }

    /// <summary>
    /// The target as ASP.NET Core reads it: escapes decoded but "%2F", dot segments removed, UTF-8
    /// read, the query raw. Sent on a raw socket: HttpClient would normalize the target first.
    /// </summary>
    /// <param name="target">What the client sends.</param>
    /// <param name="expected">Request.Path and Request.QueryString as the app sees them, joined by '|'.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("/", "/|")]
    [InlineData("/a%20b", "/a b|")]
    [InlineData("/a%2Fb", "/a%2Fb|")]
    [InlineData("/a/./b/../c?x=%20", "/a/c|?x=%20")]
    [InlineData("/caf%C3%A9", "/café|")]
    [InlineData("/a/..", "/|")]
    public async Task DecodesTheTarget(string target, string expected)
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync("inlined", app => app.Run(context =>
            context.Response.WriteAsync(context.Request.Path.Value + "|" + context.Request.QueryString.Value)));
        using var connection = new RawConnection(host.Port);
        connection.Send($"GET {target} HTTP/1.1\r\nHost: test\r\n\r\n");
        RawResponse response = connection.ReadResponse();
        Assert.Equal(200, response.Status);
        Assert.Equal(expected, response.Text);
    }

    /// <summary>
    /// Request fields reach the app and the app's fields leave: a value read back, and a field with two
    /// values sent as two lines (as Kestrel sends each value of a repeated field).
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task PassesFieldsBothWays()
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync("inlined", app => app.Run(context =>
        {
            context.Response.Headers["X-Echo"] = context.Request.Headers["X-Test"];
            context.Response.Headers.Append("X-Two", "one");
            context.Response.Headers.Append("X-Two", "two");
            return Task.CompletedTask;
        }));
        using var connection = new RawConnection(host.Port);
        connection.Send("GET / HTTP/1.1\r\nHost: test\r\nX-Test: abc\r\n\r\n");
        RawResponse response = connection.ReadResponse();
        Assert.Equal("abc", response.Field("X-Echo"));
        Assert.Equal(new[] { "one", "two" }, response.Fields.Where(f => f.Name == "X-Two").Select(f => f.Value));
    }

    /// <summary>An app that throws before its answer starts gets a 500 with nothing else, in every model, whatever it had set and
    /// written until then.</summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task AnswersAThrowingApp500(string model)
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync(model, app => app.Run(FailingApp));
        foreach (string path in new[] { "/", "/written", "/" })
        {
            using HttpResponseMessage response = await host.Client.GetAsync(path, Ct);
            Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
            Assert.False(response.Headers.Contains("X-Gone"));
            Assert.Empty(await response.Content.ReadAsByteArrayAsync(Ct));
        }
    }

    /// <summary>An app that fails synchronously, before writing anything or, at /written, behind a header and content that it did not
    /// flush.</summary>
    /// <param name="context">The request.</param>
    /// <returns>Never returns.</returns>
    /// <exception cref="InvalidOperationException">Always: the failure the server must turn into a 500.</exception>
    private static Task FailingApp(HttpContext context)
    {
        if (context.Request.Path == "/written")
        {
            context.Response.Headers["X-Gone"] = "gone";
            "gone"u8.CopyTo(context.Response.BodyWriter.GetSpan(4));
            context.Response.BodyWriter.Advance(4);
        }
        throw new InvalidOperationException("the app's own failure");
    }

    /// <summary>OnStarting runs before the answer leaves (its field is in it); OnCompleted runs after.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task RunsTheAnswersCallbacks()
    {
        Platform.RequireLinuxX64();
        var completed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var host = await AppHost.StartAsync("ringpool", app => app.Run(context =>
        {
            context.Response.OnStarting(() =>
            {
                context.Response.Headers["X-Started"] = "yes";
                return Task.CompletedTask;
            });
            context.Response.OnCompleted(() =>
            {
                completed.SetResult();
                return Task.CompletedTask;
            });
            return context.Response.WriteAsync("body");
        }));
        using HttpResponseMessage response = await host.Client.GetAsync("/", Ct);
        Assert.Equal("yes", response.Headers.GetValues("X-Started").Single());
        await completed.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
    }

    /// <summary>
    /// Past MaxRequestsInFlight the request is refused before the app sees it, with the configured status
    /// and Retry-After; once the request in flight is answered, the next one is served again. Inside the
    /// library's handler (Inlined), and on a ring's taker, whose requests come deferred already.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" or "ringpool".</param>
    /// <param name="status">The refusal's status: 503 (the default) or 429.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("inlined", 503)]
    [InlineData("inlined", 429)]
    [InlineData("ring", 503)]
    [InlineData("ringpool", 429)]
    public async Task RefusesPastTheAdmissionLimit(string model, int status)
    {
        Platform.RequireLinuxX64();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var host = await AppHost.StartAsync(model, app => app.MapGet("/", async () =>
        {
            entered.TrySetResult();
            await release.Task;
            return "served";
        }), options =>
        {
            options.Admission.MaxRequestsInFlight = 1;
            options.Admission.RejectionStatusCode = status;
        });
        Task<string> first = host.Client.GetStringAsync("/", Ct);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        using (HttpResponseMessage refused = await host.Client.GetAsync("/", Ct))
        {
            Assert.Equal(status, (int)refused.StatusCode);
            Assert.Equal("1", refused.Headers.GetValues("Retry-After").Single());
        }
        release.SetResult();
        Assert.Equal("served", await first.WaitAsync(TimeSpan.FromSeconds(10), Ct));
        Assert.Equal("served", await host.Client.GetStringAsync("/", Ct));
    }

    /// <summary>
    /// Over HTTP/2 the admission refuses with a REFUSED_STREAM reset (RFC 9113 8.7: unprocessed, so the
    /// client may retry), not a status (the owner's pick): with one request held in flight at a limit of
    /// one, the next stream is reset; once the first is answered, a new stream is served. Inside the
    /// handler (Inlined) and on a ring's taker, which runs the request or hands it to the pool.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" or "ringpool".</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("inlined")]
    [InlineData("ringpool")]
    [InlineData("ring")]
    public async Task RefusesHttp2StreamsPastTheAdmissionLimit(string model)
    {
        Platform.RequireLinuxX64();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var host = await AppHost.StartAsync(model, app => app.MapGet("/", async () =>
        {
            entered.TrySetResult();
            await release.Task;
            return "served";
        }), options => options.Admission.MaxRequestsInFlight = 1);
        try
        {
            using var c = new H2Connection(host.Port);
            c.SendRequest(1);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
            c.SendRequest(3);
            Assert.Equal(H2Connection.RefusedStream, c.ExpectReset(3));     // nothing else is sent before it
            release.SetResult();
            Assert.Equal("served", Encoding.UTF8.GetString(c.ReadResponse(1).Body));
            c.SendRequest(5);
            Assert.Equal("served", Encoding.UTF8.GetString(c.ReadResponse(5).Body));
        }
        finally
        {
            release.TrySetResult();             // a failing test must not leave its request held at dispose
        }
    }

    /// <summary>
    /// A request counts against the limit until it is answered, not until everything is over that comes behind its
    /// answer: a client that has its answer is let in with its next request at a limit of one, though the first one's
    /// OnCompleted callback still runs.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" or "ringpool".</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("inlined")]
    [InlineData("ring")]
    [InlineData("ringpool")]
    public async Task CountsARequestOutWithItsAnswer(string model)
    {
        Platform.RequireLinuxX64();
        var over = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int requests = 0;
        await using var host = await AppHost.StartAsync(model, app => app.MapGet("/", (HttpContext context) =>
        {
            // (The client's next request is the same worker's, and its ring's only taker's: neither may wait for the callback.)
            if (Interlocked.Increment(ref requests) == 1)
                context.Response.OnCompleted(() => over.Task);
            return "served";
        }), options => options.Admission.MaxRequestsInFlight = 1);
        try
        {
            for (int i = 0; i < 3; i++)
                Assert.Equal("served", await host.Client.GetStringAsync("/", Ct).WaitAsync(TimeSpan.FromSeconds(20), Ct));
        }
        finally
        {
            over.SetResult();                   // (the server waits for the end of every request before it frees itself)
        }
    }

    /// <summary>
    /// Whatever becomes of an OnCompleted callback, the others run, last registered first and each behind the end of the one before it, and the server goes on: one of them throws, one gives no task,
    /// one fails later, one is cancelled.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" or "ringpool".</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("inlined")]
    [InlineData("ring")]
    [InlineData("ringpool")]
    public async Task RunsEveryOnCompletedCallback(string model)
    {
        Platform.RequireLinuxX64();
        var ran = new System.Collections.Concurrent.ConcurrentQueue<string>();
        var last = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var host = await AppHost.StartAsync(model, app => app.MapGet("/", (HttpContext context) =>
        {
            var response = context.Response;
            response.OnCompleted(() =>
            {
                ran.Enqueue("last");
                last.TrySetResult();
                return Task.CompletedTask;
            });
            response.OnCompleted(() => Cancelled("cancelled"));
            response.OnCompleted(() => LaterAsync("fails later"));
            response.OnCompleted(() => null!);
            response.OnCompleted(() =>
            {
                ran.Enqueue("throws");
                throw new InvalidOperationException("thrown");
            });
            response.OnCompleted(async () =>
            {
                await Task.Delay(50, Ct);
                ran.Enqueue("first");
            });
            return "served";
        }));
        for (int i = 0; i < 2; i++)
        {
            Assert.Equal("served", await host.Client.GetStringAsync("/", Ct).WaitAsync(TimeSpan.FromSeconds(20), Ct));
            await last.Task.WaitAsync(TimeSpan.FromSeconds(20), Ct);
            Assert.Equal(["first", "throws", "fails later", "cancelled", "last"], ran);
            ran.Clear();
            last = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        async Task LaterAsync(string name)
        {
            await Task.Delay(50, Ct);
            ran.Enqueue(name);
            throw new InvalidOperationException(name);
        }

        Task Cancelled(string name)
        {
            ran.Enqueue(name);
            return Task.FromCanceled(new CancellationToken(canceled: true));
        }
    }

    /// <summary>
    /// SinglethreadDecoupled's full ring is refused by the worker itself, before .NET sees the request: a
    /// request that blocks holds the one taker and the ring's 16 slots fill behind it; then an HTTP/2
    /// stream is reset with REFUSED_STREAM (the client may retry it), and an HTTP/1.1 request gets the
    /// admission's 429 with Retry-After 30. Once released, every request the ring held is served.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task RefusesWhatTheRingCannotHold()
    {
        Platform.RequireLinuxX64();
        using var release = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var host = await AppHost.StartAsync("ring", app => app.Run(context =>
        {
            if (context.Request.Path == "/block")
            {
                entered.TrySetResult();
                release.Wait();                 // on the taker: its ring fills behind this request
            }
            return context.Response.WriteAsync("served");
        }), options =>
        {
            options.Workers = 1;
            options.RingSlots = 16;
            options.Admission.RejectionStatusCode = 429;
            options.Admission.RetryAfter = TimeSpan.FromSeconds(30);
        });
        try
        {
            using var c = new H2Connection(host.Port);
            c.SendRequest(1, path: "/block");
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
            // Sixteen more fill the ring behind the held taker. The PING after them, in the same send,
            // orders what follows: its ACK means they were read in that turn of the worker, which
            // publishes them before it reads anything sent after the ACK.
            c.SendFrames([.. Enumerable.Range(1, 16).Select(i =>
                (H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, 1 + 2 * i, c.RequestBlock("GET", "/"))),
                (H2Connection.Ping, 0, 0, new byte[8])]);
            c.Expect(H2Connection.Ping);
            c.SendRequest(1 + 2 * 17);
            Assert.Equal(H2Connection.RefusedStream, c.ExpectReset(1 + 2 * 17));
            using (var h1 = new RawConnection(host.Port))
            {
                h1.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
                RawResponse refused = h1.ReadResponse();
                Assert.Equal(429, refused.Status);
                Assert.Equal("30", refused.Field("Retry-After"));
            }
            release.Set();
            for (int i = 0; i <= 16; i++)
                Assert.Equal("served", Encoding.UTF8.GetString(c.ReadResponse(1 + 2 * i).Body));
        }
        finally
        {
            release.Set();                      // a failing test must not leave the taker held at dispose
        }
    }

    /// <summary>
    /// The fields the library writes itself (Content-Length, Date, Connection) come out once, whatever
    /// the app set: an app's length and connection are dropped, not sent beside the library's, and its Date is sent
    /// in place of the library's, as on Kestrel. (Until 2026-12-28 that was dropped as well.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SendsTheLibrarysFieldsOnce()
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync("inlined", app => app.Run(context =>
        {
            context.Response.ContentLength = 4;
            context.Response.Headers.Date = "Thu, 01 Jan 1970 00:00:00 GMT";
            context.Response.Headers.Connection = "keep-alive";
            return context.Response.WriteAsync("body");
        }));
        using var connection = new RawConnection(host.Port);
        connection.Send("GET / HTTP/1.1\r\nHost: test\r\n\r\n");
        RawResponse response = connection.ReadResponse();
        Assert.Equal("4", response.Field("Content-Length"));    // (Field takes one line alone)
        Assert.Equal("Thu, 01 Jan 1970 00:00:00 GMT", response.Field("Date"));
        Assert.Null(response.Field("Connection"));
        Assert.Equal("body", response.Text);
    }

    /// <summary>A HEAD is answered without a body (the library leaves it out).</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AnswersHeadWithoutABody()
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync("inlined", app => app.Run(context => context.Response.WriteAsync("body")));
        using var connection = new RawConnection(host.Port);
        connection.Send("HEAD / HTTP/1.1\r\nHost: test\r\n\r\n");
        RawResponse response = connection.ReadResponse(head: true);
        Assert.Equal(200, response.Status);
        Assert.Empty(response.Body);
    }

    /// <summary>Listening on port 0, the server reports the port the kernel chose to hosting.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ReportsTheBoundPort()
    {
        Platform.RequireLinuxX64();
        await using var host = await AppHost.StartAsync("inlined", app => app.MapGet("/", () => "ok"));
        Assert.NotEqual(0, host.Port);
        Assert.Equal("ok", await host.Client.GetStringAsync("/", Ct));
    }

    /// <summary>
    /// One app on HttpAsm's server for a test: started on 127.0.0.1 with a free port and two workers,
    /// with an HttpClient on its address; disposing stops and frees it.
    /// </summary>
    private sealed class AppHost : IAsyncDisposable
    {
        /// <summary>The running app.</summary>
        private readonly WebApplication _app;

        /// <summary>A started app's handle.</summary>
        /// <param name="app">The app.</param>
        /// <param name="port">The port it listens on.</param>
        private AppHost(WebApplication app, int port)
        {
            _app = app;
            Port = port;
            Client = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{port}") };
        }

        /// <summary>The port the server listens on.</summary>
        public int Port { get; }

        /// <summary>A client for the app's address.</summary>
        public HttpClient Client { get; }

        /// <summary>
        /// Builds and starts an app on HttpAsm's server.
        /// </summary>
        /// <param name="model">"inlined"; else SinglethreadDecoupled, "ringpool" with OffloadToThreadPool.</param>
        /// <param name="map">Adds the app's endpoints or middleware.</param>
        /// <param name="configure">Further server settings, or null.</param>
        /// <returns>The started app.</returns>
        /// <exception cref="Exception">Whatever starting the app throws.</exception>
        public static async Task<AppHost> StartAsync(string model, Action<WebApplication> map, Action<HttpAsmServerOptions>? configure = null)
        {
            WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.UseHttpAsm(options =>
            {
                options.Listen(IPAddress.Loopback, 0);
                options.Workers = 2;
                options.ExecutionModel = model == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
                options.OffloadToThreadPool = model == "ringpool";
                configure?.Invoke(options);
            });
            WebApplication app = builder.Build();
            map(app);
            await app.StartAsync(Ct);
            string address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
            return new AppHost(app, new Uri(address).Port);
        }

        /// <summary>Stops the app and frees the server.</summary>
        /// <returns>The stop.</returns>
        public async ValueTask DisposeAsync()
        {
            Client.Dispose();
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
    }
}
