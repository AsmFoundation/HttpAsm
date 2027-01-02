using System.Buffers;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Pipelines;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using HttpAsm.AspNetCore.Kestrel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// Requests that one of the two lets go of before they are answered, beside Kestrel. A client leaves, resets its stream or ends its side of the connection, and the app hears of it by <see cref="HttpContext.RequestAborted"/>; or the app aborts the request itself. What each of them gets then, and what the log says.
/// </summary>
/// <remarks>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason. An answer that breaks off because its app failed has <see cref="AspNetCoreStreamingTests"/>.</remarks>
/// <param name="certificates">The certificate of the endpoints that have HTTPS.</param>
[Collection(nameof(SerialCollection))]
public sealed partial class AspNetCoreAbortsTests(AspNetCoreHttp3Tests.Certificates certificates) : IClassFixture<AspNetCoreHttp3Tests.Certificates>
{
    /// <summary>More than the kernels at both ends and the server hold together of an answer.</summary>
    private const int Large = 24 << 20;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Kestrel, and every way this server runs an app, over every version.</summary>
    public static TheoryData<string, LentOver> EveryModel => Of(["kestrel", "inlined", "ring", "ringpool"], Enum.GetValues<LentOver>());

    /// <summary>The same over TCP, where a client has a side of the connection to end.</summary>
    public static TheoryData<string, LentOver> OverTcp => Of(["kestrel", "inlined", "ring", "ringpool"], [LentOver.Http1, LentOver.Http1Tls, LentOver.Http2, LentOver.Http2Tls]);

    /// <summary>The same where a request is a stream, which can be reset.</summary>
    public static TheoryData<string, LentOver> WithStreams => Of(["kestrel", "inlined", "ring", "ringpool"], [LentOver.Http2, LentOver.Http2Tls, LentOver.Http3]);

    /// <summary>Every model but the one that runs an app on the worker itself, over every version: for apps that block their thread.</summary>
    public static TheoryData<string, LentOver> WhereAnAppMayBlock => Of(["kestrel", "ring", "ringpool"], Enum.GetValues<LentOver>());

    /// <summary>Kestrel over every version, and this server over each of them once or twice: for what takes it five seconds each time.</summary>
    public static TheoryData<string, LentOver> Few
    {
        get
        {
            TheoryData<string, LentOver> few = Of(["kestrel"], Enum.GetValues<LentOver>());
            few.Add("ring", LentOver.Http1);
            few.Add("ring", LentOver.Http2);
            few.Add("ring", LentOver.Http3);
            few.Add("inlined", LentOver.Http1Tls);
            few.Add("ringpool", LentOver.Http2Tls);
            return few;
        }
    }

    /// <summary>This server's own models, over every version.</summary>
    public static TheoryData<string, LentOver> Ours => Of(["inlined", "ring", "ringpool"], Enum.GetValues<LentOver>());

    /// <summary>Some servers over some versions.</summary>
    /// <param name="servers">Their names, as <see cref="AspNetCoreApp.Build"/> has them.</param>
    /// <param name="overs">The versions.</param>
    /// <returns>Each with each.</returns>
    private static TheoryData<string, LentOver> Of(string[] servers, LentOver[] overs)
    {
        var all = new TheoryData<string, LentOver>();
        foreach (string server in servers)
            foreach (LentOver over in overs)
                all.Add(server, over);
        return all;
    }

    // ---- the app and its client ----------------------------------------------------------------------------------

    /// <summary>How a client lets go of what it asked for.</summary>
    private enum Going
    {
        /// <summary>It closes the connection, as a program does that is done with it.</summary>
        Closes,

        /// <summary>It resets the connection, and over HTTP/3 it closes that with a word.</summary>
        Resets,

        /// <summary>It ends its side of the connection and would read on.</summary>
        EndsItsSide,

        /// <summary>It wants no more of this one answer, and the connection goes on.</summary>
        Cancels,
    }

    /// <summary>The ways that a client has.</summary>
    /// <param name="over">What it speaks.</param>
    /// <returns>The ways.</returns>
    private static Going[] Ways(LentOver over) => over switch
    {
        LentOver.Http3 => [Going.Resets, Going.Cancels],
        LentOver.Http2 or LentOver.Http2Tls => [Going.Closes, Going.Resets, Going.EndsItsSide, Going.Cancels],
        _ => [Going.Closes, Going.Resets, Going.EndsItsSide],
    };

    /// <summary>An app at one endpoint.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Over">What the endpoint speaks.</param>
    /// <param name="Server">The server's name.</param>
    private sealed partial record Served(AspNetCoreApp App, LentOver Over, string Server) : IAsyncDisposable
    {
        /// <summary>Its port.</summary>
        private int Port { get; } = new Uri(App.Addresses.Single()).Port;

        /// <summary>Whether it is on Kestrel.</summary>
        public bool IsKestrel => Server == "kestrel";

        /// <summary>A client.</summary>
        /// <param name="slow">Whether it takes little by itself, so that an answer waits for it with the server.</param>
        /// <returns>It, connected.</returns>
        public PartsClient Client(bool slow = false)
        {
            PartsClient client = slow ? new(Over, Port, 16 << 10, 64 << 10) : new(Over, Port);
            if (client.Two is { } two && IsKestrel)
                two.MayResetTwice = true;
            return client;
        }

        /// <summary>What was logged as an error.</summary>
        public string[] Errors => [.. App.Journal.Lines.Where(static line => line.Level >= LogLevel.Error).Select(static line => $"{line.Text} {line.Error?.GetType().Name}")];

        /// <summary>Waits until so many requests are over, as hosting logs it.</summary>
        /// <param name="count">How many there were.</param>
        /// <returns>The last one's status in the log.</returns>
        public int Finished(int count)
        {
            string[] lines = [];
            Assert.True(SpinWait.SpinUntil(() => (lines = [.. App.Journal.Lines.Where(static line => line.Text.StartsWith("Request finished", StringComparison.Ordinal)).Select(static line => line.Text)]).Length >= count, 20_000),
                $"{lines.Length} of {count} requests are over");
            return int.Parse(StatusInTheLog().Match(lines[count - 1]).Groups[1].Value, CultureInfo.InvariantCulture);
        }

        /// <summary>Holds that the library has nobody to tell of anything any more: each request that is over has given its word back.</summary>
        public void AssertNobodyListens()
        {
            if (App.Services.GetRequiredService<IServer>() is HttpAsmServer ours)
                Assert.True(SpinWait.SpinUntil(() => ours.Servers.Sum(static server => server.Dispatcher.WordsOut) == 0, 10_000), "somebody is still to be told of a request that is over");
        }

        /// <summary>Where hosting's line for a finished request has its status.</summary>
        /// <returns>The pattern, the status its first group.</returns>
        [GeneratedRegex(" - ([0-9]{3}) ")]
        private static partial Regex StatusInTheLog();

        /// <inheritdoc/>
        public ValueTask DisposeAsync() => App.DisposeAsync();
    }

    /// <summary>Starts an app at one endpoint. Skips the test where its server does not speak that version on this machine.</summary>
    /// <param name="server">The server, as <see cref="AspNetCoreApp.Build"/> has it.</param>
    /// <param name="over">What the endpoint speaks.</param>
    /// <param name="run">The app.</param>
    /// <param name="build">What it says to its builder besides; null: nothing.</param>
    /// <param name="before">What it puts before the app; null: nothing.</param>
    /// <returns>It, started.</returns>
    private async Task<Served> StartAsync(string server, LentOver over, RequestDelegate run, Action<WebApplicationBuilder>? build = null, Action<WebApplication>? before = null)
    {
        if (over == LentOver.Http3)
            AspNetCoreApp.RequireHttp3Of(server);
        Platform.RequireLinuxX64();
        return new Served(await AspNetCoreApp.StartAsync(server, builder =>
        {
            builder.WebHost.ConfigureKestrel(options =>
            {
                options.Listen(IPAddress.Loopback, 0, listen => AspNetCoreApp.Speaks(listen, over, certificates.All.Own));
                options.Limits.MinResponseDataRate = null;          // (a client that takes nothing is what some of this is about)
            });
            build?.Invoke(builder);
        }, app =>
        {
            before?.Invoke(app);
            app.Run(run);
        }), over, server);
    }

    /// <summary>What an app tells its test, one word after the other.</summary>
    private sealed class Talk
    {
        /// <summary>The words.</summary>
        private readonly BlockingCollection<string> _words = [];

        /// <summary>Lets the app go on that waits for it.</summary>
        public SemaphoreSlim GoOn { get; } = new(0);

        /// <summary>Says something.</summary>
        /// <param name="word">That.</param>
        public void Say(string word) => _words.Add(word, CancellationToken.None);

        /// <summary>Waits for the next word.</summary>
        /// <param name="when">What is being tried, for the message where none comes.</param>
        /// <returns>The word.</returns>
        /// <exception cref="TimeoutException">None came.</exception>
        public string Hear(string when = "") => _words.TryTake(out string? word, 30_000) ? word : throw new TimeoutException($"the app says nothing ({when})");
    }

    /// <summary>A client lets go.</summary>
    /// <param name="client">The client.</param>
    /// <param name="answer">What it lets go of.</param>
    /// <param name="way">How.</param>
    private static void Go(PartsClient client, PartsAnswer answer, Going way)
    {
        switch (way)
        {
            case Going.Closes:
                client.Dispose();
                break;
            case Going.Resets:
                client.Abort();
                break;
            case Going.EndsItsSide:
                client.EndSide();
                break;
            default:
                client.Cancel(answer);
                break;
        }
    }

    // ---- a client lets go ------------------------------------------------------------------------------------------

    /// <summary>
    /// Whichever way a client lets go, and however far the answer has come, the app's token fires, and it finds so whenever it looks. What the app makes of that, an exception or a return, is no error: the log has 499 where nothing of the answer had started, and nobody is listened to any more behind it.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    /// <exception cref="OperationCanceledException">The app's own, which its server catches: it never reaches the test.</exception>
    /// <exception cref="IOException">The same.</exception>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AClientThatLetsGoIsHeardOf(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            string[] words = context.Request.Path.Value!.Split('/');
            CancellationToken token = context.RequestAborted;
            bool atFirst = token.IsCancellationRequested;
            var fired = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            await using CancellationTokenRegistration told = token.Register(fired.SetResult);
            try
            {
                if (words[1] == "silent")
                    talk.Say("runs");
                if (words[1] == "waits")
                    for (int at = 0; at < Large; at += 65_536)
                        await context.Response.Body.WriteAsync(new byte[65_536], token);
                else if (words[1] == "begun")
                    await context.Response.WriteAsync("begun", CancellationToken.None);
                await Task.Delay(TimeSpan.FromSeconds(20), token);
                talk.Say("never heard");
            }
            catch (OperationCanceledException)
            {
                // (What was registered last runs first, and that ends the write or the wait. An app that is done by then takes its own back, and never hears of it.)
                await fired.Task.WaitAsync(TimeSpan.FromSeconds(20), CancellationToken.None);
                talk.Say($"{atFirst} {token.IsCancellationRequested} {context.RequestAborted.IsCancellationRequested}");
            }
            if (words[2] == "cancelled")
                throw new OperationCanceledException(token);
            if (words[2] == "broken")
                throw new IOException("nobody is there");
        });
        int asked = 0;
        foreach (Going way in Ways(over))
            foreach (string stage in new[] { "silent", "begun", "waits" })
            {
                // (Where more waits than the client takes, this server does not read what comes behind it: so it learns only from a reset.)
                if (stage == "waits" && way == Going.EndsItsSide)
                    continue;
                string ends = (asked % 3) switch { 0 => "returns", 1 => "cancelled", _ => "broken" };
                string what = $"{way}, {stage}, {ends}";
                using PartsClient client = served.Client(slow: stage == "waits");
                PartsAnswer answer = client.Ask($"/{stage}/{ends}");
                if (stage != "silent")
                    client.UntilHas(answer, 5);
                else
                {
                    Assert.Equal("runs", talk.Hear());
                    Pause.AtLeast(asked % 2 * 30);              // (before the server has asked the library, and behind that)
                }
                Go(client, answer, way);
                string said = talk.Hear(what);
                Assert.True(said == "False True True", $"{what}: {said}");
                if (way == Going.EndsItsSide)
                    Assert.NotEqual(PartsEnd.Whole, client.UntilOver(answer).End);
                int status = served.Finished(++asked);
                Assert.True(status == (stage == "silent" ? 499 : 200), $"{what}: {status} in the log");
            }
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>
    /// A client that has ended its side and reads on gets the answer of an app that never asked for the token, and so cannot have stopped for it; and of one that says itself that its answer is whole, by a length or with CompleteAsync. Another's is broken off, for nobody knows whether it is all of it. Kestrel takes each such client for gone.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(OverTcp))]
    public async Task AClientMayEndItsSideAndReadOn(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            string way = context.Request.Path.Value!;
            CancellationToken token = way == "/unasked" ? default : context.RequestAborted;
            if (way == "/begun")
                await context.Response.WriteAsync("so ", CancellationToken.None);
            talk.Say("runs");
            if (way == "/unasked")
                await talk.GoOn.WaitAsync(CancellationToken.None);
            else
                await Task.Delay(TimeSpan.FromSeconds(20), token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            if (way == "/announced")
                context.Response.ContentLength = 4;
            await context.Response.WriteAsync("late", CancellationToken.None);
            if (way == "/completed")
                await context.Response.CompleteAsync();
        });
        int asked = 0;
        foreach ((string way, string? whole) in new[] { ("/unasked", "late"), ("/announced", "late"), ("/completed", "late"), ("/asked", null), ("/begun", null) })
        {
            using PartsClient client = served.Client();
            PartsAnswer answer = client.Ask(way);
            Assert.Equal("runs", talk.Hear());
            client.EndSide();
            if (way == "/unasked")
            {
                Pause.AtLeast(100);
                talk.GoOn.Release();
            }
            client.UntilOver(answer);
            if (whole is null || served.IsKestrel)
                Assert.NotEqual(PartsEnd.Whole, answer.End);
            else
                Assert.Equal((200, whole, PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
            int status = served.Finished(++asked);
            // (Kestrel's log has 499 for an answer of which nothing was sent, though the app did start it: it has the status as the app left it once it had written.)
            if (!served.IsKestrel)
                Assert.Equal(200, status);
        }
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>Behind the last octet of an answer its client may go, and no token fires: not behind the length that was announced, nor behind CompleteAsync. An app that goes on then is done with its client and not with its work.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task NothingFiresBehindTheLastOctet(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            CancellationToken token = context.RequestAborted;
            string way = context.Request.Path.Value!;
            if (way.StartsWith("/later", StringComparison.Ordinal))
                await Task.Delay(30, CancellationToken.None);       // (long enough for the server to have asked the library)
            if (way.EndsWith("announced", StringComparison.Ordinal))
                context.Response.ContentLength = 3;
            // (By the stream: Kestrel does not count what comes by the writer as the last of an announced length, and its token fires then.)
            if (server == "kestrel")
                await context.Response.Body.WriteAsync("all"u8.ToArray(), CancellationToken.None);
            else
                await context.Response.WriteAsync("all", CancellationToken.None);
            if (!way.EndsWith("announced", StringComparison.Ordinal))
                await context.Response.CompleteAsync();
            talk.Say("written");
            await talk.GoOn.WaitAsync(CancellationToken.None);
            talk.Say($"{token.IsCancellationRequested} {context.RequestAborted.IsCancellationRequested} {context.RequestAborted.CanBeCanceled}");
        });
        int asked = 0;
        foreach (Going way in new[] { Going.Resets, over == LentOver.Http3 ? Going.Resets : Going.Closes })
            foreach (string path in new[] { "/now/announced", "/now/completed", "/later/announced", "/later/completed" })
            {
                using PartsClient client = served.Client();
                PartsAnswer answer = client.Ask(path);
                Assert.Equal("written", talk.Hear());
                client.UntilHas(answer, 3);
                Go(client, answer, way);
                Pause.AtLeast(50);
                talk.GoOn.Release();
                Assert.Equal("False False False", talk.Hear());
                Assert.Equal(200, served.Finished(++asked));
            }
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>An app that never waits for anything, and looks at its token now and then as it computes, hears of its client as well: no thread of its own has to be free for that.</summary>
    /// <param name="server">The server. (Not where the app runs on the worker itself, which is the one that would hear of it.)</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(WhereAnAppMayBlock))]
    public async Task AnAppThatNeverWaitsHearsOfIt(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, context =>
        {
            CancellationToken token = context.RequestAborted;
            talk.Say("computes");
            long until = Environment.TickCount64 + 20_000;
            while (!token.IsCancellationRequested && Environment.TickCount64 < until)
                Thread.SpinWait(1000);
            talk.Say(token.IsCancellationRequested ? "heard" : "never heard");
            return Task.CompletedTask;
        });
        int asked = 0;
        foreach (Going way in Ways(over))
        {
            using PartsClient client = served.Client();
            PartsAnswer answer = client.Ask("/");
            Assert.Equal("computes", talk.Hear());
            Pause.AtLeast(asked * 15);
            Go(client, answer, way);
            Assert.Equal("heard", talk.Hear());
            Assert.Equal(499, served.Finished(++asked));
        }
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>An app that asks for its token once its client is gone gets one that has fired, and the log has 499 for one that never asks, where it answers nobody: whether it is done then, or a write of its, or something that it waited for, failed for the client's end.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    /// <exception cref="OperationCanceledException">The app's own, which its server catches: it never reaches the test.</exception>
    /// <exception cref="IOException">The same.</exception>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhoAsksLateIsTold(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            talk.Say("runs");
            await talk.GoOn.WaitAsync(CancellationToken.None);
            talk.Say(context.Request.Path == "/asks" ? context.RequestAborted.IsCancellationRequested.ToString() : "does not ask");
            if (context.Request.Path == "/cancelled")
                throw new OperationCanceledException();
            if (context.Request.Path == "/broken")
                throw new IOException("nobody is there");
        });
        int asked = 0;
        foreach (string path in new[] { "/asks", "/does-not", "/cancelled", "/broken" })
            foreach (Going way in Ways(over).Where(static way => way is Going.Resets or Going.Cancels))
            {
                using PartsClient client = served.Client();
                PartsAnswer answer = client.Ask(path);
                Assert.Equal("runs", talk.Hear());
                Go(client, answer, way);
                Pause.AtLeast(200);
                talk.GoOn.Release();
                Assert.Equal(path == "/asks" ? "True" : "does not ask", talk.Hear());
                Assert.Equal(499, served.Finished(++asked));
            }
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>A token that an app puts in the place of the server's is what everybody finds from then on, and the server's goes on by itself: whoever linked the two hears of the client. That is what ASP.NET Core's own time limits for requests do.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAppsOwnTokenStands(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            CancellationToken theServers = context.RequestAborted;
            if (context.Request.Path == "/next")
            {
                talk.Say($"{theServers.CanBeCanceled} {theServers.IsCancellationRequested}");
                return;
            }
            using var own = CancellationTokenSource.CreateLinkedTokenSource(theServers);
            context.RequestAborted = own.Token;
            talk.Say($"{context.RequestAborted == own.Token} {context.Features.GetRequiredFeature<IHttpRequestLifetimeFeature>().RequestAborted == own.Token}");
            await Task.Delay(TimeSpan.FromSeconds(20), context.RequestAborted).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            context.RequestAborted = CancellationToken.None;
            talk.Say($"{own.IsCancellationRequested} {theServers.IsCancellationRequested} {context.RequestAborted.IsCancellationRequested}");
        });
        int asked = 0;
        foreach (Going way in Ways(over))
        {
            using PartsClient client = served.Client();
            PartsAnswer answer = client.Ask("/");
            Assert.Equal("True True", talk.Hear());
            Go(client, answer, way);
            Assert.Equal("True True False", talk.Hear());
            Assert.Equal(499, served.Finished(++asked));
            using PartsClient next = served.Client();
            Assert.Equal(PartsEnd.Whole, next.UntilOver(next.Ask("/next")).End);
            Assert.Equal("True False", talk.Hear());
            Assert.Equal(200, served.Finished(++asked));
        }
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>A token is one request's alone. Whoever keeps it beyond that hears nothing of the clients of later requests, which are served by the same objects. (On Kestrel a connection's requests share one, as long as it has not fired.)</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ours))]
    public async Task ATokenIsOneRequestsAlone(string server, LentOver over)
    {
        var talk = new Talk();
        var kept = new List<CancellationToken>();
        await using Served served = await StartAsync(server, over, async context =>
        {
            kept.Add(context.RequestAborted);
            if (context.Request.Path == "/stays")
            {
                talk.Say("stays");
                await Task.Delay(TimeSpan.FromSeconds(20), context.RequestAborted).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
            else if (kept.Count % 2 == 0)
                await Task.Delay(25, CancellationToken.None);           // (some live for so long that the library was asked, and others do not)
        });
        using (PartsClient client = served.Client())
        {
            for (int i = 0; i < 6; i++)
                Assert.Equal(PartsEnd.Whole, client.UntilOver(client.Ask("/goes")).End);
            _ = client.Ask("/stays");
            Assert.Equal("stays", talk.Hear());
            client.Abort();
        }
        Assert.Equal(499, served.Finished(7));
        Assert.Equal([false, false, false, false, false, false, true], kept.Select(static token => token.IsCancellationRequested));
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>What an app's own callback throws as its token fires is logged, and harms nobody: the other callbacks run, the app goes on, and so does the server.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">The callback's own, which its server catches: it never reaches the test.</exception>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhatACallbackThrowsIsLogged(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            if (context.Request.Path == "/next")
                return;
            context.RequestAborted.Register(() => talk.Say("the first"));
            context.RequestAborted.Register(static () => throw new InvalidOperationException("a callback's own"));
            await Task.Delay(TimeSpan.FromSeconds(20), context.RequestAborted).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            talk.Say("the app");
        });
        using (PartsClient client = served.Client())
        {
            PartsAnswer answer = client.Ask("/");
            Pause.AtLeast(50);
            client.Abort();
        }
        Assert.Equal(["the app", "the first"], new[] { talk.Hear(), talk.Hear() }.Order());
        Assert.Equal(499, served.Finished(1));
        Assert.True(SpinWait.SpinUntil(() => served.Errors.Length != 0, 10_000), "nothing was logged");
        Assert.Equal("An unhandled exception was thrown by the application. AggregateException", Assert.Single(served.Errors.Select(static line => line[line.IndexOf("An unhandled", StringComparison.Ordinal)..])));
        using (PartsClient client = served.Client())
            Assert.Equal((200, PartsEnd.Whole), (client.UntilOver(client.Ask("/next")).Status, PartsEnd.Whole));
        served.AssertNobodyListens();
    }

    /// <summary>A callback that blocks its thread as the token fires holds up nobody: neither its own app, which was told by another one, nor the other clients of the server.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task ACallbackThatBlocksHoldsUpNobody(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            if (context.Request.Path == "/next")
                return;
            CancellationToken token = context.RequestAborted;
            token.Register(() =>
            {
                talk.Say("blocks");
                talk.GoOn.Wait(TimeSpan.FromSeconds(20), CancellationToken.None);
                talk.Say("goes on");
            });
            await Task.Delay(TimeSpan.FromSeconds(20), token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            talk.Say("the app");
        });
        using (PartsClient client = served.Client())
        {
            PartsAnswer answer = client.Ask("/");
            Pause.AtLeast(50);
            client.Abort();
        }
        Assert.Equal(["blocks", "the app"], new[] { talk.Hear(), talk.Hear() }.Order());
        for (int i = 0; i < 8; i++)                                     // (so that each worker has one of them)
        {
            using PartsClient next = served.Client();
            Assert.Equal(PartsEnd.Whole, next.UntilOver(next.Ask("/next")).End);
        }
        _ = served.Finished(9);
        talk.GoOn.Release();
        Assert.Equal("goes on", talk.Hear());
        Assert.Empty(served.Errors);
    }

    // ---- the app lets go ---------------------------------------------------------------------------------------------

    /// <summary>
    /// An app may abort its request at any point, from any of its threads, and as often as it likes. Its client has no whole answer: the connection is reset over HTTP/1.1, and the stream with an internal error over HTTP/2 and HTTP/3, whose other requests go on. The app's token fires, what it writes goes nowhere, a flush that waits
    /// is over, and its request's content can be read no more.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAppMayAbortItsRequest(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            string way = context.Request.Path.Value!;
            if (way == "/other")
            {
                await context.Response.WriteAsync("other", CancellationToken.None);
                return;
            }
            var fired = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using CancellationTokenRegistration told = context.RequestAborted.Register(fired.SetResult);
            string waited = "";
            switch (way)
            {
                case "/behind-a-wait":
                    await Task.Delay(25, CancellationToken.None);
                    context.Abort();
                    break;
                case "/elsewhere":
                    await Task.Run(context.Abort, CancellationToken.None);
                    break;
                case "/starting":
                    context.Response.OnStarting(() =>
                    {
                        context.Abort();
                        return Task.CompletedTask;
                    });
                    await context.Response.StartAsync(CancellationToken.None);
                    break;
                case "/begun":
                    await context.Response.WriteAsync("begun", CancellationToken.None);
                    await talk.GoOn.WaitAsync(CancellationToken.None);
                    context.Abort();
                    break;
                case "/waits":
                    Task<FlushResult> flush;
                    do
                        flush = context.Response.BodyWriter.WriteAsync(new byte[65_536], CancellationToken.None).AsTask();
                    while (await Task.WhenAny(flush, Task.Delay(200, CancellationToken.None)) == flush);
                    context.Abort();
                    waited = $" {(await flush).IsCompleted}";
                    break;
                default:
                    context.Abort();
                    break;
            }
            context.Abort();                                            // (once more is once)
            await fired.Task.WaitAsync(TimeSpan.FromSeconds(20), CancellationToken.None);
            string read;
            try
            {
                read = (await context.Request.Body.ReadAsync(new byte[10], CancellationToken.None)).ToString(CultureInfo.InvariantCulture);
            }
            catch (ConnectionAbortedException e)
            {
                read = e.Message;
            }
            bool isOver = way is "/begun" or "/waits" && (await context.Response.BodyWriter.WriteAsync("more"u8.ToArray(), CancellationToken.None)).IsCompleted;
            talk.Say($"{context.RequestAborted.IsCancellationRequested} {read}{waited}{(isOver ? " nobody reads" : "")}");
        });
        int asked = 0;
        foreach (string way in new[] { "/now", "/behind-a-wait", "/elsewhere", "/starting", "/begun", "/waits" })
        {
            using PartsClient client = served.Client(slow: way == "/waits");
            PartsAnswer answer = client.Ask(way, "POST", content: "what the client said");
            PartsAnswer? beside = null;
            if (over is LentOver.Http2 or LentOver.Http2Tls or LentOver.Http3)
            {
                beside = client.Ask("/other");
                asked++;
            }
            if (way == "/begun")
            {
                client.UntilHas(answer, 5);
                talk.GoOn.Release();
            }
            string said = talk.Hear();
            string expected = "True The connection was aborted by the application." + (way == "/waits" ? " True" : "") + (way is "/begun" or "/waits" ? " nobody reads" : "");
            // (On Kestrel a flush that waits does not say that nobody reads any more, and whether one behind the abort does hangs on how it frames the answer.)
            if (served.IsKestrel)
                Assert.StartsWith("True The connection was aborted by the application.", said, StringComparison.Ordinal);
            else
                Assert.True(said == expected, $"{way}: {said}");
            client.UntilOver(answer);
            Assert.True(answer.End == PartsEnd.Reset, $"{way}: {answer}");
            if (beside is not null)
            {
                Assert.Equal(over == LentOver.Http3 ? 0x102u : 2u, answer.Code);
                Assert.Equal(("other", PartsEnd.Whole), (client.UntilOver(beside).Text, beside.End));
            }
            _ = served.Finished(++asked);
            int status = served.App.Journal.Lines.Where(line => line.Text.StartsWith("Request finished", StringComparison.Ordinal) && line.Text.Contains(way, StringComparison.Ordinal))
                .Select(static line => int.Parse(Regex.Match(line.Text, " - ([0-9]{3}) ").Groups[1].Value, CultureInfo.InvariantCulture)).Single();
            // (An answer starts behind its callbacks, whatever those have done.)
            Assert.True(status == (way is "/begun" or "/waits" or "/starting" ? 200 : 499), $"{way}: {status} in the log");
        }
        // (Kestrel says it once more for each further call, and by a line with the connection's name.)
        LogLevel[] levels = [.. served.App.Journal.Lines.Where(static line => line.Text.Contains("The application aborted", StringComparison.Ordinal)).Select(static line => line.Level)];
        if (!served.IsKestrel)
            Assert.Equal(Enumerable.Repeat(over is LentOver.Http1 or LentOver.Http1Tls ? LogLevel.Information : LogLevel.Debug, 6), levels);
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>An abort behind the last octet of an answer comes too late: the client has all of it, and the connection goes on. (Kestrel ends an HTTP/1.1 connection even then.)</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ours))]
    public async Task AnAbortBehindTheLastOctetIsNone(string server, LentOver over)
    {
        await using Served served = await StartAsync(server, over, async context =>
        {
            string[] words = context.Request.Path.Value!.Split('/');
            if (words[1] == "later")
                await Task.Delay(1, CancellationToken.None);
            if (words[2] == "announced")
                context.Response.ContentLength = 3;
            await context.Response.WriteAsync("all", CancellationToken.None);
            if (words[2] == "completed")
                await context.Response.CompleteAsync();
            context.Abort();
            context.Features.Get<IHttpResetFeature>()?.Reset(8);
        });
        using PartsClient client = served.Client();
        foreach (string path in new[] { "/now/announced", "/later/announced", "/now/completed", "/later/completed" })
        {
            PartsAnswer answer = client.UntilOver(client.Ask(path));
            Assert.Equal((200, "all", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
        }
        Assert.Equal(200, served.Finished(4));
        Assert.Empty(served.Errors);
    }

    /// <summary>What an app fails with behind an abort of its own is an error of its, and logged as one, unless it is the cancellation that the abort has brought about, or a write that nobody took.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">The app's own, which its server catches: it never reaches the test.</exception>
    /// <exception cref="OperationCanceledException">The same.</exception>
    /// <exception cref="IOException">The same.</exception>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhatFailsBehindAnAbortIsLogged(string server, LentOver over)
    {
        await using Served served = await StartAsync(server, over, async context =>
        {
            string[] words = context.Request.Path.Value!.Split('/');
            if (words[1] == "later")
                await Task.Delay(1, CancellationToken.None);
            context.Abort();
            throw words[2] switch { "cancelled" => new OperationCanceledException(), "broken" => new IOException(), _ => new InvalidOperationException("the app's own") };
        });
        int asked = 0;
        foreach (string stage in new[] { "now", "later" })
            foreach (string error in new[] { "cancelled", "broken", "wrong" })
            {
                using PartsClient client = served.Client();
                Assert.Equal(PartsEnd.Reset, client.UntilOver(client.Ask($"/{stage}/{error}")).End);
                Assert.Equal(499, served.Finished(++asked));
                int logged = served.App.Journal.Lines.Count(static line => line.Level >= LogLevel.Error && line.Error is InvalidOperationException);
                Assert.Equal((stage == "now" ? 0 : 1) + (error == "wrong" ? 1 : 0), logged);
                Assert.Equal(logged, served.Errors.Length);
            }
    }

    /// <summary>A request that either of the two has let go of has no place any more among those that the server limits.</summary>
    /// <param name="server">The server. (Kestrel limits no requests.)</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ours))]
    public async Task AnAbortedRequestHasNoPlace(string server, LentOver over)
    {
        await using Served served = await StartAsync(server, over, async context =>
        {
            if (context.Request.Path == "/aborts")
                context.Abort();
            else if (context.Request.Path == "/aborts-later")
            {
                await Task.Delay(1, CancellationToken.None);
                context.Abort();
            }
            else if (context.Request.Path == "/goes")
                await Task.Delay(TimeSpan.FromSeconds(20), context.RequestAborted);
        }, builder => builder.WebHost.UseHttpAsm(static options => options.Admission.MaxRequestsInFlight = 1));
        int asked = 0;
        for (int round = 0; round < 3; round++)
            foreach (string path in new[] { "/aborts", "/aborts-later", "/goes", "/stays" })
            {
                using PartsClient client = served.Client();
                PartsAnswer answer = client.Ask(path);
                if (path == "/goes")
                {
                    Pause.AtLeast(30);
                    client.Abort();
                }
                else
                    Assert.True(client.UntilOver(answer).End == (path == "/stays" ? PartsEnd.Whole : PartsEnd.Reset) && (path != "/stays" || answer.Status == 200), $"{round} {path}: {answer}");
                _ = served.Finished(++asked);
            }
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>What an app has flushed before it aborts its request has left before that, where a stream is reset and not the connection: its client has as much.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(WithStreams))]
    public async Task WhatWasFlushedBeforeAnAbortHasLeft(string server, LentOver over)
    {
        await using Served served = await StartAsync(server, over, async context =>
        {
            if (context.Request.Path == "/later")
                await Task.Delay(1, CancellationToken.None);
            await context.Response.WriteAsync("flushed", CancellationToken.None);
            // (Kestrel's frames leave by another thread, and its reset overtakes them. Over HTTP/3 any reset does: what the client has not got by then is dropped at both ends, RFC 9000 3.1 and 3.2.)
            if (server == "kestrel" || over == LentOver.Http3)
                await Task.Delay(100, CancellationToken.None);
            context.Abort();
        });
        using PartsClient client = served.Client();
        foreach (string path in new[] { "/now", "/later" })
        {
            PartsAnswer answer = client.UntilOver(client.Ask(path));
            Assert.Equal((200, "flushed", PartsEnd.Reset), (answer.Status, answer.Text, answer.End));
        }
        Assert.Empty(served.Errors);
    }

    /// <summary>Over HTTP/2 and HTTP/3 an app may reset its stream with a code of its own, and is told of it as it reads on. Over HTTP/1.1 there is no such feature, for there is no such code.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAppMayResetItsStreamWithACode(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            var feature = context.Features.Get<IHttpResetFeature>();
            if (feature is null)
            {
                talk.Say($"none {context.Features.Any(static one => one.Key == typeof(IHttpResetFeature))}");
                return;
            }
            string[] words = context.Request.Path.Value!.Split('/');
            if (words[1] == "begun")
            {
                await context.Response.WriteAsync("begun", CancellationToken.None);
                await talk.GoOn.WaitAsync(CancellationToken.None);
            }
            feature.Reset(int.Parse(words[2], CultureInfo.InvariantCulture));
            try
            {
                _ = await context.Request.Body.ReadAsync(new byte[10], CancellationToken.None);
                talk.Say("read on");
            }
            catch (ConnectionAbortedException e)
            {
                talk.Say($"{context.Features.Any(static one => one.Key == typeof(IHttpResetFeature))} {e.Message}");
            }
        });
        using PartsClient client = served.Client();
        if (over is LentOver.Http1 or LentOver.Http1Tls)
        {
            PartsAnswer answer = client.Ask("/now/8", "POST", content: "what the client said");
            Assert.Equal("none False", talk.Hear());
            Assert.Equal((200, PartsEnd.Whole), (client.UntilOver(answer).Status, answer.End));
            return;
        }
        (int first, string names) = over == LentOver.Http3
            ? (0x100, "H3_NO_ERROR H3_GENERAL_PROTOCOL_ERROR H3_INTERNAL_ERROR H3_STREAM_CREATION_ERROR H3_CLOSED_CRITICAL_STREAM H3_FRAME_UNEXPECTED H3_FRAME_ERROR H3_EXCESSIVE_LOAD H3_ID_ERROR H3_SETTINGS_ERROR H3_MISSING_SETTINGS "
                + "H3_REQUEST_REJECTED H3_REQUEST_CANCELLED H3_REQUEST_INCOMPLETE H3_MESSAGE_ERROR H3_CONNECT_ERROR H3_VERSION_FALLBACK 273")
            : (0, "NO_ERROR PROTOCOL_ERROR INTERNAL_ERROR FLOW_CONTROL_ERROR SETTINGS_TIMEOUT STREAM_CLOSED FRAME_SIZE_ERROR REFUSED_STREAM CANCEL COMPRESSION_ERROR CONNECT_ERROR ENHANCE_YOUR_CALM INADEQUATE_SECURITY HTTP_1_1_REQUIRED 14");
        (int Code, string Name)[] codes = [.. names.Split(' ').Select((name, at) => (first + at, name)), (4660, "4660")];
        int asked = 0;
        foreach (string stage in new[] { "now", "begun" })
            foreach ((int code, string name) in codes)
            {
                PartsAnswer answer = client.Ask(string.Create(CultureInfo.InvariantCulture, $"/{stage}/{code}"), "POST", content: "what the client said");
                if (stage == "begun")
                {
                    client.UntilHas(answer, 5);
                    talk.GoOn.Release();
                }
                Assert.Equal($"True The {(over == LentOver.Http3 ? "HTTP/3" : "HTTP/2")} stream was reset by the application with error code {name}.", talk.Hear());
                Assert.Equal((PartsEnd.Reset, (ulong)code), (client.UntilOver(answer).End, answer.Code));
                Assert.Equal(stage == "now" ? 499 : 200, served.Finished(++asked));
            }
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    // ---- what goes by it ----------------------------------------------------------------------------------------------

    /// <summary>An event stream that has no end of its own ends with its client: the app's iterator is cancelled, and its last lines run.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnEndlessStreamEndsWithItsClient(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, context => TypedResults.ServerSentEvents(Ticks(talk, context.RequestAborted)).ExecuteAsync(context));
        int asked = 0;
        foreach (Going way in Ways(over))
        {
            using PartsClient client = served.Client();
            PartsAnswer answer = client.Ask("/");
            client.Until(() => answer.Text.Contains("data: 3\n\n", StringComparison.Ordinal), "three ticks");
            Go(client, answer, way);
            Assert.Equal("over", talk.Hear());
            Assert.Equal(200, served.Finished(++asked));
        }
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>A number every few milliseconds, for as long as somebody listens.</summary>
    /// <param name="talk">Hears of its end.</param>
    /// <param name="ends">Ends it.</param>
    /// <returns>The numbers, from 1.</returns>
    private static async IAsyncEnumerable<int> Ticks(Talk talk, [EnumeratorCancellation] CancellationToken ends)
    {
        try
        {
            for (int i = 1; ; i++)
            {
                yield return i;
                await Task.Delay(5, ends);
            }
        }
        finally
        {
            talk.Say("over");
        }
    }

    /// <summary>A server that stops does not wait for good for what has no end: the clients are sent away once their time is over, and the apps that served them hear of it, so that nothing of theirs runs on.</summary>
    /// <param name="server">The server. (Kestrel waits for as long as hosting's ShutdownTimeout says, and this one for its own five seconds.)</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Few))]
    public async Task AStopEndsWhatHasNoEnd(string server, LentOver over)
    {
        var talk = new Talk();
        Served served = await StartAsync(server, over, context => TypedResults.ServerSentEvents(Ticks(talk, context.RequestAborted)).ExecuteAsync(context),
            builder => builder.Services.Configure<HostOptions>(static options => options.ShutdownTimeout = TimeSpan.FromSeconds(1)));
        await using (served)
        {
            using PartsClient client = served.Client();
            PartsAnswer answer = client.Ask("/");
            client.Until(() => answer.Text.Contains("data: 3\n\n", StringComparison.Ordinal), "three ticks");
            Task stop = served.App.StopAsync();
            Assert.NotEqual(PartsEnd.Whole, client.UntilOver(answer).End);
            Assert.Equal("over", talk.Hear());
            client.StaysUntil(() => stop.IsCompleted);
            try
            {
                await stop.WaitAsync(TimeSpan.FromSeconds(30), Ct);
            }
            catch (OperationCanceledException)
            {
                // (Hosting says so where the time was not enough.)
            }
        }
        Assert.Empty(served.Errors);
    }

    /// <summary>
    /// ASP.NET Core's own time limit for a request works by the token: it puts one of its own in the place of the server's, which fires for either. A request that takes too long is answered with 504, and one whose client leaves before that has no answer and is no timeout.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task RequestsMayHaveATimeLimit(string server, LentOver over)
    {
        var talk = new Talk();
        await using Served served = await StartAsync(server, over, async context =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(20), context.RequestAborted);
            }
            finally
            {
                talk.Say("over");
            }
        }, builder => builder.Services.AddRequestTimeouts(static options => options.DefaultPolicy = new() { Timeout = TimeSpan.FromMilliseconds(600) }), app => app.UseRequestTimeouts());
        using PartsClient client = served.Client();
        Assert.Equal((504, PartsEnd.Whole), (client.UntilOver(client.Ask("/")).Status, PartsEnd.Whole));
        Assert.Equal("over", talk.Hear());
        Assert.Equal(504, served.Finished(1));
        _ = client.Ask("/");
        Pause.AtLeast(50);
        client.Abort();
        Assert.Equal("over", talk.Hear());
        Assert.Equal(499, served.Finished(2));
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }

    /// <summary>
    /// Many clients at once, of whom some leave in the middle, in every way, and apps that abort some of their requests: whoever stays has each answer whole, each of its octets in its place, and nobody hears of another one's client.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task ManyLetGoAtOnce(string server, LentOver over)
    {
        const int clients = 12, rounds = 30;
        int seed = Environment.TickCount;
        int told = 0, answered = 0, wrong = 0;
        var failed = new ConcurrentQueue<string>();
        await using Served served = await StartAsync(server, over, async context =>
        {
            string[] words = context.Request.Path.Value!.Split('/');
            bool stays = words[1] == "stays";
            int own = int.Parse(words[2], CultureInfo.InvariantCulture);
            var random = new Random(own);
            CancellationToken token = random.Next(4) == 0 ? default : context.RequestAborted;
            int length = random.Next(1, 120_000);
            if (random.Next(3) == 0)
                await Task.Delay(random.Next(0, 30), CancellationToken.None);
            if (random.Next(2) == 0)
                context.Response.ContentLength = length;
            try
            {
                for (int at = 0; at < length;)
                {
                    int count = Math.Min(length - at, random.Next(1, 30_000));
                    byte[] piece = ArrayPool<byte>.Shared.Rent(count);
                    for (int i = 0; i < count; i++)
                        piece[i] = (byte)((at + i) * 31 + own);
                    await context.Response.Body.WriteAsync(piece.AsMemory(0, count), token);
                    ArrayPool<byte>.Shared.Return(piece);
                    at += count;
                    if (random.Next(5) == 0)
                        await Task.Delay(1, CancellationToken.None);
                    if (words[1] == "aborts" && random.Next(3) == 0)
                    {
                        context.Abort();
                        return;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // (Nobody lets go of one that stays.)
                Interlocked.Increment(ref stays ? ref wrong : ref told);
                throw;
            }
        });
        await Task.WhenAll(Enumerable.Range(0, clients).Select(number => OwnThread.Run(() =>
        {
            var random = new Random(seed + number);
            PartsClient? client = null;
            try
            {
                for (int round = 0; round < rounds; round++)
                {
                    client ??= served.Client(slow: random.Next(3) == 0);
                    int own = random.Next(1, 1_000_000);
                    string kind = random.Next(3) switch { 0 => "aborts", 1 => "goes", _ => "stays" };
                    PartsAnswer answer = client.Ask($"/{kind}/{own}");
                    if (kind == "goes")
                    {
                        if (random.Next(2) == 0)
                            client.UntilBegun(answer);
                        Going[] ways = Ways(over);
                        Going way = ways[random.Next(ways.Length)];
                        if (way == Going.Cancels)
                        {
                            if (answer.End == PartsEnd.None)
                                client.Cancel(answer);
                            continue;
                        }
                        Go(client, answer, way);
                        client.Dispose();
                        client = null;
                        continue;
                    }
                    client.UntilOver(answer);
                    // (Kestrel resets an HTTP/1.1 connection for an abort behind a whole answer too.)
                    if (kind == "aborts" && (answer.End != PartsEnd.Whole || served.IsKestrel))
                    {
                        if (over is LentOver.Http1 or LentOver.Http1Tls)
                        {
                            client.Dispose();
                            client = null;
                        }
                        continue;
                    }
                    Assert.Equal(PartsEnd.Whole, answer.End);
                    byte[] content = answer.Content.ToArray();
                    Assert.Equal(new Random(own) is var same && same.Next(4) >= 0 ? same.Next(1, 120_000) : 0, content.Length);
                    for (int i = 0; i < content.Length; i++)
                        Assert.Equal((byte)(i * 31 + own), content[i]);
                    Interlocked.Increment(ref answered);
                }
            }
            catch (Exception e)
            {
                failed.Enqueue($"client {number}: {e}");
            }
            finally
            {
                client?.Dispose();
            }
        })));
        Assert.True(failed.IsEmpty, $"seed {seed}:\n{string.Join("\n", failed)}");
        Assert.True(answered > clients && told > 0, $"{answered} answers, and {told} apps were told");
        Assert.Equal(0, wrong);
        _ = SpinWait.SpinUntil(() => served.App.Journal.Lines.Count(static line => line.Text.StartsWith("Request starting", StringComparison.Ordinal)) == served.App.Journal.Lines.Count(static line => line.Text.StartsWith("Request finished", StringComparison.Ordinal)), 20_000);
        Assert.Empty(served.Errors);
        served.AssertNobodyListens();
    }
}
