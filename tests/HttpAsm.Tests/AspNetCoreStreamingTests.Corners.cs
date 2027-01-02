using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipelines;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace HttpAsm.Tests;

/// <content>
/// The corners of the rule by which an answer leaves: threads of one app that overtake each other, a last word that is said where nobody can pass it on yet, fields behind a content whose length was told, what the library refuses, and what one answer leaves behind for the next. Each of these was nobody's until faults were
/// planted in the server and no test noticed (2027-01-02).
/// </content>
public sealed partial class AspNetCoreStreamingTests
{
    /// <summary>The app wants no buffering from here on.</summary>
    /// <param name="context">The request.</param>
    private static void Unbuffered(HttpContext context) => context.Features.GetRequiredFeature<IHttpResponseBodyFeature>().DisableBuffering();

    /// <summary>Asks for something, and tells the app what has come of it until all has.</summary>
    /// <param name="client">The client.</param>
    /// <param name="talk">What the two say to each other.</param>
    /// <param name="path">The path.</param>
    /// <returns>The answer, which is over.</returns>
    private static PartsAnswer AskAndTell(PartsClient client, Talk talk, string path)
    {
        PartsAnswer answer = client.Ask(path);
        client.Until(() =>
        {
            talk.Sees(answer);
            return answer.End != PartsEnd.None;
        }, path);
        return answer;
    }

    // ---- a run, and what is kept in it -------------------------------------------------------------------------------

    /// <summary>
    /// An app whose task is over a moment before anybody goes on with it, as one is that a <see cref="TaskCompletionSource"/> ends without running what waits for it: what was flushed in that last run comes with the answer's end, and not as a piece by itself a moment before.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAnswerWhoseEndIsOnItsWayComesWhole(string server, LentOver over)
    {
        (AspNetCoreApp app, int port) = await StartAsync(server, over, static app => app.Run(static context =>
        {
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _ = Task.Run(async () =>
            {
                await Task.Delay(1);
                await context.Response.WriteAsync("all of it");
                done.SetResult();
            });
            return done.Task;
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int round = 0; round < 50; round++)
            {
                PartsAnswer answer = client.UntilOver(client.Ask("/"));
                Assert.Equal((200, "all of it", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
                if (server != "kestrel")
                    Assert.Equal("9", answer.Field("Content-Length"));
            }
        }
    }

    /// <summary>
    /// What an app has counted in its writer's memory and not flushed stays, also where it flushed something else in the same run, which has left before that was over: its client gets it with the next flush.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhatWasNotFlushedStays(string server, LentOver over)
    {
        Talk talk = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            await Task.Yield();
            await context.Response.WriteAsync("one");       // (kept until this run is over,)
            Unbuffered(context);                            // (or until the app wants none of that)
            Count(context.Response, "two");
            await talk.Has("one");
            await talk.Nothing();
            await context.Response.Body.FlushAsync();
            await talk.Has("two");
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int round = 0; round < 3; round++)
            {
                talk = new Talk(isHead: false, patience: 10_000);
                PartsAnswer answer = AskAndTell(client, talk, "/");
                Assert.Equal((200, "onetwo", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
                Assert.Empty(talk.All);
            }
        }
    }

    /// <summary>
    /// An app flushes on and on and never waits for anything: its client hears of it all the same. What was flushed first counts for how long somebody has waited, and not what was flushed last.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhoFlushesOnAndOnIsHeard(string server, LentOver over)
    {
        ManualResetEventSlim has = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            if (context.Request.Path == "/later")
                await Task.Yield();
            var clock = Stopwatch.StartNew();
            while (!has.IsSet && clock.Elapsed < TimeSpan.FromSeconds(10))
            {
                await context.Response.WriteAsync("x");
                Thread.Sleep(2);
            }
            await context.Response.WriteAsync(has.IsSet ? "heard" : "never heard");
        }));
        await using (app)
        {
            using var client = new PartsClient(over, port);
            // (An app that goes on so on the worker itself is heard as it is done, and not before.)
            foreach (string way in server == "inlined" ? ["/later"] : new[] { "/", "/later" })
            {
                using (has = new ManualResetEventSlim())
                {
                    PartsAnswer answer = client.Ask(way);
                    client.UntilHas(answer, 1);
                    has.Set();
                    client.UntilOver(answer);
                    Assert.Equal((way, 200, PartsEnd.Whole), (way, answer.Status, answer.End));
                    Assert.Equal((way, "heard"), (way, answer.Text.TrimStart('x')));
                }
            }
        }
    }

    /// <summary>
    /// An app that was found to go on for long behind a flush, or that has said that it wants no buffering, before its first flush or behind that, has each later flush leave at once: nobody looks after it any more here, and it blocks its thread until its client has each.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhoGoesOnForLongIsKeptNoMore(string server, LentOver over)
    {
        Talk talk = null!;
        HttpAsmServerOptions options = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app =>
        {
            options = app.Services.GetRequiredService<IOptions<HttpAsmServerOptions>>().Value;
            app.Run(async context =>
            {
                await Task.Yield();
                if (context.Request.Path == "/before")
                    Unbuffered(context);
                await context.Response.WriteAsync("one");
                if (context.Request.Path == "/behind")
                    Unbuffered(context);
                talk.Has("one").Wait(CancellationToken.None);
                options.LooksAfterApps = false;
                foreach (string more in new[] { "two", "three", "four" })
                {
                    await context.Response.WriteAsync(more);
                    talk.Has(more).Wait(CancellationToken.None);
                }
            });
        });
        await using (app)
        {
            using var client = new PartsClient(over, port);
            foreach (string way in new[] { "/found", "/before", "/behind" })
            {
                options.LooksAfterApps = way == "/found";
                talk = new Talk(isHead: false, patience: 10_000);
                PartsAnswer answer = AskAndTell(client, talk, way);
                Assert.Equal((way, 200, "onetwothreefour", PartsEnd.Whole), (way, answer.Status, answer.Text, answer.End));
                Assert.Empty(talk.All);
            }
        }
    }

    /// <summary>What an answer had waiting for its client is no business of the next one's on the same thread: that one is kept until its run is over as any other, and comes whole.</summary>
    /// <param name="server">The server, without Kestrel: there nothing is kept.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task TheNextAnswerBeginsWithNothingWaiting(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "it keeps nothing");
        (AspNetCoreApp app, int port) = await StartAsync(server, over, static app => app.Run(static async context =>
        {
            await Task.Yield();
            await (context.Request.Path == "/large" ? context.Response.Body.WriteAsync(new byte[300_000]).AsTask() : context.Response.WriteAsync("small"));
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int round = 0; round < 12; round++)            // (so that each worker has one behind the other)
            {
                using var other = new PartsClient(over, port);
                foreach (PartsClient one in new[] { client, other })
                {
                    Assert.Equal((300_000, PartsEnd.Whole), (one.UntilOver(one.Ask("/large")) is var large ? large.Length : 0, large.End));
                    PartsAnswer answer = one.UntilOver(one.Ask("/small"));
                    Assert.Equal(("small", "5", PartsEnd.Whole), (answer.Text, answer.Field("Content-Length"), answer.End));
                }
            }
        }
    }

    // ---- threads that overtake each other ----------------------------------------------------------------------------

    /// <summary>What a second thread of an app's does with the answer while the one that began with the request is not back from the app yet, and whether that is its last word: "one" in every case.</summary>
    private static readonly Dictionary<string, (Func<HttpContext, Task> Does, bool Ends)> s_beside = new()
    {
        ["flushes"] = (static context => context.Response.WriteAsync("one"), false),
        ["flushes without buffering"] = (static context =>
        {
            Unbuffered(context);
            return context.Response.WriteAsync("one");
        }, false),
        ["flushes, and wants no buffering then"] = (static async context =>
        {
            await context.Response.WriteAsync("one");
            Unbuffered(context);
        }, false),
        ["completes its answer"] = (static async context =>
        {
            await context.Response.WriteAsync("one");
            await context.Response.CompleteAsync();
        }, true),
        ["completes what it has counted"] = (static context =>
        {
            Count(context.Response, "one");
            return context.Response.CompleteAsync();
        }, true),
        ["writes all that it has announced"] = (static context =>
        {
            context.Response.ContentLength = 3;
            return context.Response.WriteAsync("one");
        }, true),
        ["writes all that it has announced, without buffering"] = (static context =>
        {
            Unbuffered(context);
            context.Response.ContentLength = 3;
            return context.Response.WriteAsync("one");
        }, true),
    };

    /// <summary>
    /// A second thread flushes, or says the answer's last word, while the one that began with the app is not back from it: under Inlined nothing can leave at that moment, for the library does not know yet that the answer comes later. It does as the first thread is back, and the client does not wait for the app's end.
    /// Nobody looks after the app here.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnotherThreadMayBeDoneBeforeTheFirstIsBack(string server, LentOver over)
    {
        Func<HttpContext, Task> does = null!;
        TaskCompletionSource goOn = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            using var done = new ManualResetEventSlim();
            Task beside = Task.Run(async () =>
            {
                await does(context);
                done.Set();
                await goOn.Task;
            }, CancellationToken.None);
            done.Wait(CancellationToken.None);
            await beside;
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            foreach ((string name, (Func<HttpContext, Task> way, bool ends)) in s_beside)
            {
                // (On Kestrel an answer whose announced length is complete ends over HTTP/2 and HTTP/3 with its app, and not before.)
                bool isOver = ends && (server != "kestrel" || !name.StartsWith("writes", StringComparison.Ordinal) || over is LentOver.Http1 or LentOver.Http1Tls);
                does = way;
                goOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                PartsAnswer answer = client.Ask("/");
                try
                {
                    client.Until(() => answer.Text == "one" && (!isOver || answer.End != PartsEnd.None), name);
                }
                finally
                {
                    goOn.SetResult();
                }
                client.UntilOver(answer);
                Assert.Equal((name, 200, "one", PartsEnd.Whole), (name, answer.Status, answer.Text, answer.End));
            }
        }
    }

    /// <summary>What a second thread flushes is kept until that one's run is over, and not until the first one's: its client has nothing while it goes on there, and then all of it at once, although the app itself is not done.</summary>
    /// <param name="server">The server, without Kestrel, which sends each piece as it is written.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhatAnotherThreadFlushesWaitsForThatOne(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "it sends each piece as it is written");
        Talk talk = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            using var flushed = new ManualResetEventSlim();
            Task beside = Task.Run(async () =>
            {
                await context.Response.WriteAsync("one");
                flushed.Set();
                talk.Nothing().Wait(CancellationToken.None);    // (the first thread is back from the app long before this is over)
                await context.Response.WriteAsync("two");
            }, CancellationToken.None);
            flushed.Wait(CancellationToken.None);
            await beside;
            await talk.Has("onetwo");
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int round = 0; round < 3; round++)
            {
                talk = new Talk(isHead: false, patience: 10_000);
                PartsAnswer answer = AskAndTell(client, talk, "/");
                Assert.Equal((200, "onetwo", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
                Assert.Empty(talk.All);
            }
        }
    }

    /// <summary>
    /// The caretaker looks at an answer, and the end of a run is told to it, whenever they come: as its app is just done, or behind that, when the object is another request's already. Here a thread does both to all of them, again and again for as long as there is any request: every answer comes whole, once, and in its
    /// own place. And where the app runs on the worker itself and never waits, its answer leaves as it does without anybody's look: in one piece, with its length.
    /// </summary>
    /// <param name="server">The server, without Kestrel, at whose answers nobody looks.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task ALookMayComeAtAnyMoment(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "nobody looks at its answers");
        var all = new ConcurrentDictionary<AppRuns.IKeeps, bool>(ReferenceEqualityComparer.Instance);
        bool isOver = false;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            all.TryAdd((AppRuns.IKeeps)((IServedRequest)context.Features).Behind, true);
            string text = context.Request.Path.Value![1..];
            if (text.Length % 3 == 0)
                context.Response.ContentLength = text.Length;
            for (int i = 0; i < text.Length; i++)
            {
                await context.Response.WriteAsync(text.Substring(i, 1));
                if (text[i] == 'w')
                    await Task.Yield();
            }
        }), AspNetCoreApp.NobodyLooks);             // (the caretaker's own list would not bear a stranger's looks)
        await using (app)
        {
            Task looks = OwnThread.Run(() =>
            {
                while (!Volatile.Read(ref isOver))
                    foreach ((AppRuns.IKeeps one, _) in all)
                    {
                        one.LookAt(int.MaxValue);
                        one.RunIsOver();
                    }
                return 0;
            });
            try
            {
                await Task.WhenAll(Enumerable.Range(0, 4).Select(number => OwnThread.Run(() =>
                {
                    var random = new Random(number);
                    using var client = new PartsClient(over, port);
                    for (int round = 0; round < 250; round++)
                    {
                        string text = string.Concat(Enumerable.Range(0, random.Next(1, 12)).Select(_ => "abcdw"[random.Next(round % 2 == 0 ? 4 : 5)]));
                        PartsAnswer answer = client.UntilOver(client.Ask($"/{text}"));
                        Assert.Equal((round, 200, text, PartsEnd.Whole), (round, answer.Status, answer.Text, answer.End));
                        if (server == "inlined" && !text.Contains('w'))
                            Assert.Equal((round, $"{text.Length}"), (round, answer.Field("Content-Length")));
                    }
                    return 0;
                })));
            }
            finally
            {
                Volatile.Write(ref isOver, true);
                await looks;
            }
            Assert.DoesNotContain(app.Journal.Lines, static line => line.Level >= LogLevel.Warning);
        }
    }

    // ---- the last word -----------------------------------------------------------------------------------------------

    /// <summary>
    /// An app goes on behind its answer, blocks its thread and is looked at meanwhile, as it had flushed something, while its connection's next request is under way: nothing of the first answer comes into the second one's place.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAnswerThatHasLeftIsNotSentAgain(string server, LentOver over)
    {
        SemaphoreSlim looked = new(0), goOn = new(0);
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            await Task.Yield();
            if (context.Request.Path == "/next")
            {
                await goOn.WaitAsync(CancellationToken.None);
                await context.Response.WriteAsync("two");
                return;
            }
            await context.Response.WriteAsync("one");
            await context.Response.CompleteAsync();
            Thread.Sleep(60);
            looked.Release();
        }));
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int round = 0; round < 3; round++)
            {
                PartsAnswer first = client.UntilOver(client.Ask("/"));
                PartsAnswer second = client.Ask("/next");
                Assert.True(await looked.WaitAsync(20_000, Ct));
                goOn.Release();
                client.UntilOver(second);
                Assert.Equal((200, "one", PartsEnd.Whole), (first.Status, first.Text, first.End));
                Assert.Equal((200, "two", PartsEnd.Whole), (second.Status, second.Text, second.End));
            }
        }
    }

    /// <summary>
    /// The last octet that an app has announced ends its answer, also where the pieces before it have left each by itself: the client knows that, and the app goes on. (On Kestrel the answer ends over HTTP/2 and HTTP/3 with the app.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task TheLastOctetThatWasAnnouncedEndsTheAnswer(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel" && over is not (LentOver.Http1 or LentOver.Http1Tls), "the answer ends with its app");
        const int pieces = 12, piece = 30_000;
        TaskCompletionSource ended = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            Unbuffered(context);
            context.Response.ContentLength = pieces * piece;
            await Task.Yield();
            for (int i = 0; i < pieces; i++)
                await context.Response.Body.WriteAsync(Encoding.ASCII.GetBytes(new string((char)('a' + i), piece)));
            await ended.Task;
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int round = 0; round < 3; round++)
            {
                ended = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                PartsAnswer answer = client.Ask("/");
                try
                {
                    client.UntilOver(answer);
                }
                finally
                {
                    ended.SetResult();
                }
                Assert.Equal((200, PartsEnd.Whole), (answer.Status, answer.End));
                Assert.Equal(string.Concat(Enumerable.Range(0, pieces).Select(static i => new string((char)('a' + i), piece))), answer.Text);
            }
        }
    }

    /// <summary>
    /// An app announces a length for a status that has no content. A 204 says none (RFC 9110 8.6), and a 205 that it has none (15.3.6): so the answer does not start, whoever wanted it to is told, and the app may still take one of the two back; where it does not, its client gets a 500. A 304 may say how long the content is that the
    /// client has already. Each answer is whole, and the next one stands right behind it.
    /// </summary>
    /// <param name="server">The server. (Kestrel says a 304's length, which this library leaves out. It says none of a 205 to a HEAD.)</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AStatusWithoutContentHasNoLength(string server, LentOver over)
    {
        bool isKestrel = server == "kestrel";
        Talk talk = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            string[] parts = context.Request.Path.Value!.Split('/');        // "/status/way/back": "back" takes the length back
            (string way, bool takesBack) = (parts[2], parts.Length > 3);
            context.Response.StatusCode = int.Parse(parts[1]);
            context.Response.ContentLength = 5;
            if (way != "whole")
            {
                Unbuffered(context);
                await Tried(talk, () => way == "starts" ? context.Response.StartAsync() : way == "flushes" ? context.Response.Body.FlushAsync() : context.Response.WriteAsync("one"));
            }
            if (takesBack && !context.Response.HasStarted)
                context.Response.ContentLength = way == "flushes" ? 0 : null;
            await Task.Delay(1);
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            foreach (string method in new[] { "GET", "HEAD" })
                foreach (string way in new[] { "starts", "flushes", "writes", "whole" })
                    foreach (bool takesBack in new[] { false, true })
                        foreach (int status in new[] { 204, 205, 304 })
                        {
                            if (isKestrel && method == "HEAD" && !takesBack && status != 304)
                                continue;                                           // (its client gets no answer at all)
                            talk = new Talk(isHead: false, patience: 10_000);
                            string what = $"{method} /{status}/{way}{(takesBack ? "/back" : "")}";
                            PartsAnswer answer = client.UntilOver(client.Ask(what.Split(' ')[1], method));
                            bool isKept = status == 304 && (!takesBack || way != "whole");                          // (the length that the app has set is still there. One that writes to a 304 finds it started)
                            string expected = status == 304 ? $"304 ({(isKestrel && isKept ? "5" : "-")})"
                                : !takesBack ? "500 (0)"
                                : status == 204 ? "204 (-)" : $"205 ({(method == "HEAD" && isKestrel && way != "flushes" ? "-" : "0")})";
                            Assert.Equal((what, expected, "", PartsEnd.Whole), (what, $"{answer.Status} ({answer.Field("Content-Length") ?? "-"})", answer.Text, answer.End));
                            string[] told = way == "whole" ? [] : [status == 304 && (way != "writes" || method == "HEAD") ? "taken" : "InvalidOperation"];
                            Assert.Equal((what, string.Join(",", told)), (what, string.Join(",", talk.All)));
                        }
        }
    }

    /// <summary>
    /// An HTTP/1.0 client knows the end of an answer by its length, or else by the connection's end. So where an answer breaks off that has said its length, the client has what there is of it, and then the end, by which it knows that there should be more; and where it has said none the connection is reset, or the client would
    /// take what it has for all.
    /// </summary>
    /// <param name="server">The server, without Kestrel, which ends the connection in both cases.</param>
    /// <param name="over">In the clear, or over TLS.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">The app's own failure, which its server catches: it never reaches the test.</exception>
    [Theory]
    [MemberData(nameof(ModelsOverHttp1))]
    public async Task AnOldClientKnowsThatAnAnswerBrokeOff(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "it ends both alike");
        Talk talk = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            if (context.Request.Path == "/length")
                context.Response.ContentLength = 10;
            await talk.Say(context.Response, "one");
            throw new InvalidOperationException("the app's own failure");
        }));
        await using (app)
        {
            foreach (string way in new[] { "/length", "/none" })
                for (int round = 0; round < 3; round++)
                {
                    talk = new Talk(isHead: false, patience: 10_000);
                    using var client = new PartsClient(over, port);
                    PartsAnswer answer = client.Ask(way, version: "HTTP/1.0");
                    client.Until(() =>
                    {
                        talk.Sees(answer);
                        return answer.End != PartsEnd.None;
                    }, way);
                    Assert.Equal((way, 200, "one", way == "/length" ? PartsEnd.Cut : PartsEnd.Reset), (way, answer.Status, answer.Text, answer.End));
                }
        }
    }

    // ---- fields behind a content -------------------------------------------------------------------------------------

    /// <summary>Apps that have fields to say behind a content, by path, and what each was told.</summary>
    private static readonly Dictionary<string, Func<HttpContext, Talk, Task>> s_trailers = new()
    {
        // (The content is complete as it is flushed, and by its length its client would know. But the app has announced more.)
        ["/announced"] = static async (context, _) =>
        {
            context.Response.DeclareTrailer("x-end");
            context.Response.ContentLength = 3;
            await context.Response.WriteAsync("one");
            await Task.Delay(2);
            context.Response.AppendTrailer("x-end", "v");
        },
        ["/asked"] = static async (context, _) =>
        {
            IHeaderDictionary trailers = context.Features.GetRequiredFeature<IHttpResponseTrailersFeature>().Trailers;
            context.Response.ContentLength = 3;
            await context.Response.WriteAsync("one");
            await Task.Delay(2);
            trailers["x-end"] = "v";
        },
        ["/replaced"] = static async (context, _) =>
        {
            var own = new HeaderDictionary();
            context.Features.GetRequiredFeature<IHttpResponseTrailersFeature>().Trailers = own;
            context.Response.ContentLength = 3;
            await context.Response.WriteAsync("one");
            await Task.Delay(2);
            own["x-end"] = "v";
        },
        ["/whole"] = static async (context, _) =>
        {
            context.Response.AppendTrailer("x-end", "v");
            await context.Response.WriteAsync("one");
        },
        ["/none"] = static async (context, _) =>
        {
            if (context.Features.GetRequiredFeature<IHttpResponseTrailersFeature>().Trailers.Count == 0)
                await context.Response.WriteAsync("one");
        },
        ["/without-content"] = static (context, _) =>
        {
            context.Response.StatusCode = StatusCodes.Status204NoContent;
            context.Response.AppendTrailer("x-end", "v");
            return Task.CompletedTask;
        },
        ["/fails"] = static (context, _) =>
        {
            context.Response.AppendTrailer("x-end", "v");
            throw new InvalidOperationException("the app's own failure");
        },
        ["/late"] = static async (context, talk) =>
        {
            context.Response.AppendTrailer("x-end", "v");
            await context.Response.WriteAsync("one");
            await context.Response.CompleteAsync();
            Tried(talk, () => context.Response.AppendTrailer("x-end", "too late"));
            talk.Ended.SetResult();
        },
    };

    /// <summary>
    /// Fields that stand behind a content come behind it, whether the app announced them, only asked for the place, or put a dictionary of its own there, and also where the content's length was told and is complete. An answer that comes whole says how long it is, as one without such fields does, but for one that has no content at all.
    /// An error has none of them, and nobody may add any once they have left.
    /// </summary>
    /// <remarks>Neither has an answer that ends with its head: a 204 "cannot contain content or trailers" (RFC 9110 15.3.5), and a HEAD's brings what GET would get but for what comes behind. Kestrel sends them there as well.</remarks>
    /// <param name="server">The server. (Kestrel 10 leaves an app's own dictionary out, and says no length.)</param>
    /// <param name="over">The version: such fields are HTTP/2's and HTTP/3's.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">The app's own failure, which its server catches: it never reaches the test.</exception>
    [Theory]
    [MemberData(nameof(ModelsWithTrailers))]
    public async Task FieldsBehindAContentComeWhereverItsEndIs(string server, LentOver over)
    {
        bool isKestrel = server == "kestrel";
        Talk talk = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(context => s_trailers[context.Request.Path.Value!](context, talk)), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            string one = "200 (3) one + x-end: v", unsaid = isKestrel ? "200 (-) one" : "200 (3) one";
            Assert.Equal(one, Got("/announced"));
            Assert.Equal(one, Got("/asked"));
            Assert.Equal(isKestrel ? "200 (3) one" : one, Got("/replaced"));
            Assert.Equal(unsaid + " + x-end: v", Got("/whole"));
            Assert.Equal(unsaid, Got("/none"));
            Assert.Equal(isKestrel ? "204 (-)  + x-end: v" : "204 (-) ", Got("/without-content"));
            Assert.Equal(isKestrel ? "200 (-)  + x-end: v" : "200 (-) ", Got("/whole", "HEAD"));
            Assert.Equal("500 (0) ", Got("/fails"));
            if (!isKestrel)                     // (there one that comes right behind the answer's end may still slip in)
            {
                Assert.Equal(unsaid + " + x-end: v", Got("/late"));
                await talk.Ended.Task.WaitAsync(TimeSpan.FromSeconds(20), Ct);
                Assert.Equal(["InvalidOperation"], talk.All);
            }

            string Got(string path, string method = "GET")
            {
                talk = new Talk(isHead: false, patience: 10_000);
                PartsAnswer answer = client.UntilOver(client.Ask(path, method));
                Assert.Equal((path, PartsEnd.Whole), (path, answer.End));
                return $"{answer.Status} ({answer.Field("Content-Length") ?? "-"}) {answer.Text}{string.Concat((answer.Trailers ?? []).Select(static field => $" + {field.Name}: {field.Value}"))}";
            }
        }
    }

    // ---- what goes wrong ---------------------------------------------------------------------------------------------

    /// <summary>
    /// A head that the library does not take is told to the app that flushes it, and to the log, and the client gets a 500: an answer of 200 to a CONNECT would open a tunnel, and there is none behind this server. Where the app goes on without having heard, its answer is that 500 all the same.
    /// </summary>
    /// <param name="server">The server, without Kestrel, which leaves tunnels to its app.</param>
    /// <param name="over">In the clear, or over TLS.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(ModelsOverHttp1))]
    public async Task WhatTheLibraryRefusesItsAppHears(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "it opens tunnels");
        Talk talk = null!;
        bool isBuffered = false;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            await Task.Yield();
            if (!isBuffered)
                Unbuffered(context);
            await Tried(talk, () => context.Response.WriteAsync("one"));
            await Task.Delay(2);
            await Tried(talk, () => context.Response.WriteAsync("two"));
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            foreach (bool buffered in new[] { false, true })
            {
                using var client = new PartsClient(over, port);     // (one for each: a server ends the connection behind its answer to a CONNECT, for what follows may be the tunnel's)
                isBuffered = buffered;
                talk = new Talk(isHead: false, patience: 10_000);
                PartsAnswer answer = client.UntilOver(client.Ask("t:443", "CONNECT"));
                Assert.Equal((500, "", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
                Assert.Equal(buffered ? ["taken", "taken"] : ["InvalidOperation", "InvalidOperation"], talk.All);
                Assert.Contains(app.Journal.Lines, static line => line.Level == LogLevel.Error && line.Text.StartsWith("A part of the answer was refused by the library (-", StringComparison.Ordinal));
                app.Journal.Lines.Clear();
            }
        }
    }

    /// <summary>
    /// The limit on requests counts those that have no answer yet: one whose answer has left, in parts or whole, whatever its app does then, and one whose answer broke off, count no more. (The app goes on behind some of these, so that the count is the answers' and not the requests'.)
    /// </summary>
    /// <param name="server">The server, without Kestrel, which has no such limit.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">The app's own failure, which its server catches: it never reaches the test.</exception>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnswersThatHaveLeftCountNoMore(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "it has no such limit");
        Talk talk = null!;
        var goOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            await Task.Yield();
            switch (context.Request.Path.Value)
            {
                case "/parts":
                    await talk.Say(context.Response, "one");
                    await context.Response.WriteAsync("two");
                    return;
                case "/breaks":
                    await talk.Say(context.Response, "one");
                    throw new InvalidOperationException("the app's own failure");
                case "/gives-up":
                    await talk.Say(context.Response, "one");
                    context.Response.BodyWriter.Complete(new IOException("enough"));
                    await goOn.Task;
                    return;
                case "/goes-on":
                    await talk.Say(context.Response, "one");
                    await context.Response.CompleteAsync();
                    await goOn.Task;
                    return;
                default:
                    await context.Response.WriteAsync("whole");
                    return;
            }
        }), static builder => builder.Services.Configure<HttpAsmServerOptions>(static options => options.Admission.MaxRequestsInFlight = 2));
        await using (app)
        {
            try
            {
                for (int round = 0; round < 3; round++)
                    foreach (string path in new[] { "/parts", "/breaks", "/gives-up", "/goes-on", "/whole" })
                    {
                        using var client = new PartsClient(over, port);
                        talk = new Talk(isHead: false, patience: 10_000);
                        PartsAnswer answer = AskAndTell(client, talk, path);
                        Assert.Equal((path, 200, path switch { "/parts" => "onetwo", "/whole" => "whole", _ => "one" }, path is "/breaks" or "/gives-up"), (path, answer.Status, answer.Text, answer.End != PartsEnd.Whole));
                    }
            }
            finally
            {
                goOn.SetResult();
            }
        }
    }

    /// <summary>A log that does something where the server says an error.</summary>
    private sealed class Meddler : ILoggerProvider, ILogger
    {
        /// <summary>What it does, once (null: nothing).</summary>
        public Action? OnError { get; set; }

        /// <inheritdoc/>
        public ILogger CreateLogger(string categoryName) => this;

        /// <inheritdoc/>
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        /// <inheritdoc/>
        public bool IsEnabled(LogLevel logLevel) => true;

        /// <inheritdoc/>
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel < LogLevel.Error || OnError is not { } does)
                return;
            OnError = null;
            does();
        }

        /// <inheritdoc/>
        public void Dispose()
        {
        }
    }

    /// <summary>
    /// The app's log is the app's own code, and may write to the very answer that an error is said of: it does not wait for itself. The error is an answer that was completed short of its announced length, which the app is told as well.
    /// </summary>
    /// <param name="server">The server, without Kestrel, which says it only as the app is done.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task ALogMayWriteToTheAnswerThatItHearsOf(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "it says that later");
        Talk talk = null!;
        var meddler = new Meddler();
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            context.Response.ContentLength = 6;
            await context.Response.WriteAsync("one");
            meddler.OnError = () => talk.Told(context.Response.WriteAsync("two").Wait(20_000) ? "written" : "waits");
            await Tried(talk, () => context.Response.CompleteAsync());
        }), builder =>
        {
            builder.Logging.AddProvider(meddler);
            AspNetCoreApp.NobodyLooks(builder);
        });
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int round = 0; round < 3; round++)
            {
                talk = new Talk(isHead: false, patience: 10_000);
                PartsAnswer answer = client.UntilOver(client.Ask("/"));
                Assert.Equal(["written", "InvalidOperation"], talk.All);
                Assert.Equal((200, "onetwo", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
            }
            Assert.Equal(3, app.Journal.Lines.Count(static line => line.Level == LogLevel.Error && line.Text == "The application announced more than it wrote."));
        }
    }

    // ---- memory ------------------------------------------------------------------------------------------------------

    /// <summary>
    /// An app flushes while it has memory of its writer's that it has not counted yet, and writes there only then: the part that left has nothing of that, and the next one has all of it, whether the answer's buffer is small or one that the library can send from.
    /// </summary>
    /// <param name="server">The server, without Kestrel, whose writer's memory is over with a flush.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task MemoryThatTheAppHasStillIsNotSent(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel", "its writer's memory is over with a flush");
        (int Room, int First, int Then) sizes = default;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            await Task.Yield();
            Unbuffered(context);
            PipeWriter writer = context.Response.BodyWriter;
            writer.GetSpan(sizes.Room)[..sizes.First].Fill((byte)'a');
            writer.Advance(sizes.First);
            for (char c = 'b'; c <= 'd'; c++)
            {
                Memory<byte> still = writer.GetMemory(sizes.Then);
                await writer.FlushAsync();
                still.Span[..sizes.Then].Fill((byte)c);
                writer.Advance(sizes.Then);
            }
            await writer.FlushAsync();
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            foreach ((int Room, int First, int Then) some in new[] { (1_000, 500, 10), (60_000, 50_000, 100), (200_000, 150_000, 9_000) })
            {
                sizes = some;
                PartsAnswer answer = client.UntilOver(client.Ask("/"));
                Assert.Equal((200, PartsEnd.Whole), (answer.Status, answer.End));
                Assert.Equal(new string('a', some.First) + new string('b', some.Then) + new string('c', some.Then) + new string('d', some.Then), answer.Text);
            }
        }
    }
}
