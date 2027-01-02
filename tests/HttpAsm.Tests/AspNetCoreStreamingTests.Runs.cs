using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace HttpAsm.Tests;

/// <content>
/// When what an app flushes leaves: as the run is over in which it did so, which is what one of its threads does for the request between two waits. So an answer that is written in one run comes whole, and what an app flushes before it waits is with its client then, whichever thread it was and whoever had it go on.
/// Nobody looks after the apps in these (<see cref="AspNetCoreApp.NobodyLooks"/>): what leaves does so by itself.
/// </content>
public sealed partial class AspNetCoreStreamingTests
{
    // ---- where a run may be ------------------------------------------------------------------------------------------

    /// <summary>A flow that is no request's: as it is where this class is used first.</summary>
    private static readonly ExecutionContext s_nobodys = ExecutionContext.Capture()!;

    /// <summary>The ways in which a thread comes to an app's work, each with what it is given to do there: a write, a flush, and then a wait until the client has it.</summary>
    private static readonly Dictionary<string, Func<HttpContext, Func<Task>, Task>> s_runs = new()
    {
        ["at once"] = static (_, says) => says(),
        ["behind a yield"] = static async (_, says) =>
        {
            await Task.Yield();
            await says();
        },
        ["behind a timer's wait"] = static async (_, says) =>
        {
            await Task.Delay(1);
            await says();
        },
        ["in a task of its own"] = static (_, says) => Task.Run(says),
        ["in a task of its own that waits"] = static (_, says) => Task.Run(async () =>
        {
            await Task.Delay(1);
            await says();
        }),
        ["in a timer's callback"] = static async (_, says) =>
        {
            var said = new TaskCompletionSource<Task>(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var timer = new Timer(_ => said.SetResult(says()), null, 1, Timeout.Infinite);
            await await said.Task;
        },
        ["on a thread of its own"] = static (_, says) => OnThread(says, flows: true),
        ["on a thread of its own, without the flow"] = static (_, says) => OnThread(says, flows: false),
        ["in nobody's flow"] = static async (_, says) =>
        {
            await Task.Yield();
            Task said = null!;
            ExecutionContext.Run(s_nobodys, _ => said = says(), null);
            await said;
        },
        ["at once, in nobody's flow"] = static (_, says) =>
        {
            Task said = null!;
            ExecutionContext.Run(s_nobodys, _ => said = says(), null);
            return said;
        },
        ["behind a wait that lets go of the flow"] = static (_, says) => WithoutFlow(says),
        ["behind a channel"] = static async (_, says) =>
        {
            var channel = Channel.CreateBounded<int>(1);
            Task writes = Task.Run(async () =>
            {
                await Task.Delay(1);
                await channel.Writer.WriteAsync(1);
            });
            await channel.Reader.ReadAsync();
            await says();
            await writes;
        },
        ["behind a socket"] = static async (_, says) =>
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            using var one = new TcpClient();
            await one.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
            using TcpClient other = await listener.AcceptTcpClientAsync();
            ValueTask<int> read = one.GetStream().ReadAsync(new byte[1]);
            await other.GetStream().WriteAsync(new byte[1]);
            await read;
            await says();
        },
        ["behind a callback that waits"] = static (context, says) =>
        {
            if (!context.Response.HasStarted)
                context.Response.OnStarting(static () => Task.Delay(1));
            return says();
        },
        ["beside another task of the app's"] = static (_, says) => Task.WhenAll(Task.Run(says), Task.Delay(3), Task.Run(static () => Thread.Sleep(3))),
    };

    /// <summary>Does something on a thread that is made for it, which ends with that.</summary>
    /// <param name="work">What.</param>
    /// <param name="flows">Whether the caller's flow goes with it.</param>
    /// <returns>Over once what the work returned is.</returns>
    private static async Task OnThread(Func<Task> work, bool flows)
    {
        var done = new TaskCompletionSource<Task>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() => done.SetResult(work())) { IsBackground = true };
        if (flows)
            thread.Start();
        else
            thread.UnsafeStart();
        await await done.Task;
    }

    /// <summary>Does something behind a wait that the flow does not go over: from there on the app is in nobody's.</summary>
    /// <param name="work">What.</param>
    /// <returns>Over once what the work returned is.</returns>
    private static async Task WithoutFlow(Func<Task> work)
    {
        if (!ExecutionContext.IsFlowSuppressed())
            ExecutionContext.SuppressFlow();            // (an async method puts back what it has changed of its caller's, as it first waits)
        await Task.Delay(1).ConfigureAwait(false);
        await work();
    }

    /// <summary>What an app flushes is with its client as the app waits for that, on whichever thread it was and in whatever flow, again and again within an answer.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task WhatIsFlushedLeavesAsTheRunIsOver(string server, LentOver over)
    {
        Talk talk = null!;
        (string First, string Second) ways = ("", "");
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            await s_runs[ways.First](context, () => talk.Say(context.Response, "one"));
            await s_runs[ways.Second](context, () => talk.Say(context.Response, "two"));
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            string[] names = [.. s_runs.Keys];
            for (int i = 0; i < names.Length; i++)
            {
                ways = (names[i], names[(i * 4 + 1) % names.Length]);       // (so each comes second as well, behind another one)
                talk = new Talk(isHead: false, patience: 10_000);
                PartsAnswer answer = client.Ask("/");
                client.Until(() =>
                {
                    talk.Sees(answer);
                    return answer.End != PartsEnd.None;
                }, $"{ways}");
                Assert.Equal((ways, 200, "onetwo", PartsEnd.Whole), (ways, answer.Status, answer.Text, answer.End));
                Assert.True(talk.All.Length == 0, $"{ways}: {string.Join(", ", talk.All)}");
            }
        }
    }

    // ---- an answer that is written in one run ------------------------------------------------------------------------

    /// <summary>Ways to write an answer behind a wait, none of which waits for anything once it has begun to write: with what comes.</summary>
    private static readonly Dictionary<string, (Delegate App, string Comes)> s_inOneRun = new()
    {
        ["/text"] = (async () =>
        {
            await Task.Delay(1);
            return "some text";
        }, "some text"),
        ["/json"] = (async () =>
        {
            await Task.Delay(1);
            return new Item(1, "text");
        }, """{"n":1,"text":"text"}"""),
        ["/result"] = (async () =>
        {
            await Task.Yield();
            return Results.Json(new Item(2, "result"), statusCode: 201);
        }, """{"n":2,"text":"result"}"""),
        ["/writes"] = (async (HttpContext context) =>
        {
            await Task.Delay(1);
            await context.Response.WriteAsJsonAsync(new Item(3, "first"));
            await context.Response.WriteAsync(" and ");
            await context.Response.Body.WriteAsync("the rest"u8.ToArray());
            await context.Response.Body.FlushAsync();
        }, """{"n":3,"text":"first"} and the rest"""),
        ["/waits-before-each"] = (async (HttpContext context) =>
        {
            await Task.Delay(1);
            context.Response.Headers["X-First"] = "1";
            await Task.Delay(1);
            await context.Response.StartAsync();
            await Task.Delay(1);
            await context.Response.WriteAsync("only now");
        }, "only now"),
        ["/thread"] = (async (HttpContext context) =>
        {
            await Task.Run(async () =>
            {
                await context.Response.WriteAsync("on a thread ");
                await context.Response.WriteAsync("of the pool");
            });
        }, "on a thread of the pool"),
    };

    /// <summary>
    /// An app waits, for its database say, and then writes its answer, and every writer of ASP.NET Core's flushes: the answer comes whole, and its client knows how long it is, as it is for an app that waits for nothing. (Kestrel sends each flush by itself, and its clients learn the end as it comes.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAnswerThatIsWrittenInOneRunComesWhole(string server, LentOver over)
    {
        (AspNetCoreApp app, int port) = await StartAsync(server, over, static app =>
        {
            foreach ((string path, (Delegate way, _)) in s_inOneRun)
                app.MapGet(path, way);
        }, AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int round = 0; round < 3; round++)
                foreach ((string path, (_, string comes)) in s_inOneRun)
                {
                    PartsAnswer answer = client.UntilOver(client.Ask(path));
                    Assert.Equal((path, path == "/result" ? 201 : 200, comes, PartsEnd.Whole), (path, answer.Status, answer.Text, answer.End));
                    // (One that flushes on a thread of its own goes on behind it on another, which may be the faster: then that is a piece by itself.)
                    if (server != "kestrel" && path != "/thread")
                        Assert.Equal((path, $"{comes.Length}"), (path, answer.Field("Content-Length")));
                }
        }
    }

    /// <summary>A gRPC server's answer to one call is a message and a status behind it, with a flush between the two: that comes in one piece as well where the app waited before, and the status behind it.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version: fields behind a content are HTTP/2's and HTTP/3's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(ModelsWithTrailers))]
    public async Task AMessageAndItsStatusComeTogether(string server, LentOver over)
    {
        (AspNetCoreApp app, int port) = await StartAsync(server, over, static app => app.Run(static async context =>
        {
            context.Response.ContentType = "application/grpc";
            await Task.Delay(1);
            context.Response.BodyWriter.Write("message"u8);
            await context.Response.BodyWriter.FlushAsync();
            context.Features.GetRequiredFeature<IHttpResponseTrailersFeature>().Trailers["grpc-status"] = "0";
        }), AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using var client = new PartsClient(over, port);
            for (int round = 0; round < 3; round++)
            {
                PartsAnswer answer = client.UntilOver(client.Ask("/"));
                Assert.Equal((200, "message", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
                Assert.Equal([("grpc-status", "0")], answer.Trailers);
                if (server != "kestrel")
                    Assert.Single(answer.Pieces, static length => length != 0);
            }
        }
    }

    /// <summary>Kestrel, and every way this server runs an app, over the versions that have fields behind a content.</summary>
    public static TheoryData<string, LentOver> ModelsWithTrailers
    {
        get
        {
            var all = new TheoryData<string, LentOver>();
            foreach (string server in new[] { "kestrel", "inlined", "ring", "ringpool" })
                foreach (LentOver over in new[] { LentOver.Http2, LentOver.Http2Tls, LentOver.Http3 })
                    all.Add(server, over);
            return all;
        }
    }

    // ---- two requests in one run ---------------------------------------------------------------------------------------

    /// <summary>
    /// An app's thread ends what another of its requests waits for, and that one goes on right there, in the middle of the first one's run. What the two flush leaves, each to its own client, as the run is over that both were in; and where the first one goes on for long in it, blocking the thread say, once somebody has looked.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task ARequestMayGoOnInAnothersRun(string server, LentOver over)
    {
        foreach (bool blocks in new[] { false, true })
            await GoesOnInAnothersRun(server, over, blocks);
    }

    /// <summary>The same, in one of the two ways.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <param name="blocks">Whether the first request's app blocks its thread until its client has what it flushed. Then somebody has to look after both; else nobody does.</param>
    /// <returns>Over once it is held.</returns>
    private async Task GoesOnInAnothersRun(string server, LentOver over, bool blocks)
    {
        Talk ofOne = null!, ofOther = null!;
        TaskCompletionSource waits = null!, isThere = null!;
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            switch (context.Request.Path.Value)
            {
                case "/one":
                    isThere.SetResult();
                    await waits.Task;                   // (no RunContinuationsAsynchronously there: whoever ends it goes on with this first)
                    await ofOne.Say(context.Response, "one");
                    await ofOne.Say(context.Response, "two");
                    return;
                case "/other/later":
                    await Task.Yield();
                    break;
            }
            waits.SetResult();
            await context.Response.WriteAsync("three");
            Task has = ofOther.Has("three");
            // (An app that blocks the worker itself has nothing leave meanwhile.)
            if (blocks && (server != "inlined" || context.Request.Path == "/other/later"))
                has.Wait(CancellationToken.None);
            await has;
            await ofOther.Say(context.Response, "four");
        }), blocks ? null : AspNetCoreApp.NobodyLooks);
        await using (app)
        {
            using PartsClient one = new(over, port), other = new(over, port);
            foreach (string way in new[] { "/other", "/other/later" })
                for (int round = 0; round < 3; round++)
                {
                    (waits, isThere) = (new TaskCompletionSource(), new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));
                    (ofOne, ofOther) = (new Talk(isHead: false, patience: 10_000), new Talk(isHead: false, patience: 10_000));
                    Task<PartsAnswer> first = OwnThread.Run(() => Asked(one, "/one", ofOne));
                    await isThere.Task.WaitAsync(TimeSpan.FromSeconds(20), Ct);
                    PartsAnswer second = await OwnThread.Run(() => Asked(other, way, ofOther));
                    Assert.Equal((way, 200, "threefour", PartsEnd.Whole), (way, second.Status, second.Text, second.End));
                    Assert.Equal((way, 200, "onetwo", PartsEnd.Whole), (way, (await first).Status, (await first).Text, (await first).End));
                    Assert.Empty(ofOne.All);
                    Assert.Empty(ofOther.All);
                }
        }

        // One request, its client telling the app what has come.
        static PartsAnswer Asked(PartsClient client, string path, Talk talk)
        {
            PartsAnswer answer = client.Ask(path);
            client.Until(() =>
            {
                talk.Sees(answer);
                return answer.End != PartsEnd.None;
            }, path);
            return answer;
        }
    }

    /// <summary>Many requests at once whose apps end each other's waits, so that runs lie within runs on every thread: each client gets its own answer, whole.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task RunsWithinRunsKeepTheirAnswersApart(string server, LentOver over)
    {
        const int clients = 8, each = 150;
        var waiting = new ConcurrentQueue<TaskCompletionSource>();
        (AspNetCoreApp app, int port) = await StartAsync(server, over, app => app.Run(async context =>
        {
            string text = context.Request.Path.Value![1..];
            for (int i = 0; i < 3; i++)
            {
                // (Who finds nobody waits for a moment, and is then found by the next: or by the timer, so that the last one does not wait for good.)
                if (waiting.TryDequeue(out TaskCompletionSource? found))
                    found.TrySetResult();
                else
                {
                    var wait = new TaskCompletionSource();
                    waiting.Enqueue(wait);
                    using var late = new Timer(_ => wait.TrySetResult(), null, 3, Timeout.Infinite);
                    await wait.Task;
                }
                await context.Response.WriteAsync(text);
            }
        }));
        await using (app)
        {
            string?[] wrong = await Task.WhenAll(Enumerable.Range(0, clients).Select(number => OwnThread.Run(() =>
            {
                using var client = new PartsClient(over, port);
                for (int i = 0; i < each; i++)
                {
                    string text = new((char)('a' + number), 2 + i % 7);
                    PartsAnswer answer = client.UntilOver(client.Ask("/" + text));
                    if (answer.Status != 200 || answer.Text != text + text + text || answer.End != PartsEnd.Whole)
                        return $"{text} got {answer}: {answer.Text}";
                }
                return null;
            })));
            Assert.All(wrong, Assert.Null);
        }
    }
}
