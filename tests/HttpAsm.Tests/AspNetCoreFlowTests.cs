using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// A request's own flow, its ExecutionContext, on the ASP.NET Core server and on Kestrel: what runs behind the application's task - the callbacks of the answer, hosting's log of the request,
/// its telemetry, the end of what IHttpContextAccessor finds - runs in that flow, however the task came to its end and on whichever thread.
/// </summary>
/// <remarks>
/// <para>Until 2026-12-29 this server went on wherever the task was completed. That is the request's flow where an async method of the application's completed it, which is what nearly every test's application is, and somebody else's
/// for a task that the application only passed on (a Task.Delay, a Task.Run, a driver's TaskCompletionSource), and now and then for any: one that was over in the instant between the server's look and its registering.
/// Hosting's line for the finished request had no scope then, telemetry that goes by Activity.Current had no status and no route of the request, and a callback that asked IHttpContextAccessor got null.</para>
/// <para>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreFlowTests
{
    /// <summary>Kestrel, and every way this server runs an app (<see cref="AspNetCoreServerTests.Models"/>).</summary>
    public static TheoryData<string> Servers => new("kestrel", "inlined", "ring", "ringpool");

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Something of the application's that goes with a request's flow, as a tenant's name does.</summary>
    private static readonly AsyncLocal<string?> s_tenant = new();

    /// <summary>The ways an application's task comes to its end, each a request's path.</summary>
    private static readonly (string Path, Func<Task> App)[] s_ends =
    [
        ("/at-once", () => Task.CompletedTask),
        ("/async", async () => await Task.Yield()),
        // Tasks that the application passes on: whoever completes them knows nothing of the request.
        ("/timer", () => Task.Delay(5)),
        ("/thread", () => Task.Run(() => Thread.Sleep(5))),
        ("/failed", () => Task.Delay(5).ContinueWith(_ => throw new InvalidOperationException("the application fails"), TaskScheduler.Default)),
        // An async method that leaves its own flow changed: that stays inside.
        ("/changed", async () =>
        {
            await Task.Delay(5);
            (s_tenant.Value, Activity.Current) = ("the method's", null);
        }),
    ];

    /// <summary>
    /// The callbacks of an answer, one of them behind another that waits for somebody else's task, hosting's log of the finished request and its telemetry's last event all find the request's HttpContext, its
    /// activity and what a middleware left in its flow, whichever way the application's task ended; and a task that outlives the request finds no HttpContext any more.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task WhatRunsBehindTheApplicationRunsInTheRequestsFlow(string server)
    {
        var told = new ConcurrentQueue<string>();
        using var over = new SemaphoreSlim(0);
        await using WebApplication app = Made(server, builder =>
        {
            builder.Services.AddHttpContextAccessor();
            builder.Logging.AddProvider(new Finished(told));
        });
        var accessor = app.Services.GetRequiredService<IHttpContextAccessor>();
        app.Run(context =>
        {
            // (No async method: what is set here stays in the request's flow, as with a middleware that only passes the next one's task on.)
            s_tenant.Value = "the request's";
            Activity? own = Activity.Current;
            Assert.NotNull(own);
            string path = context.Request.Path!;
            string Here() => $"{accessor.HttpContext?.Request.Path.Value ?? "no HttpContext"}, {s_tenant.Value ?? "no tenant"}, {(ReferenceEquals(Activity.Current, own) ? "its activity" : "not its activity")}";
            context.Items["told"] = (Func<string>)Here;
            context.Response.ContentLength = 0;
            // (Each kind is run last registered first: so the third one behind the answer runs behind a wait. None of them is an async method: what one changes in the flow the next one of
            // its kind finds, and nobody else.)
            context.Response.OnStarting(() => { told.Enqueue($"{path} starting 2: {Here()}"); return Task.CompletedTask; });
            context.Response.OnStarting(() => { told.Enqueue($"{path} starting 1: {Here()}"); s_tenant.Value = "the start's"; return Task.CompletedTask; });
            context.Response.OnCompleted(() => { told.Enqueue($"{path} completed 3: {Here()}"); return Task.CompletedTask; });
            context.Response.OnCompleted(() => { told.Enqueue($"{path} completed 2: {Here()}"); return Task.Delay(5); });
            context.Response.OnCompleted(() => { told.Enqueue($"{path} completed 1: {Here()}"); s_tenant.Value = "the callback's"; return Task.CompletedTask; });
            _ = Outlives();
            return s_ends.Single(end => end.Path == path).App();

            // A task of the request's that nobody awaits: it waits until what the accessor finds is gone, or five seconds.
            async Task Outlives()
            {
                await Task.Yield();
                var time = Stopwatch.StartNew();
                while (accessor.HttpContext is not null && time.ElapsedMilliseconds < 5000)
                    await Task.Delay(1);
                told.Enqueue($"{path} outlived: {(accessor.HttpContext is null ? "nothing" : "an HttpContext still")}");
                over.Release();
            }
        });
        await app.StartAsync(Ct);
        using IDisposable listens = app.Services.GetRequiredService<DiagnosticListener>().Subscribe(new Stops(told)!, (_, _, _) => true);
        using var connection = new RawConnection(PortOf(app));
        var expected = new List<string>();
        foreach ((string path, _) in s_ends)
        {
            connection.Send($"GET {path} HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal(path == "/failed" ? 500 : 200, connection.ReadResponse().Status);
            Assert.True(await over.WaitAsync(10_000, Ct), $"{path} did not end");
            string Here(string tenant) => $"{path}, {tenant}, its activity";
            // (An application that failed has no OnStarting callbacks run: they belong to the answer that it did not give.)
            if (path != "/failed")
                expected.AddRange([$"{path} starting 1: {Here("the request's")}", $"{path} starting 2: {Here("the start's")}"]);
            expected.AddRange([$"{path} completed 1: {Here("the request's")}", $"{path} completed 2: {Here("the callback's")}", $"{path} completed 3: {Here("the callback's")}",
                $"{path} finished: in its scope", $"{path} stopped: {Here("the request's")}", $"{path} outlived: nothing"]);
        }
        Assert.Equal(string.Join('\n', expected), string.Join('\n', told));
    }

    /// <summary>
    /// What is in the flow of whoever starts the server is in none of its requests: a tenant's name that was set for the start, and its activity, which would be the parent of every request's. Each request begins in a flow of its own, whatever the one before it left.
    /// (Until 2027-01-02 the threads that run a worker's requests took the starter's flow with them.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task TheStartersFlowIsNoRequests(string server)
    {
        var found = new ConcurrentQueue<string>();
        using Activity start = new Activity("the start").Start();
        s_tenant.Value = "the starter's";
        await using WebApplication app = Made(server, builder => builder.Logging.AddProvider(new Finished(new ConcurrentQueue<string>())));
        app.Run(context =>
        {
            found.Enqueue($"{s_tenant.Value ?? "no tenant"}, {(Activity.Current is { } own ? own.Parent?.OperationName ?? own.ParentId ?? "no parent" : "no activity")}");
            s_tenant.Value = "the last request's";      // (no async method: it stays in the thread's flow, as far as the server lets it)
            context.Response.ContentLength = 0;
            return Task.CompletedTask;
        });
        await app.StartAsync(Ct);
        using (var connection = new RawConnection(PortOf(app)))
            for (int i = 0; i < 4; i++)
            {
                connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal(200, connection.ReadResponse().Status);
            }
        Assert.Equal(Enumerable.Repeat("no tenant, no parent", 4), found);
    }

    /// <summary>An application that lets nothing flow (ExecutionContext.SuppressFlow) is served like any other, again and again on one connection: there is no flow to go on in behind its task, nor behind its
    /// callback's.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task AnApplicationThatLetsNothingFlowIsServed(string server)
    {
        int suppressed = 0, completed = 0;
        await using WebApplication app = Made(server, _ => { });
        app.Run(context =>
        {
            context.Response.ContentLength = 0;
            context.Response.OnCompleted(() => { Interlocked.Increment(ref completed); return Task.CompletedTask; });
            context.Response.OnCompleted(Suppressed);
            return Suppressed();
        });
        await app.StartAsync(Ct);
        using (var connection = new RawConnection(PortOf(app)))
            for (int i = 0; i < 10; i++)
            {
                connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal(200, connection.ReadResponse().Status);
            }
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref completed) == 10, 10_000), $"{completed} of 10 requests came to their end");
        Assert.Equal(20, suppressed);

        // A task that somebody else ends, behind a call that keeps the flow from it. (Not an async method: that would put the flow back as it returns.)
        Task Suppressed()
        {
            if (!ExecutionContext.IsFlowSuppressed())
                ExecutionContext.SuppressFlow();
            Interlocked.Increment(ref suppressed);
            return Task.Delay(2);
        }
    }

    /// <summary>A timer of the server's own runs in nobody's flow, and whoever makes it keeps theirs as it was: one that flows goes on flowing, and one that was held back stays so.</summary>
    /// <param name="flows">Whether the maker's flow flows.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ATimerOfTheServersHasNoFlow(bool flows)
    {
        s_tenant.Value = "the maker's";
        AsyncFlowControl? held = flows ? null : ExecutionContext.SuppressFlow();
        try
        {
            string? found = "nobody's";
            using var ran = new ManualResetEventSlim();
            using Timer timer = FlowlessTimer.Create(_ =>
            {
                found = s_tenant.Value;
                ran.Set();
            }, this);
            Assert.Equal(!flows, ExecutionContext.IsFlowSuppressed());
            timer.Change(0, Timeout.Infinite);
            Assert.True(ran.Wait(20_000, Ct), "it never ran");
            Assert.Null(found);
        }
        finally
        {
            held?.Undo();
            s_tenant.Value = null;
        }
    }

    /// <summary>
    /// A stop is over when every request is, and not when the last answer has left: a callback that takes its time behind the answer has run to its end, and so has hosting's end of the request, while the application's services
    /// are still there. Kestrel's is so, whose connections close behind their last request. It waits for as long as hosting gives it: the few seconds that the server waits before it gives its memory up are not what ends it.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="awaits">Whether the application itself waits for something, so that its answer leaves from another thread.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", true), InlineData("inlined", true), InlineData("ring", true), InlineData("ringpool", true)]
    [InlineData("kestrel", false), InlineData("inlined", false), InlineData("ring", false), InlineData("ringpool", false)]
    public async Task AStopWaitsForWhatRunsBehindTheAnswers(string server, bool awaits)
    {
        TimeSpan patience = NativeServer.Patience;
        NativeServer.Patience = TimeSpan.FromMilliseconds(20);
        using var _ = new Restore(() => NativeServer.Patience = patience);
        var told = new ConcurrentQueue<string>();
        await using WebApplication app = Made(server, builder => builder.Services.AddSingleton<Audit>());
        app.Run(context =>
        {
            context.Response.ContentLength = 0;
            var audit = context.RequestServices.GetRequiredService<Audit>();
            context.Response.OnCompleted(async () =>
            {
                await Task.Delay(300);
                told.Enqueue(audit.IsGone ? "written to nothing" : "written");
            });
            return awaits ? Task.Delay(5) : Task.CompletedTask;
        });
        await app.StartAsync(Ct);
        using IDisposable listens = app.Services.GetRequiredService<DiagnosticListener>().Subscribe(new Ends(told)!);
        using (var connection = new RawConnection(PortOf(app)))
            for (int i = 0; i < 3; i++)
            {
                connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal(200, connection.ReadResponse().Status);
            }
        await app.StopAsync(Ct);
        told.Enqueue("stopped");
        await app.DisposeAsync();
        await Task.Delay(50, Ct);
        Assert.Equal("ended, ended, ended, stopped, written, written, written".Split(", ").Order(), told.Order());
        Assert.Equal("stopped", told.Last());
    }

    /// <summary>A stop that may not wait any longer does not: hosting's time for it is over, and a callback of the application's still is not.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task AStopWaitsNoLongerThanItMay(string server)
    {
        var goOn = new TaskCompletionSource();
        await using WebApplication app = Made(server, _ => { });
        app.Run(context =>
        {
            context.Response.ContentLength = 0;
            context.Response.OnCompleted(() => goOn.Task);
            return Task.CompletedTask;
        });
        await app.StartAsync(Ct);
        using (var connection = new RawConnection(PortOf(app)))
        {
            connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal(200, connection.ReadResponse().Status);
        }
        try
        {
            using var limit = new CancellationTokenSource(200);
            var clock = Stopwatch.StartNew();
            await app.StopAsync(limit.Token).WaitAsync(TimeSpan.FromSeconds(20), Ct);
            // (One that does not wait at all is over in some tens of milliseconds.)
            Assert.InRange(clock.ElapsedMilliseconds, 120, 15_000);
        }
        finally
        {
            goOn.SetResult();
        }
    }

    /// <summary>
    /// A request that the application got is answered, though the server stops in that moment: its answer leaves before its connection closes. Eight clients ask without a pause, on a connection for each request or on one
    /// for all; whoever comes too late is refused, or his connection ends without an answer, and then the application has not heard of him.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task WhoeverTheApplicationServedIsAnsweredThoughTheServerStops(string server)
    {
        for (int round = 0; round < 12; round++)
        {
            ConcurrentDictionary<string, bool> served = [], answered = [];
            await using WebApplication app = Made(server, _ => { });
            app.Run(context =>
            {
                served[context.Request.Path.Value!] = true;
                context.Response.ContentLength = 4;
                return context.Response.WriteAsync("done");
            });
            await app.StartAsync(Ct);
            int port = PortOf(app);
            bool keeps = round % 2 != 0;
            Task[] clients = [.. Enumerable.Range(0, 8).Select(client => Task.Factory.StartNew(() => AskOn(client), Ct, TaskCreationOptions.LongRunning, TaskScheduler.Default))];
            Assert.True(SpinWait.SpinUntil(() => answered.Count >= 40, 30_000), $"{answered.Count} answers in half a minute");
            await app.StopAsync(Ct);
            await Task.WhenAll(clients).WaitAsync(TimeSpan.FromSeconds(30), Ct);
            Assert.Equal("", string.Join(", ", served.Keys.Except(answered.Keys)));

            void AskOn(int client)
            {
                RawConnection? connection = null;
                for (int i = 0; ; i++)
                    try
                    {
                        connection ??= new RawConnection(port);
                        connection.Send($"GET /{client}-{i} HTTP/1.1\r\nHost: t\r\n{(keeps ? "" : "Connection: close\r\n")}\r\n");
                        answered[$"/{client}-{i}"] = connection.ReadResponse().Text == "done";
                        if (keeps)
                            continue;
                        connection.Dispose();
                        connection = null;
                    }
                    catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
                    {
                        return;
                    }
                    catch (Exception e) when (e is IOException or SocketException { SocketErrorCode: SocketError.ConnectionReset or SocketError.Shutdown or SocketError.ConnectionAborted })
                    {
                        connection?.Dispose();
                        connection = null;
                    }
            }
        }
    }

    /// <summary>A service that the application writes to behind its answers, and that is taken down with the others.</summary>
    private sealed class Audit : IDisposable
    {
        /// <summary>Whether it is taken down.</summary>
        public bool IsGone { get; private set; }

        /// <inheritdoc/>
        public void Dispose() => IsGone = true;
    }

    /// <summary>Puts something back at the end of a test.</summary>
    /// <param name="back">Does it.</param>
    internal sealed class Restore(Action back) : IDisposable
    {
        /// <inheritdoc/>
        public void Dispose() => back();
    }

    /// <summary>Hears of each request's end by hosting.</summary>
    /// <param name="told">Takes it.</param>
    private sealed class Ends(ConcurrentQueue<string> told) : IObserver<KeyValuePair<string, object?>>
    {
        /// <summary>An event.</summary>
        /// <param name="value">Its name, and what hosting tells of it.</param>
        public void OnNext(KeyValuePair<string, object?> value)
        {
            if (value.Key == "Microsoft.AspNetCore.Hosting.EndRequest")
                told.Enqueue("ended");
        }

        /// <inheritdoc/>
        public void OnError(Exception error) { }

        /// <inheritdoc/>
        public void OnCompleted() { }
    }

    /// <summary>An application on one of the servers, this one with one worker, not started yet.</summary>
    /// <param name="server">"kestrel", or this server's model.</param>
    /// <param name="also">What else the application needs.</param>
    /// <returns>The application.</returns>
    private static WebApplication Made(string server, Action<WebApplicationBuilder> also)
    {
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        also(builder);
        if (server == "kestrel")
        {
            builder.WebHost.UseKestrelCore().ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0));
            return builder.Build();
        }
        Platform.RequireLinuxX64();
        builder.WebHost.UseHttpAsm(options =>
        {
            options.Listen(IPAddress.Loopback, 0);
            options.Workers = 1;
            options.ExecutionModel = server == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
            options.OffloadToThreadPool = server == "ringpool";
        });
        return builder.Build();
    }

    /// <summary>The port that an application listens on.</summary>
    /// <param name="app">The application, started.</param>
    /// <returns>The port.</returns>
    private static int PortOf(WebApplication app) => new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port;

    /// <summary>Hears hosting's telemetry, as OpenTelemetry's instrumentation does, which passes over an event when there is no Activity.Current.</summary>
    /// <param name="told">Takes what the last event of a request finds.</param>
    private sealed class Stops(ConcurrentQueue<string> told) : IObserver<KeyValuePair<string, object?>>
    {
        /// <summary>An event.</summary>
        /// <param name="value">Its name, and the HttpContext.</param>
        public void OnNext(KeyValuePair<string, object?> value)
        {
            if (value.Key == "Microsoft.AspNetCore.Hosting.HttpRequestIn.Stop" && value.Value is HttpContext context)
                told.Enqueue($"{context.Request.Path} stopped: {((Func<string>)context.Items["told"]!)()}");
        }

        /// <inheritdoc/>
        public void OnError(Exception error) { }

        /// <inheritdoc/>
        public void OnCompleted() { }
    }

    /// <summary>A log that keeps hosting's line for each finished request, by whether it was written in the request's scope, by which a program's log finds the request that a line is of.</summary>
    /// <param name="told">Takes that.</param>
    private sealed class Finished(ConcurrentQueue<string> told) : ILoggerProvider, ISupportExternalScope, ILogger
    {
        /// <summary>The scopes that the logging of .NET's keeps.</summary>
        private IExternalScopeProvider _scopes = null!;

        /// <inheritdoc/>
        public void SetScopeProvider(IExternalScopeProvider scopeProvider) => _scopes = scopeProvider;

        /// <summary>One log for every category.</summary>
        /// <param name="categoryName">Not looked at.</param>
        /// <returns>This one.</returns>
        public ILogger CreateLogger(string categoryName) => this;

        /// <summary>Scopes are kept by .NET's logging.</summary>
        /// <typeparam name="TState">The scope's type.</typeparam>
        /// <param name="state">The scope.</param>
        /// <returns>Null.</returns>
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        /// <inheritdoc/>
        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

        /// <summary>Keeps the line of a finished request.</summary>
        /// <typeparam name="TState">What the line is made of.</typeparam>
        /// <param name="logLevel">Not looked at.</param>
        /// <param name="eventId">Not looked at.</param>
        /// <param name="state">What the line is made of, by which it is known.</param>
        /// <param name="exception">Not looked at.</param>
        /// <param name="formatter">Makes the line.</param>
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            // (The one line of hosting's that says how long a request took.)
            if (state is not IReadOnlyList<KeyValuePair<string, object?>> values || !values.Any(pair => pair.Key == "ElapsedMilliseconds"))
                return;
            string path = $"{values.First(pair => pair.Key == "Path").Value}";
            var scopes = new List<string>();
            _scopes.ForEachScope((scope, all) => all.Add($"{scope}"), scopes);
            told.Enqueue($"{path} finished: {(scopes.Exists(scope => scope.Contains($"RequestPath:{path}", StringComparison.Ordinal)) ? "in its scope" : "in no scope of its own")}");
        }

        /// <inheritdoc/>
        public void Dispose() { }
    }
}
