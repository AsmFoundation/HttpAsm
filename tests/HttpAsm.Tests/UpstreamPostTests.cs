using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M5's client, phase C0 (docs/DESIGN.md, section 7, "M5's client"): a server that never listens
/// (HTTPASM_SERVER_NO_LISTEN) runs workers whose only work is requests posted to them from any thread
/// (httpasm_upstream_post) - sent over each worker's pooled connections by phase G's upstream client and answered by
/// done() on the worker, with no exchange. Every test runs on both backends (tests/run-linux.sh).
/// </summary>
public sealed class UpstreamPostTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-ECANCELED: the server is not running, or it stopped with the request in flight.</summary>
    private const int Ecanceled = -125;

    /// <summary>-ECONNREFUSED: no member could take the request in its try window.</summary>
    private const int Econnrefused = -111;

    /// <summary>-ETIMEDOUT: the time for an answer passed.</summary>
    private const int Etimedout = -110;

    /// <summary>
    /// A server that never listens takes no way of delivering requests and nothing to serve them with: a handler, ring
    /// slots, a TLS or a QUIC configuration beside the flag is refused (-EINVAL), each a caller's mistake. Alone, it is
    /// created and started, and listens on no family.
    /// </summary>
    [Fact]
    public unsafe void ANoListenServerTakesNothingToServe()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(Einval, Create(o => o.Handler = 1));
        Assert.Equal(Einval, Create(o => o.RingSlots = 16));
        using HttpsConfig tls = HttpsServerTests.Config("p256", ["http/1.1"]);
        Assert.Equal(Einval, Create(o => o.Tls = tls.Pointer));
        using var tickets = new TlsTickets();
        using QuicServerConfig quic = H3ClientTests.ServerConfig(tickets);
        Assert.Equal(Einval, Create(b => quic.Options()(ref b.Options)));

        using var engine = new PostEngine(workers: 1, port: 8080);
        Assert.Equal(0u, Native.ServerListening(engine.Server));
        Assert.Equal(0, Native.ServerPort(engine.Server));             // the options' port is not read: nothing binds it
    }

    /// <summary>
    /// Requests posted from the test's thread reach the upstream and come back whole in done(): on a worker thread,
    /// never the poster's, never before the post returned, with no exchange (NULL); spread over the workers in turn.
    /// </summary>
    /// <remarks>
    /// In turn, as long as no connection idles: a request goes where one does. So nothing is answered before all ten are
    /// posted. Until 2026-12-29 each was answered at once, and on a machine whose processors were all busy each answer was
    /// there before the next post, ten times in a row: one worker had them all (CI 52397469163, the coverage build at v4).
    /// </remarks>
    [Fact]
    public void PostsRequestsAndAnswersThemOnTheWorkers()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var posted = new ManualResetEventSlim();
        using var upstream = new ScriptedUpstream(r =>
        {
            posted.Wait(ct);
            return UpstreamReply.Ok("hello " + r.Target);
        });
        using var engine = new PostEngine(workers: 2);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            for (int i = 0; i < 10; i++)
            {
                Assert.Equal(0, engine.Post(up, "GET", $"/{i}"));
            }

            posted.Set();
            PostEngine.Done[] done = engine.Wait(10);
            Assert.All(done, d =>
            {
                Assert.Equal(0, d.Error);
                Assert.Equal(200, d.Status);
                Assert.False(d.InPost);
                Assert.True(d.NoExchange);
                Assert.NotEqual(Environment.CurrentManagedThreadId, d.Thread);
            });
            Assert.Equal(Enumerable.Range(0, 10).Select(i => $"hello /{i}").Order(), done.Select(d => d.Body).Order());
            Assert.Equal(2, done.Select(d => d.Thread).Distinct().Count());     // both workers took their turns
        }
        finally
        {
            posted.Set();       // (a post that failed: the scripted server's threads wait otherwise, each for good)
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// One worker's requests, one after the other, take one upstream connection: kept alive between them, as an
    /// exchange's upstream requests are.
    /// </summary>
    [Fact]
    public void KeepsTheWorkersConnectionAlive()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            for (int i = 0; i < 5; i++)
            {
                Assert.Equal(0, engine.Post(up, "GET", "/"));
                Assert.Equal(200, engine.Wait(1)[0].Status);
            }

            Assert.Equal(1, upstream.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (M5's client, C5) A server that says how long it keeps an idle connection (Keep-Alive: timeout=N) finds it closed a second before that, so that no request meets its close. What it
    /// said last counts, and an answer that says nothing takes nothing back; the upstream's own keepalive_ms ends it sooner, never later. A second is none at all, and neither is max=0.
    /// </summary>
    /// <param name="said">The Keep-Alive of each answer to one request after the other, all over one connection ("-": none).</param>
    /// <param name="keepaliveMs">The upstream's own.</param>
    /// <param name="least">How many milliseconds behind its last answer the connection is there at least.</param>
    /// <param name="most">When it is gone; a machine that stands still for a second gets two more tries.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("timeout=3, max=5", 60_000, 2_000, 3_000)]
    [InlineData("timeout=60|timeout=2", 60_000, 1_000, 2_000)]
    [InlineData("timeout=2|-", 60_000, 1_000, 2_000)]
    [InlineData("timeout=2|timeout=30", 1_500, 1_500, 25_000)]
    [InlineData("timeout=1", 60_000, 0, 1_000)]
    [InlineData("-|timeout=1", 60_000, 0, 1_000)]
    [InlineData("timeout=9, max=0", 60_000, 0, 1_000)]
    public async Task LeavesAnIdleConnectionBeforeItsServerDoes(string said, uint keepaliveMs, int least, int most)
    {
        Platform.RequireLinuxX64();
        string[] words = said.Split('|');
        double lived = 0;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var gone = new TaskCompletionSource<double>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var upstream = new RawUpstream((socket, number) =>
            {
                long answered = 0;
                foreach (string word in words)
                {
                    RawUpstream.ReadHead(socket);
                    answered = Stopwatch.GetTimestamp();
                    socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n{(word == "-" ? "" : $"Keep-Alive: {word}\r\n")}\r\n{number}"));
                }

                if (socket.Receive(new byte[1]) == 0)
                {
                    gone.TrySetResult(Stopwatch.GetElapsedTime(answered).TotalMilliseconds);
                }
            });
            using var engine = new PostEngine(workers: 1);
            nint up = TestProxy.Upstream(upstream.Port, o => o with { KeepaliveMs = keepaliveMs });
            try
            {
                foreach (string _ in words)
                {
                    Assert.Equal(0, engine.Post(up, "GET", "/"));
                    Assert.Equal("1", engine.Wait(1)[0].Body);
                }

                await Task.WhenAny(gone.Task, Task.Delay(30_000, TestContext.Current.CancellationToken));
                Assert.True(gone.Task.IsCompleted, "the connection was kept");
                lived = await gone.Task;
            }
            finally
            {
                Native.UpstreamDestroy(up);
            }

            Assert.True(lived >= least - 20, $"closed after {lived:F0} ms");     // (the worker's clock is up to a tick behind)
            if (lived < most)
            {
                return;
            }
        }

        Assert.Fail($"closed after {lived:F0} ms, three times");
    }

    /// <summary>
    /// A member that refuses every dial fails the request in done() with ECONNREFUSED (<see cref="DialError"/>) once its try window passed; the
    /// upstream reference the post took is released (the caller's own release frees it).
    /// </summary>
    [Fact]
    public void FailsARequestNoMemberTakes()
    {
        Platform.RequireLinuxX64();
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { TryDurationMs = 300, FailDurationMs = 100 });
        try
        {
            Assert.Equal(0, engine.Post(up, "GET", "/"));
            PostEngine.Done done = engine.Wait(1)[0];
            Assert.Equal(DialError.Of(Econnrefused), done.Error);
            Assert.Equal(-1, done.Status);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// (M5's client, C5) Why no member took a request in its time is told, for one kind may be asked elsewhere at once and the other is only busy. A member that refused a dial and rests for longer than the request may wait is a dial that
    /// failed (<see cref="DialError"/>): for the request whose dial it was, and for the next one, which finds the member resting and dials nothing. A member whose one connection is taken up by an answer that goes on is none: -ETIMEDOUT as
    /// it is, and once the time for an answer has passed rather than the shorter one for finding a member.
    /// </summary>
    [Fact]
    public void TellsARestingMemberFromAFullOne()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n"u8);
            for (int i = 0; i < 15; i++)
            {
                Pause.AtLeast(150);                                         // (each octet well within the time for an answer, all of them far beyond it)
                socket.Send("."u8);
            }

            RawUpstream.WaitForClose(socket);
        });
        using var engine = new PostEngine(workers: 1);
        nint resting = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { TryDurationMs = 100, FailDurationMs = 20_000 });
        nint full = TestProxy.Upstream(origin.Port, o => o with { MaxConnections = 1, TryDurationMs = 100, ResponseTimeoutMs = 800 });
        try
        {
            Assert.Equal(0, engine.Post(resting, "GET", "/"));
            Assert.Equal((DialError.Of(Econnrefused), -1), Told(engine.Wait(1)[0]));
            Assert.Equal(0, engine.Post(resting, "GET", "/"));
            Assert.Equal((DialError.Of(Econnrefused), -1), Told(engine.Wait(1)[0]));    // (no dial of its own: what it is told is why the member rests)

            Assert.Equal(0, engine.Post(full, "GET", "/long"));
            Assert.Equal(0, engine.Post(full, "GET", "/waits"));
            PostEngine.Done[] both = engine.Wait(2);
            Assert.Equal((Etimedout, -1), Told(both[0]));                   // the one that waited, while the other's answer still came
            Assert.Equal((0, 200), Told(both[1]));
            Assert.Equal(new string('.', 15), both[1].Body);
        }
        finally
        {
            Native.UpstreamDestroy(resting);
            Native.UpstreamDestroy(full);
        }

        static (int Error, int Status) Told(PostEngine.Done done) => (done.Error, done.Status);
    }

    /// <summary>
    /// (M5's client, C5) A request that waited for the one connection it may have was tried nowhere, however long that took: where the server closes that connection just as the request comes over it, it goes over another. (Until 2026-12-25 it failed
    /// where it had waited longer than the try window.)
    /// </summary>
    [Fact]
    public void GoesAgainHoweverLongItWaitedForAConnection()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawUpstream((socket, number) =>
        {
            RawUpstream.ReadHead(socket);
            if (number > 1)
            {
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext"u8);
                RawUpstream.WaitForClose(socket);
                return;
            }

            Pause.AtLeast(1_500);
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nheld"u8);
            RawUpstream.ReadHead(socket);                                   // (and the connection closes without a word)
        });
        using var engine = new PostEngine(workers: 1);
        nint upstream = TestProxy.Upstream(origin.Port, o => o with { MaxConnections = 1, TryDurationMs = 1_000 });     // (what lies between the second request and its server's close has to fit in, on a busy machine too)
        try
        {
            Assert.Equal(0, engine.Post(upstream, "GET", "/held"));
            Assert.Equal(0, engine.Post(upstream, "GET", "/waits"));
            PostEngine.Done[] both = engine.Wait(2);
            Assert.Equal([(0, 200, "held"), (0, 200, "next")], both.Select(done => (done.Error, done.Status, done.Body)));
            Assert.Equal(2, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The server's stop ends every posted request it finds, each in its done() - none left waiting, none lost: the
    /// request in flight that the upstream never answers gets -ECANCELED when the worker ends (after the stop's grace);
    /// one posted while the stop runs is taken and ended at once (the worker is stopping: ha_up_posted); one a done()
    /// posts during the worker's end lands on its stack, still open, and is ended there (ha_up_free's last step); one
    /// posted after that finds the stack closed and is refused - -ECANCELED returned, done() never called.
    /// </summary>
    /// <param name="credentials">(C5) The requests have an Authorization: their octets are wiped before they are freed, on both of these ways too
    /// (tests/native/leftovers looks for what stays).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CancelsWhatTheStopFinds(bool credentials)
    {
        Platform.RequireLinuxX64();
        using var fast = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var quiet = new ScriptedUpstream(_ => UpstreamReply.Quiet);
        var engine = new PostEngine(workers: 1);
        // A long keep-alive: the fast upstream's connection stays idle until the stop closes it (ha_up_stop), which
        // is how this test learns that the worker is stopping.
        nint upFast = TestProxy.Upstream(fast.Port, o => o with { KeepaliveMs = 60_000 });
        nint upQuiet = TestProxy.Upstream(quiet.Port);
        (string, string)[] fields = credentials ? [("Authorization", "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==")] : [];
        engine.RepostFields = fields;
        try
        {
            Assert.Equal(0, engine.Post(upFast, "GET", "/warm", fields));
            Assert.Equal(200, engine.Wait(1)[0].Status);
            Assert.Equal(0, engine.Post(upQuiet, "GET", "/never", fields));
            Assert.True(SpinWait.SpinUntil(() => quiet.Requests.Count == 1, 10_000));
            Task stop = Task.Run(() => Native.ServerStop(engine.Server), TestContext.Current.CancellationToken);
            Assert.True(SpinWait.SpinUntil(() => fast.PeerCloses == 1, 10_000), "the stop never closed the idle connection");

            // Posted while the stop runs (its grace holds the worker for the quiet request): taken and ended at once;
            // its done() posts once more, and that one is taken and ended the same way.
            engine.RepostUpstream = upFast;
            Interlocked.Exchange(ref engine.RepostBudget, 1);
            Assert.Equal(0, engine.Post(upFast, "GET", "/during", fields));
            Assert.All(engine.Wait(2), d => Assert.Equal(Ecanceled, d.Error));
            Assert.Equal(new[] { 0 }, engine.Reposts.ToArray());

            // The worker's end: the quiet request's done() hears -ECANCELED and posts again - onto the stack, still
            // open, where the end's last step finds and ends it; that one's done() posts again after the stack closed:
            // refused, its done() never called.
            Interlocked.Exchange(ref engine.RepostBudget, 2);
            await stop.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);   // (a TimeoutException: it never ended)
            Assert.All(engine.Wait(2), d => Assert.Equal(Ecanceled, d.Error));
            Assert.Equal(new[] { 0, 0, Ecanceled }, engine.Reposts.ToArray());
            Assert.Equal(5, engine.Finished.Count);                         // warm, during, its repost, never, its repost
            Assert.Equal(["/warm"], fast.Requests.Select(r => r.Target));   // nothing posted in the stop was sent
        }
        finally
        {
            engine.Dispose();
            Native.UpstreamDestroy(upFast);
            Native.UpstreamDestroy(upQuiet);
        }
    }

    /// <summary>
    /// A stopped server refuses posts at once (-ECANCELED, nothing posted, no done()), and a start carries them again:
    /// the stop closed every worker's stack as the worker ended, and the start opens each before its thread runs.
    /// </summary>
    [Fact]
    public void RefusesPostsWhileStoppedAndCarriesThemAfterAStart()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("ok " + r.Target));
        using var engine = new PostEngine(workers: 2);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            Assert.Equal(0, engine.Post(up, "GET", "/before"));
            Assert.Equal("ok /before", engine.Wait(1)[0].Body);
            Native.ServerStop(engine.Server);
            Assert.Equal(Ecanceled, engine.Post(up, "GET", "/stopped"));
            Assert.Equal(0, Native.ServerStart(engine.Server));
            for (int i = 0; i < 4; i++)
            {
                Assert.Equal(0, engine.Post(up, "GET", $"/after{i}"));
            }

            Assert.All(engine.Wait(4), d => Assert.Equal(200, d.Status));
            Assert.Equal(5, engine.Finished.Count);                         // the refused post never reached done()
            Assert.DoesNotContain(upstream.Requests, r => r.Target == "/stopped");
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// Posts racing a stop from several threads: every post that returned 0 reaches done() exactly once (answered, or
    /// -ECANCELED), every refused one (-ECANCELED returned) never does - none lost, none twice. The stop comes while
    /// the posters run, so their posts meet each of its moments: before it, in its grace, at the workers' end and after.
    /// </summary>
    [Fact]
    public async Task LosesNoPostRacingTheStop()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var engine = new PostEngine(workers: 2);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            int accepted = 0;
            int refused = 0;
            using var go = new ManualResetEventSlim();
            Task[] posters = [.. Enumerable.Range(0, 4).Select(_ => Task.Factory.StartNew(() =>
            {
                go.Wait();
                while (true)
                {
                    // At most 64 posts on their way across the posters, as callers awaiting their answers keep it: an
                    // unbounded loop posts far faster than an upstream answers, and its backlog (a block and a record
                    // natively, a Done each here) ran this test out of 31 GB of memory.
                    while (Volatile.Read(ref accepted) - engine.Finished.Count > 64)
                    {
                        Thread.Yield();
                    }

                    int result = engine.Post(up, "GET", "/race");
                    if (result == 0)
                    {
                        Interlocked.Increment(ref accepted);
                        continue;
                    }

                    Assert.Equal(Ecanceled, result);
                    Interlocked.Increment(ref refused);
                    return;                                                 // refused: the server stopped
                }
            }, TestContext.Current.CancellationToken, TaskCreationOptions.LongRunning, TaskScheduler.Default))];
            go.Set();
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref accepted) >= 200, 20_000));
            Native.ServerStop(engine.Server);
            await Task.WhenAll(posters).WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
            Assert.Equal(4, refused);
            // Every accepted post's done() ran before its worker ended, so before the stop returned.
            Assert.Equal(accepted, engine.Finished.Count);
            Assert.All(engine.Finished, d => Assert.True(d.Error is 0 or Ecanceled, $"done() heard {d.Error}"));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A posted body leaves framed as an exchange's would (up_prepare, which httpasm_exchange_send shares): its
    /// Content-Length from its length, its octets after the head; a POST, PUT or PATCH without one says
    /// Content-Length: 0 (RFC 9110 8.6: methods that define content), a GET none - and (C5) any method says it whose
    /// caller says that there is content, of no octets (HTTPASM_REQUEST_CONTENT_LENGTH): no octets, whatever the request
    /// says in its own content_length, or the server would wait for them.
    /// </summary>
    [Fact]
    public void FramesAPostedBodyAsAnExchangesWould()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok(Encoding.Latin1.GetString(r.Body)));
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            byte[] body = Encoding.Latin1.GetBytes("posted body");
            Assert.Equal(0, engine.PostRaw(engine.Server, up, "POST", "/body", body, (nuint)body.Length));
            Assert.Equal("posted body", engine.Wait(1)[0].Body);
            Assert.Equal(0, engine.Post(up, "POST", "/empty"));
            Assert.Equal(200, engine.Wait(1)[0].Status);
            Assert.Equal(0, engine.Post(up, "PUT", "/put"));
            Assert.Equal(0, engine.Post(up, "PATCH", "/patch"));
            Assert.Equal(0, engine.Post(up, "GET", "/get"));
            Assert.Equal(0, engine.PostFlagged(up, "DELETE", "/delete", Abi.RequestContentLength, claimed: 5));
            Assert.All(engine.Wait(4), d => Assert.Equal(200, d.Status));
            UpstreamRequest[] seen = [.. upstream.Requests];
            Assert.Equal("11", seen[0].Header("Content-Length"));
            Assert.Equal("0", seen[1].Header("Content-Length"));
            Assert.Empty(seen[1].Body);
            Assert.Equal("0", seen.Single(r => r.Target == "/put").Header("Content-Length"));
            Assert.Equal("0", seen.Single(r => r.Target == "/patch").Header("Content-Length"));
            Assert.Null(seen.Single(r => r.Target == "/get").Header("Content-Length"));
            Assert.Equal("0", seen.Single(r => r.Target == "/delete").Header("Content-Length"));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// What cannot be posted is refused at once with nothing posted and no done() call: a NULL server, upstream,
    /// request or done, a body pointer missing for its length (-EINVAL), a server not started (-ECANCELED), a request
    /// the writer refuses (-HTTPASM_ERROR_*, a field value with a CR).
    /// </summary>
    [Fact]
    public unsafe void RefusesWhatCannotBePosted()
    {
        Platform.RequireLinuxX64();
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(1);
        try
        {
            Assert.Equal(Einval, engine.PostRaw(0, up, "GET", "/", null, 0));
            Assert.Equal(Einval, engine.PostRaw(engine.Server, 0, "GET", "/", null, 0));
            Assert.Equal(Einval, engine.PostRaw(engine.Server, up, "POST", "/", null, 5));
            // No request, and no done (a request in hand, so only the callback is missing).
            byte[] text = "GET/"u8.ToArray();
            fixed (byte* t = text)
            {
                var request = new HttpRequest { Method = t, MethodLength = 3, Target = t + 3, TargetLength = 1 };
                Assert.Equal(Einval, Native.UpstreamPost(engine.Server, up, null, null, 0, 1, 0));
                Assert.Equal(Einval, Native.UpstreamPost(engine.Server, up, &request, null, 0, 0, 0));
            }

            Assert.True(engine.Post(up, "GET", "/", ("X-Bad", "a\rb")) < 0);
            using var idle = new PostEngine(workers: 1, start: false);
            Assert.Equal(Ecanceled, idle.Post(up, "GET", "/"));
            Assert.Empty(engine.Finished);
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>The httpasm_server_create answer for a no-listen server's options as changed.</summary>
    /// <param name="change">Changes the options after the flag is set.</param>
    /// <returns>0 when created (the server is then freed), else the error.</returns>
    private static unsafe int Create(Action<ServerOptionsBox> change)
    {
        var box = new ServerOptionsBox { Options = new ServerOptions { Flags = ServerIo.NoListen, Workers = 1 } };
        change(box);
        ServerOptions o = box.Options;
        int error = 0;
        nint server = Native.ServerCreate(&o, &error);
        Native.ServerDestroy(server);
        return server != 0 ? 0 : error;
    }
}

/// <summary>A box for <see cref="ServerOptions"/> a lambda may change (a struct with fixed buffers is no ref local in a
/// lambda).</summary>
internal sealed class ServerOptionsBox
{
    /// <summary>The options.</summary>
    public ServerOptions Options;

    /// <summary>The handler, set through the box.</summary>
    public nint Handler { set => Options.Handler = value; }

    /// <summary>Ring delivery's slots, set through the box.</summary>
    public uint RingSlots { set => Options.RingSlots = value; }

    /// <summary>The TLS configuration, set through the box.</summary>
    public nint Tls { set => Options.Tls = value; }
}

/// <summary>
/// A server that never listens and a poster: posts requests to its workers (httpasm_upstream_post) and keeps each
/// done() call's outcome - its thread, whether it came inside the post, the error, the status and body, whether the
/// exchange was NULL. Its GCHandle is done's context.
/// </summary>
internal sealed unsafe class PostEngine : IDisposable
{
    /// <summary>What one done() saw.</summary>
    /// <param name="Thread">The managed thread it ran on.</param>
    /// <param name="InPost">True when it ran inside httpasm_upstream_post (never allowed).</param>
    /// <param name="Error">0, or the failure.</param>
    /// <param name="Status">The answer's status, or -1 without an answer.</param>
    /// <param name="Body">The answer's body (Latin-1), or "".</param>
    /// <param name="NoExchange">True when its exchange argument was NULL (a posted request's).</param>
    /// <param name="Tag">The tag of a request posted with a context of its own (<see cref="PostTagged"/>), 0 for one
    /// posted with the engine's.</param>
    internal sealed record Done(int Thread, bool InPost, int Error, int Status, string Body, bool NoExchange, int Tag = 0);

    /// <summary>(C1) A request's own done() context - what httpasm_upstream_cancel names - pointing back at the
    /// engine.</summary>
    /// <param name="Engine">The engine that posted it.</param>
    /// <param name="Tag">The test's name for it, in its <see cref="Done"/>.</param>
    private sealed record Tagged(PostEngine Engine, int Tag);

    /// <summary>The contexts of <see cref="PostTagged"/>'s requests, freed at <see cref="Dispose"/> - never sooner, so a
    /// test may cancel one after its done() ran (a context the library no longer holds).</summary>
    private readonly List<GCHandle> tagged = [];

    /// <summary>Set while this thread is inside httpasm_upstream_post: done must never see it.</summary>
    [ThreadStatic]
    private static bool inPost;

    /// <summary>This object's handle, done's context.</summary>
    private GCHandle self;

    /// <summary>Creates the server (HTTPASM_SERVER_NO_LISTEN, the workers given) and starts it unless told not to.</summary>
    /// <param name="workers">Worker threads.</param>
    /// <param name="start">False to leave it created, not started (a post then gets -ECANCELED).</param>
    /// <param name="port">The options' port: a server that never listens must not read it (0 by default).</param>
    /// <exception cref="InvalidOperationException">The server could not be created or started.</exception>
    public PostEngine(uint workers, bool start = true, ushort port = 0)
    {
        var o = new ServerOptions { Flags = (ushort)(ServerIo.NoListen | (TestServer.UringRun ? ServerIo.AskUring : 0)), Workers = workers, Port = port };
        int error = 0;
        Server = Native.ServerCreate(&o, &error);
        if (Server == 0)
        {
            throw new InvalidOperationException($"httpasm_server_create: {error}");
        }

        if (start && Native.ServerStart(Server) is var started and not 0)
        {
            Native.ServerDestroy(Server);
            throw new InvalidOperationException($"httpasm_server_start: {started}");
        }

        self = GCHandle.Alloc(this);
    }

    /// <summary>The native server.</summary>
    public nint Server { get; private set; }

    /// <summary>Every done() call so far, in order.</summary>
    public ConcurrentQueue<Done> Finished { get; } = new();

    /// <summary>
    /// How many more times a done() that hears -ECANCELED posts again (a GET of /again to <see cref="RepostUpstream"/>,
    /// from the worker, inside done()): each one decrements it, and at 0 or below none does. A field, for Interlocked.
    /// </summary>
    public int RepostBudget;

    /// <summary>Where a done() posts again (0: never).</summary>
    public nint RepostUpstream { get; set; }

    /// <summary>(C5) The fields of what a done() posts again; none by default. Set before <see cref="RepostUpstream"/>: the worker reads both.</summary>
    public (string Name, string Value)[] RepostFields { get; set; } = [];

    /// <summary>What each post again made from a done() returned, in order.</summary>
    public ConcurrentQueue<int> Reposts { get; } = new();

    /// <summary>
    /// Runs inside every done(), on the worker, after the outcome is recorded - a test's hold on the worker at that
    /// moment (a pause, a post made there). An exception it throws is kept in <see cref="AfterDoneFailures"/>, never
    /// let into the worker.
    /// </summary>
    public Action<Done>? AfterDone { get; set; }

    /// <summary>Every exception <see cref="AfterDone"/> threw: a test asserts it empty.</summary>
    public ConcurrentQueue<Exception> AfterDoneFailures { get; } = new();

    /// <summary>Posts a request: method, target, Host "post.test", the fields given, no body.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="fields">Extra fields.</param>
    /// <returns>httpasm_upstream_post's result.</returns>
    public int Post(nint upstream, string method, string target, params (string Name, string Value)[] fields) =>
        PostRaw(Server, upstream, method, target, null, 0, fields);

    /// <summary>Posts with every argument the caller's: a server or upstream may be 0, a body pointer missing.</summary>
    /// <param name="server">The server (0 for a NULL).</param>
    /// <param name="upstream">The upstream (0 for a NULL).</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="body">The body, or null (with a length: a missing pointer).</param>
    /// <param name="length">The body's length as given.</param>
    /// <param name="fields">Extra fields.</param>
    /// <returns>httpasm_upstream_post's result.</returns>
    public int PostRaw(nint server, nint upstream, string method, string target, byte[]? body, nuint length,
        params (string Name, string Value)[] fields) => PostCore(server, upstream, method, target, body, length, 0, fields);

    /// <summary>(C1) Posts with a done() context of the request's own - the key httpasm_upstream_cancel takes - lent
    /// or copied.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="tag">The request's name in its <see cref="Done"/>.</param>
    /// <param name="context">Its context, for <see cref="Cancel"/>.</param>
    /// <param name="body">A body (pinned, when lent), or null.</param>
    /// <param name="lent">True to lend the body (httpasm_upstream_post_borrowed).</param>
    /// <returns>The post's result.</returns>
    public int PostTagged(nint upstream, string method, string target, int tag, out nint context, byte[]? body = null, bool lent = false)
    {
        GCHandle handle = GCHandle.Alloc(new Tagged(this, tag));
        lock (tagged)
        {
            tagged.Add(handle);
        }

        context = GCHandle.ToIntPtr(handle);
        return PostCore(Server, upstream, method, target, body, (nuint)(body?.Length ?? 0), 0, [], lent, context);
    }

    /// <summary>(C1) httpasm_upstream_cancel on this engine's server.</summary>
    /// <param name="context">The request's context (<see cref="PostTagged"/>'s), or any other.</param>
    /// <returns>Its result.</returns>
    public int Cancel(nint context) => Native.UpstreamCancel(Server, context);

    /// <summary>(C1's write side) Posts with the body lent (httpasm_upstream_post_borrowed): the worker sends it from
    /// the array itself, so the array must stay where it is and unchanged until done() - give a pinned one
    /// (GC.AllocateArray with pinned) and keep it referenced until the outcome came.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="body">The body: a pinned array, or null with a length 0.</param>
    /// <param name="fields">Extra fields.</param>
    /// <returns>httpasm_upstream_post_borrowed's result.</returns>
    public int PostLent(nint upstream, string method, string target, byte[]? body, params (string Name, string Value)[] fields) =>
        PostCore(Server, upstream, method, target, body, (nuint)(body?.Length ?? 0), 0, fields, lent: true);

    /// <summary>Posts a bodyless request with the request flags given (HTTPASM_REQUEST_*: of a caller's the writer keeps
    /// HTTPASM_REQUEST_CLOSE and HTTPASM_REQUEST_CONTENT_LENGTH, and an expectation where there is content).</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="flags">The request's flags.</param>
    /// <param name="claimed">What the request itself says its content's length is (httpasm_request.content_length), which a post does not go by.</param>
    /// <returns>httpasm_upstream_post's result.</returns>
    public int PostFlagged(nint upstream, string method, string target, uint flags, ulong claimed = 0) =>
        PostCore(Server, upstream, method, target, null, 0, flags, [], claimed: claimed);

    /// <summary>Posts with every argument the caller's, the request's flags included.</summary>
    /// <param name="server">The server (0 for a NULL).</param>
    /// <param name="upstream">The upstream (0 for a NULL).</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The target.</param>
    /// <param name="body">The body, or null (with a length: a missing pointer).</param>
    /// <param name="length">The body's length as given.</param>
    /// <param name="flags">The request's flags (HTTPASM_REQUEST_*).</param>
    /// <param name="fields">Extra fields.</param>
    /// <param name="lent">True to lend the body (httpasm_upstream_post_borrowed): the caller keeps it pinned until done().</param>
    /// <param name="context">done()'s context: the engine's own (0), or a request's (<see cref="PostTagged"/>).</param>
    /// <param name="claimed">The request's own content_length, beside <paramref name="length"/>.</param>
    /// <returns>The post's result.</returns>
    private int PostCore(nint server, nint upstream, string method, string target, byte[]? body, nuint length, uint flags,
        (string Name, string Value)[] fields, bool lent = false, nint context = 0, ulong claimed = 0)
    {
        if (context == 0)
        {
            context = GCHandle.ToIntPtr(self);
        }

        const string authority = "post.test";
        byte[] text = Encoding.Latin1.GetBytes(method + target + authority + string.Concat(fields.Select(f => f.Name + f.Value)));
        HttpField* records = stackalloc HttpField[Math.Max(fields.Length, 1)];
        fixed (byte* t = text)
        fixed (byte* b = body)
        {
            byte* at = t;
            var request = new HttpRequest
            {
                Method = at, MethodLength = (uint)method.Length,
                Target = at + method.Length, TargetLength = (uint)target.Length,
                Authority = at + method.Length + target.Length, AuthorityLength = (uint)authority.Length,
                Fields = records, FieldCount = (uint)fields.Length, Flags = flags, ContentLength = claimed,
            };
            at += method.Length + target.Length + authority.Length;
            for (int i = 0; i < fields.Length; i++)
            {
                records[i] = new HttpField { Name = at, NameLength = (uint)fields[i].Name.Length, Value = at + fields[i].Name.Length, ValueLength = (uint)fields[i].Value.Length };
                at += fields[i].Name.Length + fields[i].Value.Length;
            }

            inPost = true;
            try
            {
                var done = (nint)(delegate* unmanaged[Cdecl]<nint, nint, ClientResponse*, int, void>)&OnDone;
                return lent
                    ? Native.UpstreamPostBorrowed(server, upstream, &request, b, length, done, context)
                    : Native.UpstreamPost(server, upstream, &request, b, length, done, context);
            }
            finally
            {
                inPost = false;
            }
        }
    }

    /// <summary>Waits until done() ran for this many requests in all, and returns the newest of them.</summary>
    /// <param name="count">How many new outcomes to wait for (counted from the last wait).</param>
    /// <returns>Those outcomes, oldest first.</returns>
    public Done[] Wait(int count)
    {
        int want = taken + count;
        Assert.True(SpinWait.SpinUntil(() => Finished.Count >= want, 20_000), $"done() ran {Finished.Count} times, {want} awaited");
        Done[] all = [.. Finished];
        Done[] these = all[taken..want];
        taken = want;
        return these;
    }

    /// <summary>The outcomes <see cref="Wait"/> has returned so far.</summary>
    private int taken;

    /// <summary>Stops and frees the server: requests in flight end with -ECANCELED in their done(). Idempotent.</summary>
    public void Dispose()
    {
        if (Server != 0)
        {
            Native.ServerDestroy(Server);
            Server = 0;
        }

        if (self.IsAllocated)
        {
            self.Free();
        }

        foreach (GCHandle handle in tagged)
        {
            handle.Free();
        }

        tagged.Clear();
    }

    /// <summary>
    /// done(): posts again when the budget says so (a cancelled request's, <see cref="RepostBudget"/>), then records the
    /// outcome - in that order, so once a test sees a done() recorded, its decision to post again is made. Runs on the
    /// worker that carried the request. Never throws: an exception escaping into the worker would end the process (an
    /// assertion would too, so none is made here).
    /// </summary>
    /// <param name="context">The engine's GCHandle.</param>
    /// <param name="exchange">NULL for a posted request.</param>
    /// <param name="response">The answer, or null.</param>
    /// <param name="error">0, or the failure.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnDone(nint context, nint exchange, ClientResponse* response, int error)
    {
        object target = GCHandle.FromIntPtr(context).Target!;
        (PostEngine engine, int tag) = target is Tagged t ? (t.Engine, t.Tag) : ((PostEngine)target, 0);
        bool wasInPost = inPost;                                    // read before a post again sets and clears it
        if (error == -125 && engine.RepostUpstream != 0 && Interlocked.Decrement(ref engine.RepostBudget) >= 0)
        {
            engine.Reposts.Enqueue(engine.Post(engine.RepostUpstream, "GET", "/again", engine.RepostFields));
        }

        string body = response is null || response->BodyLength == 0 ? "" : Encoding.Latin1.GetString(response->Body, (int)response->BodyLength);
        var done = new Done(Environment.CurrentManagedThreadId, wasInPost, error, response is null ? -1 : response->Head.Status, body, exchange == 0, tag);
        engine.Finished.Enqueue(done);
        try
        {
            engine.AfterDone?.Invoke(done);
        }
        catch (Exception e)
        {
            engine.AfterDoneFailures.Enqueue(e);
        }
    }
}
