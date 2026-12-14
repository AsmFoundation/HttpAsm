using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1; the owner's pick of 2026-12-14, "Cancel in the worker, now") httpasm_upstream_cancel: a posted
/// request ends early wherever it is - waiting for a connection (the wait's order kept, its tick gone with its last
/// request), dialing, sending a lent body into a full socket, awaiting its answer - its connection closed so the
/// upstream sees it cut short, and its place taken by a request waiting for room; done() hears -ECANCELED within the
/// worker's next turn. A request it does not find - answered already, never posted, a server exchange's - is left as
/// it is; its refusals. Every request here is posted with a context of its own (PostEngine.PostTagged), the cancel's
/// key. Each test runs on both backends (tests/run-linux.sh).
/// </summary>
public sealed class UpstreamCancelTests
{
    /// <summary>-ECANCELED.</summary>
    private const int Ecanceled = -125;

    /// <summary>-ETIMEDOUT.</summary>
    private const int Etimedout = -110;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>How soon a cancelled request's done() must come: the worker's next turn, far under any timeout the
    /// requests here could meet first (the response timeout is 30 s, the dial's 3 s).</summary>
    private const int Prompt = 2_000;

    /// <summary>Waits until a condition holds, or fails the test.</summary>
    /// <param name="condition">The condition.</param>
    /// <param name="what">What was awaited, for the failure.</param>
    private static void Until(Func<bool> condition, string what) =>
        Assert.True(SpinWait.SpinUntil(condition, 10_000), $"waited 10 s for {what}");

    /// <summary>
    /// A request awaiting its answer from an upstream that reads it and never answers: cancelled once the upstream has
    /// it, its done() hears -ECANCELED at once, and the upstream reads the end of the connection - closed, not kept
    /// busy until the response timeout.
    /// </summary>
    [Fact]
    public void EndsARequestAwaitingItsAnswer()
    {
        Platform.RequireLinuxX64();
        using var arrived = new ManualResetEventSlim();
        using var closed = new ManualResetEventSlim();
        using var upstream = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            arrived.Set();
            RawUpstream.WaitForClose(socket);                                   // reads until the end: the close
            closed.Set();
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            Assert.Equal(0, engine.PostTagged(up, "GET", "/quiet", 1, out nint context));
            Assert.True(arrived.Wait(10_000, TestContext.Current.CancellationToken), "the request never reached the upstream");
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, engine.Cancel(context));
            PostEngine.Done done = engine.Wait(1)[0];
            Assert.Equal((Ecanceled, 1), (done.Error, done.Tag));
            Assert.True(clock.ElapsedMilliseconds < Prompt, $"done() came after {clock.ElapsedMilliseconds} ms");
            Assert.True(closed.Wait(10_000, TestContext.Current.CancellationToken), "the upstream never read the connection's end");
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// Requests waiting for a connection (one allowed, held by a request the upstream never answers), each cancelled in
    /// a place of its own: the middle one (a request before it, one after), the last (the one before becomes the tail),
    /// then the first and only, which leaves the wait empty - its tick goes too: a tick left with no request would wake
    /// the loop at once, forever. A cancel of a context no request has passes the held connection's request by. done()
    /// hears -ECANCELED for each cancelled one, in the order cancelled; a request posted after them still waits, and
    /// goes once the held request is cancelled too and its connection closed: the wait's list stayed whole.
    /// </summary>
    [Fact]
    public void EndsRequestsWaitingForAConnectionInAnyPlace()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => r.Target == "/quiet" ? UpstreamReply.Quiet : UpstreamReply.Ok("ok " + r.Target));
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port, o => o with { MaxConnections = 1 });
        try
        {
            Assert.Equal(0, engine.PostTagged(up, "GET", "/quiet", 1, out nint held));
            Until(() => upstream.Requests.Count == 1, "the first request at the upstream");
            Assert.Equal(0, engine.PostTagged(up, "GET", "/b", 2, out nint b));
            Assert.Equal(0, engine.PostTagged(up, "GET", "/c", 3, out nint c));
            Assert.Equal(0, engine.PostTagged(up, "GET", "/d", 4, out nint d));

            foreach ((nint context, int tag) in new[] { (c, 3), (d, 4), (b, 2) })
            {
                Assert.Equal(0, engine.Cancel(context));
                PostEngine.Done cancelled = engine.Wait(1)[0];
                Assert.Equal((Ecanceled, tag), (cancelled.Error, cancelled.Tag));
            }

            Assert.Equal(0, engine.PostTagged(up, "GET", "/e", 5, out _));
            Assert.Equal(0, engine.Cancel(unchecked((nint)0x5150)));          // finds /e waiting, /quiet on the connection
            Pause.AtLeast(100);
            Assert.Single(upstream.Requests);                                   // /e waits: the one connection is held
            Assert.Equal(0, engine.Cancel(held));
            PostEngine.Done[] ends = engine.Wait(2);
            Assert.Equal((Ecanceled, 1), (ends[0].Error, ends[0].Tag));
            Assert.Equal((0, "ok /e", 5), (ends[1].Error, ends[1].Body, ends[1].Tag));
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A lent body of 16 MiB to an upstream that reads nothing: the socket fills, the request waits for room - and a
    /// cancel ends it there, done() hearing -ECANCELED at once, after which the body is the caller's again.
    /// </summary>
    [Fact]
    public void EndsALentBodyStuckInAFullSocket()
    {
        Platform.RequireLinuxX64();
        using var held = new ManualResetEventSlim();
        using var upstream = new RawUpstream((socket, _) =>
        {
            held.Wait(10_000);                                                 // reads nothing until the test ends
            RawUpstream.WaitForClose(socket);
        });
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            byte[] body = GC.AllocateArray<byte>(16 * 1024 * 1024, pinned: true);
            Assert.Equal(0, engine.PostTagged(up, "POST", "/stuck", 1, out nint context, body, lent: true));
            Until(() => upstream.Connections == 1, "the connection");
            Pause.AtLeast(200);                                                  // the socket fills
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, engine.Cancel(context));
            PostEngine.Done done = engine.Wait(1)[0];
            Assert.Equal((Ecanceled, 1), (done.Error, done.Tag));
            Assert.True(clock.ElapsedMilliseconds < Prompt, $"done() came after {clock.ElapsedMilliseconds} ms");
            GC.KeepAlive(body);
        }
        finally
        {
            held.Set();
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// A request whose dial nobody answers (a listener whose one-place queue is full drops later SYNs): cancelled
    /// while it dials, it ends with -ECANCELED at once - not -ETIMEDOUT after the dial's 3 s.
    /// </summary>
    [Fact]
    public void EndsARequestWhileItDials()
    {
        Platform.RequireLinuxX64();
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(0);                                                 // an accept queue of one, never accepted
        using var filler = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        filler.Connect(listener.LocalEndPoint!);                            // it fills the queue: later SYNs are dropped
        using var engine = new PostEngine(workers: 1);
        nint up = TestProxy.Upstream(((IPEndPoint)listener.LocalEndPoint!).Port);
        try
        {
            Assert.Equal(0, engine.PostTagged(up, "GET", "/", 1, out nint context));
            Pause.AtLeast(100);                                              // the worker has it, dialing
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, engine.Cancel(context));
            PostEngine.Done done = engine.Wait(1)[0];
            Assert.Equal((Ecanceled, 1), (done.Error, done.Tag));
            Assert.True(clock.ElapsedMilliseconds < Prompt, $"done() came after {clock.ElapsedMilliseconds} ms");
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>
    /// What a cancel does not find is left as it is: a context never posted, and a request already answered (its
    /// context cancelled after its done() ran) - no done() comes for either, and the next request is served. The
    /// cancel posts to every worker (two here), each of which looks.
    /// </summary>
    [Fact]
    public void LeavesWhatItDoesNotHoldAsItIs()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok("ok " + r.Target));
        using var engine = new PostEngine(workers: 2);
        nint up = TestProxy.Upstream(upstream.Port);
        try
        {
            Assert.Equal(0, engine.PostTagged(up, "GET", "/a", 1, out nint answered));
            PostEngine.Done a = engine.Wait(1)[0];
            Assert.Equal(("ok /a", 1), (a.Body, a.Tag));
            Assert.Equal(0, engine.Cancel(answered));
            Assert.Equal(0, engine.Cancel(unchecked((nint)0x1234_5678)));
            Assert.Equal(0, engine.PostTagged(up, "GET", "/b", 2, out _));
            PostEngine.Done b = engine.Wait(1)[0];
            Assert.Equal(("ok /b", 2), (b.Body, b.Tag));
            Pause.AtLeast(100);
            Assert.Equal(2, engine.Finished.Count);                          // no done() for what was not found
        }
        finally
        {
            Native.UpstreamDestroy(up);
        }
    }

    /// <summary>The refusals: a NULL server or context (-EINVAL), a server never started (-ECANCELED: nothing to end -
    /// a stop ends every request itself).</summary>
    [Fact]
    public void RefusesWhatItCannotCancel()
    {
        Platform.RequireLinuxX64();
        using var engine = new PostEngine(workers: 1, start: false);
        Assert.Equal(Einval, Native.UpstreamCancel(0, 1));
        Assert.Equal(Einval, Native.UpstreamCancel(engine.Server, 0));
        Assert.Equal(Ecanceled, engine.Cancel(1));
    }

    /// <summary>
    /// A server's own exchanges are not a cancel's (only posts are): through a forwarder holding one connection, one
    /// exchange on it and one waiting for it, a cancel finds neither, and both end as they would have - the first at
    /// the response timeout, the second at it or at its wait's end - 502, never -ECANCELED.
    /// </summary>
    [Fact]
    public void LeavesAServersExchangesAlone()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Quiet);
        using var forwarder = new Forwarder([upstream.Port], o => o with { MaxConnections = 1, ResponseTimeoutMs = 400 });
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var first = new RawConnection(server.Port);
        using var second = new RawConnection(server.Port);
        first.Send("GET /one HTTP/1.1\r\nHost: t\r\n\r\n");
        Until(() => upstream.Requests.Count == 1, "the first exchange at the upstream");
        second.Send("GET /two HTTP/1.1\r\nHost: t\r\n\r\n");
        Pause.AtLeast(50);                                                    // the second waits for the connection
        Assert.Equal(0, Native.UpstreamCancel(server.Pointer, unchecked((nint)0x1234_5678)));
        Assert.Equal(502, first.ReadResponse().Status);
        Assert.Equal(502, second.ReadResponse().Status);
        Assert.Equal(2, forwarder.Errors.Count());
        Assert.DoesNotContain(Ecanceled, forwarder.Errors);
        Assert.Equal(Etimedout, forwarder.Errors.First());
    }
}
