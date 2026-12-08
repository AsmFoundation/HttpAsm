using System.Diagnostics;

namespace HttpAsm.Tests;

/// <summary>
/// The test harness's own lifecycle rules (<see cref="TestServer"/>), proven so the crash they close cannot come back:
/// CI runs 47975165979 and 47996798084, and a local run under four pinned CPUs, lost the whole test process to a
/// segmentation fault at httpasm_server_stop's first read of its argument - NULL. A test had begun a stop on the thread
/// pool (<c>Task.Run(server.Stop)</c>); the stop sat in the pool's queue behind threads other tests blocked, the test
/// failed for want of it (its server still serving), disposed the server, and the stop ran last, on the pointer the
/// disposal had cleared. The process died before xunit printed the failure, so every log showed only the crash.
/// </summary>
public sealed class TestServerTests
{
    /// <summary>A stop or a start that comes after the disposal - a background stop that began late, after its test had
    /// failed - refuses with ObjectDisposedException instead of calling the library on a destroyed server; a second
    /// disposal does nothing.</summary>
    [Fact]
    public void RefusesAStopOrStartOnceDisposed()
    {
        Platform.RequireLinuxX64();
        var server = new TestServer(x => x.Respond(200, "ok"));
        server.Dispose();
        Assert.Throws<ObjectDisposedException>(server.Stop);
        Assert.Throws<ObjectDisposedException>(() => server.Start());
        server.Dispose();
    }

    /// <summary>A background stop begun after the disposal (the order the crash had) faults its task with
    /// ObjectDisposedException, and the process lives on.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task FaultsALateBackgroundStop()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var server = new TestServer(x => x.Respond(200, "ok"));
        server.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => server.StopInBackground(ct).WaitAsync(TimeSpan.FromSeconds(5), ct));
    }
}

/// <summary>
/// The background stop's own thread, proven against a starved thread pool: run alone (<see cref="SerialCollection"/>),
/// since it blocks pool threads on purpose and would starve any test beside it.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class TestServerStarvationTests
{
    /// <summary>With every pool thread blocked - more blocked work queued than the pool has threads, so a work item queued
    /// now waits for the pool to add threads, which it does slowly - <see cref="TestServer.StopInBackground"/> still
    /// stops the server at once: its stop runs on a thread of its own. A <c>Task.Run</c> stop would wait behind the
    /// blocked items; the crash's tests counted on the stop within 300-400 ms. The test watches the stop's task from its
    /// own thread (SpinWait, no await): an await's continuation would itself wait for a pool thread while the pool is
    /// starved, and the time measured would be the pool's, not the stop's.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task StopsInTheBackgroundWhileThePoolIsStarved()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x => x.Respond(200, "ok"));
        using var gate = new ManualResetEventSlim();
        ThreadPool.GetMinThreads(out int workers, out _);
        var blockers = new List<Task>();
        Task stop;
        try
        {
            for (int i = 0; i < workers * 4; i++)
            {
                blockers.Add(Task.Run(() => gate.Wait(ct), ct));
            }

            var clock = Stopwatch.StartNew();
            stop = server.StopInBackground(ct);
            Assert.True(SpinWait.SpinUntil(() => stop.IsCompleted, TimeSpan.FromSeconds(10)), "the stop did not end within 10 s");
            Assert.True(clock.ElapsedMilliseconds < 2000, $"the stop took {clock.ElapsedMilliseconds} ms with the pool starved");
        }
        finally
        {
            gate.Set();
            await Task.WhenAll(blockers);
        }

        await stop;
        Assert.Equal(0u, server.Listening);
    }
}
