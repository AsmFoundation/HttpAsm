using System.Runtime.CompilerServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A thread pool of the tests' size. The pool makes a thread at once for whatever is asked of it, up to one for each processor; from there on it adds one or two a second, and only while nothing gets done. The tests block
/// their threads, eight of them side by side at least (tests/run-linux.sh), and CI's machines have four processors: whatever a test queued there with Task.Run began when others were through, seconds later. One waited for more than five, and its
/// test failed (CI run 52104823098). With this many at once nobody waits; threads that nobody asks for are never made.
/// </summary>
internal static class PoolThreads
{
    /// <summary>Sixteen for each of the eight tests that run side by side.</summary>
    private const int AtOnce = 128;

    /// <summary>Tells the pool, before anything of the tests runs.</summary>
    [ModuleInitializer]
    internal static void Begin()
    {
        ThreadPool.GetMinThreads(out int workers, out int completions);
        ThreadPool.SetMinThreads(Math.Max(workers, AtOnce), completions);
    }
}
