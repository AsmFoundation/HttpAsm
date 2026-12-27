namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Threads of their own for the tests' scripted peers, and for calls that block. The thread pool has as many threads as the machine has processors, and adds one or two a second:
/// a peer that is started there waits behind whatever the tests beside it block. On one of CI's machines it waited for more than five seconds, all the time that its client gave it
/// (H3ClientEdgesTests.RefusesAServerOfNoVersionInCommon, 2026-12-27). Since then the pool begins with more (<see cref="PoolThreads"/>), which helps what a test did not think of; a thread of one's own depends on nobody.
/// </summary>
internal static class OwnThread
{
    /// <summary>Runs something on a thread of its own, at once.</summary>
    /// <typeparam name="T">What it gives.</typeparam>
    /// <param name="work">The work. What it throws is the task's: await that, or a failed peer shows as its client's silence alone.</param>
    /// <returns>Its end.</returns>
    public static Task<T> Run<T>(Func<T> work) => Task.Factory.StartNew(work, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    /// <summary>Runs something that gives nothing on a thread of its own, at once.</summary>
    /// <param name="work">The work. What it throws is the task's: await that, or a failed peer shows as its client's silence alone.</param>
    /// <returns>Its end.</returns>
    public static Task Run(Action work) => Task.Factory.StartNew(work, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
}
