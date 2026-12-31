using System.Collections.Concurrent;

namespace HttpAsm.Tests;

/// <summary>
/// Takes what another thread hands over, or fails and says what never came. A plain <see cref="BlockingCollection{T}.Take(CancellationToken)"/> waits for good where the thread that should have handed it over has failed: the test
/// neither passes nor fails, and the suite's process stands still with it until the CI job's own limit ends both, without a word about which test it was (CI run 52966548938 lost fifty minutes to a process that stood still so).
/// </summary>
internal static class Soon
{
    /// <summary>Takes one, as soon as it is there.</summary>
    /// <typeparam name="T">What is handed over.</typeparam>
    /// <param name="from">Where it is handed over.</param>
    /// <param name="what">What it is, for the failure's message.</param>
    /// <param name="timeoutMs">How long it may take. The default is far more than any of it takes on a busy machine: it is there for what never comes, and is no measure of speed.</param>
    /// <returns>What came.</returns>
    /// <exception cref="TimeoutException">Nothing came in time: the test fails, by the name of what it waited for.</exception>
    /// <exception cref="OperationCanceledException">The test run is ending.</exception>
    public static T TakeSoon<T>(this BlockingCollection<T> from, string what, int timeoutMs = 60_000) =>
        from.TryTake(out T? one, timeoutMs, TestContext.Current.CancellationToken) ? one : throw new TimeoutException($"{what} never came, for {timeoutMs} ms");
}
