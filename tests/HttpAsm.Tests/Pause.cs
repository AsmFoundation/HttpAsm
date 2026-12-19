namespace HttpAsm.Tests;

/// <summary>
/// Sleeps that last at least their length on the server's own clock. Every pause in the tests
/// goes through here instead of Thread.Sleep, which can come back early: on Linux, .NET's
/// Thread.Sleep is an alertable wait in the runtime's PAL, and under load it returned after
/// 1,259 ms of a requested 3,000 (2026-11-27, a full suite run on io_uring; CLOCK_MONOTONIC and
/// CLOCK_MONOTONIC_COARSE both said 1.26 s, and the server's glitch budget, refilled by the time
/// that really passed, then cut a client that the test expected to pass:
/// Http2FrameTests.RefillsTheGlitchBudgetWithTime failed about once in ten suite runs).
/// </summary>
/// <remarks>
/// The measure is <see cref="Environment.TickCount64"/>, which .NET reads from
/// CLOCK_MONOTONIC_COARSE on Linux: the same clock the server's workers read for deadlines and
/// budgets (monotonic_ms in server.asm). So a pause of N milliseconds here is at least N of the
/// server's milliseconds, whatever the sleep itself does. Task.Delay needs no such care: its
/// timers fire by that same clock, late rather than early.
/// <para>
/// Measured in WSL on 2026-12-19, a sleep comes back early when the wall clock steps ahead. Of
/// 2,400 sleeps of 300 ms on eight threads under the upstream classes' load, 48 came back early,
/// in groups of all eight at the same instant, after 31-232 ms by the Stopwatch while
/// DateTime.UtcNow moved 1,163-1,600 ms. The wall clock stepped one to one and a half seconds
/// ahead about every 30 s; CLOCK_MONOTONIC, and so the server, never saw those steps. Under that
/// load UpstreamH2Tests' RetiresAConnectionPastItsLifetime slept 354-412 ms of a
/// Thread.Sleep(1200), and the client, rightly by its own clock, still sent on the connection
/// whose lifetime (1,000 ms) the test took for passed.
/// </para>
/// </remarks>
internal static class Pause
{
    /// <summary>
    /// Sleeps until <see cref="Environment.TickCount64"/> has advanced by at least
    /// <paramref name="milliseconds"/>, sleeping again for what is left whenever a sleep comes back
    /// early.
    /// </summary>
    /// <param name="milliseconds">The least pause, in milliseconds (0 or less returns at once).</param>
    public static void AtLeast(int milliseconds)
    {
        long end = Environment.TickCount64 + milliseconds;
        for (long left = milliseconds; left > 0; left = end - Environment.TickCount64)
        {
            Thread.Sleep((int)left);
        }
    }
}
