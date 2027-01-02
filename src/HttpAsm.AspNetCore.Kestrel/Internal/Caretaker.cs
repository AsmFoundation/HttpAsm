namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Looks after answers that keep what their app has flushed until its run is over (<see cref="AppRuns"/>), where that run goes on for long: the app computes, or blocks its thread, perhaps until its client has just that. And after requests whose app wants to hear of a client that leaves (<see
/// cref="Microsoft.AspNetCore.Http.HttpContext.RequestAborted"/>): the library is asked to tell of it only for those that are there still at the next look. One thread for all servers of the process, which sleeps for as long as there is no such answer, and looks every <see cref="Every"/> milliseconds while there is.
/// </summary>
/// <remarks>
/// <para>Nearly every answer is kept so for a moment, and nearly every app asks for that token, for .NET's JSON writer does. So a busy server always has one to look at. To say so costs an answer a read, for it stays on the list until the next look.</para>
/// <para>A thread of its own, and no <see cref="Timer"/>: that one wakes two threads each time, its own and one of the pool's, which then goes on looking for work for a while. On a server that has one processor they took the worker and the app's thread out of their step a hundred times a second, and it showed in what each request cost (2027-01-02).</para>
/// </remarks>
internal static class Caretaker
{
    /// <summary>How often it looks, in milliseconds. What an app flushed leaves at the second look behind it: so once 10 to 20 of them are over.</summary>
    internal const int Every = 10;

    /// <summary>After how many looks that found nothing it goes to sleep until somebody wakes it. Not after the first: to be woken costs more than to look.</summary>
    private const int Patience = 5;

    /// <summary>The answers to look at, the last that came first, each with the next (<see cref="AppRuns.IKeeps.NextLookedAfter"/>); null: none.</summary>
    private static AppRuns.IKeeps? s_first;
    /// <summary>1 while it looks, or is about to; 0: it sleeps until <see cref="s_wake"/>, or nobody has ever needed it.</summary>
    private static int s_isAwake;
    /// <summary>How often it has looked.</summary>
    private static int s_looks;
    /// <summary>Wakes it. Made with its thread, by the first answer of the process that is kept.</summary>
    private static readonly AutoResetEvent s_wake = Begin();

    /// <summary>The number of the last look: whoever remembers it knows at a later one how long ago that was, and nobody reads a clock for it.</summary>
    internal static int Looks => Volatile.Read(ref s_looks);

    /// <summary>Starts the thread.</summary>
    /// <returns>What wakes it.</returns>
    private static AutoResetEvent Begin()
    {
        var wake = new AutoResetEvent(false);
        // (In nobody's flow: it would hold on to that of the process' first request.)
        new Thread(static wake => LookOn((AutoResetEvent)wake!)) { IsBackground = true, Name = "HttpAsm caretaker" }.UnsafeStart(wake);
        return wake;
    }

    /// <summary>Has an answer looked at, once, at the next look.</summary>
    /// <param name="answer">The answer, which is not on the list. It may ask again as it is looked at.</param>
    internal static void LookAfter(AppRuns.IKeeps answer)
    {
        AppRuns.IKeeps? first = Volatile.Read(ref s_first);
        while (true)
        {
            answer.NextLookedAfter = first;
            AppRuns.IKeeps? found = Interlocked.CompareExchange(ref s_first, answer, first);
            if (ReferenceEquals(found, first))
                break;
            first = found;
        }
        // (Behind the exchange, which nothing passes: either this sees that it sleeps, or it sees the answer before it does.)
        if (Volatile.Read(ref s_isAwake) == 0 && Interlocked.Exchange(ref s_isAwake, 1) == 0)
            s_wake.Set();
    }

    /// <summary>The thread's work, for the process' life.</summary>
    /// <param name="wake">What wakes it.</param>
    private static void LookOn(AutoResetEvent wake)
    {
        while (true)
        {
            wake.WaitOne();
            for (int inVain = 0; inVain < Patience;)
            {
                Thread.Sleep(Every);
                inVain = Look() ? 0 : inVain + 1;
                if (inVain == Patience)
                {
                    Interlocked.Exchange(ref s_isAwake, 0);
                    // (An answer may have come before that, which found it awake. Whoever sees it sleep from here on wakes it.)
                    if (Volatile.Read(ref s_first) is not null && Interlocked.Exchange(ref s_isAwake, 1) == 0)
                        inVain = 0;
                }
            }
        }
    }

    /// <summary>One look at all the answers that are there.</summary>
    /// <returns>Whether there was any.</returns>
    private static bool Look()
    {
        int look = Interlocked.Increment(ref s_looks);
        AppRuns.IKeeps? next = Interlocked.Exchange(ref s_first, null);
        if (next is null)
            return false;
        while (next is { } answer)
        {
            next = answer.NextLookedAfter;
            answer.NextLookedAfter = null;      // (or it would hold on to a whole row of them, and may come back in the next moment)
            answer.LookAt(look);
        }
        return true;
    }
}
