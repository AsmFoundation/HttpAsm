namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Tells an answer where one of its app's runs is over. A run is what a thread does for an app between two waits: an app that asks a database and then writes its answer has two, and the second may be on any thread.
/// </summary>
/// <remarks>
/// <para>What an app flushes in a run is kept until the run's end, and then leaves with all that the app wrote behind it. For nearly every app flushes its answer once more than it has to, right before it is done: ASP.NET Core's JSON ends with a
/// flush, and so does its text. Each such answer would be two pieces for the library and its client, without a length. And an app that flushes and then waits has its client told at once, for the wait ends the run.</para>
/// <para>Nobody else tells where a run ends. But a thread takes on a request's flow (<see cref="ExecutionContext"/>) as it goes on with it, and lets go of it behind that, and .NET tells whoever has an <see cref="AsyncLocal{T}"/> in that flow. So each request's flow has a
/// mark in it, the same for all: no flow is made for it, and a request that never waits is never told. One that waits costs its threads two short calls for each time that they go on with it.</para>
/// <para>On a lane's thread the mark is always there (<see cref="Lane.Clean"/>), and nobody is told. So what is kept there is kept with the lane (<see cref="Lane.Kept"/>), and whoever runs a request there tells it himself. An app's first run needs none of this: it ends where that request's own code goes on.</para>
/// </remarks>
internal static class AppRuns
{
    /// <summary>An answer that keeps what its app has flushed until the run is over.</summary>
    internal interface IKeeps
    {
        /// <summary>The next of the answers that the <see cref="Caretaker"/> is to look at. Its own alone.</summary>
        IKeeps? NextLookedAfter { get; set; }

        /// <summary>The <see cref="Caretaker"/>'s look at an answer that asked for it. On that one's thread, where others wait: footgun: nothing of the app's may run here.</summary>
        /// <param name="look">The look's number.</param>
        void LookAt(int look);

        /// <summary>The run is over that the answer was kept in (<see cref="EndIsHeardOf"/>). On that run's thread, in nobody's flow. Footgun: it must not throw, for .NET ends the process then. It may come when the request is over, or when the object is another one's.</summary>
        void RunIsOver();
    }

    /// <summary>What keeps something on this thread until its run is over (null: nothing does). Not a lane's.</summary>
    [ThreadStatic]
    private static IKeeps? t_kept;

    /// <summary>What a request's flow is known by.</summary>
    private static readonly object s_isRequest = new();

    /// <summary>The mark. Its value is the same in every request's flow, so nobody is told where one request's goes over into another's: what is kept there waits for the end of both.</summary>
    private static readonly AsyncLocal<object?> s_mark = new(static change =>
    {
        if (change.CurrentValue is null && t_kept is not null)
            Over(ref t_kept);
    });

    /// <summary>Marks the calling thread's flow, and so that of all requests that begin on it. For a lane's, before its first.</summary>
    internal static void MarkThisThread() => s_mark.Value = s_isRequest;

    /// <summary>Whether an answer will hear of the end of the calling thread's run, which it does then, once.</summary>
    /// <param name="answer">The answer, which may ask for it again and again.</param>
    /// <returns>False: this run's end is nobody's to hear of, for the app has let go of the request's flow (<see cref="ExecutionContext.SuppressFlow"/>, a thread of its own), or the thread keeps something of another request's already. What was to be kept has to leave now.</returns>
    internal static bool EndIsHeardOf(IKeeps answer)
    {
        if (Lane.Here is { } lane)
            return Keep(ref lane.Kept, answer);
        return s_mark.Value is not null && Keep(ref t_kept, answer);

        static bool Keep(ref IKeeps? kept, IKeeps answer)
        {
            if (kept is not null)
                return ReferenceEquals(kept, answer);
            kept = answer;
            return true;
        }
    }

    /// <summary>An answer has nothing kept any more: it need not hear of this run's end.</summary>
    /// <param name="answer">The answer. Where the calling thread keeps another one's, or none, nothing happens.</param>
    internal static void LetGo(IKeeps answer)
    {
        if (Lane.Here is { } lane)
        {
            if (ReferenceEquals(lane.Kept, answer))
                lane.Kept = null;
        }
        else if (ReferenceEquals(t_kept, answer))
            t_kept = null;
    }

    /// <summary>A run is over: whoever has kept something in it is told.</summary>
    /// <param name="kept">Where it is kept (<see cref="Lane.Kept"/>, on the lane's own thread); nothing is behind this.</param>
    internal static void Over(ref IKeeps? kept)
    {
        IKeeps? was = kept;
        kept = null;                            // (first: what it does may begin another run, where the app's own log is behind it)
        was?.RunIsOver();
    }
}
