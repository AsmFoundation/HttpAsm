using System.Runtime.InteropServices;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// What a thread keeps for itself that runs a server's requests one after the other: an assembly worker (Inlined) or a
/// ring's taker (SinglethreadDecoupled). A request begins and mostly ends on such a thread, so what every request needs lies
/// here and not in one place for all of them, where each processor would take the cache line from the others: the context
/// that the last request left, and the count of those that are not over.
/// </summary>
/// <remarks>
/// A thread has one lane at the most and it is one dispatcher's, for a worker belongs to its server and a taker to its ring.
/// Only that thread touches a lane, but for <see cref="EndElsewhere"/>, <see cref="Buffers"/> and <see cref="Words"/>, which any thread may call, and
/// <see cref="InFlight"/>, which the server asks as it is disposed.
/// </remarks>
internal sealed class Lane
{
    /// <summary>The calling thread's lane (null: a thread that runs no server's requests by itself, .NET's pool threads
    /// among them).</summary>
    [ThreadStatic]
    private static Lane? t_here;

    /// <summary>The counts, with a cache line to themselves on either side: the collector lays objects of several threads
    /// side by side.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 192)]
    private struct Counts
    {
        /// <summary>Requests that began on this lane: written by its thread alone.</summary>
        [FieldOffset(64)]
        public long Begun;
        /// <summary>Those that ended on it: written by its thread alone.</summary>
        [FieldOffset(72)]
        public long EndedHere;
        /// <summary>Those that began on it and ended on another thread, behind an await: written by any, one at a time.</summary>
        [FieldOffset(128)]
        public long EndedElsewhere;
    }

    /// <summary>This lane's counts.</summary>
    private Counts _counts;

    /// <summary>
    /// The execution context of the thread as it was before any app code ran on it (the default one): requests run inside
    /// it, so the AsyncLocal values that one sets (Activity.Current, logging scopes, IHttpContextAccessor) do not reach the
    /// next; the thread pool does the same for its items.
    /// </summary>
    internal readonly ExecutionContext Clean;

    /// <summary>Whether the thread is an assembly worker, inside the library's handler: the only place where an exchange may
    /// be deferred. A taker's exchanges were deferred by the library before it saw them.</summary>
    internal readonly bool OnWorker;

    /// <summary>The context that the last request on this thread left, for the next one (null: none, or it is in use): a
    /// <see cref="RequestContext{TContext}"/> of the lane's dispatcher.</summary>
    internal object? Spare;

    /// <summary>An answer that keeps something which its app flushed on this thread until the app's run is over (null: none does): one whose app went on here, in the middle of another's run (<see cref="AppRuns"/>).</summary>
    internal AppRuns.IKeeps? Kept;

    /// <summary>The lane's thread, by its managed number.</summary>
    internal readonly int ThreadId = Environment.CurrentManagedThreadId;

    /// <summary>The memory of this lane's larger answers, which the library sends from where they lie. Here, and not in one place for all lanes, so that the threads do not wait
    /// for one another where every answer is large; an answer that another thread gives belongs to the lane that its request began on.</summary>
    internal readonly AnswerBuffers Buffers;

    /// <summary>What the library calls the requests of this lane by that wait for their clients: it tells of them on this thread.</summary>
    internal readonly EventWords<IHears> Words = new();

    /// <summary>A lane for the calling thread.</summary>
    /// <param name="dispatcher">Whose requests it runs.</param>
    /// <param name="onWorker">Whether it is an assembly worker.</param>
    private Lane(Dispatcher dispatcher, bool onWorker)
    {
        OnWorker = onWorker;
        Buffers = new AnswerBuffers(dispatcher);
        Clean = ExecutionContext.Capture()!;    // (none only where the flow is held back, and nobody has run here yet who could)
    }

    /// <summary>The calling thread's lane, or null where it has none.</summary>
    internal static Lane? Here => t_here;

    /// <summary>
    /// Makes the calling thread's lane. Footgun: call it before any app code runs on the thread, or the app's AsyncLocal
    /// values become what every request starts with.
    /// </summary>
    /// <param name="dispatcher">Whose requests the thread runs.</param>
    /// <param name="onWorker">Whether the thread is an assembly worker.</param>
    /// <returns>The lane.</returns>
    internal static Lane Open(Dispatcher dispatcher, bool onWorker)
    {
        AppRuns.MarkThisThread();               // (before the lane takes the flow that its requests begin in)
        return t_here = new Lane(dispatcher, onWorker);
    }

    /// <summary>Counts a request in. For the lane's own thread.</summary>
    internal void Begin() => Volatile.Write(ref _counts.Begun, _counts.Begun + 1);

    /// <summary>Counts a request out that ends on the lane's own thread. For that thread alone.</summary>
    internal void EndHere() => Volatile.Write(ref _counts.EndedHere, _counts.EndedHere + 1);

    /// <summary>Counts a request out that began on this lane and ends on another thread. For any thread.</summary>
    internal void EndElsewhere() => Interlocked.Increment(ref _counts.EndedElsewhere);

    /// <summary>
    /// How many requests of this lane are not over. Never too few: the ends are read before the beginnings. While the lane's
    /// thread still runs it may be too many by what ended meanwhile.
    /// </summary>
    internal long InFlight
    {
        get
        {
            long ended = Volatile.Read(ref _counts.EndedElsewhere) + Volatile.Read(ref _counts.EndedHere);
            return Volatile.Read(ref _counts.Begun) - ended;
        }
    }
}
