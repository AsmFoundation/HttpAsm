namespace HttpAsm.AspNetCore.Kestrel;

/// <summary>
/// Where an app's code runs for each request (docs/DESIGN.md, section 7, "M5's server, pulled
/// forward": the owner's three models). The assembly workers always do the network side - TLS,
/// parsing, framing, refusals - one worker per core, each owning its connections.
/// </summary>
public enum HttpAsmExecutionModel
{
    /// <summary>
    /// The workers do the network side and never call .NET: each publishes its requests into its own
    /// ring, and a single .NET thread per worker (its taker) runs each request until its first
    /// <c>await</c> - the rest resumes on the thread pool - and its answer is posted back to the
    /// worker. The default, and the cheapest decoupled way P0 measured (3.07x Kestrel's CPU on
    /// HTTP/1.1, one core). Footgun: synchronous work before the first <c>await</c> holds that
    /// worker's taker, so its requests wait in the ring and, once it is full, are refused; an app that
    /// blocks sets <see cref="HttpAsmServerOptions.OffloadToThreadPool"/>, and every request then runs
    /// on the thread pool as under Kestrel (2.57x).
    /// </summary>
    SinglethreadDecoupled = 0,

    /// <summary>
    /// The request starts on the worker that read it, with no <see cref="SynchronizationContext"/>:
    /// a request that never awaits is answered there with no thread switch, and after an
    /// <c>await</c> the rest runs on the thread pool, as under Kestrel. Footgun: synchronous work
    /// before the first <c>await</c> (a long computation, a blocking call) holds every other
    /// connection of that worker until it returns.
    /// </summary>
    Inlined = 1,

    /// <summary>
    /// The handler and every <c>await</c> after it run on the worker that read the request, through
    /// a per-worker <see cref="SynchronizationContext"/>: the best locality, no lock on connection
    /// state. Footguns: a handler that blocks stalls every connection of its worker, and blocking on
    /// a task whose continuation was posted to the same worker (<c>.Result</c>, <c>.Wait()</c>)
    /// deadlocks it. Not available yet: it needs the workers to run posted work (a library step to come).
    /// </summary>
    Singlethread = 2,
}
