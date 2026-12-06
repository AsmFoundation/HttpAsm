namespace HttpAsm.AspNetCore.Kestrel;

/// <summary>
/// Where an app's code runs for each request (docs/DESIGN.md, section 7, "M5's server, pulled
/// forward": the owner's three models). The assembly workers always do the network side - TLS,
/// parsing, framing, refusals - one worker per core, each owning its connections.
/// </summary>
public enum HttpAsmExecutionModel
{
    /// <summary>
    /// The workers do the network side and never run app code: every request goes to .NET's
    /// thread pool, as under Kestrel, and its answer is posted back to its worker. The safe
    /// default: a handler that blocks costs a pool thread, exactly as it does on Kestrel.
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
    /// deadlocks it. Not available yet: it needs the workers to run posted work (P0's native part).
    /// </summary>
    Singlethread = 2,
}
