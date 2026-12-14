namespace HttpAsm.Net.Http;

/// <summary>
/// How an <see cref="HttpAsmHandler"/> connects and pools: HttpAsm's own options (the owner's pick of 2026-12-12,
/// "Options of its own"), not <see cref="System.Net.Http.SocketsHttpHandler"/>'s settings mirrored. A handler copies
/// them when it is built, so changing this object afterwards changes no handler.
/// </summary>
/// <remarks>
/// Phase C0 (docs/DESIGN.md, section 7, "M5's client") honours <see cref="MaxConnectionsPerOrigin"/> and
/// <see cref="ConnectTimeout"/>; the other options of the design's list (idle and lifetime limits, TLS, redirects,
/// decompression, cookies, credentials, workers, pipelining) come with the phases that build them, each refused
/// with the fix named until then rather than silently ignored.
/// </remarks>
public sealed class HttpAsmClientOptions
{
    private int _maxConnectionsPerOrigin = int.MaxValue;
    private TimeSpan _connectTimeout = Timeout.InfiniteTimeSpan;

    /// <summary>
    /// The most connections open at once to one origin (scheme, host and port), idle ones included; a request past it
    /// waits for one to come free. Default <see cref="int.MaxValue"/>: a connection for every request in flight, as
    /// .NET's own handler opens by default.
    /// </summary>
    /// <remarks>Footgun: an HTTP/1.1 connection carries one request at a time, so a low limit queues requests behind
    /// slow answers - the wait counts against the caller's timeout, not against <see cref="ConnectTimeout"/>.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below 1.</exception>
    public int MaxConnectionsPerOrigin
    {
        get => _maxConnectionsPerOrigin;
        set => _maxConnectionsPerOrigin = value >= 1
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "at least one connection per origin");
    }

    /// <summary>
    /// How long a new connection may take to be established before the request fails; default
    /// <see cref="Timeout.InfiniteTimeSpan"/>, leaving it to the caller's own timeout (an <see cref="HttpClient"/>'s
    /// 100 s by default), as .NET's handler does.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Set to zero, to a negative span other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>, or past <see cref="int.MaxValue"/> milliseconds.</exception>
    public TimeSpan ConnectTimeout
    {
        get => _connectTimeout;
        set => _connectTimeout = value == Timeout.InfiniteTimeSpan
                                 || (value > TimeSpan.Zero && value.TotalMilliseconds <= int.MaxValue)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "positive, or Timeout.InfiniteTimeSpan");
    }

    /// <summary>
    /// The event loops the workers engine runs - each with its own pooled connections to every origin it serves - when
    /// that engine carries the requests; 0 (the default) gives one per CPU .NET says the process may use
    /// (<see cref="Environment.ProcessorCount"/>: its affinity mask, and a container's CPU limit besides). More workers
    /// than the cores the process may use only share those cores.
    /// </summary>
    /// <remarks><see cref="MaxConnectionsPerOrigin"/> is shared equally among the workers (each counts its own
    /// connections to an origin), at least one each: a limit below the worker count still lets each worker one
    /// connection.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set below 0 or past 1,024.</exception>
    public int Workers
    {
        get => _workers;
        set => _workers = value is >= 0 and <= 1024
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "0 (one per CPU) to 1,024");
    }

    private int _workers;

    /// <summary>
    /// (C0, internal) The engine that carries requests: what phase C0 measures (docs/DESIGN.md, "M5's client", 2). The
    /// measurement's winner becomes the default and this switch is replaced by the public choice the owner's pick
    /// allows ("If any benefit to keeping others in addition to best that is default").
    /// </summary>
    internal ClientEngineKind Engine { get; set; } = ClientEngineKind.Blocking;

    /// <summary>A copy, so a handler holds values its caller can no longer change.</summary>
    /// <returns>A new options object with the same values.</returns>
    internal HttpAsmClientOptions Clone() => new()
    {
        _maxConnectionsPerOrigin = _maxConnectionsPerOrigin,
        _connectTimeout = _connectTimeout,
        _workers = _workers,
        Engine = Engine,
    };
}

/// <summary>(C0) The engines measured behind <see cref="HttpAsmHandler"/>; docs/DESIGN.md, "M5's client", 2.</summary>
internal enum ClientEngineKind
{
    /// <summary>The library's blocking HTTP/1.1 client, one per connection, each request's call on .NET's thread
    /// pool.</summary>
    Blocking,

    /// <summary>.NET's sockets doing the I/O asynchronously, HttpAsm's HTTP/1.1 writer and parser framing each
    /// buffer.</summary>
    Sockets,

    /// <summary>HttpAsm's own workers: a server that never listens runs the event loops, each request posted to one of
    /// them and sent over its pooled connections (phase G's upstream client), answered on the worker.</summary>
    Workers,
}
