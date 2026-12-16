namespace HttpAsm.Net.Http;

/// <summary>
/// How an <see cref="HttpAsmHandler"/> connects and pools: HttpAsm's own options (the owner's pick of 2026-12-12,
/// "Options of its own"), not <see cref="System.Net.Http.SocketsHttpHandler"/>'s settings mirrored. A handler copies
/// them when it is built, so changing this object afterwards changes no handler.
/// </summary>
/// <remarks>
/// Phase C0 (docs/DESIGN.md, section 7, "M5's client") honours <see cref="MaxConnectionsPerOrigin"/>,
/// <see cref="ConnectTimeout"/>, <see cref="Workers"/> and <see cref="Engine"/>, and C1 adds <see cref="Tls"/>; the
/// other options of the design's list (idle and lifetime limits, redirects, decompression, cookies, credentials,
/// pipelining) come with the phases that build them, each refused with the fix named until then rather than silently
/// ignored.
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
    /// What carries the requests (the owner's pick after phase C0's measurement, 2026-12-14):
    /// <see cref="HttpAsmClientEngine.Workers"/> by default, or <see cref="HttpAsmClientEngine.Blocking"/> for a process
    /// that sends one request at a time - read the footgun on it first.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Set to a value <see cref="HttpAsmClientEngine"/> does not
    /// define.</exception>
    public HttpAsmClientEngine Engine
    {
        get => _engine;
        set => _engine = Enum.IsDefined(value)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "HttpAsmClientEngine.Workers or .Blocking");
    }

    private HttpAsmClientEngine _engine = HttpAsmClientEngine.Workers;

    /// <summary>
    /// (C1) How https connections judge the servers they reach: by default, every server's certificate chain must
    /// reach one of the system's trust anchors and name the request's host. The handshake, TLS 1.3 or 1.2, runs in the
    /// engine (<see cref="Engine"/>) like the rest of the exchange, under <see cref="ConnectTimeout"/>.
    /// </summary>
    /// <exception cref="ArgumentNullException">Set to null.</exception>
    public HttpAsmTlsOptions Tls
    {
        get => _tls;
        set => _tls = value ?? throw new ArgumentNullException(nameof(value));
    }

    private HttpAsmTlsOptions _tls = new();

    /// <summary>A copy, so a handler holds values its caller can no longer change (the TLS roots' octets read now).</summary>
    /// <returns>A new options object with the same values.</returns>
    /// <exception cref="ArgumentException"><see cref="Tls"/>'s <see cref="HttpAsmTlsOptions.TrustedRoots"/> is an empty
    /// collection.</exception>
    /// <exception cref="ObjectDisposedException">A certificate among the trusted roots was disposed.</exception>
    internal HttpAsmClientOptions Clone() => new()
    {
        _maxConnectionsPerOrigin = _maxConnectionsPerOrigin,
        _connectTimeout = _connectTimeout,
        _workers = _workers,
        _engine = _engine,
        _tls = _tls.Snapshot(),
    };
}

/// <summary>
/// The engines an <see cref="HttpAsmHandler"/> can carry its requests with. Phase C0 measured three against .NET's
/// own <see cref="System.Net.Http.SocketsHttpHandler"/> on one CPU (docs/DESIGN.md, section 7, "C0 measured"); the
/// owner kept these two and removed the third (.NET's sockets with HttpAsm's HTTP/1.1 codec), which was cheaper than
/// .NET's handler in none of the four scenarios.
/// </summary>
public enum HttpAsmClientEngine
{
    /// <summary>
    /// HttpAsm's own event loops, the default: each request is handed from the caller's thread to one of the handler's
    /// worker threads, which sends it over that worker's pooled connections and builds the answer there; the caller's
    /// continuation then runs on .NET's thread pool. The cheapest with requests in flight - in C0, 1.21 times less CPU
    /// a request than SocketsHttpHandler with 32 in flight, and 1.05 times less with 256 waiting on a slow origin, at
    /// the origin's full rate. One request at a time it costs about 1.2 times SocketsHttpHandler's CPU, since each
    /// request crosses to the worker and back (two thread wake-ups against one).
    /// </summary>
    Workers,

    /// <summary>
    /// The library's blocking HTTP/1.1 client, one per connection, each request's whole exchange one call on a .NET
    /// thread-pool thread: the cheapest when a process sends one request at a time - in C0, 1.33 times less CPU a
    /// request than SocketsHttpHandler. HTTP/1.1 only (over TLS once phase C1 brings TLS); HTTP/2 and HTTP/3 come to
    /// <see cref="Workers"/> alone.
    /// </summary>
    /// <remarks>Footgun: every request in flight holds a thread-pool thread for its whole exchange, and the pool adds
    /// threads slowly - with 256 requests waiting 50 ms each on a slow origin, C0 measured 143 completed a second of
    /// the 5,120 the origin allowed, the CPU 1% busy. Choose it only where requests go one at a time.</remarks>
    Blocking,
}
