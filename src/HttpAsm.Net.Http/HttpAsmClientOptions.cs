namespace HttpAsm.Net.Http;

/// <summary>
/// How an <see cref="HttpAsmHandler"/> connects and pools: HttpAsm's own options (the owner's pick of 2026-12-12,
/// "Options of its own"), not <see cref="System.Net.Http.SocketsHttpHandler"/>'s settings mirrored. A handler copies
/// them when it is built, so changing this object afterwards changes no handler.
/// </summary>
/// <remarks>
/// Phase C0 (docs/DESIGN.md, section 7, "M5's client") honours <see cref="MaxConnectionsPerOrigin"/>,
/// <see cref="ConnectTimeout"/>, <see cref="Workers"/> and <see cref="Engine"/>, and C1 adds <see cref="Tls"/>,
/// <see cref="IdleTimeout"/>, <see cref="ConnectionLifetime"/> and <see cref="IoBackend"/>; the other options of the
/// design's list (redirects, decompression, cookies, credentials, pipelining) come with the phases that build them,
/// each refused with the fix named until then rather than silently ignored. Like .NET's own handler, no option bounds
/// a response's wait: <see cref="System.Net.Http.HttpClient.Timeout"/> and the request's token do, and either ends the
/// request at once.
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

    /// <summary>
    /// (C1) How long a connection may wait in the pool between requests before it is closed; default one minute, as
    /// .NET's <c>SocketsHttpHandler.PooledConnectionIdleTimeout</c>. <see cref="TimeSpan.Zero"/>: no connection is
    /// kept for another request (each request asks the server to close, <c>Connection: close</c>);
    /// <see cref="Timeout.InfiniteTimeSpan"/>: kept until the server closes it or the handler is disposed.
    /// </summary>
    /// <remarks>A connection the server closed while it idled is found closed before a request is sent on it (the
    /// request then goes on a new one), so a timeout longer than the server's own keep-alive costs a dial, never a
    /// request.</remarks>
    /// <exception cref="ArgumentOutOfRangeException">Set to a negative span other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>, or past <see cref="int.MaxValue"/> milliseconds.</exception>
    public TimeSpan IdleTimeout
    {
        get => _idleTimeout;
        set => _idleTimeout = Window(value);
    }

    private TimeSpan _idleTimeout = TimeSpan.FromMinutes(1);

    /// <summary>
    /// (C1) How long a connection may be used from its dial: an older one is closed once its request is answered,
    /// never reused; default <see cref="Timeout.InfiniteTimeSpan"/>, as .NET's
    /// <c>SocketsHttpHandler.PooledConnectionLifetime</c>. Set it to spread a long-lived client's requests over the
    /// instances behind one address (a load balancer's), which a kept connection would otherwise never leave.
    /// <see cref="TimeSpan.Zero"/>: no connection is reused.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Set to a negative span other than
    /// <see cref="Timeout.InfiniteTimeSpan"/>, or past <see cref="int.MaxValue"/> milliseconds.</exception>
    public TimeSpan ConnectionLifetime
    {
        get => _connectionLifetime;
        set => _connectionLifetime = Window(value);
    }

    private TimeSpan _connectionLifetime = Timeout.InfiniteTimeSpan;

    /// <summary>
    /// (C1) The interface the workers engine's event loops wait on: <see cref="HttpAsmIoBackend.Epoll"/>, the default
    /// (the library's own, chosen by measurement for its server in M1), or <see cref="HttpAsmIoBackend.IoUring"/>,
    /// each worker on its own ring - epoll where the kernel refuses one. The blocking engine makes plain system calls
    /// either way.
    /// </summary>
    /// <exception cref="ArgumentOutOfRangeException">Set to a value <see cref="HttpAsmIoBackend"/> does not
    /// define.</exception>
    public HttpAsmIoBackend IoBackend
    {
        get => _ioBackend;
        set => _ioBackend = Enum.IsDefined(value)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "HttpAsmIoBackend.Epoll or .IoUring");
    }

    private HttpAsmIoBackend _ioBackend = HttpAsmIoBackend.Epoll;

    /// <summary>(C1) A window option's value checked: zero, infinite, or a positive span the library's millisecond
    /// fields hold.</summary>
    /// <param name="value">The span.</param>
    /// <returns><paramref name="value"/>.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Negative other than infinite, or past <see cref="int.MaxValue"/>
    /// milliseconds.</exception>
    private static TimeSpan Window(TimeSpan value) =>
        value == Timeout.InfiniteTimeSpan || (value >= TimeSpan.Zero && value.TotalMilliseconds <= int.MaxValue)
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "zero, positive, or Timeout.InfiniteTimeSpan");

    /// <summary>(C1) Whether a connection may carry more than one request: not when either window is zero.</summary>
    internal bool ReusesConnections => _idleTimeout != TimeSpan.Zero && _connectionLifetime != TimeSpan.Zero;

    /// <summary>
    /// (M5's client, C2, under measurement: the owner's pick of 2026-12-17, "measure both") How the workers engine
    /// hands an answer's body over: whole (C1's, the default until the measurement decides), or streamed from its head
    /// on - pushed chunks or pulled reads behind one stream. Internal, as C0's engine switch was while it was measured:
    /// the bench sets it (InternalsVisibleTo), and the owner's pick then decides what stays and whether it is an option.
    /// The blocking engine reads every answer whole whatever this says.
    /// </summary>
    internal HttpAsmBodyStreaming Streaming { get; set; } = HttpAsmBodyStreaming.Whole;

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
        _idleTimeout = _idleTimeout,
        _connectionLifetime = _connectionLifetime,
        _ioBackend = _ioBackend,
        Streaming = Streaming,
    };
}

/// <summary>
/// (M5's client, C2, under measurement) How the workers engine hands an answer's body over
/// (<see cref="HttpAsmClientOptions.Streaming"/>).
/// </summary>
internal enum HttpAsmBodyStreaming
{
    /// <summary>C1's: the worker reads the answer whole, done() copies the body into the content (pooled from
    /// 85,000 octets), and the request's task completes with it - the body's size bounded by the upstream's
    /// max_response.</summary>
    Whole,

    /// <summary>The task completes at the head; the worker pushes the body's chunks as they are decoded into a bounded
    /// queue the response's stream reads from, pausing the connection while the queue is full
    /// (httpasm_upstream_post_streamed without HTTPASM_UPSTREAM_STREAM_PULL).</summary>
    Push,

    /// <summary>The task completes at the head; each read of the response's stream lends its own buffer to the worker,
    /// which fills it - straight from the socket for a cleartext body of known length - and nothing is read between
    /// reads (HTTPASM_UPSTREAM_STREAM_PULL).</summary>
    Pull,

    /// <summary><see cref="Pull"/> with a read-ahead buffer: a read smaller than 256 KiB lends the engine's 256 KiB
    /// pinned buffer instead, and it and the reads after it are answered from that buffer until it is drained - one
    /// round trip through the worker per 256 KiB.</summary>
    PullAhead,
}

/// <summary>
/// (C1) The interfaces the workers engine's event loops can wait on (<see cref="HttpAsmClientOptions.IoBackend"/>):
/// both the library's server backends, which its server chose between by measurement in M1.
/// </summary>
public enum HttpAsmIoBackend
{
    /// <summary>epoll, the default: one epoll instance per worker, readiness then non-blocking calls.</summary>
    Epoll,

    /// <summary>io_uring: each worker on its own ring (polls and calls submitted in batches); epoll where the kernel
    /// refuses a ring (an old kernel, a container's seccomp profile).</summary>
    IoUring,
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
