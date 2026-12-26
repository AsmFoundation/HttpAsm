using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Text;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// The default engine (<see cref="HttpAsmClientEngine.Workers"/>; the owner's pick after C0), HttpAsm's own workers:
/// a server that never listens (HTTPASM_SERVER_NO_LISTEN) runs the event loops; each request is posted to one of them
/// from the caller's thread (httpasm_upstream_post_streamed: serialized, its body lent, pushed onto the worker's
/// lock-free stack, the worker woken only when it sleeps), sent over that worker's pooled, kept-alive connections to
/// the origin (phase G's upstream client), and answered on the worker, where <see cref="OnHead"/> builds the response
/// at its head and completes the request's task - (C2) its body read as the caller reads it, or the whole answer when
/// it came with its head. Nothing of .NET's socket layer runs.
/// </summary>
/// <remarks>
/// <para>
/// The hand-back is inline: the response message is built on the worker thread (a whole answer's body copied out of
/// the worker's buffer, as the answer's pointers live only during head()), and the task's continuations run on .NET's pool
/// (<see cref="TaskCreationOptions.RunContinuationsAsynchronously"/>), never on the worker - a caller's code never
/// holds a worker. C0 measured what that costs: the cheapest engine with requests in flight, but one request at a
/// time it pays two thread wake-ups against the others' one, and a large answer's copy lands in fresh memory every
/// time - C1's buffer study, which made both go (the input kept, the body pooled). Not an unsafe class: its SendAsync
/// awaits, and an unsafe context may hold no await; the
/// pointer work is in the members marked unsafe one by one.
/// </para>
/// <para>
/// (C5) Its life: whatever is under way holds the pool of the origin it goes to (<see cref="KeptUpstream"/>) - the send, an upload, an answer's body to its end, a connection that waits for a conversation's next message -, and each pool holds
/// the engine. A disposal lets go of what the engine holds itself, and whoever lets go last ends it (<see cref="End"/>). So nothing that belongs to a request asks whether the handler was disposed before it calls the library: the server is
/// there as long as anybody can call. Until 2026-12-25 a disposal stopped the server under the requests, which failed (-ECANCELED) once the stop's five seconds were over, and held its caller for those.
/// </para>
/// </remarks>
internal sealed partial class WorkersEngine : IClientEngine
{
    /// <summary>-ECANCELED: head()'s error for a request a cancel or a stop ended.</summary>
    private const int Ecanceled = -125;

    /// <summary>The server whose workers carry the requests (no listener). Freed by <see cref="End"/> alone, (C5) behind the last one that may call it: whoever does holds a pool, or the engine itself.</summary>
    private nint _server;

    /// <summary>(C5) Each origin's pool (<see cref="KeptUpstream"/>), made at its first request - http origins behind one HTTP proxy share theirs (<see cref="Origin.Pool"/>) - and forgotten when no request comes for it any more; and with them
    /// the engine's life. Costs each request two interlocked operations on a line that the requests to its origin share.</summary>
    private readonly OriginPools _pools;

    /// <summary>(C5) The thread that is in <see cref="Dispose"/>, 0 while none is. With nothing under way the engine's end comes about there, and is over when the disposal returns; on any other thread it goes to .NET's pool, for that thread
    /// may be a worker, and a stop waits for the workers.</summary>
    private int _disposer;

    /// <summary>(C5) 1 once <see cref="End"/> began: it runs once.</summary>
    private int _ended;

    /// <summary>The request scratch of each calling thread: encoding a request allocates nothing once warm.</summary>
    [ThreadStatic]
    private static RequestScratch? t_scratch;

    /// <summary>
    /// (C5) The least share of an origin's connections that is worth a worker's having, where the server chooses what is spoken there: HTTP/2 or HTTP/3, for which a connection is enough, or HTTP/1.1. A request stays with the worker that it was handed to: one whose few
    /// connections are all taken for long - by event streams, by answers that nobody reads - would keep it waiting though the others had room. So a limit that gives each worker fewer than this is one worker's, whole, whatever the server chose. (Requests that are HTTP/1.1's
    /// from the first need none of this: <see cref="ConnectionLimit"/>.)
    /// </summary>
    /// <remarks>The library has the same number where it spreads such an origin's requests over the workers by itself (race.asm, HA_SPREAD_LEAST): change both.</remarks>
    internal const int LeastShare = 64;

    /// <summary>
    /// An origin's connections that each worker may hold where all of them carry it and nobody else counts (httpasm_upstream_options.max_connections
    /// counts per member and worker): <see cref="HttpAsmClientOptions.MaxConnectionsPerOrigin"/> shared equally among
    /// the workers. (C5) Until 2026-12-25 at least one each, so that a limit below the number of workers was theirs: sixteen connections where the program had allowed one.
    /// </summary>
    /// <remarks>Until 2026-12-14 the engine left the upstream's own default here, 64 a worker, whatever the option
    /// said: C0's slow scenario (256 requests in flight) would have queued three in four of them behind it.</remarks>
    private readonly uint _connectionsPerWorker;

    /// <summary>(C5) Whether the workers share the connections to an origin whose server chooses the protocol: where the limit gives each at least <see cref="LeastShare"/>. False: one worker has them all, over one upstream, and the limit whole. (One worker alone is asked the same:
    /// under a low limit it has one upstream for such an origin too, and not a second one for what its server chose, whose connections would be counted anew.)</summary>
    private readonly bool _shares;

    /// <summary>(C5) Whether the program limits its connections to an origin at all: for HTTP/1.1 the engine keeps the limit then (<see cref="ConnectionLimit"/>).</summary>
    private readonly bool _isLimited;

    /// <summary>
    /// (C3e) <see cref="HttpAsmClientOptions.MaxConnectionsPerOrigin"/> whole: what an upstream that carries its origin
    /// on one worker (<see cref="Native.UpstreamOneWorker"/>, HTTP/2's model by default since C3e) may hold on that
    /// worker. Every connection to the origin is there, so the share each worker gets
    /// (<see cref="_connectionsPerWorker"/>) would cut the origin's limit by the worker count - two connections where
    /// the option allows eight on four workers, say, with <see cref="HttpAsmClientOptions.EnableMultipleHttp2Connections"/>.
    /// (C5) And what each worker may hold of an origin over HTTP/1.1 alone, whose limit the engine keeps (<see cref="ConnectionLimit"/>).
    /// </summary>
    private readonly uint _connectionsPerOrigin;

    /// <summary>
    /// (C3e) The origins whose server chose HTTP/1.1 when offered h2 as well (<see cref="ProtocolKind.Either"/>, keyed by
    /// that origin): their later requests of that kind go as <see cref="ProtocolKind.Http11"/> (<see cref="Route"/>), (C5) to the origin that stands beside each.
    /// .NET's own rule: SocketsHttpHandler stops offering h2 to an origin once its server chose HTTP/1.1 ("disable
    /// further HTTP2 attempts", its connection pool's downgrade), and offers http/1.1 alone after. Here it also spreads
    /// such an origin's HTTP/1.1 requests over the workers again: an Either upstream carries its origin on one worker
    /// (HTTP/2's model), where an HTTP/1.1 connection carries one request at a time and that worker's one thread would
    /// carry them all.
    /// </summary>
    /// <remarks>As long as requests come for the origin, as .NET's pool never offers h2 again either: a server that learns HTTP/2
    /// later is reached over it by a new handler, by requests that must be HTTP/2, or (C5) once nobody asked for it for a while and
    /// its connections closed: then the choice is forgotten with them (<see cref="ForgetChoice"/>), as .NET's goes with its pool.</remarks>
    private readonly ConcurrentDictionary<Origin, Origin> _http11Chosen = new();

    /// <summary>A dial that takes longer fails (httpasm_upstream_options.connect_timeout_ms):
    /// <see cref="HttpAsmClientOptions.ConnectTimeout"/>, its infinite value as the field's largest (49 days) - the
    /// field's 0 would mean the upstream's own 3 seconds.</summary>
    private readonly uint _connectTimeoutMs;

    /// <summary>(C1) The handler's TLS options, for the setup made at the first https origin.</summary>
    private readonly HttpAsmTlsOptions _tlsOptions;

    /// <summary>(C5) The handler's cookies (<see cref="HttpAsmClientOptions.Cookies"/>), null for none: each request is encoded with what is for it, and each
    /// answer's Set-Cookie fields go there before its task completes, on the worker.</summary>
    private readonly HttpAsmCookies? _cookies;

    /// <summary>(C1) An idle connection closes after this (httpasm_upstream_options.keepalive_ms):
    /// <see cref="HttpAsmClientOptions.IdleTimeout"/>, its infinite value as the field's largest (49 days) - the
    /// field's 0 would mean the upstream's own 5 s.</summary>
    private readonly uint _keepaliveMs;

    /// <summary>(C1) A connection older than this is not reused (httpasm_upstream_options.lifetime_ms):
    /// <see cref="HttpAsmClientOptions.ConnectionLifetime"/>, 0 for its infinite value (no limit).</summary>
    private readonly uint _lifetimeMs;

    /// <summary>(C1) Whether a connection may carry another request: false when either window is zero, and every
    /// request then asks the server to close (Connection: close), the upstream closing after the answer.</summary>
    private readonly bool _reuse;

    /// <summary>(C5) What the requests' heads ask for (<see cref="HttpAsmClientOptions.AskedCodings"/>).</summary>
    private readonly string? _codings;

    /// <summary>(C1) The https origins' shared TLS setup, made at the first one's upstream (<see cref="TlsSetup"/>) and
    /// freed last by <see cref="End"/>, once the server and every upstream - which hold pointers into it - are gone.</summary>
    private TlsClient? _tls;

    /// <summary>(C1) Guards <see cref="_tls"/>'s creation: two first https requests at once make one setup.</summary>
    private readonly Lock _tlsGate = new();

    /// <summary>(C2) A pulled body's read-ahead buffer: what one round trip through the worker brings for the reads
    /// smaller than it. (C5) The largest of three; which one a read takes is the body's to say (<see cref="PullBody"/>).</summary>
    internal const int AheadSize = 256 * 1024;

    /// <summary>(C5) The one that a body of unknown length begins with: more than most of those have, so that they come in one round trip as before, and small enough for thousands that wait at once.</summary>
    internal const int AheadFirst = 64 * 1024;

    /// <summary>(C5) The one that a read waits with once its body brings little at a time.</summary>
    internal const int AheadIdle = 16 * 1024;

    /// <summary>(C2's uploads) Large pieces (<see cref="UploadBody.PieceSize"/>) given back by uploads, for the next ones
    /// (at most <see cref="PiecesKept"/>).</summary>
    private readonly ConcurrentQueue<UploadPiece> _pieces = new();

    /// <summary>(C2's uploads) Pieces in <see cref="_pieces"/>, counted beside the queue.</summary>
    private int _pieceCount;

    /// <summary>
    /// (C2's uploads) How many large pieces the engine keeps: four uploads' windows, 16 MiB - the bound C1 gave a
    /// connection's kept input. Only bodies past a small piece take large ones (an upload's pieces start small:
    /// <see cref="UploadBody.FirstPieceSize"/>), so small uploads never churn them - worker1's run c2g (2026-12-18)
    /// kept 16 large pieces with every upload starting in one, and 32 small uploads at once allocated 364 KiB a
    /// request (SocketsHttpHandler's CPU over ours 1.06, against 1.29 with 64 kept). More than four large uploads at
    /// once allocate their pieces (pinned, never zeroed) and let the collector take them after.
    /// </summary>
    private const int PiecesKept = 16;

    /// <summary>(C2's uploads) Small pieces (<see cref="UploadBody.FirstPieceSize"/>) given back by uploads, for the
    /// next ones (at most <see cref="SmallPiecesKept"/>).</summary>
    private readonly ConcurrentQueue<UploadPiece> _smallPieces = new();

    /// <summary>(C2's uploads) Pieces in <see cref="_smallPieces"/>, counted beside the queue.</summary>
    private int _smallPieceCount;

    /// <summary>(C2's uploads) How many small pieces the engine keeps: sixty-four small uploads at once, 4 MiB.</summary>
    private const int SmallPiecesKept = 64;

    /// <summary>(C2: the owner's pick of 2026-12-18, "Drain, then reuse") The most of an abandoned body's octets its
    /// worker drops to keep the connection (<see cref="HttpAsmClientOptions.MaxResponseDrainSize"/>); 0: no drain.</summary>
    private readonly nuint _drainSize;

    /// <summary>(C2) The drain's window, ms (<see cref="HttpAsmClientOptions.ResponseDrainTimeout"/>; infinite as
    /// <see cref="uint.MaxValue"/>, about 49 days); 0: no drain.</summary>
    private readonly uint _drainMs;

    /// <summary>(C2: Expect: 100-continue) How long a request that expects 100 (Continue) holds its body, ms
    /// (<see cref="HttpAsmClientOptions.Expect100ContinueTimeout"/>; infinite as <see cref="uint.MaxValue"/>): never 0,
    /// which the library would read as its own default.</summary>
    private readonly uint _expectMs;

    /// <summary>(C3c) The flags an upstream that may speak HTTP/2 adds to FAIL_FAST:
    /// <see cref="Native.UpstreamMultipleHttp2Connections"/> with
    /// <see cref="HttpAsmClientOptions.EnableMultipleHttp2Connections"/>, <see cref="Native.UpstreamPingAlways"/> under
    /// <see cref="HttpKeepAlivePingPolicy.Always"/>, (step 3; C3e) <see cref="Native.UpstreamOneWorker"/> by default -
    /// one HTTP/2 connection per origin, the model C3e measured cheaper -, unless
    /// <see cref="HttpAsmClientOptions.Http2ConnectionPerWorker"/> asks for one per worker.</summary>
    private readonly uint _h2Flags;

    /// <summary>(C4d) What an upstream that may speak HTTP/3 adds to those: <see cref="Native.UpstreamMultipleHttp3Connections"/>
    /// with <see cref="HttpAsmClientOptions.EnableMultipleHttp3Connections"/>, (C4e) <see cref="Native.UpstreamNoResumption"/> without
    /// <see cref="HttpAsmTlsOptions.AllowTlsResume"/>, and <see cref="Native.UpstreamEarlyData"/> with
    /// <see cref="HttpAsmClientOptions.EnableEarlyData"/>.</summary>
    private readonly uint _h3Flags;

    /// <summary>
    /// (C4d) The dial's window of an upstream of HTTP/3 alone, ms: <see cref="HttpAsmClientOptions.ConnectTimeout"/>, or
    /// <see cref="HandshakeLimitMs"/> where that is infinite. A TCP connect without a limit of ours has the kernel's, two
    /// minutes; a QUIC handshake has none, and a port that answers nothing would hold the request until its caller gives up.
    /// </summary>
    private readonly uint _h3ConnectTimeoutMs;

    /// <summary>(C4d) A QUIC handshake's limit where the options set none, ms: ten seconds, what .NET's QuicConnection gives
    /// one (its HandshakeTimeout's default). A raced one has it from the library.</summary>
    private const uint HandshakeLimitMs = 10_000;

    /// <summary>
    /// (C4d) QUIC's idle timeout, ms: a second past <see cref="HttpAsmClientOptions.IdleTimeout"/>, so that a pooled connection
    /// lives as long as the option says where the server allows it too (the shorter of both sides' stands, RFC 9000 10.1),
    /// between the library's own 30 seconds and <see cref="QuicIdleMostMs"/>: it is also how soon a connection whose network
    /// went away is found out while a request waits on it.
    /// </summary>
    private readonly uint _quicIdleMs;

    /// <summary>(C4d) The longest QUIC idle timeout the engine asks for, ms: ten minutes.</summary>
    private const uint QuicIdleMostMs = 600_000;

    /// <summary>(C4d) The handler's kept host addresses: another host that an origin names for its HTTP/3 is resolved as the
    /// origin's own was (<see cref="LookUpAsync"/>).</summary>
    private readonly HostResolver _names;

    /// <summary>(C4d) The hosts being looked up for a pool: the library names one again every second until it has its
    /// address, and one lookup is enough.</summary>
    private readonly ConcurrentDictionary<(KeptUpstream Pool, string Host), byte> _lookups = new();

    /// <summary>(C5) How many of them are under way. For the tests.</summary>
    internal int LookingUp => _lookups.Count;

    /// <summary>(C4d) This engine as on_alternative's context, and (C5) on_tunnel's, made with the first upstream that has either (<see cref="Self"/>,
    /// under <see cref="_tlsGate"/>) and freed by <see cref="End"/> once no worker runs. Weak: a handler its owner forgot is
    /// not kept alive by it.</summary>
    private GCHandle _self;

    /// <summary>(C4d) The machine's network watched for the raced upstreams, from the first one on (under
    /// <see cref="_tlsGate"/>); null before, or where the kernel tells no one.</summary>
    private NetworkWatch? _network;

    /// <summary>(C3c) The keep-alive ping's delay, ms (<see cref="HttpAsmClientOptions.KeepAlivePingDelay"/>): 0 for its
    /// infinite value - the library's "no pings".</summary>
    private readonly uint _pingDelayMs;

    /// <summary>(C3c) The ping's ACK window, ms (<see cref="HttpAsmClientOptions.KeepAlivePingTimeout"/>; infinite as
    /// <see cref="uint.MaxValue"/>, about 49 days): never 0, which the library would read as its own 20 s.</summary>
    private readonly uint _pingTimeoutMs;

    /// <summary>(C2) Read-ahead buffers given back by bodies that ended, pinned (the POH), at most
    /// <see cref="AheadKept"/> kept (C5: of each size, by <see cref="AheadKind"/>).</summary>
    private readonly ConcurrentQueue<ReadAheadBuffer>[] _ahead = [new(), new(), new()];

    /// <summary>(C2) How many read-ahead buffers the engine keeps for the next bodies.</summary>
    private const int AheadKept = 64;

    /// <summary>(C2) Buffers in <see cref="_ahead"/>, counted beside the queues.</summary>
    private readonly int[] _aheadCount = new int[3];

    /// <summary>(C5) Which of the three sizes has room for so many octets.</summary>
    /// <param name="octets">The octets; more than <see cref="AheadSize"/> are as many as those.</param>
    /// <returns>0 for <see cref="AheadIdle"/>, 1 for <see cref="AheadFirst"/>, 2 for <see cref="AheadSize"/>.</returns>
    internal static int AheadKind(int octets) => octets <= AheadIdle ? 0 : octets <= AheadFirst ? 1 : 2;

    /// <summary>(C2) A read-ahead buffer: a kept one, or a new pinned one (no GCHandle per read).</summary>
    /// <param name="octets">(C5) How many octets it is to have room for (<see cref="AheadKind"/>).</param>
    /// <returns>A buffer of the smallest size that has, with nothing in it.</returns>
    internal ReadAheadBuffer RentAhead(int octets)
    {
        var kind = AheadKind(octets);
        if (_ahead[kind].TryDequeue(out var kept))
        {
            Interlocked.Decrement(ref _aheadCount[kind]);
            return kept;
        }
        return new ReadAheadBuffer(kind == 0 ? AheadIdle : kind == 1 ? AheadFirst : AheadSize);
    }

    /// <summary>(C2) A body that ended, or (C5) was given up, gives its read-ahead buffer back (kept up to <see cref="AheadKept"/>;
    /// past that the collector takes it). Footgun: once, by the one who has it, and never while it is lent: two answers would share it.</summary>
    /// <param name="buffer">The buffer, no longer lent.</param>
    internal void ReturnAhead(ReadAheadBuffer buffer)
    {
        buffer.Filled(0);                                                   // (whoever gets it next finds nothing in it that came for another)
        var kind = AheadKind(buffer.Whole.Length);
        if (Interlocked.Increment(ref _aheadCount[kind]) <= AheadKept)
            _ahead[kind].Enqueue(buffer);
        else
            Interlocked.Decrement(ref _aheadCount[kind]);
    }

    /// <summary>The engine: its server created and started.</summary>
    /// <param name="options">The handler's copy of the options.</param>
    /// <param name="names">(C4d) The handler's kept host addresses, for the other hosts origins name for their HTTP/3; null:
    /// the engine keeps its own.</param>
    /// <exception cref="HttpRequestException">The server could not be created or started (its -errno named).</exception>
    internal WorkersEngine(HttpAsmClientOptions options, HostResolver? names = null)
    {
        _names = names ?? new HostResolver();
        _tlsOptions = options.Tls;
        _cookies = options.Cookies;
        // The worker count is settled here rather than left to the server's default (the CPUs the process may run
        // on): the per-worker share of the connection limit needs it, and the server has no call that reports it.
        // .NET's count is the affinity mask too, and a container's CPU limit besides.
        var workers = options.Workers != 0 ? options.Workers : Environment.ProcessorCount;
        _connectionsPerWorker = (uint)(options.MaxConnectionsPerOrigin / workers);      // (0 where there are fewer than workers: read for no upstream then)
        _shares = _connectionsPerWorker >= LeastShare;
        _isLimited = options.MaxConnectionsPerOrigin != int.MaxValue;
        _connectionsPerOrigin = (uint)options.MaxConnectionsPerOrigin;       // (C3e) a one-worker upstream's: the whole limit
        _connectTimeoutMs = options.ConnectTimeout == Timeout.InfiniteTimeSpan
            ? uint.MaxValue
            : (uint)Math.Max(1, (long)options.ConnectTimeout.TotalMilliseconds);
        // (C1) The pool's windows: a zero one means no reuse at all (_reuse), which the requests themselves carry.
        _reuse = options.ReusesConnections;
        _codings = options.AskedCodings;
        _keepaliveMs = HttpAsmClientOptions.IsEndless(options.IdleTimeout)
            ? uint.MaxValue
            : (uint)Math.Max(1, (long)options.IdleTimeout.TotalMilliseconds);
        _lifetimeMs = HttpAsmClientOptions.IsEndless(options.ConnectionLifetime)
            ? 0u
            : (uint)Math.Max(1, (long)options.ConnectionLifetime.TotalMilliseconds);
        // (C2) The drain's limits: a positive window of less than a millisecond still drains (rounded up); zero turns
        // the drain off (DrainStream refuses, and the body is cancelled instead).
        _drainSize = (nuint)options.MaxResponseDrainSize;
        _drainMs = options.ResponseDrainTimeout == Timeout.InfiniteTimeSpan
            ? uint.MaxValue
            : (uint)Math.Ceiling(options.ResponseDrainTimeout.TotalMilliseconds);
        // (C2) The expectation's window: zero is the shortest the library holds (1 ms - its 0 means its default), and a
        // fraction of a millisecond rounds up.
        _expectMs = options.Expect100ContinueTimeout == Timeout.InfiniteTimeSpan
            ? uint.MaxValue
            : (uint)Math.Max(1, Math.Ceiling(options.Expect100ContinueTimeout.TotalMilliseconds));
        // (C3c) .NET's HTTP/2 options, for the upstreams that may speak HTTP/2 (CreateUpstream). Both windows are a
        // second or more (the options' check), so a fraction of a millisecond only rounds up.
        _h2Flags = (options.EnableMultipleHttp2Connections ? Native.UpstreamMultipleHttp2Connections : 0u)
                   | (options.KeepAlivePingPolicy == HttpKeepAlivePingPolicy.Always ? Native.UpstreamPingAlways : 0u)
                   // (C3e) one connection per origin by default: it cost less CPU a request than one per worker in
                   // every scenario C3e measured on four workers; one per worker where Http2ConnectionPerWorker asks
                   | (options.Http2ConnectionPerWorker ? 0u : Native.UpstreamOneWorker);
        // (C4d) HTTP/3's: more connections past a server's streams, (C4e) sessions resumed and requests in early data, a
        // handshake's limit where none was asked for, and QUIC's idle timeout beside the pool's.
        _h3Flags = (options.EnableMultipleHttp3Connections ? Native.UpstreamMultipleHttp3Connections : 0u)
                   | (options.Tls.AllowTlsResume ? 0u : Native.UpstreamNoResumption)
                   | (options.EnableEarlyData ? Native.UpstreamEarlyData : 0u);
        _h3ConnectTimeoutMs = HandshakeWindow(_connectTimeoutMs);
        _quicIdleMs = QuicIdleTimeout(_keepaliveMs);
        _pingDelayMs = HttpAsmClientOptions.IsEndless(options.KeepAlivePingDelay)
            ? 0u
            : (uint)Math.Ceiling(options.KeepAlivePingDelay.TotalMilliseconds);
        _pingTimeoutMs = HttpAsmClientOptions.IsEndless(options.KeepAlivePingTimeout)
            ? uint.MaxValue
            : (uint)Math.Ceiling(options.KeepAlivePingTimeout.TotalMilliseconds);
        _pools = new OriginPools(CreateUpstream, Over, OriginPools.Period(_keepaliveMs), _names);
        _server = StartServer(workers, options.IoBackend);
    }

    /// <summary>(C4d) <see cref="_h3ConnectTimeoutMs"/> from the dial's own window.</summary>
    /// <param name="connectTimeoutMs">It, <see cref="uint.MaxValue"/> for none.</param>
    /// <returns>The window, ms.</returns>
    internal static uint HandshakeWindow(uint connectTimeoutMs) => connectTimeoutMs == uint.MaxValue ? HandshakeLimitMs : connectTimeoutMs;

    /// <summary>(C4d) <see cref="_quicIdleMs"/> from the pool's own window.</summary>
    /// <param name="keepaliveMs">It, <see cref="uint.MaxValue"/> for none.</param>
    /// <returns>QUIC's idle timeout, ms.</returns>
    internal static uint QuicIdleTimeout(uint keepaliveMs) => (uint)Math.Clamp(keepaliveMs + 1000L, 30_000, QuicIdleMostMs);

    /// <summary>Creates and starts the server that never listens: its workers' loops.</summary>
    /// <param name="workers">How many (1 to 1,024: the options' range, or the processor count).</param>
    /// <param name="backend">(C1) The loops' interface: io_uring asks for HTTPASM_SERVER_URING (epoll where the kernel
    /// refuses a ring).</param>
    /// <returns>The started server.</returns>
    /// <exception cref="HttpRequestException">The server could not be created or started (its -errno named); a server
    /// created but not started is destroyed first.</exception>
    private static unsafe nint StartServer(int workers, HttpAsmIoBackend backend)
    {
        var o = new HttpAsmServerOptions
        {
            Flags = (ushort)(Native.ServerNoListen | (backend == HttpAsmIoBackend.IoUring ? Native.ServerUring : 0)),
            Workers = (uint)workers,
        };
        int error;
        var server = Native.ServerCreate(&o, &error);
        if (server == 0)
            throw new HttpRequestException($"HttpAsm's client engine could not be created: {Errors.Describe(error)}.");
        var started = Native.ServerStart(server);
        if (started != 0)
        {
            Native.ServerDestroy(server);
            throw new HttpRequestException($"HttpAsm's client engine could not start: {Errors.Describe(started)}.");
        }
        return server;
    }

    /// <inheritdoc/>
    /// <remarks>(C3c) True: an origin's kind picks its upstream's member - HTTP/2 by prior knowledge in the clear, over
    /// TLS by ALPN, (C4d) HTTP/3 over QUIC (<see cref="CreateUpstream"/>).</remarks>
    public bool SpeaksHttp2 => true;

    /// <inheritdoc/>
    /// <remarks>(C5) True: the library's upstreams lead through HTTP proxies and SOCKS ones (<see cref="CreateBehind"/>).</remarks>
    public bool GoesThroughProxies => true;

    /// <inheritdoc/>
    public OriginPools Pools => _pools;

    /// <inheritdoc/>
    public Action? Ended { get; set; }

    /// <inheritdoc/>
    /// <remarks>(C3e) An origin whose server chose HTTP/1.1 over h2 is spoken to in HTTP/1.1 from then on (<see cref="Route"/>): its own upstream, its requests spread over the workers.</remarks>
    /// <exception cref="ObjectDisposedException">The engine has ended.</exception>
    /// <exception cref="HttpRequestException">As <see cref="CreateUpstream"/>.</exception>
    /// <exception cref="InvalidOperationException">As <see cref="CreateUpstream"/>.</exception>
    public OriginPool Hold(Origin origin, HttpRequestMessage request) => _pools.Hold(Route(origin), request);

    /// <inheritdoc/>
    public bool IsOpen(Origin origin) => _pools.IsOpen(Route(origin));

    /// <inheritdoc/>
    /// <exception cref="HttpRequestException">The library refused the request (nothing posted), or head() failed it.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled while the request was on its way.</exception>
    public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, OriginPool pool, RequestHop? hop, CancellationToken cancellationToken)
    {
        // (C5) A connection that waits for this request is looked for where it was made, whatever that answer - perhaps the very one it came with - changed for the others (C3e: Route).
        var kept = (hop?.Connection as PinnedConnection)?.Pool ?? (KeptUpstream)pool;
        // (The pool's own origin is the request's, as Route has it by now; but where a proxy reads the requests, one pool is every origin's, and names none.)
        if (kept.Origin.Way is not { IsTunnel: false })
            origin = kept.Origin;
        // (C1's write side) A request with content of the four kept types is sent with the content's own memory lent to
        // the worker (since C2 httpasm_upstream_post_streamed's HTTPASM_UPSTREAM_STREAM_LENT, before it
        // httpasm_upstream_post_borrowed), whatever its size: C1's write side measured a lent body level with a copied
        // one from 1 to 16 KiB and ahead from 64 KiB (1.25x at 64 KiB, 2x at 1 MiB), so no size is copied. (C2: the
        // owner's pick of 2026-12-18, "The rest of C2") Any other content streams as it writes itself (an upload:
        // SendUploadAsync). A request without content posts as before, with no extra async level. (C5) What is lent whole
        // names its length: a request that asks for chunks is an upload, whatever its content is.
        return request.Content is { } content
            ? RequestBody.Keeps(content) && !AsksForChunks(request)
                ? SendWithBodyAsync(request, origin, kept, hop, content, cancellationToken)
                : SendUploadAsync(request, origin, kept, hop, content, cancellationToken)
            : PostWithinAsync(request, origin, kept, hop, null, cancellationToken);
    }

    /// <summary>(C5) Whether a program asks for a content in chunks, whatever the content knows of its length (<see cref="System.Net.Http.Headers.HttpRequestHeaders.TransferEncodingChunked"/>): the length goes nowhere then, over any protocol, and is not held against
    /// what the content writes. .NET's handler does the same.</summary>
    /// <param name="request">The request.</param>
    /// <returns>True where it does.</returns>
    private static bool AsksForChunks(HttpRequestMessage request) => request.Headers.TransferEncodingChunked == true;

    /// <summary>
    /// (C3e) The origin a request goes to: an <see cref="ProtocolKind.Either"/> origin whose server chose HTTP/1.1
    /// before (<see cref="_http11Chosen"/>, noted by <see cref="OnHead"/>) as <see cref="ProtocolKind.Http11"/> - an
    /// upstream of its own, offering http/1.1 alone, its requests spread over the workers -, any other as it is. (C5) Under a low limit nobody notes it
    /// (<see cref="NoteChoice"/>): one worker carries either kind then, and a second upstream would count its connections anew.
    /// </summary>
    /// <param name="origin">The request's origin, its kind from the request's version and policy.</param>
    /// <returns>The origin to send it to.</returns>
    /// <remarks>Requests sent before the first answer came all take the Either upstream (on one worker); from the first
    /// HTTP/1.1 answer on, none does. Either is only ever a request HTTP/1.1 may carry (2.0 under
    /// <see cref="HttpVersionPolicy.RequestVersionOrLower"/>, 1.1 under <see cref="HttpVersionPolicy.RequestVersionOrHigher"/>),
    /// so nothing that must be HTTP/2 is sent as HTTP/1.1 here.</remarks>
    internal Origin Route(Origin origin) =>
        origin.Kind == ProtocolKind.Either && _http11Chosen.TryGetValue(origin, out var chosen) ? chosen : origin;

    /// <summary>(C3e) head()'s note of the server's choice: an answer in HTTP/1.x to a request whose server could have
    /// chosen h2 sends that origin's later requests as HTTP/1.1 (<see cref="Route"/>). Called on the worker; once per
    /// origin it adds an entry, after that a lookup. (C5) Not under a low limit (<see cref="_shares"/>): nothing is spread then, and the origin's connections stay together, within the one limit. Where it is noted, the connections
    /// from before close as soon as their requests are over: nobody asks for those any more, and they would idle beside the later ones, up to as many again as the program allows.</summary>
    /// <param name="pending">The request.</param>
    /// <param name="version">The answer's version (httpasm_response_head.version: 10 or 11, 20 over HTTP/2).</param>
    private static void NoteChoice(Pending pending, byte version)
    {
        if (pending.Origin.Kind == ProtocolKind.Either && version < 20 && pending.Engine._shares
            && pending.Engine._http11Chosen.TryAdd(pending.Origin, pending.Origin with { Kind = ProtocolKind.Http11 }))
            pending.Pool.Retire(last: true);
    }

    /// <summary>Reads a request's body whole - the content's own memory for the types that keep it, else a pooled copy
    /// (<see cref="RequestBody.ReadAsync"/>) - and posts the request with it lent, the body given back only once the
    /// request's task completed (head(): the worker lends it back at the answer's head, or the request's failure).</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="pool">(C5) Its origin's pool, held by the caller.</param>
    /// <param name="hop">(C5) What answers a challenge, or null.</param>
    /// <param name="content">Its content.</param>
    /// <param name="cancellationToken">Cancels the content's serialization, and the wait (as <see cref="PostAsync"/>
    /// says).</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">The content broke its declared length or failed (<see cref="RequestBody.ThrowFailure"/>:
    /// what else it may have thrown comes out as it is), the library refused the request, or head() failed it.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    private async Task<HttpResponseMessage> SendWithBodyAsync(HttpRequestMessage request, Origin origin, KeptUpstream pool, RequestHop? hop, HttpContent content,
        CancellationToken cancellationToken)
    {
        using var body = await RequestBody.ReadAsync(content, cancellationToken).ConfigureAwait(false);
        return await PostWithinAsync(request, origin, pool, hop, body.Memory, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>(C5) Whether a content is sent to its end before the program has the answer, though the server answered sooner: .NET's own kinds are, by its handler too (their HttpContent.AllowDuplex, which nobody else can read, is false). A program
    /// disposes the file under a StreamContent once it has its answer, and a content that broke then would take the answer with it.</summary>
    /// <param name="content">The content.</param>
    /// <returns>True for those kinds and what derives from them; false for a content of a program's own, which may be written while the answer is read. Footgun, .NET's as well: a server that sends back a stream while it reads one, more than a window of it,
    /// waits for its reader, whom a content of the first sort keeps waiting for the server.</returns>
    private static bool IsSentFirst(HttpContent content) => content is ByteArrayContent or StreamContent or MultipartContent or ReadOnlyMemoryContent;

    /// <summary>
    /// (C2: the owner's pick of 2026-12-18, "The rest of C2": streamed uploads) Sends a request whose content streams
    /// as it writes itself: the content's own serialization writes into an <see cref="UploadBody"/>, which posts the
    /// request when it must stream - its first piece full, or a flush (httpasm_upstream_post_upload: framed by the
    /// content's length, or chunked) - or, when the content ends inside its first piece, as one post with that piece
    /// lent whole (worker1, 2026-12-18: a small body streamed cost a quarter more than the same body lent whole); the
    /// answer is awaited meanwhile. A content that fails, or breaks its declared length, ends the request - in its
    /// worker once posted, here before - and is the request's failure.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="pool">(C5) Its origin's pool, held by the caller. The upload holds it by itself as well: its writer may go on when the answer is there.</param>
    /// <param name="hop">(C5) What answers a challenge, or null.</param>
    /// <param name="content">Its content (not one of the kept types).</param>
    /// <param name="cancellationToken">Ends the request in its worker (httpasm_upstream_cancel), and the content's
    /// serialization.</param>
    /// <param name="before">(C5) The content's last sending, whose server did nothing with it: this one asks the content for the same once more. Null for the first.</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">The library refused the request, head() failed it, or its content broke
    /// its declared length or failed (<see cref="RequestBody.ThrowFailure"/>: what else it may have thrown comes out as it is). (C5) The last one's failure, where the content did not come as far as it had come then.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    /// <remarks>
    /// The request's GC handle has three references here: the send's (until its task completed and its token's
    /// registration is gone), the upload's (until its writer ended and every piece it lent came back: on_sent names
    /// the context until then), and a streamed answer's (until its final status). A content of a program's own is never awaited after
    /// the answer: stuck in its own code it cannot hold the response back - its failure is observed, and its
    /// later writes refused, once the request ended - which, (C5) where the answer streams, is that body's end: over HTTP/2 and
    /// HTTP/3 the content goes on beside it until then. .NET's own kinds are sent first (<see cref="IsSentFirst"/>), and the same
    /// content sent once more, as a redirect or a challenge asks, waits for its last sending: <see cref="s_writing"/>.
    /// <para>
    /// (C5) A server over HTTP/2 or HTTP/3 may say that it did nothing with a request: a refusal of its stream, or a GOAWAY that leaves it out, as every server sends that retires a connection. The library sends such a request again by itself while
    /// it has the whole content still. The pieces of an upload go back to their writer as they leave, so there the content is asked once more, as .NET's handler asks any (<see cref="Refusal"/>). Until 2026-12-25 such a request failed.
    /// </para>
    /// </remarks>
    private async Task<HttpResponseMessage> SendUploadAsync(HttpRequestMessage request, Origin origin, KeptUpstream pool, RequestHop? hop, HttpContent content,
        CancellationToken cancellationToken, Refusal? before = null)
    {
        // (C5) The same content once more: its last sending may still be in the program's stream (s_writing). However that one ended,
        // it is over; what it threw was observed there.
        if (s_writing.TryGetValue(content, out var last) && !last.IsCompleted)
        {
            await last.WaitAsync(cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            Errors.ThrowIfCancelled(cancellationToken);
        }
        var chunked = AsksForChunks(request);
        var declared = chunked ? null : content.Headers.ContentLength;
        var pending = new Pending(this, request, origin, pool, hop, cancellationToken);
        if (pool.Limit is { } limit && pending.Over is null)
        {
            // (C5) The program limits the connections there: the slot first, for the content goes out by itself once enough of it is written. (A connection that waits for this request has one.)
            await limit.EnterAsync(cancellationToken).ConfigureAwait(ConfigureAwaitOptions.None);
            pending.TakeSlot();
        }
        var handle = GCHandle.Alloc(pending);
        pending.Handle = handle;
        pending.Context = GCHandle.ToIntPtr(handle);
        // (C2: Expect: 100-continue) An expecting request's upload posts at once and serializes its content only after
        // the library's word (UploadBody.MayWriteAsync), as .NET's handler serializes it only after the 100. (C5) Not one whose
        // content says that it is empty: the library writes no expectation there (RFC 9110 10.1.1 has none without content), so
        // its word would never come.
        var upload = new UploadBody(this, pending, origin, declared, declared != 0 && request.Headers.ExpectContinue == true, chunked, before?.Written ?? -1);
        pending.Upload = upload;
        pending.AddHandleReference();               // the upload's: released once its writer ended and its pieces came back
        var writing = upload.WriteAllAsync(content);
        HttpRequestException refused;
        try
        {
            HttpResponseMessage response;
            using (cancellationToken.UnsafeRegister(static state => ((Pending)state!).Cancel(), pending))
            {
                response = await pending.Completion!.Task.ConfigureAwait(false);
                // (C5) A server over HTTP/2 or HTTP/3 may have answered while it still reads (an answer that came whole ended the content). Whoever wrote a content for that has the answer now.
                if (!writing.IsCompleted && response.Content is StreamedContent && IsSentFirst(content))
                {
                    await writing.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                    if (upload.ContentFailure is not null || cancellationToken.IsCancellationRequested)
                    {
                        response.Dispose();                             // (it ends in its worker by itself, told by the content's failure or by the token: this lets go of what the answer holds now, not when the collector comes by)
                        Errors.ThrowIfCancelled(cancellationToken);
                        await writing.ConfigureAwait(false);            // (the content's failure, which is told below)
                    }
                }
            }
            return UnlessCancelled(response, cancellationToken);
        }
        catch (Exception) when (upload.ContentFailure is { } failure && !cancellationToken.IsCancellationRequested)
        {
            // (C5) It was asked for the same once more and did not come as far: it can be read once. Then the refusal is what became of the request, and tells the program that it may be sent again.
            if (upload.FellShort)
                ExceptionDispatchInfo.Throw(before!.Failure);
            // The content failed or broke its declared length, and its writer ended the request in the worker: the
            // content's failure is the request's. (Until 2026-12-25 whatever it was went into an HttpRequestException.)
            RequestBody.ThrowFailure(failure);
            throw;                                                      // (never reached: the compiler does not read [DoesNotReturn])
        }
        catch (HttpRequestException e) when (pending.GoesLower || (pending.IsUnprocessed && upload.WentBack && (before?.Times ?? 0) < RefusalsBorne))
        {
            // (C5) Below, once this sending let go of what it holds.
            refused = e;
        }
        finally
        {
            // The writer's failure, if any, is observed whenever it comes - never awaited here (see the remarks).
            _ = writing.ContinueWith(static t => _ = t.Exception, CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            if (!writing.IsCompleted)
                s_writing.AddOrUpdate(content, writing);        // (before the caller has the answer, and with it a reason to send this content again)
            pending.Sent();
        }
        // (C5) The server did nothing with the request: it goes again, once its content is through with this sending. Where that goes on all the same (ContentsEnd), the program hears the refusal.
        await writing.WaitAsync(IsSentFirst(content) ? Timeout.InfiniteTimeSpan : TimeSpan.FromMilliseconds(ContentsEnd), cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        Errors.ThrowIfCancelled(cancellationToken);
        if (!writing.IsCompleted)
            ExceptionDispatchInfo.Throw(refused);
        before = new Refusal(refused, (before?.Times ?? 0) + 1, upload.Written);
        if (!pending.GoesLower)
        {
            if (before.Times > 1)
            {
                await Task.Delay(before.Times == 2 ? RefusalsPause : 4 * RefusalsPause, cancellationToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                Errors.ThrowIfCancelled(cancellationToken);
            }
            return await SendUploadAsync(request, origin, pool, hop, content, cancellationToken, before).ConfigureAwait(false);
        }
        origin = origin with { Kind = ProtocolKind.Http11 };
        var below = (KeptUpstream)_pools.Hold(origin, request);
        try
        {
            return await SendUploadAsync(request, origin, below, hop, content, cancellationToken, before).ConfigureAwait(false);
        }
        finally
        {
            below.LetGo();
        }
    }

    /// <summary>(C5) A sending whose server did nothing with the request, though its content had left already.</summary>
    /// <param name="Failure">What the program hears where the request does not go again after all.</param>
    /// <param name="Times">How many such sendings there were by now.</param>
    /// <param name="Written">The octets that the content wrote. It has to write as many the next time: a content that comes to an end sooner has given away what it had - a gRPC call's messages, a stream that
    /// can be read once - and its request would arrive without them, whole in its server's eyes.</param>
    private sealed record Refusal(HttpRequestException Failure, int Times, long Written);

    /// <summary>(C5) How often a content is asked once more whose server did nothing with it: .NET's number (its MaxConnectionFailureRetries), and the library's for what it sends again by itself.</summary>
    private const int RefusalsBorne = 3;

    /// <summary>
    /// (C5) How long the handler waits, ms, before it asks a content once more behind its server's second refusal, and a quarter of what it waits behind the third; behind the first it asks at once. So the library spaces what it sends again by itself,
    /// and why is said there (uh2.asm, uh2_unserved): a server that is asked four times within a moment says the same four times, and one whose GOAWAY was lost on its way needs some 30 ms to say that again. Where another connection takes the next one the
    /// pause is of no use, and the library does without it; the handler does not hear of that, and waits all the same. .NET's handler asks all four times at once.
    /// </summary>
    private const int RefusalsPause = 40;

    /// <summary>
    /// (C5) How long a content may take, ms, to come to its end behind a refusal, before the program hears that instead. Its writes are refused then and its token is cancelled, which ends nearly every content at once. What goes on waits for its program, as a gRPC
    /// call does that talks both ways, and cannot be asked from its beginning. .NET's own kinds have as long as the caller's token allows, as with its handler.
    /// </summary>
    private const int ContentsEnd = 1000;

    /// <summary>
    /// (C5) The contents whose request had its answer, or its failure, while they were still writing themselves, each with that writing's end. Over HTTP/2 and HTTP/3 an answer may come before the content's end. It
    /// ends the upload, but not the content's own code, which runs until its next write is refused: in a read of the program's stream, say. Sent once more meanwhile, as a redirect (307, 308) and a
    /// challenge ask, the content would read that stream from two places at once, and the server get a mix of both (HttpClientRedirectTests.ReadsAContentFromOnePlaceAtATime found the two there on 2026-12-24).
    /// </summary>
    /// <remarks>
    /// .NET's handler waits for the end of its own contents before it hands any answer over, and for a program's own type not at all; here the answer never waits, and the second sending always does, as long
    /// as the caller's token allows. Weak: an entry goes with its content. Nearly every content has ended when its answer comes, and has none.
    /// </remarks>
    private static readonly ConditionalWeakTable<HttpContent, Task> s_writing = new();

    /// <summary>(C5) Posts a request within the program's limit on connections: at once where there is none, else with a slot (<see cref="PostInTurnAsync"/>).</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="pool">Its origin's pool, held by the caller until this ended.</param>
    /// <param name="hop">What answers a challenge, or null.</param>
    /// <param name="body">Its whole body, or null, as <see cref="PostAsync"/> takes it.</param>
    /// <param name="cancellationToken">As <see cref="PostAsync"/> takes it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">As <see cref="PostAsync"/>.</exception>
    /// <exception cref="OperationCanceledException">As <see cref="PostAsync"/>.</exception>
    private Task<HttpResponseMessage> PostWithinAsync(HttpRequestMessage request, Origin origin, KeptUpstream pool, RequestHop? hop, ReadOnlyMemory<byte>? body, CancellationToken cancellationToken) =>
        pool.Limit is null ? PostAsync(request, origin, pool, hop, body, cancellationToken) : PostInTurnAsync(pool.Limit, request, origin, pool, hop, body, cancellationToken);

    /// <summary>
    /// (C5) <see cref="PostAsync"/> to an origin whose HTTP/1.1 connections the program limits: with a slot, at once where one is free, else when the requests that came before had theirs. Whoever leaves the slot posts the request then
    /// (<see cref="InTurn"/>), so that its wait for a slot and the one for its answer are one. A request that a connection waits for goes at once, for that connection has a slot.
    /// </summary>
    /// <param name="limit">The limit, the pool's.</param>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="pool">Its origin's pool, held by the caller until this ended.</param>
    /// <param name="hop">What answers a challenge, or null.</param>
    /// <param name="body">Its whole body, or null, as <see cref="PostAsync"/> takes it.</param>
    /// <param name="cancellationToken">Ends the wait for a slot: nothing was sent then. Behind that, as <see cref="PostAsync"/> takes it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">As <see cref="PostAsync"/>.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled while the request waited, or was on its way.</exception>
    private async Task<HttpResponseMessage> PostInTurnAsync(ConnectionLimit limit, HttpRequestMessage request, Origin origin, KeptUpstream pool, RequestHop? hop, ReadOnlyMemory<byte>? body, CancellationToken cancellationToken)
    {
        // As in PostAsync: pinned until head() has run, for the worker reads it from this address.
        using var pin = body is { } lent ? lent.Pin() : default;
        var pending = new Pending(this, request, origin, pool, hop, cancellationToken);
        var handle = GCHandle.Alloc(pending);
        pending.Handle = handle;
        pending.Context = GCHandle.ToIntPtr(handle);
        InTurn? waiting = null;
        if (pending.Over is null)
        {
            if (!limit.TryEnter())
            {
                waiting = new InTurn(pending, body, pin);
                if (!limit.Wait(waiting))
                    waiting = null;                                 // (a slot came free meanwhile)
            }
            if (waiting is null)
                pending.TakeSlot();
        }
        if (waiting is null)
        {
            var result = -1;                                        // stays non-zero unless the post took the request
            try
            {
                result = Post(pending, body, pin, pool.Upstream, pending.Context);
            }
            finally
            {
                // As in PostAsync: head() will never run for this handle.
                if (result != 0)
                {
                    pending.Over?.Close();
                    pending.LeaveSlot();
                    handle.Free();
                }
            }
            if (result != 0)
                throw Refused(result);
        }
        try
        {
            HttpResponseMessage response;
            using (waiting is null
                       ? cancellationToken.UnsafeRegister(static state => ((Pending)state!).Cancel(), pending)
                       : cancellationToken.UnsafeRegister(static state => ((InTurn)state!).Cancel(), waiting))
                response = await pending.Completion!.Task.ConfigureAwait(false);
            return UnlessCancelled(response, cancellationToken);
        }
        finally
        {
            pending.Sent();
        }
    }

    /// <summary>
    /// (C5) A request's outcome, once its token's registration is gone and nobody cancels it any more. The head may have come while a cancel was on its way to the worker, which gives up the content behind that head: the program would be
    /// handed an answer, and find at its first read that it ends by a cancel, where it catches nothing of the kind. Such a request was cancelled, and says so.
    /// </summary>
    /// <param name="response">The answer.</param>
    /// <param name="cancellationToken">The request's token.</param>
    /// <returns>The answer. One that came whole stays the program's, whatever the token says: there was nothing left to give up.</returns>
    /// <exception cref="OperationCanceledException">The token was cancelled while the answer's content was on its way. The answer is disposed.</exception>
    /// <remarks>.NET's handler asks its token at the same place. Until 2026-12-25 this engine did not, and .NET's stress program was handed such an answer for one of some 260 requests that it cancelled.</remarks>
    private static HttpResponseMessage UnlessCancelled(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested && response.Content is StreamedContent)
        {
            response.Dispose();                                     // (what the answer holds goes now, not when the collector comes by)
            throw Errors.Cancelled(cancellationToken);
        }
        return response;
    }

    /// <summary>What the caller hears of a request that the library would not take: nothing of it was sent.</summary>
    /// <param name="result">The post's result, not 0.</param>
    /// <returns>The exception.</returns>
    private static HttpRequestException Refused(int result) => new($"HttpAsm's client engine refused the request: {Errors.Describe(result)}.");

    /// <summary>Posts a request to a worker and waits for its head() (done()'s place in a streamed post).</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="pool">(C5) Its origin's pool, held by the caller until this ended.</param>
    /// <param name="hop">(C5) What answers a challenge, or null.</param>
    /// <param name="body">Its whole body, lent to the worker until head() (pinned here until then); null for a request
    /// without content.</param>
    /// <param name="cancellationToken">Ends the request: the worker that holds it is told (httpasm_upstream_cancel), drops
    /// it or closes its connection, and its head() - -ECANCELED - ends the wait; a request that ended first keeps its
    /// outcome (a streamed body's later reads watch their own tokens), (C5) and one whose head alone came first is cancelled all the same (<see cref="UnlessCancelled"/>).</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">The library refused the request (nothing posted), or head() failed it.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled while the request was on its way.</exception>
    /// <remarks>
    /// The request's GC handle is head()'s context and the cancel's key: it is freed only here, once head() has run and
    /// the token's registration is disposed (which waits for a cancel under way to return) - so no cancel of this
    /// request can still be on its way to a worker when another request takes the same handle value, and every worker
    /// takes a cancel after the posts made before it. A lent body stays pinned until then too.
    /// </remarks>
    private async Task<HttpResponseMessage> PostAsync(HttpRequestMessage request, Origin origin, KeptUpstream pool, RequestHop? hop, ReadOnlyMemory<byte>? body,
        CancellationToken cancellationToken)
    {
        // A lent body stays pinned until head() has run: the worker reads it from this address, a retry included.
        using var pin = body is { } lent ? lent.Pin() : default;
        var pending = new Pending(this, request, origin, pool, hop, cancellationToken);
        var handle = GCHandle.Alloc(pending);
        pending.Handle = handle;
        var result = -1;                            // stays non-zero unless the post took the request
        try
        {
            result = Post(pending, body, pin, pool.Upstream, GCHandle.ToIntPtr(handle));
        }
        finally
        {
            // Nothing was posted - refused, or an exception inside the post (the
            // encoder's refusal): head() will never run for this handle, so it goes here or never. (C5: and so does the
            // connection that waited for the request.)
            if (result != 0)
            {
                handle.Free();
                pending.Over?.Close();
            }
        }
        if (result != 0)
            throw Refused(result);
        pending.Context = GCHandle.ToIntPtr(handle);
        try
        {
            // Only head() completes the task: a cancellation asks the worker to end the request (Pending.Cancel), whose
            // head() then hears -ECANCELED - the lent body is never left in the worker's hands, and the connection is
            // closed rather than kept busy until the answer. (Registered after the post returned: the cancel is pushed
            // after it, and every worker takes it after the post.)
            HttpResponseMessage response;
            using (cancellationToken.UnsafeRegister(static state => ((Pending)state!).Cancel(), pending))
                response = await pending.Completion!.Task.ConfigureAwait(false);
            return UnlessCancelled(response, cancellationToken);
        }
        catch (HttpRequestException) when (pending.GoesLower)
        {
            // (C5) Below, once this sending let go of what it holds.
        }
        finally
        {
            // head() has run (the task is complete) and the registration is disposed (a cancel under way returned):
            // the handle value may now go to another request - (C2) once a streamed body's final status released
            // its own reference too (Pending.ReleaseHandle: whichever comes last frees it).
            pending.Sent();
        }
        // (C5) The server takes this request over HTTP/1.1 alone, and did nothing of it (Pending.GoesLower): it goes again so.
        // The origin's other requests stay where they are, for a server says this of a request, not of itself: IIS does of the
        // places that want NTLM or Negotiate, or a client's certificate.
        origin = origin with { Kind = ProtocolKind.Http11 };
        var below = (KeptUpstream)_pools.Hold(origin, request);
        try
        {
            return await PostWithinAsync(request, origin, below, hop, body, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            below.LetGo();
        }
    }

    /// <summary>Asks the workers to end a posted request (httpasm_upstream_cancel); a request that ended first is left as
    /// it is. (C2) A streamed
    /// body's too (<see cref="CancelStream"/>): its connection closes and its final status is -ECANCELED. (C5) Called by whoever holds the request's pool.</summary>
    /// <param name="context">The request's head() context, its GC handle.</param>
    /// <remarks>A refusal (-ENOMEM) leaves the request to its own end: the wait goes on, the answer or the connection's end ends it.</remarks>
    private void Cancel(nint context) => _ = Native.UpstreamCancel(_server, context);

    /// <summary>Whether a request asks its server to close the connection after the answer: (C1) without reuse each one does - (C5) but a message of NTLM's or Negotiate's, whose answer may
    /// ask for one more over that connection (<see cref="RequestHop.Converses"/>) -, and one whose own Connection field says so.</summary>
    /// <param name="pending">The request.</param>
    /// <param name="scratch">Its encoded head.</param>
    /// <returns>True when it does.</returns>
    private bool Closes(Pending pending, RequestScratch scratch) =>
        scratch.CloseRequested || (!_reuse && pending.Hop is not { Converses: true });

    /// <summary>(C5) Lets go of a connection that waited for a request nobody will send (<see cref="PinnedConnection"/>, which holds its pool until then). Where the library refuses (no memory), the connection closes when its own wait ends,
    /// two minutes after it began.</summary>
    /// <param name="connection">Its number, as an answer's head named it.</param>
    /// <param name="close">True: it closes. False: it goes back to its pool, for any request.</param>
    /// <returns>True: its worker will hear of it, in its turn. False: refused.</returns>
    private bool Unpin(ulong connection, bool close) =>
        (close ? Native.UpstreamUnpinClose(_server, connection) : Native.UpstreamUnpin(_server, connection)) == 0;

    /// <summary>
    /// (C5) Leaves the slot of a connection that waits no longer, behind its worker's <see cref="Unpin"/>: whoever has the slot next finds that connection idle then, or closed. Left at once, the next request would come to the workers first and dial, beside a connection
    /// that idles a moment later: one more than the program allows, for as long as an idle one lives.
    /// </summary>
    /// <param name="pool">Its pool, held by the caller.</param>
    /// <param name="connection">Its number. Footgun: of one whose unpin was taken. A request that names a connection which nobody keeps is refused on that connection's worker, in its turn, and nothing of it is sent: that is all this one is for. One that is still kept would take it to the server.</param>
    /// <param name="limit">The slot's limit.</param>
    /// <remarks>Refused itself (no memory), it leaves the slot at once.</remarks>
    private unsafe void LeaveBehind(KeptUpstream pool, ulong connection, ConnectionLimit limit)
    {
        pool.TryHold();
        var handle = GCHandle.Alloc((pool, limit));
        var result = -1;
        try
        {
            var text = "GET/x"u8;
            fixed (byte* t = text)
            {
                var native = new HttpAsmRequest
                {
                    Method = t, MethodLength = 3, MethodId = Native.MethodGet, Target = t + 3, TargetLength = 1, TargetForm = Native.TargetOrigin, Authority = t + 4, AuthorityLength = 1, Version = 11,
                    Connection = connection,
                };
                result = Native.UpstreamPostStreamed(_server, pool.Upstream, &native, null, 0, Native.StreamPull, (nint)(delegate* unmanaged[Cdecl]<nint, nint, HttpAsmClientResponse*, int, void>)&OnUnpinned,
                    (nint)(delegate* unmanaged[Cdecl]<nint, byte*, nuint, int, int>)&OnBody, GCHandle.ToIntPtr(handle));
            }
        }
        finally
        {
            if (result != 0)
            {
                handle.Free();
                limit.Leave();
                pool.LetGo();
            }
        }
    }

    /// <summary>(C5) head() of the request that nobody sends (<see cref="LeaveBehind"/>), on the worker that had the connection and is through with it: the slot goes. Never throws: neither does what is called here.</summary>
    /// <param name="context">The pool and the slot's limit, a GCHandle that ends here.</param>
    /// <param name="stream">0: no answer comes.</param>
    /// <param name="response">Null.</param>
    /// <param name="error">-ENOTCONN, or -ECANCELED where the engine ends.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnUnpinned(nint context, nint stream, HttpAsmClientResponse* response, int error)
    {
        var handle = GCHandle.FromIntPtr(context);
        var (pool, limit) = ((KeptUpstream, ConnectionLimit))handle.Target!;
        handle.Free();
        limit.Leave();
        pool.LetGo();
    }

    /// <summary>(C2) Ends a streamed body in its worker (<see cref="Cancel"/>): a read's token, or the body disposed
    /// before its end when it is not drained (<see cref="DrainStream"/>). Called under the body's gate, never after its
    /// final status.</summary>
    /// <param name="context">The request's context, its GC handle (alive until the final status).</param>
    internal void CancelStream(nint context) => Cancel(context);

    /// <summary>(C2) Lends a buffer to a pulled body's worker (httpasm_upstream_read). (C5) Called under the body's gate, never after its final status, up to which it holds its pool.</summary>
    /// <param name="stream">The native stream.</param>
    /// <param name="buffer">The buffer, pinned until the answer.</param>
    /// <param name="length">Its room (at least 1).</param>
    /// <param name="flags">The read's flags (<see cref="Native.ReadFill"/>: answered once full or at the end).</param>
    /// <returns>0, or the call's own refusal.</returns>
    internal unsafe int ReadStream(nint stream, byte* buffer, int length, uint flags) => Native.UpstreamRead(_server, stream, buffer, (nuint)length, flags);

    /// <summary>(C2's uploads) Posts an upload that must stream (its first piece full, or a flush): its request as
    /// <see cref="PostUpload"/> encodes it. (C5) Its writer is still at it, and holds the pool.</summary>
    /// <param name="pending">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="declared">The content's declared length, or null: chunked.</param>
    /// <param name="stream">The upload's handle, or 0 when refused.</param>
    /// <returns>0, or the library's refusal.</returns>
    internal int PostUploadNow(Pending pending, Origin origin, long? declared, out nint stream) =>
        PostUpload(pending, origin, declared, pending.Pool.Upstream, out stream);

    /// <summary>(C2's uploads) Posts an upload whose content ended inside its first piece as one request with that
    /// piece lent whole (httpasm_upstream_post_streamed, HTTPASM_UPSTREAM_STREAM_LENT: the library frames it by its
    /// length and reads it until head()) - C1's one hand-off for a small body. (C5) Its writer is still at it, and holds the pool.</summary>
    /// <param name="pending">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="body">The body's octets (a pinned piece's), or null for none.</param>
    /// <param name="length">Their count.</param>
    /// <returns>0, or the library's refusal.</returns>
    internal unsafe int PostWholeNow(Pending pending, Origin origin, byte* body, int length)
    {
        var scratch = t_scratch ??= new RequestScratch();
        scratch.Encode(pending.Request, origin, length, _codings, pending.Hop, _cookies);
        var fieldCount = scratch.FieldCount;
        Span<HttpAsmField> fields = fieldCount <= 64 ? stackalloc HttpAsmField[fieldCount] : new HttpAsmField[fieldCount];
        HttpAsmRequest native;
        fixed (byte* text = scratch.Text)
        fixed (HttpAsmField* f = fields)
        {
            scratch.Fill(&native, f, text, close: Closes(pending, scratch), expect: scratch.ExpectRequested);
            pending.Name(&native);
            var head = (nint)(delegate* unmanaged[Cdecl]<nint, nint, HttpAsmClientResponse*, int, void>)&OnHead;
            var onBody = (nint)(delegate* unmanaged[Cdecl]<nint, byte*, nuint, int, int>)&OnBody;
            var flags = Native.StreamPull | (length > 0 ? Native.StreamLent : 0u);
            var result = Native.UpstreamPostStreamed(_server, pending.Pool.Upstream, &native, length > 0 ? body : null, (nuint)length, flags,
                head, onBody, pending.Context);
            return pending.Posted(scratch, result);
        }
    }

    /// <summary>(C2's uploads) Lends an upload's piece to its worker (httpasm_upstream_send). (C5) Its writer is still at it, and holds the pool.</summary>
    /// <param name="stream">The upload's handle (not final: the upload's gate is held).</param>
    /// <param name="piece">The piece, its fields set.</param>
    /// <returns>0, or the call's own refusal.</returns>
    internal unsafe int SendPiece(nint stream, HttpAsmUploadPiece* piece) => Native.UpstreamSend(_server, stream, piece);

    /// <summary>(C2's uploads) A piece for an upload's writer: a kept one of the size asked, or a new one (a pinned
    /// buffer and its native piece).</summary>
    /// <param name="large">A large piece (<see cref="UploadBody.PieceSize"/>), if (C5) there is one (<see cref="RentLargePiece"/>), or a small one
    /// (<see cref="UploadBody.FirstPieceSize"/>).</param>
    /// <returns>An empty piece.</returns>
    internal UploadPiece RentPiece(bool large)
    {
        if (large && RentLargePiece() is { } piece)
            return piece;
        return Kept(_smallPieces, ref _smallPieceCount) ?? new UploadPiece(UploadBody.FirstPieceSize);
    }

    /// <summary>(C5) A large piece for an upload's writer, a kept one or a new one, unless this process has as many as it may (<see cref="UploadPiece.LargeMost"/>): whoever gets none goes on with a small one.</summary>
    /// <returns>An empty piece, or null.</returns>
    internal UploadPiece? RentLargePiece() => Kept(_pieces, ref _pieceCount) ?? UploadPiece.TryLarge();

    /// <summary>A piece that an upload gave back (<see cref="ReturnPiece"/>).</summary>
    /// <param name="pool">Its size's pool.</param>
    /// <param name="count">The pieces in it.</param>
    /// <returns>It, empty; or null when there is none.</returns>
    private static UploadPiece? Kept(ConcurrentQueue<UploadPiece> pool, ref int count)
    {
        if (!pool.TryDequeue(out var kept))
            return null;
        Interlocked.Decrement(ref count);
        kept.Filled = 0;
        return kept;
    }

    /// <summary>(C2's uploads) A piece back from an upload (given back by on_sent, or never lent): kept in its size's
    /// pool for the next uploads, up to <see cref="PiecesKept"/> large or <see cref="SmallPiecesKept"/> small ones,
    /// freed past that. (C5) Before the upload lets go of its pool, so that the engine's end finds every piece here.</summary>
    /// <param name="piece">The piece, not lent.</param>
    internal void ReturnPiece(UploadPiece piece)
    {
        var large = !piece.Small;
        var pool = large ? _pieces : _smallPieces;
        ref var count = ref large ? ref _pieceCount : ref _smallPieceCount;
        if (Interlocked.Increment(ref count) <= (large ? PiecesKept : SmallPiecesKept))
        {
            pool.Enqueue(piece);
            return;
        }
        Interlocked.Decrement(ref count);
        piece.Dispose();
    }

    /// <summary>(C2's uploads) Frees the kept pieces' native memory, both sizes' (at the engine's end; none is lent
    /// then).</summary>
    private void FreePieces()
    {
        while (_pieces.TryDequeue(out var piece))
            piece.Dispose();
        while (_smallPieces.TryDequeue(out var piece))
            piece.Dispose();
    }

    /// <summary>
    /// (C2: the owner's pick of 2026-12-18, "Drain, then reuse") Gives a body disposed before its end to its worker to
    /// drop (httpasm_upstream_drain) within the handler's limits: the worker reads the rest
    /// for nothing and keeps the connection, or closes it past either limit; its final status - 1, or the failure that
    /// closed it - ends the body as any final status does.
    /// </summary>
    /// <param name="stream">The native stream: not final, (C5) so that the body holds its pool still, and no read of it on its way (the caller holds the body's
    /// gate and has checked).</param>
    /// <returns>0; -ECANCELED when the drain is off (either limit zero) - the caller then
    /// cancels -; the call's own refusal (-EBUSY: a read posted and not
    /// taken).</returns>
    internal int DrainStream(nint stream) =>
        _drainSize == 0 || _drainMs == 0 ? Ecanceled : Native.UpstreamDrain(_server, stream, _drainSize, _drainMs);

    /// <summary>Encodes the request and posts it to a worker (httpasm_upstream_post_streamed): its body, when it has
    /// one, lent until the answer's head; the answer handed over at its head and its body pulled as the caller reads -
    /// or whole, when it came with its head. (C2 measured the whole path - httpasm_upstream_post and _post_borrowed,
    /// done() with the body copied out - against it on 2026-12-18 and removed it: it was the cheaper in no
    /// scenario.)</summary>
    /// <param name="pending">The request, its origin and (C5) its hop.</param>
    /// <param name="body">Its whole body, or null for a request without content.</param>
    /// <param name="pin">The body's pin (its address); default without a body.</param>
    /// <param name="upstream">The origin's upstream.</param>
    /// <param name="context">The pending request's GCHandle, head()'s context.</param>
    /// <returns>The post's result: 0, or what it refused with.</returns>
    private unsafe int Post(Pending pending, ReadOnlyMemory<byte>? body, in MemoryHandle pin, nint upstream, nint context)
    {
        var scratch = t_scratch ??= new RequestScratch();
        scratch.Encode(pending.Request, pending.Origin, body?.Length, _codings, pending.Hop, _cookies);
        var fieldCount = scratch.FieldCount;
        Span<HttpAsmField> fields = fieldCount <= 64 ? stackalloc HttpAsmField[fieldCount] : new HttpAsmField[fieldCount];
        HttpAsmRequest native;
        fixed (byte* text = scratch.Text)
        fixed (HttpAsmField* f = fields)
        {
            // (C1) Without reuse each request asks the server to close (Connection: close): the upstream then closes
            // the connection after the answer rather than keeping it idle - as for a request whose own Connection
            // field asked to close (HttpRequestHeaders.ConnectionClose).
            scratch.Fill(&native, f, text, close: Closes(pending, scratch), expect: scratch.ExpectRequested);
            pending.Name(&native);
            // (C2) The answer streams from its head: head() is OnHead, the body's deliveries OnBody; a body lent until
            // the head (PostAsync keeps it pinned until its task completes, which OnHead does).
            var head = (nint)(delegate* unmanaged[Cdecl]<nint, nint, HttpAsmClientResponse*, int, void>)&OnHead;
            var onBody = (nint)(delegate* unmanaged[Cdecl]<nint, byte*, nuint, int, int>)&OnBody;
            var flags = Native.StreamPull | (body is not null ? Native.StreamLent : 0u);
            var result = Native.UpstreamPostStreamed(_server, upstream, &native, body is not null ? (byte*)pin.Pointer : null,
                (nuint)(body?.Length ?? 0), flags, head, onBody, context);
            return pending.Posted(scratch, result);
        }
    }

    /// <summary>(C2's uploads) Encodes the request and posts it as an upload (httpasm_upstream_post_upload): its head
    /// framed by the content's declared length, or chunked without one; the answer handed over at its head as any
    /// request's (OnHead), its body pulled; pieces given back to OnSent.</summary>
    /// <param name="pending">The request, (C5) its hop, and its GCHandle, the callbacks' context.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="declared">The content's declared length, or null: chunked.</param>
    /// <param name="upstream">The origin's upstream.</param>
    /// <param name="stream">The upload's handle, or 0 when refused.</param>
    /// <returns>The post's result: 0, or what it refused with.</returns>
    private unsafe int PostUpload(Pending pending, Origin origin, long? declared, nint upstream, out nint stream)
    {
        var scratch = t_scratch ??= new RequestScratch();
        scratch.Encode(pending.Request, origin, null, _codings, pending.Hop, _cookies);       // the library frames the head itself (its length, or chunked)
        var fieldCount = scratch.FieldCount;
        Span<HttpAsmField> fields = fieldCount <= 64 ? stackalloc HttpAsmField[fieldCount] : new HttpAsmField[fieldCount];
        HttpAsmRequest native;
        nint handle = 0;
        int result;
        fixed (byte* text = scratch.Text)
        fixed (HttpAsmField* f = fields)
        {
            scratch.Fill(&native, f, text, close: Closes(pending, scratch), expect: scratch.ExpectRequested);
            pending.Name(&native);
            var head = (nint)(delegate* unmanaged[Cdecl]<nint, nint, HttpAsmClientResponse*, int, void>)&OnHead;
            var onBody = (nint)(delegate* unmanaged[Cdecl]<nint, byte*, nuint, int, int>)&OnBody;
            var onSent = (nint)(delegate* unmanaged[Cdecl]<nint, HttpAsmUploadPiece*, int, void>)&OnSent;
            result = Native.UpstreamPostUpload(_server, upstream, &native, declared is { } length ? (nuint)length : Native.LengthUnknown,
                Native.StreamPull, head, onBody, onSent, pending.Context, &handle);
            result = pending.Posted(scratch, result);
        }
        stream = handle;
        return result;
    }

    /// <summary>
    /// An origin's pool, made at its first request (<see cref="OriginPools.Hold"/>): an upstream with its one member, the handler's connection limit, dial timeout and (C1) pool windows,
    /// and a client's semantics where the upstream's defaults are a proxy's - a failed dial fails its request at once
    /// with its own error and rests no member (HTTPASM_UPSTREAM_FAIL_FAST), and no response timeout of the upstream's
    /// own (the field's largest, 49 days): as with .NET's handler, the caller's token and HttpClient.Timeout bound the
    /// wait, and either ends the request in the worker at once. (C1) An https origin's member is a TLS one: its
    /// connections shake hands in the worker's loop, inside the dial timeout, under the engine's TLS setup and the
    /// host's options. (C3c) The origin's protocol kind picks the member's kind and, over TLS, the configuration's
    /// ALPN list: one upstream per origin and kind; a kind that may speak HTTP/2 takes .NET's HTTP/2 options (more
    /// connections past the server's stream limit, the keep-alive ping), which an HTTP/1.1 upstream has no use for.
    /// (C3e) Such an upstream is carried on one worker by default (one connection per origin), and then holds
    /// <see cref="HttpAsmClientOptions.MaxConnectionsPerOrigin"/> whole on it rather than a worker's share. (C5) So is a kind that may be HTTP/1.1 as well where that share is below <see cref="LeastShare"/>; for HTTP/1.1 alone the
    /// pool counts (<see cref="KeptUpstream.Limit"/>), and every worker carries it. (C4d) A kind that
    /// may speak HTTP/3 takes the engine's QUIC configuration beside TLS's; where a lower version may carry the request too
    /// the member is raced, and the library itself spreads it over the workers while its server speaks HTTP/1.1, (C5) by the same rule. Behind a proxy the member is
    /// the proxy, everything else is the origin's still, and what leads from the one to the other is <see cref="CreateBehind"/>'s; no such origin's
    /// kind speaks HTTP/3.
    /// </summary>
    /// <param name="origin">The origin.</param>
    /// <param name="request">(C5) The request it is made for (<see cref="CreateBehind"/>).</param>
    /// <returns>The pool.</returns>
    /// <exception cref="HttpRequestException">httpasm_upstream_create refused, or (https) the system's trust anchors did
    /// not load.</exception>
    /// <exception cref="InvalidOperationException">(https) A trusted root is no anchor the library can use, or (C3c) the
    /// library refused an h2 configuration.</exception>
    /// <remarks>Until C1 the upstream's own defaults held here: a 30 s response timeout (a long poll failed where .NET's
    /// handler waits), a 5 s keep-alive, and a failed dial resting the member for 30 s - every request in that time
    /// waiting 5 s, then failing with -ECONNREFUSED, without a dial even when the server was back.</remarks>
    private KeptUpstream CreateUpstream(Origin origin, HttpRequestMessage request)
    {
        var kept = new KeptUpstream(this, origin);
        try
        {
            Create(kept, origin, request);
            return kept;
        }
        catch
        {
            kept.Free();                                            // (the TLS options that were made before it failed)
            throw;
        }
    }

    /// <summary><see cref="CreateUpstream"/>'s work.</summary>
    /// <param name="kept">Where it puts what it makes; on an exception its caller frees that.</param>
    /// <param name="origin">The origin.</param>
    /// <param name="request">The request.</param>
    /// <exception cref="HttpRequestException">As <see cref="CreateUpstream"/>.</exception>
    /// <exception cref="InvalidOperationException">As <see cref="CreateUpstream"/>.</exception>
    private unsafe void Create(KeptUpstream kept, Origin origin, HttpRequestMessage request)
    {
        var member = new HttpAsmUpstreamMember { Address = HttpAsmAddress.From(origin.Address, origin.Port) };
        var options = new HttpAsmUpstreamOptions
        {
            Members = &member,
            MemberCount = 1,
            MaxConnections = _connectionsPerWorker,
            ConnectTimeoutMs = _connectTimeoutMs,
            ResponseTimeoutMs = uint.MaxValue,
            KeepaliveMs = _keepaliveMs,
            LifetimeMs = _lifetimeMs,
            ExpectTimeoutMs = _expectMs,
            Flags = Native.UpstreamFailFast,
            // (C1) An answer read whole may be as large as the managed array it is copied into (HttpClient buffers up
            // to MaxResponseContentBufferSize, int.MaxValue by default) - not the upstream's own 64 MiB, a proxy's
            // bound, which failed a 100 MiB download with -EMSGSIZE where .NET's handler reads it. The blocking engine
            // bounds its clients so too (C5); C2's streaming makes a body's size no matter at all.
            MaxResponse = int.MaxValue,
        };
        if (origin.Tls)
        {
            // The configuration and the host's options are kept by pointer in the upstream: the one lives in the setup,
            // which End frees only after the upstreams, (C5) the other goes with the upstream. (C3c) The origin's kind picks the member and the ALPN list
            // its configuration offers: HTTP/1.1 alone; the server's choice (h2 and http/1.1: a TLS member speaks h2
            // when chosen); HTTP/2 alone (TLS with H2C, h2 offered: anything else chosen fails the request).
            // (C4d) HTTP/3 alone has no TCP side; beside one it is raced against what that would speak without it.
            var tls = TlsSetup();
            member.Flags = origin.Kind switch
            {
                ProtocolKind.Http2 => Native.UpstreamMemberTls | Native.UpstreamMemberH2c,
                ProtocolKind.Any => Native.UpstreamMemberTls | Native.UpstreamMemberH3,
                ProtocolKind.Http3Or2 => Native.UpstreamMemberTls | Native.UpstreamMemberH2c | Native.UpstreamMemberH3,
                ProtocolKind.Http3 => Native.UpstreamMemberH3,
                _ => Native.UpstreamMemberTls,
            };
            if (origin.Kind != ProtocolKind.Http3)
                options.Tls = (nint)tls.ConfigFor(origin.Kind);
            options.TlsOptions = kept.HostOptions = TlsClient.HostOptions(origin.Host, origin.HostIsAddress);
            if ((member.Flags & Native.UpstreamMemberH3) != 0)
            {
                options.Quic = (nint)tls.QuicConfig(_quicIdleMs);
                options.Flags |= _h3Flags;
                if (origin.Kind == ProtocolKind.Http3)
                    options.ConnectTimeoutMs = _h3ConnectTimeoutMs;
                else
                {
                    options.OnAlternative = (nint)(delegate* unmanaged[Cdecl]<nint, nint, uint, HttpAsmAltSvc*, void>)&OnAlternative;
                    options.AlternativeContext = Listen();
                }
            }
        }
        else if (origin.Kind == ProtocolKind.Http2)
            member.Flags = Native.UpstreamMemberH2c;              // (C3c) HTTP/2 in the clear: prior knowledge
        if (origin.Kind != ProtocolKind.Http11)
        {
            // (C3c) The server's choice may be HTTP/2, or it must be: the options that only HTTP/2 connections read.
            options.Flags |= _h2Flags;
            options.PingDelayMs = _pingDelayMs;
            options.PingTimeoutMs = _pingTimeoutMs;
        }
        // (C5) HTTP/1.1 takes a connection a request, and a program may limit those. The engine keeps the limit: no worker has more requests than it, so each may open as many, and none keeps one waiting.
        if (origin.Kind == ProtocolKind.Http11)
        {
            if (_isLimited)
            {
                kept.Limit = new ConnectionLimit((int)_connectionsPerOrigin);
                options.MaxConnections = _connectionsPerOrigin;
            }
        }
        // Where the server chooses between that and streams, a low limit is one worker's. Streams need no connection each: where they are all that is spoken, every worker has its own if the program asked for that (Http2ConnectionPerWorker) and
        // there is one for each.
        else if (origin.Kind is ProtocolKind.Either or ProtocolKind.Any ? !_shares : _connectionsPerWorker == 0)
            options.Flags |= Native.UpstreamOneWorker;
        // (C3e) Carried on one worker: every connection to the origin is
        // that worker's, so it may hold the whole limit - a worker's share would divide it by the worker count.
        if ((options.Flags & Native.UpstreamOneWorker) != 0)
            options.MaxConnections = _connectionsPerOrigin;
        int error;
        kept.Upstream = origin.Way is { } way ? CreateBehind(way, request, kept, &options, &error) : Native.UpstreamCreate(&options, &error);
        if (kept.Upstream == 0)
            throw new HttpRequestException($"HttpAsm's client engine: no upstream for {origin.Authority}: {Errors.Describe(error)}.");
        // (before its first request, behind which it may call back)
        if (options.OnAlternative != 0)
            _calling[kept.Upstream] = kept;
    }

    /// <summary>(C4d) What a raced upstream needs of the engine from the first one on: a context for its on_alternative, and the
    /// machine's network watched.</summary>
    /// <returns>on_alternative's context.</returns>
    private nint Listen()
    {
        lock (_tlsGate)
        {
            _network ??= NetworkWatch.Start(this);
            return Self();
        }
    }

    /// <summary>
    /// (C4d) on_alternative, on a worker: an origin has its HTTP/3 on another host (RFC 7838). The host is looked up off the
    /// worker, once at a time, and its address given to the upstream; until then, and where it does not resolve, HTTP/3 stays at
    /// the origin's own address. Never throws into the worker.
    /// </summary>
    /// <param name="context">The engine (<see cref="_self"/>).</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="member">Its member, always the one.</param>
    /// <param name="alternative">The alternative; valid for this call.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnAlternative(nint context, nint upstream, uint member, HttpAsmAltSvc* alternative)
    {
        try
        {
            if (GCHandle.FromIntPtr(context).Target is not WorkersEngine engine || !engine._calling.TryGetValue(upstream, out var pool))
                return;
            var host = Encoding.ASCII.GetString(alternative->Host, alternative->HostLength);
            if (!engine._lookups.TryAdd((pool, host), 0))
                return;                                             // on its way already
            var named = *alternative;
            // (the flow of whoever sent the request last on this thread is none of the lookup's)
            ThreadPool.UnsafeQueueUserWorkItem(static s => _ = s.engine.LookUpAsync(s.pool, s.host, s.named),
                (engine, pool, host, named), preferLocal: false);
        }
        catch (Exception)
        {
            // No memory for the lookup, say: the origin names its host again a second later.
        }
    }

    /// <summary>(C4d) Looks an alternative's host up as the handler looks up an origin's, and tells the upstream where it is.
    /// The certificate found there is judged by the origin's name all the same, in the engine.</summary>
    /// <param name="pool">The pool of the upstream that heard of it. (C5) It is not held meanwhile: a lookup may take its time, and is no reason to keep an engine that was disposed.</param>
    /// <param name="host">The host, a uri-host.</param>
    /// <param name="named">The alternative.</param>
    /// <returns>The work, which never fails.</returns>
    private async Task LookUpAsync(KeptUpstream pool, string host, HttpAsmAltSvc named)
    {
        try
        {
            var address = Uri.CheckHostName(host) switch
            {
                UriHostNameType.IPv4 or UriHostNameType.IPv6 => IPAddress.Parse(host),
                UriHostNameType.Dns => await _names.ResolveAsync(host, CancellationToken.None).ConfigureAwait(false),
                _ => null,                                          // no name a resolver takes
            };
            if (address is not null)
                Give(pool, address, named);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException)
        {
            // It does not resolve, or not within the time of a connect: HTTP/3 stays where it is, and the next answer that names the host asks again. (Nobody looks at this task. That one failed is told to a program that listens for
            // tasks which nobody looked at, TaskScheduler.UnobservedTaskException. That one was cancelled is told to nobody: the second name here is for the summary's word alone.)
        }
        finally
        {
            _lookups.TryRemove((pool, host), out _);
        }
    }

    /// <summary>(C4d) Gives an upstream the address of its alternative, (C5) where nobody forgot it while that was looked up.</summary>
    /// <param name="pool">The upstream's pool.</param>
    /// <param name="address">Where the host is.</param>
    /// <param name="named">The alternative.</param>
    private static unsafe void Give(KeptUpstream pool, IPAddress address, HttpAsmAltSvc named)
    {
        if (!pool.TryHold())
            return;
        try
        {
            var at = HttpAsmAddress.From(address, named.Port);
            Native.UpstreamAlternative(pool.Upstream, 0, &named, &at);
        }
        finally
        {
            pool.LetGo();
        }
    }

    /// <summary>(C4d) The machine's network changed (<see cref="NetworkWatch"/>; the tests): every raced upstream forgets the
    /// alternatives that do not persist, and its failures - UDP may pass on this network. Its connections stay.</summary>
    internal void NetworkChanged() => _pools.ForEach(static pool =>
    {
        if (pool.Origin.Kind is ProtocolKind.Any or ProtocolKind.Http3Or2)
            Native.UpstreamNetworkChanged(((KeptUpstream)pool).Upstream);
    });

    /// <summary>
    /// (C4d) Tells an engine that the machine's network changed, by .NET's own event (<see cref="NetworkChange"/>), for as long
    /// as the engine lives: RFC 7838 2.2 asks a client to forget its alternatives then, "when information about network state
    /// is available". The event is the process's, so the engine is held weakly: a handler never disposed can still go, and the
    /// first change after that ends the watch.
    /// </summary>
    private sealed class NetworkWatch : IDisposable
    {
        /// <summary>The engine.</summary>
        private readonly WeakReference<WorkersEngine> _engine;

        /// <summary>Only <see cref="Start"/> makes one.</summary>
        /// <param name="engine">The engine.</param>
        private NetworkWatch(WorkersEngine engine) => _engine = new WeakReference<WorkersEngine>(engine);

        /// <summary>Begins to watch.</summary>
        /// <param name="engine">The engine to tell.</param>
        /// <returns>The watch, or null where the kernel says nothing of its networks (a container without netlink): what was
        /// learned then stands for its own time.</returns>
        internal static NetworkWatch? Start(WorkersEngine engine)
        {
            var watch = new NetworkWatch(engine);
            try
            {
                // The event keeps its subscriber's flow for as long as it lasts: not the first request's.
                if (ExecutionContext.IsFlowSuppressed())
                    NetworkChange.NetworkAddressChanged += watch.OnChanged;
                else
                {
                    using (ExecutionContext.SuppressFlow())
                        NetworkChange.NetworkAddressChanged += watch.OnChanged;
                }
                return watch;
            }
            catch (NetworkInformationException)
            {
                return null;
            }
        }

        /// <summary>The event: the engine told, or the watch ended with it.</summary>
        /// <param name="sender">Nothing.</param>
        /// <param name="e">Nothing.</param>
        private void OnChanged(object? sender, EventArgs e)
        {
            if (_engine.TryGetTarget(out var engine))
                engine.NetworkChanged();
            else
                Dispose();
        }

        /// <summary>Ends the watch; a second call does nothing.</summary>
        public void Dispose() => NetworkChange.NetworkAddressChanged -= OnChanged;
    }

    /// <summary>(C1) The engine's TLS setup, made at its first https origin (the system's trust store is read from disk
    /// then, once). (C5) Called by whoever makes a pool, which holds the engine: it is not freed meanwhile.</summary>
    /// <returns>The setup.</returns>
    /// <exception cref="HttpRequestException">The system's trust anchors did not load.</exception>
    /// <exception cref="InvalidOperationException">A trusted root is no anchor the library can use.</exception>
    private TlsClient TlsSetup()
    {
        if (Volatile.Read(ref _tls) is { } ready)
            return ready;
        lock (_tlsGate)
        {
            // A failed creation leaves the field empty: the next https request tries again (a bundle installed since).
            if (_tls is null)
                Volatile.Write(ref _tls, TlsClient.Create(_tlsOptions));
            return _tls;
        }
    }

    /// <summary>
    /// (C2) head(), on the worker that carried the request: an answer whose body is still on its way completes the
    /// request's task now, its content the body read as it comes (<see cref="StreamedContent"/> over a
    /// <see cref="PullBody"/>); one that came whole, or a failure, ends it in <see cref="Answer"/> - its body copied
    /// out, or the failure (a -ECANCELED the token asked for as a cancellation, as .NET's own handler ends a canceled
    /// request). The context's GC handle is freed by PostAsync once this ran and the token's registration is gone (the
    /// cancel's key must not go to another request sooner). The body
    /// holds a reference to the request's GC handle - taken before the task completes, so the send's own release
    /// cannot free it first - until its final status. Never throws: a body made before a failure is abandoned (its
    /// connection closed), never left holding one.
    /// </summary>
    /// <param name="context">The pending request's GCHandle.</param>
    /// <param name="stream">The body on its way, or 0 (whole, or failed).</param>
    /// <param name="response">The head (and a whole answer's body), its pointers valid for this call; null with an
    /// error.</param>
    /// <param name="error">0, or the failure.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnHead(nint context, nint stream, HttpAsmClientResponse* response, int error)
    {
        var pending = (Pending)GCHandle.FromIntPtr(context).Target!;
        try
        {
            // (C3e) An answer shows which protocol the server chose where it had a choice: HTTP/1.1 sends the origin's
            // later requests that way (Route), as .NET's handler stops offering h2 to it.
            if (response is not null)
            {
                NoteChoice(pending, response->Head.Version);
                if (pending.Hop is not null)
                    Keep(pending, pending.Hop, response);
            }
            // (C2's uploads) The upload ends here: its last piece left (an answer), or it failed - no piece goes after. (C5) But over HTTP/2 and HTTP/3 a server may answer while it still reads: beside an answer that streams
            // the content goes on, until that body's final status (StreamedBody.Ended).
            pending.Upload?.End(stream == 0 ? error : 0, goesOn: stream != 0);
            if (stream == 0)
            {
                pending.LeaveSlot();                // (first: whoever asks one after the other finds it free)
                Answer(pending, response, error);
                return;
            }
            // The head's Content-Length, when it named one: a fill read's buffer is no larger than the body.
            long? length = (response->Head.Flags & Native.HeadContentLength) != 0 ? (long)response->Head.ContentLength : null;
            StreamedBody body = new PullBody(pending.Engine, stream, pending, length);
            pending.AddHandleReference();
            pending.Body = body;
            var content = new StreamedContent(body);
            var answer = ResponseBuilder.Build(pending.Request, &response->Head, content, pending.Engine._cookies);
            content.BelongsTo(answer);
            pending.Completion?.TrySetResult(answer);
        }
        catch (Exception e)
        {
            pending.Body?.Abandon();
            pending.Completion?.TrySetException(e);
        }
    }

    /// <summary>
    /// (C5) What the hop is told of an answer, on the worker and before the request's task completes: the connection that waits for the next message, where the answer is a challenge of NTLM's or Negotiate's
    /// and its connection lives on, and what binds a token to that connection's TLS - which can be read here alone, for once the callback returned the connection may be gone.
    /// </summary>
    /// <param name="pending">The request.</param>
    /// <param name="hop">Its hop.</param>
    /// <param name="response">The answer.</param>
    private static unsafe void Keep(Pending pending, RequestHop hop, HttpAsmClientResponse* response)
    {
        ref var head = ref response->Head;
        if (head.Connection != 0)
            hop.Kept = pending.Keeps = new PinnedConnection(pending.Pool, head.Connection, pending.Origin);
        // A challenge that closes its connection keeps none, and its token is bound all the same, to the certificate that this connection showed: which one the next will show, nobody knows before it is
        // made. Every other answer is spared the certificate's hash.
        else if (head.Status is not (401 or 407) || head.Version >= 20 || (head.Flags & Native.HeadKeepAlive) != 0)
            return;
        var end = stackalloc byte[Native.EndPointMost];
        var length = Native.UpstreamEndPoint(response, end);
        if (length > 0)
            hop.EndPoint = new ReadOnlySpan<byte>(end, length).ToArray();
    }

    /// <summary>(C2) on_body, on the worker: the body's delivery. Never throws (the body's own code does not; anything
    /// else is swallowed rather than let into the worker, which it would end).</summary>
    /// <param name="context">The pending request's GCHandle (alive until the final status).</param>
    /// <param name="octets">The octets (a pulled read's own buffer), or null.</param>
    /// <param name="length">How many.</param>
    /// <param name="status">0 more, 1 the end, below 0 the failure.</param>
    /// <returns>(pushed) nonzero to pause the connection.</returns>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int OnBody(nint context, byte* octets, nuint length, int status)
    {
        try
        {
            var pending = (Pending)GCHandle.FromIntPtr(context).Target!;
            if (status != 0)
                pending.LeaveSlot();                // (first, as in OnHead)
            return pending.Body!.Deliver(octets, length, status);
        }
        catch (Exception)
        {
            return 0;
        }
    }

    /// <summary>(C2's uploads) on_sent, on the worker: a lent piece back to its upload (sent, or with the upload's
    /// failure) - (C2: Expect: 100-continue) or, with no piece, the word that an expecting upload's body may come.
    /// Never throws into the worker.</summary>
    /// <param name="context">The pending request's GCHandle (alive while the upload has a piece out, or its writer
    /// waits for the word).</param>
    /// <param name="piece">The piece given back, or null: the body may come.</param>
    /// <param name="status">0 sent, below 0 the upload's end without it.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnSent(nint context, HttpAsmUploadPiece* piece, int status)
    {
        try
        {
            var upload = ((Pending)GCHandle.FromIntPtr(context).Target!).Upload!;
            if (piece is null)
                upload.Continue(status);
            else
                upload.Returned(piece, status);
        }
        catch (Exception)
        {
            // Nothing may reach the worker: the upload's own code does not throw here.
        }
    }

    /// <summary>(C5) Where a request went, for the message of its failure: the server, and the proxy on the way to it. The proxy's part is what a program's owner needs first where a machine's settings chose it.</summary>
    /// <param name="origin">The request's origin.</param>
    /// <returns>"to www.example.org", or "to www.example.org through the proxy http://10.0.0.1:3128".</returns>
    private static string WhereTo(Origin origin) => origin.Way switch
    {
        null => $"to {origin.Authority}",
        { IsTunnel: true } way => way.ToString(),
        { } way => $"to {origin.Authority} {way}",
    };

    /// <summary>A request's whole outcome (a streamed post's head() without a stream): the response with
    /// its body copied out (pooled from <see cref="ResponseBuilder.PoolThreshold"/>), or the failure - a -ECANCELED
    /// the token asked for as a cancellation.</summary>
    /// <param name="pending">The request.</param>
    /// <param name="response">The answer, or null with an error.</param>
    /// <param name="error">0, or the failure.</param>
    private static unsafe void Answer(Pending pending, HttpAsmClientResponse* response, int error)
    {
        if (response is null)
        {
            pending.Failed(error);
            // (whether the program gave its connects a time, which is what passed then where a dial ended with ETIMEDOUT)
            var timed = pending.Engine._connectTimeoutMs != uint.MaxValue;
            if (error == Ecanceled && pending.Token.IsCancellationRequested)
                pending.Completion?.TrySetCanceled(pending.Token);
            else if (ProxyErrors.Is(error))
                pending.Completion?.TrySetException(ProxyErrors.Failure(error, pending.Origin.Way, timed));
            else if (-error == Errors.Rule + Native.ErrorPeerFieldLimit)
                pending.Completion?.TrySetException(Errors.TooLargeFor(WhereTo(pending.Origin), Native.UpstreamFieldLimit(pending.Pool.Upstream, 0)));
            else
                pending.Completion?.TrySetException(Errors.Failure(error, $"HttpAsm's client engine failed the request {WhereTo(pending.Origin)}", timed, pending.Origin.Kind));
            return;
        }
        var content = ResponseBuilder.Content(new ReadOnlySpan<byte>(response->Body, checked((int)response->BodyLength)));
        var answer = ResponseBuilder.Build(pending.Request, &response->Head, content, pending.Engine._cookies);
        if (response->TrailerCount != 0)
            Trailers.Add(answer, response->Trailers, response->TrailerCount);
        pending.Completion?.TrySetResult(answer);
    }

    /// <inheritdoc/>
    /// <remarks>It returns at once, however much is under way: the idle connections are closing by then, by workers that were woken for it. With nothing under way the engine has ended when it returns, its threads and its connections with it.
    /// Safe beside requests and other disposals on other threads, and inside a content's or the credentials' own code. One thing it waits for, five seconds at the most: a content whose answer came before its end, and which the server
    /// has not taken yet - its program holds it for sent.</remarks>
    public void Dispose()
    {
        Volatile.Write(ref _disposer, Environment.CurrentManagedThreadId);
        _pools.Dispose();
        Volatile.Write(ref _disposer, 0);
    }

    /// <summary>(C5) Nobody holds the engine any more (<see cref="OriginPools"/>): it ends, here where this is the disposal's own thread, else on .NET's pool - a request that ended last may have done so on a worker, for which the end would wait.</summary>
    private void Over()
    {
        if (Volatile.Read(ref _disposer) == Environment.CurrentManagedThreadId)
            End();
        else
            ThreadPool.UnsafeQueueUserWorkItem(static engine => engine.EndQuietly(), this, preferLocal: false);
    }

    /// <summary>
    /// (C5) The engine's end: the workers stop, the server and what is left of the upstreams go, and TLS's set-up, which those read, last. Called when nobody holds the engine any more, or when nobody can reach it: so nothing is under way, and
    /// the stop, which would give a request five seconds to finish, has none to wait for - but the end of a content whose answer came first. A second call does nothing.
    /// </summary>
    /// <remarks>Footgun: never on a worker's thread, which the stop joins.</remarks>
    private void End()
    {
        if (Interlocked.Exchange(ref _ended, 1) != 0)
            return;
        GC.SuppressFinalize(this);
        Native.ServerStop(_server);
        // (C5) Every worker has ended, so nobody waits for an answer to a tunnel's question any more: whoever still
        // thinks about one hears it - on the pool, for what a program does then must not end in here.
        _ = _unasked.CancelAsync();
        Native.ServerDestroy(_server);
        _server = 0;
        _pools.CloseAll();
        _calling.Clear();
        // (C1) Last: the TLS configuration and the hosts' options, which the upstreams and their connections pointed at.
        FreeParked();
        lock (_tlsGate)
        {
            // (C4d) No worker runs any more to hear of an alternative, or (C5) to ask for a tunnel.
            _network?.Dispose();
            _network = null;
            if (_self.IsAllocated)
                _self.Free();
            _tls?.Dispose();
            _tls = null;
        }
        // (C2's uploads) The kept pieces: none is lent any more, each upload gave its own back before it let go of the engine.
        FreePieces();
        Ended?.Invoke();
    }

    /// <summary>
    /// (C4h) An engine that nobody holds and that did not end: its handler was forgotten, not disposed, or a request was that nobody can hear of any more. It ends as after a disposal, its workers' threads and its connections with it - .NET's own
    /// handler goes likewise, its pools held weakly by their timer. No request is on its way then: each holds the engine, through its GC handle, to its body's final status (and a response that nobody holds ends by
    /// <see cref="BodyHold"/> first).
    /// </summary>
    /// <remarks>On .NET's pool, not here: a stop joins the workers' threads and may wait for a connection's goodbye, and every other finalizer of the process would wait with it. But the handler is let go of here (<see cref="IClientEngine.TellForgotten"/>), which waits for
    /// nobody.</remarks>
    ~WorkersEngine()
    {
        // (0: the constructor failed, and freed what it had)
        if (_server == 0)
            return;
        _pools.Forsake();
        IClientEngine.TellForgotten(this);
        ThreadPool.UnsafeQueueUserWorkItem(static engine => engine.EndQuietly(), this, preferLocal: false);
    }

    /// <summary>(C4h) <see cref="End"/> on a thread of .NET's pool, whatever it might throw kept from ending the process, whose program made no
    /// call here. What an exception leaves behind leaks, as the whole engine would have.</summary>
    private void EndQuietly()
    {
        try
        {
            End();
        }
        catch (Exception)
        {
            // Nobody asked for this, so nobody can be told.
        }
    }

    /// <summary>A request on its way: the message it answers, the task the caller awaits, and how to end it early;
    /// (C2) and its streamed body, once its head came.</summary>
    /// <param name="engine">The engine that posted it (whose server a cancel goes to).</param>
    /// <param name="request">The request.</param>
    /// <param name="origin">Where it goes, as <see cref="Route"/> or the connection that waits for it says.</param>
    /// <param name="pool">(C5) The pool that it goes by, held for as long as the send lasts.</param>
    /// <param name="hop">(C5) What answers a challenge, or null: this sending begins with it (<see cref="RequestHop.Begin"/>).</param>
    /// <param name="token">The caller's token: a -ECANCELED it asked for ends the task as canceled.</param>
    internal sealed class Pending(WorkersEngine engine, HttpRequestMessage request, Origin origin, KeptUpstream pool, RequestHop? hop, CancellationToken token)
    {
        /// <summary>(C2) References to <see cref="Handle"/>: the send's (PostAsync, until its task completed and its
        /// token's registration is gone), a streamed body's (until its final status) and an upload's (until its writer
        /// ended and its pieces came back). The last release frees it: until then a cancel may still name its value.</summary>
        private int _handleReferences = 1;

        /// <summary>The engine that posted it.</summary>
        internal WorkersEngine Engine { get; } = engine;

        /// <summary>(C5) The pool that carries it. The send's own hold is its caller's, for a request may be sent more often than once; the upload and the answer's body have one each (<see cref="AddHandleReference"/>), and through it the engine.</summary>
        internal KeptUpstream Pool { get; } = pool;

        /// <summary>The request's origin: (C3e) head() notes an HTTP/1.x answer against it where its server chooses between h2
        /// and http/1.1 (<see cref="WorkersEngine.NoteChoice"/>), (C5) a connection that waits for the next message is kept
        /// under it, and a failure names the proxy on the way there.</summary>
        internal Origin Origin { get; } = origin;

        /// <summary>(C5) What answers a challenge, and hears what the answer keeps; null for a request without credentials to
        /// answer with.</summary>
        internal RequestHop? Hop { get; } = hop;

        /// <summary>(C5) The connection the request goes over, or over none; null: over any. The library's once the request is
        /// posted (<see cref="Posted"/>); closed by <see cref="Sent"/> where it never was.</summary>
        internal PinnedConnection? Over { get; } = (PinnedConnection?)hop?.Begin();

        /// <summary>(C5) Whether the request was posted for <see cref="Over"/>: then its hold on the pool is this one's, and goes with the send.</summary>
        private bool _isOver;

        /// <summary>(C5) The limit that it has a slot of, null: none. A slot has one owner - a request, or the connection that waits for one (<see cref="PinnedConnection"/>) - and goes from hand to hand by an exchange, for a worker and the send may let go at once: left twice it would
        /// raise the program's limit for good, and left by nobody lower it.</summary>
        private ConnectionLimit? _slot;

        /// <summary>(C5) The connection that waits for the next message once this answer has ended; null: none does. The slot goes with it.</summary>
        internal PinnedConnection? Keeps { get; set; }

        /// <summary>(C5) The slot is this request's from now on. Before the post: the answer may be here when that returns.</summary>
        internal void TakeSlot() => _slot = Pool.Limit;

        /// <summary>(C5) The slot is somebody else's.</summary>
        /// <returns>Its limit; null: there was none.</returns>
        internal ConnectionLimit? GiveSlot() => _slot is null ? null : Interlocked.Exchange(ref _slot, null);

        /// <summary>(C5) The request's use of its connection is over: the slot goes with that one, where it waits for the next message, else to the request that has waited longest, which is posted here and now. Nothing where it has none, or left it before.</summary>
        internal void LeaveSlot()
        {
            if (GiveSlot() is not { } limit)
                return;
            if (Keeps is null)
                limit.Leave();
            else
                Keeps.TakeSlot(limit);
        }

        /// <summary>(C5) The server answered nothing but that it takes this request over HTTP/1.1 alone.</summary>
        private bool _http11Required;

        /// <summary>
        /// (C5) Whether the failed request goes again over HTTP/1.1: its server did nothing of it but say that it must
        /// (HTTP_1_1_REQUIRED, RFC 9113 7), and the version policy allows it, as it does wherever the server had the choice.
        /// Never twice, for the origin is then one that speaks HTTP/1.1 alone. .NET's handler fails such a request.
        /// </summary>
        internal bool GoesLower => _http11Required && Origin.Kind is ProtocolKind.Either or ProtocolKind.Any;

        /// <summary>(C5) Whether the server said that it did nothing with the failed request, which may go again therefore, whatever its method. The library did send it again, three times, where it could; an upload whose pieces went back
        /// (<see cref="UploadBody.WentBack"/>) it cannot.</summary>
        internal bool IsUnprocessed { get; private set; }

        /// <summary>(C5) head() heard a failure: noted for the hop, whose stages tell a connection that was gone from a request that was
        /// lost, and for <see cref="GoesLower"/> and <see cref="IsUnprocessed"/>.</summary>
        /// <param name="error">It.</param>
        internal void Failed(int error)
        {
            _http11Required = error == -Native.ErrorHttp11Required;
            IsUnprocessed = error == -Errors.Unprocessed;
            if (Hop is not null)
                Hop.Error = error;
        }

        /// <summary>(C5) Says in the native request what the hop asks for: that a challenge of NTLM's or Negotiate's keeps its connection
        /// for the next message, and which connection this one goes over - with whose slot it goes. Nothing without a hop: the library then
        /// looks at no challenge.</summary>
        /// <param name="native">The request, filled, and posted next.</param>
        internal unsafe void Name(HttpAsmRequest* native)
        {
            if (Hop is null)
                return;
            native->Flags |= Native.RequestPin;
            if (Over is null)
                return;
            native->Connection = Over.Number;
            _slot = Over.GiveSlot();
        }

        /// <summary>(C5) The post returned: the credentials are wiped out of the head's buffer, which the library copied, and the connection that
        /// waited is this request's from now on - or, after a refusal, still nobody's.</summary>
        /// <param name="scratch">The encoded head.</param>
        /// <param name="result">What the post returned.</param>
        /// <returns><paramref name="result"/>.</returns>
        internal int Posted(RequestScratch scratch, int result)
        {
            scratch.Wipe();
            if (result == 0 && Over is { } over)
                _isOver = over.Take();
            return result;
        }

        /// <summary>The request's GC handle (this object): the callbacks' context.</summary>
        internal GCHandle Handle { get; set; }

        /// <summary>(C2) The body still on its way once head() gave a stream; null otherwise.</summary>
        internal StreamedBody? Body { get; set; }

        /// <summary>(C2's uploads) The request's body as its content writes it, for a request whose content streams;
        /// null otherwise.</summary>
        internal UploadBody? Upload { get; set; }

        /// <summary>(C2) A streamed body takes its reference to the handle (head(), before the task completes), or an upload its own, (C5) and with it a hold on the pool, which the send has still.</summary>
        internal void AddHandleReference()
        {
            Interlocked.Increment(ref _handleReferences);
            Pool.TryHold();
        }

        /// <summary>Releases what <see cref="AddHandleReference"/> took. (C5) The engine may be over behind it: whoever calls this asks nothing of the library any more.</summary>
        internal void ReleaseHandle()
        {
            Release();
            Pool.LetGo();
        }

        /// <summary>Releases one reference to the handle, freeing it with the last.</summary>
        private void Release()
        {
            if (Interlocked.Decrement(ref _handleReferences) == 0)
                Handle.Free();
        }

        /// <summary>The send has its outcome: its reference to the handle goes, and (C4h) the task with it. The task holds the response, and the worker holds this object for as long as the answer's
        /// body is on its way: through it a response that its caller forgot would be reachable to its body's end, which nobody would bring about.</summary>
        internal void Sent()
        {
            Completion = null;
            // (C5) An answer that streams leaves the slot at its end (OnBody). Every other request is over: its head() has done that already, or it was never posted.
            if (Body is null)
                LeaveSlot();
            if (_isOver)
                Over!.Pool.LetGo();
            else
                Over?.Close();                                      // (C5: an upload that ended before it was posted; else nothing)
            Release();
        }

        /// <summary>The request, set as its response's RequestMessage.</summary>
        internal HttpRequestMessage Request { get; } = request;

        /// <summary>The caller's token.</summary>
        internal CancellationToken Token { get; } = token;

        /// <summary>head()'s context, the request's GC handle - the cancel's key; set once the post took the
        /// request, before the token is registered.</summary>
        internal nint Context { get; set; }

        /// <summary>Completed by head() on the worker, or by an upload that ends before it was posted; its continuations run on .NET's pool, never on the
        /// worker. (C4h) Null once the send has its outcome (<see cref="Sent"/>): an upload's writer may still say then how it ended, to nobody.</summary>
        internal TaskCompletionSource<HttpResponseMessage>? Completion { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>The token's callback: asks the workers to end the request; its head() then ends the task. (C2's
        /// uploads) An upload not posted yet has no request in a worker: it ends here, its task canceled.</summary>
        internal void Cancel()
        {
            if (Upload is { } upload)
            {
                var unposted = upload.CancelUnposted(Token);
                if (!unposted)
                    Engine.Cancel(Context);
                upload.Stop();                                              // (C5: last, for it runs what the program registered with the content's token)
                return;
            }
            Engine.Cancel(Context);
        }
    }

    /// <summary>
    /// (C5) A request that waits for a slot of its origin's limit (<see cref="ConnectionLimit"/>): whoever leaves one posts it, a worker mostly, from inside the callback that told of an answer's end. The library allows that, and has told of the idle connection by then.
    /// </summary>
    /// <param name="pending">The request. Its owner waits for its outcome, and frees its handle behind that.</param>
    /// <param name="body">Its body, or null.</param>
    /// <param name="pin">The body's pin, the owner's.</param>
    private sealed class InTurn(Pending pending, ReadOnlyMemory<byte>? body, MemoryHandle pin) : ConnectionLimit.Waiter
    {
        /// <summary><see cref="_state"/>: it was not posted yet; it is with a worker; its token was cancelled while it was being posted.</summary>
        private const int Waiting = 0, Posted = 1, Cancelled = 2;

        /// <summary>Where it is, for a cancel that comes when the slot does.</summary>
        private int _state;

        /// <inheritdoc/>
        /// <remarks>Never throws: what breaks a rule of HTTP's is the request's failure, and its owner's to hear.</remarks>
        internal override bool Go()
        {
            // (its owner may have the outcome, and be through with the handle, before the post has returned here)
            pending.AddHandleReference();
            pending.TakeSlot();
            var result = -1;
            Exception? failure = null;
            try
            {
                result = pending.Engine.Post(pending, body, pin, pending.Pool.Upstream, pending.Context);
            }
            catch (Exception e)
            {
                failure = e;
            }
            if (result != 0)
            {
                _ = pending.GiveSlot();                             // (the next one's, whom the caller finds)
                pending.Completion!.TrySetException(failure ?? Refused(result));
            }
            else if (Interlocked.CompareExchange(ref _state, Posted, Waiting) == Cancelled)
                pending.Cancel();                                   // (behind the post: a cancel finds what was posted before it)
            pending.ReleaseHandle();
            return result == 0;
        }

        /// <summary>The token's callback: a request that waits still is over, and nothing of it was sent; one that was posted is ended by its worker.</summary>
        internal void Cancel()
        {
            if (pending.Pool.Limit!.Withdraw(this))
                pending.Completion!.TrySetCanceled(pending.Token);
            else if (Interlocked.CompareExchange(ref _state, Cancelled, Waiting) == Posted)
                pending.Cancel();
        }
    }

    /// <summary>
    /// (C5) A connection that a worker keeps for the next message of NTLM or Negotiate (httpasm.h, "Pinned connections"), by the number the library gave it. It holds the pool that it belongs to, where alone the library looks for it: until it is given
    /// back or closed, or until the sending is over that it was given to (<see cref="Pending.Sent"/>).
    /// </summary>
    internal sealed class PinnedConnection : KeptConnection
    {
        /// <summary>One that waits from now on.</summary>
        /// <param name="pool">The pool of the request whose answer it came with, which holds it still.</param>
        /// <param name="number">Its number: none comes twice in a process, so that one whose wait is over names nothing.</param>
        /// <param name="origin">The request's origin.</param>
        internal PinnedConnection(KeptUpstream pool, ulong number, Origin origin)
            : base(origin)
        {
            (Pool, Number) = (pool, number);
            pool.TryHold();
        }

        /// <summary><see cref="_slot"/> once the wait is over: nobody's limit.</summary>
        private static readonly ConnectionLimit s_over = new(0);

        /// <summary>
        /// The limit that it has a slot of: it is a connection of the origin's though no request is on it, and the request that names it goes with this slot, for another it might wait for ever, all of them being with connections like this one. Null: the answer that it came with has not
        /// ended, and has the slot still, or there is no limit.
        /// </summary>
        private ConnectionLimit? _slot;

        /// <summary>Whether the worker heard that nobody waits for it (<see cref="WorkersEngine.Unpin"/>). Written before the wait is over (<see cref="s_over"/>), and read behind that.</summary>
        private bool _isUnpinned;

        /// <summary>The answer that it came with has ended, and the slot is this connection's. Or the wait was over before - the program reads an answer whose server had the last word -, and the slot goes behind what became of the connection.</summary>
        /// <param name="slot">The slot's limit.</param>
        internal void TakeSlot(ConnectionLimit slot)
        {
            if (Interlocked.CompareExchange(ref _slot, slot, null) is not null)
                Leave(slot);
        }

        /// <summary>The wait is over, and the slot goes: with the request that is about to be posted for this connection, or, where none was, back to the row.</summary>
        /// <returns>Its limit; null: there is none, or the answer has it still.</returns>
        internal ConnectionLimit? GiveSlot() => Interlocked.Exchange(ref _slot, s_over) is { } slot && slot != s_over ? slot : null;

        /// <summary>Leaves the slot, behind the worker's unpin where there was one.</summary>
        /// <param name="slot">The slot's limit.</param>
        private void Leave(ConnectionLimit slot)
        {
            if (_isUnpinned)
                Pool.Engine.LeaveBehind(Pool, Number, slot);
            else
                slot.Leave();
        }

        /// <summary>The pool.</summary>
        internal KeptUpstream Pool { get; }

        /// <summary>Its number, for the request that goes over it.</summary>
        internal ulong Number { get; }

        /// <inheritdoc/>
        /// <remarks>An engine that keeps no connections (<see cref="_reuse"/>) closes it: the conversation alone kept it open, and in the millisecond that the library leaves an idle one there, another request would find it.</remarks>
        protected override void GiveBack() => LetGo(close: !Pool.Engine._reuse);

        /// <inheritdoc/>
        protected override void Drop() => LetGo(close: true);

        /// <summary>The wait is over, and nobody took the connection.</summary>
        /// <param name="close">Whether it closes.</param>
        private void LetGo(bool close)
        {
            _isUnpinned = Pool.Engine.Unpin(Number, close);
            if (GiveSlot() is { } slot)
                Leave(slot);
            Pool.LetGo();
        }
    }
}
