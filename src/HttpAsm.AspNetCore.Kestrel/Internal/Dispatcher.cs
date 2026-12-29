using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.ObjectPool;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// How libhttpasm.so hands complete requests over (httpasm_server_options), by execution model
/// (docs/DESIGN.md, section 7: P0 measured the ways, and these are the ones kept).
/// </summary>
internal enum NativeDelivery
{
    /// <summary>One handler call per request, on its worker: Inlined runs the app there.</summary>
    Handler,
    /// <summary>Each worker's ring, taken by one .NET thread per worker; the worker never calls .NET:
    /// SinglethreadDecoupled.</summary>
    Ring,
}

/// <summary>
/// What the native entry points call: the server's way in for complete requests, on a worker thread
/// (or a ring's taker). Not generic, because the entry points are static functions shared by every server.
/// </summary>
internal abstract unsafe class Dispatcher
{
    /// <summary>The native server that this dispatcher's requests come from; 0 until <see cref="ListensOn"/>.</summary>
    private nint _server;
    /// <summary><see cref="LocalPort"/>, once a request has asked for it; 0 before. (Several may ask at once: each writes the same.)</summary>
    private int _localPort;

    /// <summary>The address that the server listens on, which is the server's end of each connection; null where it listens on every
    /// one (0.0.0.0): which of them a client reached the library does not say, and to say 0.0.0.0 would be wrong of all of them.</summary>
    public IPAddress? LocalAddress { get; private set; }

    /// <summary>The port that the server listens on, the kernel's choice where 0 was asked for. Read from the server by the first request
    /// that is here: under Inlined that one may come before the call that starts the server has returned. Footgun: only for a
    /// request that is not over, for the server is freed behind the last.</summary>
    public int LocalPort => _localPort != 0 ? _localPort : _localPort = Native.ServerPort(_server);

    /// <summary>Says where the requests will come from. Called before the server starts, or its first ones would not know.</summary>
    /// <param name="server">The native server, made and not started.</param>
    /// <param name="endpoint">What it listens on, as it was asked for.</param>
    public void ListensOn(nint server, IPEndPoint endpoint)
    {
        _server = server;
        LocalAddress = endpoint.Address.Equals(IPAddress.Any) ? null : endpoint.Address;
    }

    /// <summary>
    /// Inlined: takes one request from the worker that read it and runs it there. Runs on the worker,
    /// inside the library's handler: this is the only place an exchange can be deferred.
    /// </summary>
    /// <param name="exchange">The exchange the handler was given.</param>
    public abstract void OnRequest(nint exchange);

    /// <summary>Requests received whose end is not over (counted always: the server waits on it before freeing). Exact once
    /// the server has stopped and its takers are joined, never too few before.</summary>
    public abstract long InFlight { get; }

    /// <summary>How the library must hand requests to this dispatcher, from the execution model.</summary>
    public abstract NativeDelivery Delivery { get; }

    /// <summary>The status a refusal carries: the admission option's, 503 unless it is 400-599.</summary>
    public abstract int RefusalStatus { get; }

    /// <summary>The refusal's Retry-After in whole seconds (0: none), capped at 65535 for the library's field.</summary>
    public abstract ushort RefusalRetryAfterSeconds { get; }

    /// <summary>
    /// Ring delivery: starts one taker thread per worker of the started server. Each takes its worker's
    /// requests until the server's stop closes the ring and the ring is empty.
    /// </summary>
    /// <param name="server">The native server, started.</param>
    public abstract void StartTakers(nint server);

    /// <summary>
    /// Ring delivery: waits for the takers to end - they end once the stop closed their rings and
    /// they took what was left. Must be done before the server is freed: a taker inside
    /// httpasm_ring_take reads its ring's memory.
    /// </summary>
    /// <param name="timeout">How long to wait in all.</param>
    /// <returns>True when every taker ended (or there are none).</returns>
    public abstract bool JoinTakers(TimeSpan timeout);
}

/// <summary>
/// The server's dispatcher for one app: the admission count, the pool of request contexts, and the
/// execution model - Inlined on the workers, or SinglethreadDecoupled's takers, one per worker's ring,
/// which run each request themselves or queue it to the thread pool (OffloadToThreadPool).
/// </summary>
/// <typeparam name="TContext">Hosting's per-request context type.</typeparam>
internal sealed unsafe class Dispatcher<TContext> : Dispatcher where TContext : notnull
{
    /// <summary>The app, wrapped by hosting.</summary>
    internal readonly IHttpApplication<TContext> Application;
    /// <summary>The server's settings.</summary>
    internal readonly HttpAsmServerOptions Options;
    /// <summary>Where errors go (an app's unhandled exception, a refused answer). It never throws (<see cref="QuietLogger"/>).</summary>
    internal readonly ILogger Logger;
    /// <summary>The request contexts beyond the one that each lane keeps: for requests that await, and all that .NET's thread
    /// pool runs. Rented per request and returned once answered.</summary>
    private readonly DefaultObjectPool<RequestContext<TContext>> _pool;
    /// <summary>What <see cref="ExecutionContext.Run"/> calls for a request: its context's start. One object for all of them, in
    /// a field here, for a static one of a generic class is looked up at each use.</summary>
    internal readonly ContextCallback Starts = static state => Unsafe.As<RequestContext<TContext>>(state!).Start();
    /// <summary>The same for what goes on behind the app's task.</summary>
    internal readonly ContextCallback Finishes = static state => Unsafe.As<RequestContext<TContext>>(state!).FinishPending();
    /// <summary>The same for what goes on behind an OnCompleted callback that was awaited.</summary>
    internal readonly ContextCallback Completes = static state => Unsafe.As<RequestContext<TContext>>(state!).CompletePending();
    /// <summary>The admission limit, or int.MaxValue for none.</summary>
    private readonly int _limit;
    /// <summary>The lanes of the threads that run this server's requests, which count those whose end is not over: each may
    /// still give the library its answer, which is why the server waits for them before it frees what the library has
    /// (<see cref="HttpAsmServer.Dispose"/>). Under its own lock: written once a thread.</summary>
    private readonly List<Lane> _lanes = new();
    /// <summary>Requests received and not yet answered: what the limit is about. Counted only where there is one, for
    /// every request of every worker would write here.</summary>
    private int _unanswered;
    /// <summary>How the library hands requests over: Handler for Inlined, Ring for SinglethreadDecoupled.</summary>
    private readonly NativeDelivery _delivery;
    /// <summary>Ring delivery: whether a taker runs each request itself (the default) or queues it to the
    /// thread pool (<see cref="HttpAsmServerOptions.OffloadToThreadPool"/>).</summary>
    private readonly bool _takerRuns;
    /// <summary>Ring delivery: the taker threads, one per worker (empty otherwise).</summary>
    private Thread[] _takers = Array.Empty<Thread>();

    /// <summary>How many exchanges a taker takes from its ring at most per call.</summary>
    private const int TakeMax = 64;

    /// <summary>A dispatcher for an app under a server's settings.</summary>
    /// <param name="application">The app.</param>
    /// <param name="options">The settings.</param>
    /// <param name="logger">Where errors go.</param>
    /// <exception cref="NotSupportedException">The Singlethread model (it needs the workers to run posted work, still to come).</exception>
    public Dispatcher(IHttpApplication<TContext> application, HttpAsmServerOptions options, ILogger logger)
    {
        Application = application;
        Options = options;
        Logger = new QuietLogger(logger);
        if (options.ExecutionModel == HttpAsmExecutionModel.Singlethread)
            throw new NotSupportedException("HttpAsmExecutionModel.Singlethread needs the workers to run posted continuations, which libhttpasm.so cannot do yet: choose Inlined or SinglethreadDecoupled.");
        // Enough contexts retained for every request a busy server holds at once; past it the extra
        // ones are dropped to the GC rather than kept forever.
        _pool = new DefaultObjectPool<RequestContext<TContext>>(new Policy(this), maximumRetained: 4096);
        _limit = options.Admission.MaxRequestsInFlight ?? int.MaxValue;
        if (options.ExecutionModel == HttpAsmExecutionModel.SinglethreadDecoupled)
        {
            // The rings (P0's measured winner): the worker never calls .NET, and the taker runs each
            // request unless the app asked for Kestrel's thread pool.
            _delivery = NativeDelivery.Ring;
            _takerRuns = !options.OffloadToThreadPool;
        }
    }

    /// <inheritdoc/>
    public override long InFlight
    {
        get
        {
            long all = 0;
            lock (_lanes)
                foreach (Lane lane in _lanes)
                    all += lane.InFlight;
            return all;
        }
    }

    /// <summary>Opens the calling thread's lane, before its first request.</summary>
    /// <param name="onWorker">Whether it is an assembly worker.</param>
    /// <returns>The lane.</returns>
    private Lane Open(bool onWorker)
    {
        Lane lane = Lane.Open(onWorker);
        lock (_lanes)
            _lanes.Add(lane);
        return lane;
    }

    /// <inheritdoc/>
    public override NativeDelivery Delivery => _delivery;

    /// <inheritdoc/>
    public override int RefusalStatus => Options.Admission.RejectionStatusCode is >= 400 and <= 599 ? Options.Admission.RejectionStatusCode : 503;

    /// <inheritdoc/>
    public override ushort RefusalRetryAfterSeconds => Options.Admission.RetryAfter is TimeSpan after
        ? (ushort)Math.Clamp(Math.Ceiling(after.TotalSeconds), 0, ushort.MaxValue)
        : (ushort)0;

    /// <inheritdoc/>
    public override void StartTakers(nint server)
    {
        uint workers = Native.ServerWorkers(server);
        var takers = new Thread[workers];
        for (uint w = 0; w < workers; w++)
        {
            uint worker = w;
            takers[w] = new Thread(() => Take(server, worker))
            {
                IsBackground = true,                        // never holds the process open
                Name = $"HttpAsm ring {worker}",
            };
            takers[w].Start();
        }
        _takers = takers;
    }

    /// <inheritdoc/>
    public override bool JoinTakers(TimeSpan timeout)
    {
        var clock = Stopwatch.StartNew();
        foreach (Thread taker in _takers)
        {
            TimeSpan left = timeout - clock.Elapsed;
            if (left < TimeSpan.Zero || !taker.Join(left))
                return false;
        }
        return true;
    }

    /// <summary>
    /// One ring's taker, for the server's life: takes the worker's requests as they are published
    /// (waiting in the kernel while the ring is empty) and runs or queues each. Ends when the take
    /// says the server stopped and the ring is empty (-ECANCELED; any negative answer ends it, and
    /// -EINVAL cannot come: the arguments are the server's own).
    /// </summary>
    /// <param name="server">The native server.</param>
    /// <param name="worker">The worker whose ring this thread takes from.</param>
    private void Take(nint server, uint worker)
    {
        // Requests run here (unless offloaded) inside the thread's clean context, as on a worker.
        Lane lane = Open(onWorker: false);
        nint* taken = stackalloc nint[TakeMax];
        while (true)
        {
            int count = Native.RingTake(server, worker, taken, TakeMax, -1);
            if (count < 0)
                return;
            for (int i = 0; i < count; i++)
            {
                try
                {
                    Admit(taken[i], lane, _takerRuns);
                }
                catch (Exception e)
                {
                    // The taker must outlive any one request: a 500 for this one, and on to the next.
                    Logger.LogError(e, "Taking a request from the ring failed.");
                    Native.ExchangeRespond(taken[i], 500, null, 0, null, 0);
                }
            }
        }
    }

    /// <summary>
    /// A request the library deferred itself (ring delivery): counted in, or refused when over the
    /// admission limit; else bound to a pooled context and run here or queued to the pool.
    /// </summary>
    /// <param name="exchange">The exchange, deferred: its answer is posted from whichever thread gives it.</param>
    /// <param name="lane">The calling thread's lane.</param>
    /// <param name="runHere">Whether to run the app on this thread (the ring's taker) until its first
    /// await; false queues it to the thread pool (<see cref="HttpAsmServerOptions.OffloadToThreadPool"/>).</param>
    private void Admit(nint exchange, Lane lane, bool runHere)
    {
        if (!TryCountIn(lane))
        {
            RespondRefusal(exchange);
            return;
        }
        RequestContext<TContext> context = Rent(lane);
        if (!context.Bind(exchange, lane))
            RespondMalformed(exchange, context, lane);
        else if (runHere)
            context.RunInlined();
        else
            ThreadPool.UnsafeQueueUserWorkItem(context, preferLocal: false);
    }

    /// <inheritdoc/>
    public override void OnRequest(nint exchange)
    {
        Lane lane = Lane.Here ?? Open(onWorker: true);
        if (!TryCountIn(lane))
        {
            // Over the limit: answered here, inline, before .NET does anything for the request.
            RespondRefusal(exchange);
            return;
        }
        RequestContext<TContext> context = Rent(lane);
        if (context.Bind(exchange, lane))
            context.RunInlined();
        else
            RespondMalformed(exchange, context, lane);
    }

    /// <summary>A context for a request: the one that the thread's last request left, or one of the pool's.</summary>
    /// <param name="lane">The calling thread's lane.</param>
    /// <returns>The context, reset.</returns>
    private RequestContext<TContext> Rent(Lane lane)
    {
        if (lane.Spare is not { } spare)
            return _pool.Get();
        lane.Spare = null;
        return Unsafe.As<RequestContext<TContext>>(spare);
    }

    /// <summary>
    /// Refuses an exchange unprocessed (httpasm_exchange_refuse), the way its version refuses: HTTP/1.1
    /// gets the configured status (503 by default) and Retry-After with no body; HTTP/2 gets its stream
    /// reset with REFUSED_STREAM, which tells the client it may retry (the owner's pick). Inline in the
    /// handler or after a defer, from any thread.
    /// </summary>
    /// <param name="exchange">The exchange.</param>
    /// <remarks>Its result is not looked at: the status is 400-599 by construction and the exchange is
    /// unanswered, so only memory can fail, and then nothing more can be done for the request (its
    /// connection waits until its idle deadline).</remarks>
    internal void RespondRefusal(nint exchange) =>
        Native.ExchangeRefuse(exchange, (ushort)RefusalStatus, RefusalRetryAfterSeconds);

    /// <summary>
    /// Answers 400 to a request that the library let through and that no app may get (<see cref="RequestContext{TContext}.Bind"/>), and ends it. Its connection
    /// goes on, where Kestrel closes it: the request's end is as clear as any other's.
    /// </summary>
    /// <param name="exchange">The exchange, unanswered: inside the handler or deferred.</param>
    /// <param name="context">The context that was to have it; the next request's behind this.</param>
    /// <param name="lane">The calling thread's lane, which has counted the request in.</param>
    private void RespondMalformed(nint exchange, RequestContext<TContext> context, Lane lane)
    {
        Logger.LogDebug("A request was refused with 400, for its path has a zero in it or a header is no UTF-8.");
        Answering();
        Native.ExchangeRespond(exchange, StatusCodes.Status400BadRequest, null, 0, null, 0);
        Release(context, lane);
    }

    /// <summary>Counts a request in, against the limit where there is one.</summary>
    /// <param name="lane">The calling thread's lane.</param>
    /// <returns>False: it is one more than the limit has room for, and was not counted.</returns>
    private bool TryCountIn(Lane lane)
    {
        if (_limit != int.MaxValue && Interlocked.Increment(ref _unanswered) > _limit)
        {
            Interlocked.Decrement(ref _unanswered);
            return false;
        }
        lane.Begin();
        return true;
    }

    /// <summary>
    /// A request's answer is about to leave: from here on it counts against the limit no more. Called before the library has the
    /// answer, never after: a client may send its next request the moment the answer comes, and at the limit
    /// that one would be refused for the sake of one that is answered. (Until 2026-12-27 it was, now and then on a busy
    /// machine: a request was counted out with its context.)
    /// </summary>
    internal void Answering()
    {
        if (_limit != int.MaxValue)
            Interlocked.Decrement(ref _unanswered);
    }

    /// <summary>A request's end is over: its context stays with the thread for the next request, or goes back to the pool where
    /// the request ended on another thread than it began on, or the thread has one already.</summary>
    /// <param name="context">The context, done with.</param>
    /// <param name="lane">The lane that the request began on.</param>
    internal void Release(RequestContext<TContext> context, Lane lane)
    {
        if (!ReferenceEquals(Lane.Here, lane))
            lane.EndElsewhere();
        else
        {
            lane.EndHere();
            if (lane.Spare is null)
            {
                context.Reset(stays: true);
                lane.Spare = context;
                return;
            }
        }
        _pool.Return(context);
    }

    /// <summary>Makes contexts for this dispatcher and resets them when they come back.</summary>
    /// <param name="dispatcher">Their dispatcher.</param>
    private sealed class Policy(Dispatcher<TContext> dispatcher) : IPooledObjectPolicy<RequestContext<TContext>>
    {
        /// <summary>A new context.</summary>
        /// <returns>The context.</returns>
        public RequestContext<TContext> Create() => new(dispatcher);

        /// <summary>Clears a returned context for its next request.</summary>
        /// <param name="obj">The context.</param>
        /// <returns>True: kept.</returns>
        public bool Return(RequestContext<TContext> obj)
        {
            obj.Reset(stays: false);
            return true;
        }
    }
}
