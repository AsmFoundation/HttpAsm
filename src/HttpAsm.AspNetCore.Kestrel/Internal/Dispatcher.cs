using System.Diagnostics;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.ObjectPool;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// How libhttpasm.so hands complete requests over (httpasm_server_options): the P0 rivals that change
/// the library's side, not only .NET's (docs/DESIGN.md, section 7).
/// </summary>
internal enum NativeDelivery
{
    /// <summary>One handler call per request, on its worker (the library's default contract).</summary>
    Handler,
    /// <summary>One batch_handler call per worker turn, every request already deferred.</summary>
    Batch,
    /// <summary>Each worker's ring, taken by one .NET thread per worker; the worker never calls .NET.</summary>
    Ring,
}

/// <summary>
/// What the native entry points call: the server's way in for complete requests, on a worker thread
/// (or a ring's taker). Not generic, because the entry points are static functions shared by every server.
/// </summary>
internal abstract unsafe class Dispatcher
{
    /// <summary>
    /// Takes one request from the worker that read it. Runs on the worker, inside the library's
    /// handler: this is the only place an exchange can be deferred.
    /// </summary>
    /// <param name="exchange">The exchange the handler was given.</param>
    public abstract void OnRequest(nint exchange);

    /// <summary>
    /// Takes a worker's turn of requests (batch delivery), each deferred by the worker already. Runs on
    /// the worker, whose connections wait until it returns: only hands the requests on.
    /// </summary>
    /// <param name="exchanges">The turn's exchanges; the array lives during the call only.</param>
    /// <param name="count">How many.</param>
    public abstract void OnBatch(nint* exchanges, uint count);

    /// <summary>Requests received and not yet answered (counted always: the server waits on it before freeing).</summary>
    public abstract int InFlight { get; }

    /// <summary>How the library must hand requests to this dispatcher, from the options' rival.</summary>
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
/// The server's dispatcher for one app: the admission count, the pool of request contexts, the
/// execution model, and for SinglethreadDecoupled the hand-off that carries requests to .NET's threads.
/// </summary>
/// <typeparam name="TContext">Hosting's per-request context type.</typeparam>
internal sealed unsafe class Dispatcher<TContext> : Dispatcher where TContext : notnull
{
    /// <summary>The app, wrapped by hosting.</summary>
    internal readonly IHttpApplication<TContext> Application;
    /// <summary>The server's settings.</summary>
    internal readonly HttpAsmServerOptions Options;
    /// <summary>Where errors go (an app's unhandled exception, a refused answer).</summary>
    internal readonly ILogger Logger;
    /// <summary>The request contexts, rented per request and returned once answered.</summary>
    private readonly DefaultObjectPool<RequestContext<TContext>> _pool;
    /// <summary>SinglethreadDecoupled's .NET hand-off behind the per-request handler; null for the inline
    /// models and for the native rivals (batch and ring delivery hand requests over themselves).</summary>
    private readonly HandOff? _handOff;
    /// <summary>The admission limit, or int.MaxValue for none.</summary>
    private readonly int _limit;
    /// <summary>Requests received and not yet answered.</summary>
    private int _inFlight;
    /// <summary>How the library hands requests over (the native rivals; Handler for the rest).</summary>
    private readonly NativeDelivery _delivery;
    /// <summary>Ring delivery: whether a taker runs each request itself (Ring) or queues it to the pool (RingPool).</summary>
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
        Logger = logger;
        if (options.ExecutionModel == HttpAsmExecutionModel.Singlethread)
            throw new NotSupportedException("HttpAsmExecutionModel.Singlethread needs the workers to run posted continuations, which libhttpasm.so cannot do yet: choose Inlined or SinglethreadDecoupled.");
        // Enough contexts retained for every request a busy server holds at once; past it the extra
        // ones are dropped to the GC rather than kept forever.
        _pool = new DefaultObjectPool<RequestContext<TContext>>(new Policy(this), maximumRetained: 4096);
        _limit = options.Admission.MaxRequestsInFlight ?? int.MaxValue;
        if (options.ExecutionModel == HttpAsmExecutionModel.SinglethreadDecoupled)
        {
            // The native rivals change what the library does; the others are .NET hand-offs behind
            // the per-request handler.
            switch (options.HandOff)
            {
                case HandOffKind.Batch:
                    _delivery = NativeDelivery.Batch;
                    break;
                case HandOffKind.Ring or HandOffKind.RingPool:
                    _delivery = NativeDelivery.Ring;
                    _takerRuns = options.HandOff == HandOffKind.Ring;
                    break;
                default:
                    _handOff = HandOff.Create(options);
                    break;
            }
        }
    }

    /// <inheritdoc/>
    public override int InFlight => Volatile.Read(ref _inFlight);

    /// <inheritdoc/>
    public override NativeDelivery Delivery => _delivery;

    /// <inheritdoc/>
    public override int RefusalStatus => Options.Admission.RejectionStatusCode is >= 400 and <= 599 ? Options.Admission.RejectionStatusCode : 503;

    /// <inheritdoc/>
    public override ushort RefusalRetryAfterSeconds => Options.Admission.RetryAfter is TimeSpan after
        ? (ushort)Math.Clamp(Math.Ceiling(after.TotalSeconds), 0, ushort.MaxValue)
        : (ushort)0;

    /// <inheritdoc/>
    public override void OnBatch(nint* exchanges, uint count)
    {
        for (uint i = 0; i < count; i++)
        {
            nint exchange = exchanges[i];
            try
            {
                Admit(exchange, runHere: false);
            }
            catch
            {
                // Never into the worker's assembly: this request gets a 500, the turn's others go on.
                Native.ExchangeRespond(exchange, 500, null, 0, null, 0);
            }
        }
    }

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
        // Requests run inline here (Ring) inside the thread's clean context, as on a worker.
        InlineState.EnterTaker();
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
                    Admit(taken[i], _takerRuns);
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
    /// A request the library deferred itself (batch or ring delivery): counted in, or refused when
    /// over the admission limit; else bound to a pooled context and run here or queued to the pool.
    /// </summary>
    /// <param name="exchange">The exchange, deferred: its answer is posted from whichever thread gives it.</param>
    /// <param name="runHere">Whether to run the app on this thread until its first await (a ring's taker,
    /// Ring); false queues it to the thread pool.</param>
    private void Admit(nint exchange, bool runHere)
    {
        if (Interlocked.Increment(ref _inFlight) > _limit)
        {
            Interlocked.Decrement(ref _inFlight);
            RespondRefusal(exchange);
            return;
        }
        RequestContext<TContext> context = _pool.Get();
        context.Bind(exchange);
        if (runHere)
            context.RunInlined();
        else
            ThreadPool.UnsafeQueueUserWorkItem(context, preferLocal: false);
    }

    /// <inheritdoc/>
    public override void OnRequest(nint exchange)
    {
        InlineState.EnterWorker();
        if (Interlocked.Increment(ref _inFlight) > _limit)
        {
            // Over the limit: answered here, inline, before .NET does anything for the request.
            Interlocked.Decrement(ref _inFlight);
            RespondRefusal(exchange);
            return;
        }
        RequestContext<TContext> context = _pool.Get();
        context.Bind(exchange);
        if (_handOff is null)
        {
            context.RunInlined();
            return;
        }
        // Decoupled: the answer comes from another thread, so the library must know before any other
        // thread can touch the exchange.
        Native.ExchangeDefer(exchange);
        if (!_handOff.TryHandOff(context))
            context.Refuse();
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

    /// <summary>A request was answered: counted out, its context back in the pool.</summary>
    /// <param name="context">The context, done with.</param>
    internal void Release(RequestContext<TContext> context)
    {
        Interlocked.Decrement(ref _inFlight);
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
        public bool Return(RequestContext<TContext> obj) => obj.Reset();
    }
}
