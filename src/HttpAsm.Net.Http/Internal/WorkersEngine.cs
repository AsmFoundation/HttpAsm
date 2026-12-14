using System.Collections.Concurrent;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// The default engine (<see cref="HttpAsmClientEngine.Workers"/>; the owner's pick after C0), HttpAsm's own workers:
/// a server that never listens (HTTPASM_SERVER_NO_LISTEN) runs the event loops; each request is posted to one of them
/// from the caller's thread (httpasm_upstream_post: serialized and copied, pushed onto the worker's lock-free stack,
/// the worker woken only when it sleeps), sent over that worker's pooled, kept-alive connections to the origin (phase
/// G's upstream client), and answered on the worker, where <see cref="OnDone"/> builds the response and completes the
/// request's task. Nothing of .NET's socket layer runs.
/// </summary>
/// <remarks>
/// The hand-back is inline: the response message is built on the worker thread (copying the body out of the worker's
/// buffer, as the answer's pointers live only during done), and the task's continuations run on .NET's pool
/// (<see cref="TaskCreationOptions.RunContinuationsAsynchronously"/>), never on the worker - a caller's code never
/// holds a worker. C0 measured what that costs: the cheapest engine with requests in flight, but one request at a
/// time it pays two thread wake-ups against the others' one, and a large answer's copy lands in fresh memory every
/// time - C1's buffer study, which made both go (the input kept, the body pooled). Not an unsafe class: its SendAsync
/// awaits, and an unsafe context may hold no await; the
/// pointer work is in the members marked unsafe one by one.
/// </remarks>
internal sealed class WorkersEngine : IClientEngine
{
    /// <summary>The server whose workers carry the requests (no listener). Freed only by <see cref="Dispose"/>, once no
    /// thread is between its look at <see cref="_disposed"/> and its post's return (<see cref="_posting"/>).</summary>
    private nint _server;

    /// <summary>Each origin's upstream (one member: the origin), made at its first request.</summary>
    private readonly ConcurrentDictionary<Origin, nint> _upstreams = new();

    /// <summary>1 once <see cref="Dispose"/> began: a request that sees it is refused before touching the server.</summary>
    private int _disposed;

    /// <summary>
    /// Threads between their look at <see cref="_disposed"/> and their post's return. Both sides use a full fence
    /// (this increment, then the read of <see cref="_disposed"/>; Dispose's exchange, then the read of this), so either
    /// a request sees the engine disposed or Dispose sees it here and waits for it before freeing the server and the
    /// upstreams - which the request's post reads. Costs each request two interlocked operations on one shared line.
    /// </summary>
    private int _posting;

    /// <summary>The request scratch of each calling thread: encoding a request allocates nothing once warm.</summary>
    [ThreadStatic]
    private static RequestScratch? t_scratch;

    /// <summary>
    /// Each origin's upstream may hold this many connections on each worker (httpasm_upstream_options.max_connections
    /// counts per member and worker): <see cref="HttpAsmClientOptions.MaxConnectionsPerOrigin"/> shared equally among
    /// the workers, at least one each - so with fewer connections allowed than workers, each worker still gets one and
    /// the total is the worker count.
    /// </summary>
    /// <remarks>Until 2026-12-14 the engine left the upstream's own default here, 64 a worker, whatever the option
    /// said: C0's slow scenario (256 requests in flight) would have queued three in four of them behind it.</remarks>
    private readonly uint _connectionsPerWorker;

    /// <summary>A dial that takes longer fails (httpasm_upstream_options.connect_timeout_ms):
    /// <see cref="HttpAsmClientOptions.ConnectTimeout"/>, its infinite value as the field's largest (49 days) - the
    /// field's 0 would mean the upstream's own 3 seconds.</summary>
    private readonly uint _connectTimeoutMs;

    /// <summary>The engine: its server created and started.</summary>
    /// <param name="options">The handler's copy of the options.</param>
    /// <exception cref="HttpRequestException">The server could not be created or started (its -errno named).</exception>
    internal WorkersEngine(HttpAsmClientOptions options)
    {
        // The worker count is settled here rather than left to the server's default (the CPUs the process may run
        // on): the per-worker share of the connection limit needs it, and the server has no call that reports it.
        // .NET's count is the affinity mask too, and a container's CPU limit besides.
        var workers = options.Workers != 0 ? options.Workers : Environment.ProcessorCount;
        _connectionsPerWorker = (uint)Math.Max(1, options.MaxConnectionsPerOrigin / workers);
        _connectTimeoutMs = options.ConnectTimeout == Timeout.InfiniteTimeSpan
            ? uint.MaxValue
            : (uint)Math.Max(1, (long)options.ConnectTimeout.TotalMilliseconds);
        _server = StartServer(workers);
    }

    /// <summary>Creates and starts the server that never listens: its workers' loops.</summary>
    /// <param name="workers">How many (1 to 1,024: the options' range, or the processor count).</param>
    /// <returns>The started server.</returns>
    /// <exception cref="HttpRequestException">The server could not be created or started (its -errno named); a server
    /// created but not started is destroyed first.</exception>
    private static unsafe nint StartServer(int workers)
    {
        var o = new HttpAsmServerOptions
        {
            Flags = Native.ServerNoListen,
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
    /// <exception cref="ObjectDisposedException">The engine was disposed before the request was posted.</exception>
    /// <exception cref="HttpRequestException">The library refused the request (nothing posted), or done() failed it.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled while the request was on its way.</exception>
    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, CancellationToken cancellationToken)
    {
        var body = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        var pending = new Pending(request);
        var handle = GCHandle.Alloc(pending);
        var result = -1;                            // stays non-zero unless the post took the request
        // The server and the origin's upstream are read only inside this guard (no await in it): Dispose frees them
        // once no thread is here (_posting says why the pair cannot miss each other).
        Interlocked.Increment(ref _posting);
        try
        {
            if (Volatile.Read(ref _disposed) != 0)
                throw new ObjectDisposedException(nameof(HttpAsmHandler));
            var upstream = _upstreams.GetOrAdd(origin, static (o, self) => self.CreateUpstream(o), this);
            result = Post(request, origin, body, upstream, GCHandle.ToIntPtr(handle));
        }
        finally
        {
            Interlocked.Decrement(ref _posting);
            // Nothing was posted - refused, or an exception before or inside the post (disposed, no upstream, the
            // encoder's refusal): done will never run for this handle, so it goes here or never.
            if (result != 0)
                handle.Free();
        }
        if (result != 0)
            throw new HttpRequestException($"HttpAsm's client engine refused the request: {Errors.Describe(result)}.");
        // A cancellation ends the wait; the worker's request runs on, and its done finds the task already over.
        using (cancellationToken.UnsafeRegister(static (state, token) => ((Pending)state!).Completion.TrySetCanceled(token), pending))
            return await pending.Completion.Task.ConfigureAwait(false);
    }

    /// <summary>Encodes the request and posts it to a worker.</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="body">Its body, or null.</param>
    /// <param name="upstream">The origin's upstream.</param>
    /// <param name="context">The pending request's GCHandle, done's context.</param>
    /// <returns>httpasm_upstream_post's result: 0, or what it refused with.</returns>
    private unsafe int Post(HttpRequestMessage request, Origin origin, byte[]? body, nint upstream, nint context)
    {
        var scratch = t_scratch ??= new RequestScratch();
        scratch.Encode(request, origin, body);
        var fieldCount = scratch.FieldCount;
        Span<HttpAsmField> fields = fieldCount <= 64 ? stackalloc HttpAsmField[fieldCount] : new HttpAsmField[fieldCount];
        HttpAsmRequest native;
        fixed (byte* text = scratch.Text)
        fixed (HttpAsmField* f = fields)
        fixed (byte* b = body)
        {
            scratch.Fill(&native, f, text, close: false);
            return Native.UpstreamPost(_server, upstream, &native, b, (nuint)(body?.Length ?? 0),
                (nint)(delegate* unmanaged[Cdecl]<nint, nint, HttpAsmClientResponse*, int, void>)&OnDone, context);
        }
    }

    /// <summary>An upstream for one origin: its one member, the handler's connection limit and dial timeout, the
    /// library's defaults for the rest (a 30 s response timeout among them: C1 settles the timeouts).</summary>
    /// <param name="origin">The origin.</param>
    /// <returns>The upstream.</returns>
    /// <exception cref="HttpRequestException">httpasm_upstream_create refused.</exception>
    private unsafe nint CreateUpstream(Origin origin)
    {
        var member = new HttpAsmUpstreamMember { Address = origin.Address, Port = origin.Port };
        var options = new HttpAsmUpstreamOptions
        {
            Members = &member,
            MemberCount = 1,
            MaxConnections = _connectionsPerWorker,
            ConnectTimeoutMs = _connectTimeoutMs,
        };
        int error;
        var upstream = Native.UpstreamCreate(&options, &error);
        return upstream != 0 ? upstream : throw new HttpRequestException($"HttpAsm's client engine: no upstream for {origin.Authority}: {Errors.Describe(error)}.");
    }

    /// <summary>
    /// done(), on the worker that carried the request: builds the response from the answer (its pointers live only
    /// during this call, so the body is copied) and completes the task, or fails it with the error. Never throws: an
    /// exception escaping into the worker would end the process.
    /// </summary>
    /// <param name="context">The pending request's GCHandle (freed here).</param>
    /// <param name="exchange">Null: a posted request has no exchange.</param>
    /// <param name="response">The answer, or null with an error.</param>
    /// <param name="error">0, or the failure (-errno, -HTTPASM_ERROR_*).</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnDone(nint context, nint exchange, HttpAsmClientResponse* response, int error)
    {
        var handle = GCHandle.FromIntPtr(context);
        var pending = (Pending)handle.Target!;
        handle.Free();
        try
        {
            if (response is null)
            {
                pending.Completion.TrySetException(new HttpRequestException($"HttpAsm's client engine failed the request: {Errors.Describe(error)}."));
                return;
            }
            // The body leaves the worker's input now (its pointers die with this call): a large one into a pooled
            // array the response's content gives back once read (ResponseBuilder.Content).
            var content = ResponseBuilder.Content(new ReadOnlySpan<byte>(response->Body, checked((int)response->BodyLength)));
            pending.Completion.TrySetResult(ResponseBuilder.Build(pending.Request, &response->Head, content));
        }
        catch (Exception e)
        {
            pending.Completion.TrySetException(e);
        }
    }

    /// <summary>
    /// Stops the workers and frees the server and the upstreams: requests on their way finish within the stop's grace
    /// (5 s) or fail (-ECANCELED), their tasks with them; a request racing this is refused (ObjectDisposedException, or
    /// the library's -ECANCELED) or ends in its done() - never left waiting. Safe beside requests on other threads; a
    /// second call does nothing.
    /// </summary>
    /// <remarks>
    /// The order matters: the flag first (new requests stay out), then the stop - the server still allocated, so a post
    /// that passed the flag just before is refused by the library or ends in done() - then the wait for every thread
    /// still inside its post, and only then the frees. It may block for the stop's grace while requests finish.
    /// </remarks>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;
        if (_server != 0)
            Native.ServerStop(_server);
        // Posters past the flag are inside a short native call (no wait in it): spin them out.
        var spin = new SpinWait();
        while (Volatile.Read(ref _posting) != 0)
            spin.SpinOnce();
        if (_server != 0)
        {
            Native.ServerDestroy(_server);
            _server = 0;
        }
        foreach (var upstream in _upstreams.Values)
            Native.UpstreamDestroy(upstream);
        _upstreams.Clear();
    }

    /// <summary>A request on its way: the message it answers, and the task the caller awaits.</summary>
    /// <param name="request">The request.</param>
    private sealed class Pending(HttpRequestMessage request)
    {
        /// <summary>The request, set as its response's RequestMessage.</summary>
        internal HttpRequestMessage Request { get; } = request;

        /// <summary>Completed by done on the worker; its continuations run on .NET's pool, never on the worker.</summary>
        internal TaskCompletionSource<HttpResponseMessage> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    }
}
