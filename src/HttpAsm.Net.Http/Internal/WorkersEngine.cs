using System.Buffers;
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
    /// <summary>-ECANCELED: done()'s error for a request a cancel or a stop ended.</summary>
    private const int Ecanceled = -125;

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

    /// <summary>(C1) The handler's TLS options, for the setup made at the first https origin.</summary>
    private readonly HttpAsmTlsOptions _tlsOptions;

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

    /// <summary>(C1) The https origins' shared TLS setup, made at the first one's upstream (<see cref="TlsSetup"/>) and
    /// freed last by <see cref="Dispose"/>, once the server and every upstream - which hold pointers into it - are gone.</summary>
    private TlsClient? _tls;

    /// <summary>(C1) Guards <see cref="_tls"/>'s creation: two first https requests at once make one setup.</summary>
    private readonly Lock _tlsGate = new();

    /// <summary>The engine: its server created and started.</summary>
    /// <param name="options">The handler's copy of the options.</param>
    /// <exception cref="HttpRequestException">The server could not be created or started (its -errno named).</exception>
    internal WorkersEngine(HttpAsmClientOptions options)
    {
        _tlsOptions = options.Tls;
        // The worker count is settled here rather than left to the server's default (the CPUs the process may run
        // on): the per-worker share of the connection limit needs it, and the server has no call that reports it.
        // .NET's count is the affinity mask too, and a container's CPU limit besides.
        var workers = options.Workers != 0 ? options.Workers : Environment.ProcessorCount;
        _connectionsPerWorker = (uint)Math.Max(1, options.MaxConnectionsPerOrigin / workers);
        _connectTimeoutMs = options.ConnectTimeout == Timeout.InfiniteTimeSpan
            ? uint.MaxValue
            : (uint)Math.Max(1, (long)options.ConnectTimeout.TotalMilliseconds);
        // (C1) The pool's windows: a zero one means no reuse at all (_reuse), which the requests themselves carry.
        _reuse = options.ReusesConnections;
        _keepaliveMs = options.IdleTimeout == Timeout.InfiniteTimeSpan
            ? uint.MaxValue
            : (uint)Math.Max(1, (long)options.IdleTimeout.TotalMilliseconds);
        _lifetimeMs = options.ConnectionLifetime == Timeout.InfiniteTimeSpan
            ? 0u
            : (uint)Math.Max(1, (long)options.ConnectionLifetime.TotalMilliseconds);
        _server = StartServer(workers, options.IoBackend);
    }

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
    /// <exception cref="ObjectDisposedException">The engine was disposed before the request was posted.</exception>
    /// <exception cref="HttpRequestException">The library refused the request (nothing posted), or done() failed it.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled while the request was on its way.</exception>
    public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, CancellationToken cancellationToken) =>
        // (C1's write side) A request with content is sent with its body lent to the worker
        // (httpasm_upstream_post_borrowed), whatever its size: C1's write side measured a lent body level with a copied
        // one from 1 to 16 KiB and ahead from 64 KiB (1.25x at 64 KiB, 2x at 1 MiB), so no size is copied. A request
        // without content posts as before, with no extra async level.
        request.Content is { } content
            ? SendWithBodyAsync(request, origin, content, cancellationToken)
            : PostAsync(request, origin, null, cancellationToken);

    /// <summary>Reads a request's body whole - the content's own memory for the types that keep it, else a pooled copy
    /// (<see cref="RequestBody.ReadAsync"/>) - and posts the request with it lent, the body given back only once done()
    /// has run.</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="content">Its content.</param>
    /// <param name="cancellationToken">Cancels the content's serialization, and the wait (as <see cref="PostAsync"/>
    /// says).</param>
    /// <returns>The response.</returns>
    /// <exception cref="ObjectDisposedException">The engine was disposed before the request was posted.</exception>
    /// <exception cref="HttpRequestException">The content failed or broke its declared length, the library refused the
    /// request, or done() failed it.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled.</exception>
    private async Task<HttpResponseMessage> SendWithBodyAsync(HttpRequestMessage request, Origin origin, HttpContent content,
        CancellationToken cancellationToken)
    {
        using var body = await RequestBody.ReadAsync(content, cancellationToken).ConfigureAwait(false);
        return await PostAsync(request, origin, body.Memory, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Posts a request to a worker and waits for its done().</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="body">Its whole body, lent to the worker until done() (pinned here until then); null for a request
    /// without content.</param>
    /// <param name="cancellationToken">Ends the request: the worker that holds it is told (httpasm_upstream_cancel), drops
    /// it or closes its connection, and its done() - -ECANCELED - ends the wait; a request that ended first keeps its
    /// outcome.</param>
    /// <returns>The response.</returns>
    /// <exception cref="ObjectDisposedException">The engine was disposed before the request was posted.</exception>
    /// <exception cref="HttpRequestException">The library refused the request (nothing posted), or done() failed it.</exception>
    /// <exception cref="OperationCanceledException">The token was canceled while the request was on its way.</exception>
    /// <remarks>
    /// The request's GC handle is done()'s context and the cancel's key: it is freed only here, once done() has run and
    /// the token's registration is disposed (which waits for a cancel under way to return) - so no cancel of this
    /// request can still be on its way to a worker when another request takes the same handle value, and every worker
    /// takes a cancel after the posts made before it. A lent body stays pinned until then too.
    /// </remarks>
    private async Task<HttpResponseMessage> PostAsync(HttpRequestMessage request, Origin origin, ReadOnlyMemory<byte>? body,
        CancellationToken cancellationToken)
    {
        // A lent body stays pinned until done() has run: the worker reads it from this address, a retry included.
        using var pin = body is { } lent ? lent.Pin() : default;
        var pending = new Pending(this, request, cancellationToken);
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
            result = Post(request, origin, body, pin, upstream, GCHandle.ToIntPtr(handle));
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
        pending.Context = GCHandle.ToIntPtr(handle);
        try
        {
            // Only done() completes the task: a cancellation asks the worker to end the request (Pending.Cancel), whose
            // done() then hears -ECANCELED - the lent body is never left in the worker's hands, and the connection is
            // closed rather than kept busy until the answer. (Registered after the post returned: the cancel is pushed
            // after it, and every worker takes it after the post.)
            using (cancellationToken.UnsafeRegister(static state => ((Pending)state!).Cancel(), pending))
                return await pending.Completion.Task.ConfigureAwait(false);
        }
        finally
        {
            // done() has run (the task is complete) and the registration is disposed (a cancel under way returned):
            // the handle value may now go to another request.
            handle.Free();
        }
    }

    /// <summary>Asks the workers to end a posted request (httpasm_upstream_cancel); a request that ended first is left as
    /// it is. Inside the same guard as a post: the server is read only while Dispose cannot free it.</summary>
    /// <param name="context">The request's done() context, its GC handle.</param>
    private void Cancel(nint context)
    {
        Interlocked.Increment(ref _posting);
        try
        {
            // A disposed engine's stop ends every request itself (done() hears -ECANCELED); a refusal (-ENOMEM) leaves
            // the request to its own end - the wait goes on, the answer or the response timeout ends it.
            if (Volatile.Read(ref _disposed) == 0)
                Native.UpstreamCancel(_server, context);
        }
        finally
        {
            Interlocked.Decrement(ref _posting);
        }
    }

    /// <summary>Encodes the request and posts it to a worker: with its body lent (httpasm_upstream_post_borrowed) when
    /// it has one, else without (httpasm_upstream_post).</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="body">Its whole body, or null for a request without content.</param>
    /// <param name="pin">The body's pin (its address); default without a body.</param>
    /// <param name="upstream">The origin's upstream.</param>
    /// <param name="context">The pending request's GCHandle, done's context.</param>
    /// <returns>The post's result: 0, or what it refused with.</returns>
    private unsafe int Post(HttpRequestMessage request, Origin origin, ReadOnlyMemory<byte>? body, in MemoryHandle pin,
        nint upstream, nint context)
    {
        var scratch = t_scratch ??= new RequestScratch();
        scratch.Encode(request, origin, body?.Length);
        var fieldCount = scratch.FieldCount;
        Span<HttpAsmField> fields = fieldCount <= 64 ? stackalloc HttpAsmField[fieldCount] : new HttpAsmField[fieldCount];
        HttpAsmRequest native;
        var done = (nint)(delegate* unmanaged[Cdecl]<nint, nint, HttpAsmClientResponse*, int, void>)&OnDone;
        fixed (byte* text = scratch.Text)
        fixed (HttpAsmField* f = fields)
        {
            // (C1) Without reuse each request asks the server to close (Connection: close): the upstream then closes
            // the connection after the answer rather than keeping it idle - as for a request whose own Connection
            // field asked to close (HttpRequestHeaders.ConnectionClose).
            scratch.Fill(&native, f, text, close: !_reuse || scratch.CloseRequested);
            return body is { } lent
                ? Native.UpstreamPostBorrowed(_server, upstream, &native, (byte*)pin.Pointer, (nuint)lent.Length, done, context)
                : Native.UpstreamPost(_server, upstream, &native, null, 0, done, context);
        }
    }

    /// <summary>
    /// An upstream for one origin: its one member, the handler's connection limit, dial timeout and (C1) pool windows,
    /// and a client's semantics where the upstream's defaults are a proxy's - a failed dial fails its request at once
    /// with its own error and rests no member (HTTPASM_UPSTREAM_FAIL_FAST), and no response timeout of the upstream's
    /// own (the field's largest, 49 days): as with .NET's handler, the caller's token and HttpClient.Timeout bound the
    /// wait, and either ends the request in the worker at once. (C1) An https origin's member is a TLS one: its
    /// connections shake hands in the worker's loop, inside the dial timeout, under the engine's TLS setup and the
    /// host's options.
    /// </summary>
    /// <param name="origin">The origin.</param>
    /// <returns>The upstream.</returns>
    /// <exception cref="HttpRequestException">httpasm_upstream_create refused, or (https) the system's trust anchors did
    /// not load.</exception>
    /// <exception cref="InvalidOperationException">(https) A trusted root is no anchor the library can use.</exception>
    /// <remarks>Until C1 the upstream's own defaults held here: a 30 s response timeout (a long poll failed where .NET's
    /// handler waits), a 5 s keep-alive, and a failed dial resting the member for 30 s - every request in that time
    /// waiting 5 s, then failing with -ECONNREFUSED, without a dial even when the server was back.</remarks>
    private unsafe nint CreateUpstream(Origin origin)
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
            Flags = Native.UpstreamFailFast,
            // (C1) An answer read whole may be as large as the managed array it is copied into (HttpClient buffers up
            // to MaxResponseContentBufferSize, int.MaxValue by default) - not the upstream's own 64 MiB, a proxy's
            // bound, which failed a 100 MiB download with -EMSGSIZE where .NET's handler reads it. The blocking client
            // has no bound by default; C2's streaming makes a body's size no matter at all.
            MaxResponse = int.MaxValue,
        };
        if (origin.Tls)
        {
            // The configuration and the host's options are kept by pointer in the upstream: both live in the setup,
            // which Dispose frees only after the upstreams.
            var tls = TlsSetup();
            member.Flags = Native.UpstreamMemberTls;
            options.Tls = (nint)tls.Config;
            options.TlsOptions = (nint)tls.OptionsFor(origin);
        }
        int error;
        var upstream = Native.UpstreamCreate(&options, &error);
        return upstream != 0 ? upstream : throw new HttpRequestException($"HttpAsm's client engine: no upstream for {origin.Authority}: {Errors.Describe(error)}.");
    }

    /// <summary>(C1) The engine's TLS setup, made at its first https origin (the system's trust store is read from disk
    /// then, once). Called inside a post's guard, so Dispose cannot free it meanwhile.</summary>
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
    /// done(), on the worker that carried the request: builds the response from the answer (its pointers live only
    /// during this call, so the body is copied) and completes the task, or fails it with the error - a -ECANCELED the
    /// request's token asked for (httpasm_upstream_cancel) as a cancellation, as .NET's own handler ends a canceled
    /// request. Never throws: an exception escaping into the worker would end the process.
    /// </summary>
    /// <param name="context">The pending request's GCHandle (freed by PostAsync, once this ran and the token's
    /// registration is gone: the cancel's key must not go to another request sooner).</param>
    /// <param name="exchange">Null: a posted request has no exchange.</param>
    /// <param name="response">The answer, or null with an error.</param>
    /// <param name="error">0, or the failure (-errno, -HTTPASM_ERROR_*).</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnDone(nint context, nint exchange, HttpAsmClientResponse* response, int error)
    {
        var pending = (Pending)GCHandle.FromIntPtr(context).Target!;
        try
        {
            if (response is null)
            {
                // The cancel the token asked for - or a stop that raced it - ends as a cancellation; any other failure,
                // a stop's -ECANCELED included, as the library's error.
                if (error == Ecanceled && pending.Token.IsCancellationRequested)
                    pending.Completion.TrySetCanceled(pending.Token);
                else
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
        // (C1) Last: the TLS configuration and the hosts' options, which the upstreams and their connections pointed at.
        lock (_tlsGate)
        {
            _tls?.Dispose();
            _tls = null;
        }
    }

    /// <summary>A request on its way: the message it answers, the task the caller awaits, and how to end it early.</summary>
    /// <param name="engine">The engine that posted it (whose server a cancel goes to).</param>
    /// <param name="request">The request.</param>
    /// <param name="token">The caller's token: a -ECANCELED it asked for ends the task as canceled.</param>
    private sealed class Pending(WorkersEngine engine, HttpRequestMessage request, CancellationToken token)
    {
        /// <summary>The request, set as its response's RequestMessage.</summary>
        internal HttpRequestMessage Request { get; } = request;

        /// <summary>The caller's token.</summary>
        internal CancellationToken Token { get; } = token;

        /// <summary>done()'s context, the request's GC handle - the cancel's key; set once the post took the
        /// request, before the token is registered.</summary>
        internal nint Context { get; set; }

        /// <summary>Completed by done on the worker, only; its continuations run on .NET's pool, never on the
        /// worker.</summary>
        internal TaskCompletionSource<HttpResponseMessage> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>The token's callback: asks the workers to end the request; its done() then ends the task.</summary>
        internal void Cancel() => engine.Cancel(Context);
    }
}
