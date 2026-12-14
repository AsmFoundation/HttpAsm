using System.Collections.Concurrent;
using System.Net.Http;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// What carries an <see cref="HttpAsmHandler"/>'s requests: C0 measured three behind this one shape (docs/DESIGN.md,
/// section 7, "C0 measured"); the owner kept two - <see cref="WorkersEngine"/>, the default, and
/// <see cref="BlockingEngine"/> - chosen by <see cref="HttpAsmClientOptions.Engine"/>.
/// </summary>
internal interface IClientEngine : IDisposable
{
    /// <summary>Sends one request to its origin and returns its whole response.</summary>
    /// <param name="request">The request, validated by the handler (absolute http URI, HTTP/1.1).</param>
    /// <param name="origin">Where it goes.</param>
    /// <param name="cancellationToken">Cancels the wait for a connection and the exchange.</param>
    /// <returns>The response, its body read whole.</returns>
    Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, CancellationToken cancellationToken);
}

/// <summary>
/// The blocking engine (<see cref="HttpAsmClientEngine.Blocking"/>, opt-in): the library's own blocking HTTP/1.1
/// client (httpasm_client_connect and _send), one per connection, pooled per origin; each request's whole exchange
/// runs as one blocking call on a .NET thread-pool thread. Kept by the owner's pick after C0 for the case it won: one
/// request at a time (1.33 times less CPU a request than SocketsHttpHandler on one CPU). HTTP/1.1 only.
/// </summary>
/// <remarks>
/// Footgun, by design: every request in flight holds a pool thread blocked in the kernel for its whole exchange, so
/// a burst of slow answers takes as many threads, and .NET's pool injects threads slowly - C0's slow scenario (256
/// requests waiting 50 ms each) completed 143 a second of the origin's 5,120 with it. Not an unsafe class: its
/// SendAsync awaits, and an unsafe context may hold no await; the pointer work is in the methods marked unsafe one by
/// one (Exchange, ClientPool.Rent).
/// </remarks>
internal sealed class BlockingEngine : IClientEngine
{
    /// <summary>Each origin's pool of connected clients.</summary>
    private readonly ConcurrentDictionary<Origin, ClientPool> _pools = new();

    /// <summary>The options, copied by the handler.</summary>
    private readonly HttpAsmClientOptions _options;

    /// <summary>The request scratch of each pool thread: encoding a request allocates nothing once warm.</summary>
    [ThreadStatic]
    private static RequestScratch? t_scratch;

    /// <summary>An engine with these options.</summary>
    /// <param name="options">The handler's copy.</param>
    internal BlockingEngine(HttpAsmClientOptions options) => _options = options;

    /// <inheritdoc/>
    public async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, CancellationToken cancellationToken)
    {
        // (C1's write side) A request with content is sent from the content's own memory for the types that keep it,
        // else from a pooled copy (RequestBody.ReadAsync) - either way the body is read whole before a connection is
        // taken (a slow content stream must not hold a connection), and the client sends it with its own sendmsg of
        // head and body: no copy in the library. The body is given back once the exchange returned. (Rival B4: one
        // async level, as before C1, and the body pinned by `fixed` inside the synchronous exchange - B3's separate
        // ExchangeAsync and its Memory.Pin, a GC handle a request, cost 1 KiB uploads 7% against a copy.)
        using var body = request.Content is { } content
            ? await RequestBody.ReadAsync(content, cancellationToken).ConfigureAwait(false)
            : null;
        var pool = _pools.GetOrAdd(origin, static (o, options) => new ClientPool(o, options), _options);
        await pool.WaitForRoomAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // The exchange blocks: it runs on a pool thread so the caller's thread is never the one held. Its token
            // only keeps a task that has not started from starting: one that started runs to its end, and this await
            // with it - so the body is never given back while the client reads it.
            return await Task.Run(() => Exchange(request, origin, pool, body), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            pool.Release();
        }
    }

    /// <summary>One request's exchange on a pooled client, retried once on a new connection when a reused one turns
    /// out closed before anything was sent (the library's -ECONNRESET and -EPROTO for an idle connection: safe to
    /// send again, RFC 9112 9.3.1).</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="pool">The origin's pool, with room taken for this request.</param>
    /// <param name="body">The whole body, read: the content's own memory or a pooled copy; null for a request without
    /// content. Pinned by <c>fixed</c> around each send, which returns before this does.</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">The connect failed, the request was refused by the writer, or the
    /// exchange failed (its -errno or rule named).</exception>
    private static unsafe HttpResponseMessage Exchange(HttpRequestMessage request, Origin origin, ClientPool pool, RequestBody? body)
    {
        var scratch = t_scratch ??= new RequestScratch();
        scratch.Encode(request, origin, body?.BodyLength);
        var octets = body is null ? default : body.Memory.Span;
        var fieldCount = scratch.FieldCount;
        // The field records live on this thread's stack for the call alone; a request with more fields than a
        // stack can sensibly hold takes the heap.
        Span<HttpAsmField> fields = fieldCount <= 64 ? stackalloc HttpAsmField[fieldCount] : new HttpAsmField[fieldCount];
        for (var attempt = 0; ; attempt++)
        {
            var (client, reused) = pool.Rent();
            HttpAsmRequest native;
            HttpAsmClientResponse answer;
            int result;
            fixed (byte* text = scratch.Text)
            fixed (HttpAsmField* f = fields)
            fixed (byte* b = octets)
            {
                scratch.Fill(&native, f, text, close: false);
                result = Native.ClientSend(client, &native, b, (nuint)octets.Length, &answer);
            }
            if (result == 0)
            {
                // The response's pointers are into the client's buffer: copy the body and build the message before
                // the client goes back to the pool, where another thread may use it at once.
                // A large body into a pooled array its content gives back once read (ResponseBuilder.Content).
                var copy = ResponseBuilder.Content(new ReadOnlySpan<byte>(answer.Body, checked((int)answer.BodyLength)));
                var response = ResponseBuilder.Build(request, &answer.Head, copy);
                if ((answer.Head.Flags & Native.HeadKeepAlive) != 0)
                    pool.Return(client);
                else
                    pool.Discard(client);
                return response;
            }
            pool.Discard(client);
            // A reused client found unusable may go again on a new connection: -EPROTO (71) is the library's
            // "octets came while idle", always found before anything is sent, so any request may; -ECONNRESET (104)
            // is its "the server closed the idle connection" but also a reset after the request left, which the
            // code does not tell apart - so only an idempotent request goes again on it (RFC 9112 9.3.1).
            if (reused && attempt == 0 && (result == -71 || (result == -104 && IsIdempotent(request.Method))))
                continue;
            throw new HttpRequestException($"HttpAsm's client failed the request: {Errors.Describe(result)}.");
        }
    }

    /// <summary>Whether a method is idempotent (RFC 9110 9.2.2): a request the server may have received can be sent
    /// again only then.</summary>
    /// <param name="method">The request's method.</param>
    /// <returns>True for GET, HEAD, OPTIONS, TRACE, PUT and DELETE.</returns>
    private static bool IsIdempotent(HttpMethod method) =>
        method == HttpMethod.Get || method == HttpMethod.Head || method == HttpMethod.Options
        || method == HttpMethod.Trace || method == HttpMethod.Put || method == HttpMethod.Delete;

    /// <inheritdoc/>
    public void Dispose()
    {
        foreach (var pool in _pools.Values)
            pool.Dispose();
        _pools.Clear();
    }

    /// <summary>
    /// One origin's connected clients: idle ones to reuse, and a count of open ones held under the options'
    /// <see cref="HttpAsmClientOptions.MaxConnectionsPerOrigin"/> by a semaphore each request waits on.
    /// </summary>
    private sealed class ClientPool : IDisposable
    {
        private readonly ConcurrentBag<nint> _idle = new();
        private readonly SemaphoreSlim _room;
        private readonly Origin _origin;
        private readonly uint _connectTimeout;

        /// <summary>A pool for one origin.</summary>
        /// <param name="origin">The origin.</param>
        /// <param name="options">The handler's options.</param>
        internal ClientPool(Origin origin, HttpAsmClientOptions options)
        {
            _origin = origin;
            _room = new SemaphoreSlim(options.MaxConnectionsPerOrigin, options.MaxConnectionsPerOrigin);
            // The blocking client's timeout bounds its connect and every read and write alike (0: none), so the
            // connect timeout is the only one C0 can give it.
            _connectTimeout = options.ConnectTimeout == Timeout.InfiniteTimeSpan ? 0u : (uint)options.ConnectTimeout.TotalMilliseconds;
        }

        /// <summary>Waits until a connection may be used: one per request in flight, at most the option's count.</summary>
        /// <param name="cancellationToken">Cancels the wait.</param>
        /// <returns>When room was taken.</returns>
        internal Task WaitForRoomAsync(CancellationToken cancellationToken) => _room.WaitAsync(cancellationToken);

        /// <summary>Gives back the room <see cref="WaitForRoomAsync"/> took.</summary>
        internal void Release() => _room.Release();

        /// <summary>An idle client, or a new connection.</summary>
        /// <returns>The client, and whether it was reused (only a reused one may be found closed and retried).</returns>
        /// <exception cref="HttpRequestException">The connect failed.</exception>
        internal unsafe (nint Client, bool Reused) Rent()
        {
            if (_idle.TryTake(out var client))
                return (client, true);
            int error;
            client = Native.ClientConnect(_origin.Address, _origin.Port, _connectTimeout, &error);
            if (client == 0)
                throw new HttpRequestException($"HttpAsm's client could not connect to {_origin.Authority}: {Errors.Describe(error)}.");
            return (client, false);
        }

        /// <summary>Keeps a client whose connection stays open for the next request.</summary>
        /// <param name="client">The client.</param>
        internal void Return(nint client) => _idle.Add(client);

        /// <summary>Closes a client whose connection may not be reused.</summary>
        /// <param name="client">The client.</param>
        internal void Discard(nint client) => Native.ClientClose(client);

        /// <summary>Closes every idle client; clients in use close as their requests end.</summary>
        public void Dispose()
        {
            while (_idle.TryTake(out var client))
                Native.ClientClose(client);
            _room.Dispose();
        }
    }
}

/// <summary>The library's error codes in words, for exception messages.</summary>
internal static class Errors
{
    /// <summary>HTTPASM_ERROR_RULE: a rule broken by a response or a refused request, as -(this + the rule).</summary>
    private const int Rule = 0x3000;

    /// <summary>A negative code as text: the errno's name for the usual ones, the rule's number for an HTTP rule.</summary>
    /// <param name="code">A negative code from the library.</param>
    /// <returns>Its description.</returns>
    internal static string Describe(int code) => -code switch
    {
        104 => "the connection was reset (ECONNRESET)",
        110 => "timed out (ETIMEDOUT)",
        111 => "connection refused (ECONNREFUSED)",
        107 => "not connected (ENOTCONN)",
        71 => "the server sent octets no request asked for (EPROTO)",
        90 => "the response is too large (EMSGSIZE)",
        12 => "out of memory (ENOMEM)",
        >= Rule and < Rule + 0x1000 => $"an HTTP rule was broken (HTTPASM_ERROR {-code - Rule})",
        _ => $"error {code}",
    };
}
