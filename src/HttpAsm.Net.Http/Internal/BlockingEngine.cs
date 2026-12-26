using System.Collections.Concurrent;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// What carries an <see cref="HttpAsmHandler"/>'s requests: C0 measured three behind this one shape (docs/DESIGN.md,
/// section 7, "C0 measured"); the owner kept two - <see cref="WorkersEngine"/>, the default, and
/// <see cref="BlockingEngine"/> - chosen by <see cref="HttpAsmClientOptions.Engine"/>.
/// </summary>
/// <remarks>
/// (C5) Disposing it is its handler's word that no new request comes: it closes what idles, returns at once, and ends when nothing is under way any more (<see cref="OriginPools"/>), however long that takes. Until then whatever is under way does all that it
/// would have done: reads its answer, sends its content, answers a challenge, goes where a redirect leads. So a request says that it is under way, by a hold on its origin's pool, and before it has one, on the engine.
/// </remarks>
internal interface IClientEngine : IDisposable
{
    /// <summary>(C5) The engine's pools, whose holders keep it from ending: for whoever has no pool yet, or sends more often than once (<see cref="OriginPools.Enter"/>).</summary>
    OriginPools Pools { get; }

    /// <summary>(C5) What the handler does when the engine has ended, called once, on any thread: until then a request that is under way may ask for what a disposal would wipe. It must not throw.</summary>
    /// <remarks>It leads to the handler, and by it to all that its program gave it. So an engine that nobody holds calls it before its end, and lets go of it (<see cref="TellForgotten"/>).</remarks>
    Action? Ended { get; set; }

    /// <summary>
    /// (C5) Tells the handler of an engine that the garbage collector found, and lets go of it: each engine's finalizer does so before it hands the end to .NET's pool. That end may take five seconds, while a server takes a content whose answer came first; until 2026-12-26 it
    /// kept the handler, and so a program's proxy, credentials and whatever they lead to, for as long. (.NET's handler has no such end.)
    /// </summary>
    /// <param name="engine">The engine. Its <see cref="Ended"/> is null from here on: the end calls nothing a second time.</param>
    /// <remarks>Footgun: right for a finalizer alone. Nobody can ask for what the handler wipes there: a request that is under way holds its engine, and the workers know it by a weak handle, which is empty by then. A disposed engine's workers may still ask until they have
    /// stopped. What the handler throws is kept from ending the process, whose program made no call here.</remarks>
    static void TellForgotten(IClientEngine engine)
    {
        var ended = engine.Ended;
        engine.Ended = null;
        try
        {
            ended?.Invoke();
        }
        catch (Exception)
        {
            // Nobody asked for this, so nobody can be told; and a finalizer that throws ends the process.
        }
    }

    /// <summary>(C5) The pool that carries a request, held for it: for all that it sends there, and for as long as something above the connection may send it on.</summary>
    /// <param name="origin">Where it goes.</param>
    /// <param name="request">The request; the first one to an origin makes the pool.</param>
    /// <returns>The pool. Footgun: the caller lets go of it (<see cref="Shared.LetGo"/>), whatever becomes of the request, and once.</returns>
    /// <exception cref="ObjectDisposedException">The engine has ended.</exception>
    /// <exception cref="HttpRequestException">There is no making one: the system's trust anchors did not load (https), or the library refused.</exception>
    /// <exception cref="InvalidOperationException">(https) A trusted root is no anchor the library can use.</exception>
    OriginPool Hold(Origin origin, HttpRequestMessage request);

    /// <summary>(C5) Whether connections are open, or on their way, that a request to an origin can go over: then it need not wait for whoever knows where the origin's name leads by now.</summary>
    /// <param name="origin">The origin.</param>
    /// <returns>True when there were a moment ago.</returns>
    bool IsOpen(Origin origin);

    /// <summary>Sends one request to its origin and returns its response as soon as its head is there: with its body where that came along, else with one that is read as it comes (<see cref="StreamedContent"/>, which
    /// the workers' engine alone makes; the blocking one reads every body whole first).</summary>
    /// <param name="request">The request, judged by the handler: an absolute http or https URI, a version that is one of HTTP's.</param>
    /// <param name="origin">Where it goes.</param>
    /// <param name="pool">(C5) Its pool, from <see cref="Hold"/>, held until the task has ended.</param>
    /// <param name="hop">(C5) What answers a challenge: the credentials this sending carries, the connection it must go over (in the place of any of
    /// <paramref name="origin"/>'s), and where the engine tells what connection the answer kept. Null for a request that has no credentials to answer with.</param>
    /// <param name="cancellationToken">Cancels the wait for a connection and the exchange.</param>
    /// <returns>The response.</returns>
    Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, OriginPool pool, RequestHop? hop, CancellationToken cancellationToken);

    /// <summary>(C3c) Whether the engine carries HTTP/2 and (C4d) HTTP/3 (every <see cref="ProtocolKind"/>): the workers
    /// engine does; the blocking one speaks HTTP/1.1 alone, so the handler sends a request that may go lower as HTTP/1.1
    /// there and refuses one that must be HTTP/2 or HTTP/3.</summary>
    bool SpeaksHttp2 { get; }

    /// <summary>(C5) Whether the engine reaches an origin through a proxy: the workers engine does; for the blocking one the handler refuses
    /// such a request, and never sends it to the origin directly, which the program or its machine's settings ruled out.</summary>
    bool GoesThroughProxies { get; }
}

/// <summary>
/// The blocking engine (<see cref="HttpAsmClientEngine.Blocking"/>, opt-in): the library's own blocking HTTP/1.1
/// client (httpasm_client_open and _send, over TLS for https), one per connection, pooled
/// per origin; each request's whole exchange runs as one blocking call on a .NET thread-pool thread. Kept by the
/// owner's pick after C0 for the case it won: one request at a time (1.33 times less CPU a request than
/// SocketsHttpHandler on one CPU). HTTP/1.1 only, in the clear or over TLS.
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
    /// <summary>Each origin's pool of connected clients, (C5) forgotten when no request comes for it any more, and with them the engine's life.</summary>
    private readonly OriginPools _pools;

    /// <summary>The options, copied by the handler.</summary>
    private readonly HttpAsmClientOptions _options;

    /// <summary>The request scratch of each pool thread: encoding a request allocates nothing once warm.</summary>
    [ThreadStatic]
    private static RequestScratch? t_scratch;

    /// <summary>(C1) The https origins' shared TLS setup, made with the first one's pool (<see cref="TlsSetup"/>) and
    /// freed by <see cref="End"/> once no exchange runs and every client it kept is closed: a TLS client reads the
    /// configuration for as long as it is open.</summary>
    private TlsClient? _tls;

    /// <summary>(C1) Guards <see cref="_tls"/>'s creation.</summary>
    private readonly Lock _tlsGate = new();

    /// <summary>An engine with these options.</summary>
    /// <param name="options">The handler's copy.</param>
    /// <param name="names">(C5) The handler's kept host addresses, looked through with the pools; null: there are none.</param>
    internal BlockingEngine(HttpAsmClientOptions options, HostResolver? names = null)
    {
        _options = options;
        _pools = new OriginPools((origin, _) => new ClientPool(origin, this), End, LookPeriod(options), names);
    }

    /// <summary>(C1) How often the engine looks through its pools, to close the idle clients that are past their windows (<see cref="HttpAsmClientOptions.IdleTimeout"/>, <see cref="HttpAsmClientOptions.ConnectionLifetime"/>): every half of the
    /// shorter one, between a quarter second and half a minute; (C5) and where nothing closes by itself, every half minute, for the pools that nobody asks for any more.</summary>
    /// <param name="options">The options.</param>
    /// <returns>The time from one look to the next, ms.</returns>
    internal static int LookPeriod(HttpAsmClientOptions options)
    {
        var shortest = Timeout.InfiniteTimeSpan;
        foreach (var window in (ReadOnlySpan<TimeSpan>)[options.IdleTimeout, options.ConnectionLifetime])
            if (!HttpAsmClientOptions.IsEndless(window) && (shortest == Timeout.InfiniteTimeSpan || window < shortest))
                shortest = window;
        return options.ReusesConnections && shortest != Timeout.InfiniteTimeSpan ? (int)Math.Clamp(shortest.TotalMilliseconds / 2, 250, 30_000) : 30_000;
    }

    /// <inheritdoc/>
    public OriginPools Pools => _pools;

    /// <inheritdoc/>
    public Action? Ended { get; set; }

    /// <inheritdoc/>
    /// <exception cref="ObjectDisposedException">The engine has ended.</exception>
    /// <exception cref="HttpRequestException">(https) The system's trust anchors did not load.</exception>
    /// <exception cref="InvalidOperationException">(https) A trusted root is no anchor the library can use.</exception>
    public OriginPool Hold(Origin origin, HttpRequestMessage request) => _pools.Hold(origin, request);

    /// <inheritdoc/>
    public bool IsOpen(Origin origin) => _pools.IsOpen(origin);

    /// <inheritdoc/>
    /// <remarks>(C3c) False: the library's blocking client is one HTTP/1.1 connection, as C0 decided ("HTTP/2 and HTTP/3
    /// come to Workers alone").</remarks>
    public bool SpeaksHttp2 => false;

    /// <inheritdoc/>
    /// <remarks>(C5) False: the library's blocking client knows no proxies (httpasm_client_connect dials the origin).</remarks>
    public bool GoesThroughProxies => false;

    /// <inheritdoc/>
    /// <exception cref="HttpRequestException">The connect (a TLS handshake's failure with its alert named) or the
    /// exchange failed.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled before the answer had come whole. A request under way ends at once, its connection with it (C5); the server may have it all the
    /// same.</exception>
    public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, OriginPool pool, RequestHop? hop, CancellationToken cancellationToken)
    {
        return hop?.Begin() is PinnedClient pinned ? OverAsync() : SendAsync(request, origin, (ClientPool)pool, hop, null, cancellationToken);

        // (C5) The client that waited for this request is closed where no exchange took it - the content could not be read again, the token was cancelled -, for its server may wait for this very message.
        async Task<HttpResponseMessage> OverAsync()
        {
            try
            {
                return await SendAsync(request, origin, pinned.Pool, hop, pinned, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                pinned.Close();
            }
        }
    }

    /// <summary>One sending, over the client that waited for it or over any.</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="pool">(C5) Its origin's pool, which the caller holds.</param>
    /// <param name="hop">(C5) What answers a challenge, begun (<see cref="RequestHop.Begin"/>), or null.</param>
    /// <param name="pinned">(C5) The client that waited; the caller closes it where no exchange took it. Null: any.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">As the engine's own SendAsync.</exception>
    /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, ClientPool pool, RequestHop? hop, PinnedClient? pinned, CancellationToken cancellationToken)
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
        // (C5) A client that waited has its room still.
        if (pinned is null)
        {
            try
            {
                await pool.WaitForRoomAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw Errors.Cancelled(cancellationToken);                  // (the semaphore's own is the base class)
            }
        }
        try
        {
            // The exchange blocks: it runs on a pool thread so the caller's thread is never the one held. Task.Run's
            // token keeps a task that has not started from starting; one that started is ended from within
            // (Exchange), and this await ends with it, never before - so the body is not given back while the
            // client reads it.
            return await Task.Run(() =>
            {
                try
                {
                    return Exchange(request, origin, hop, pool, pinned, body, cancellationToken);
                }
                finally
                {
                    // (C5) The credentials out of this thread's buffer, whatever became of the request: the exchange was one call, so this thread is the one it ran on.
                    if (hop is not null)
                        t_scratch?.Wipe();
                }
            }, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            // (C5) The room goes with its client: with one that waits again (the hop has it), and with one that no exchange took.
            if (hop?.Kept is null && pinned is not { Waits: true })
                pool.Release();
        }
    }

    /// <summary>(C1) The engine's TLS setup, made with its first https pool (the system's trust store read from disk
    /// then, once). (C5) Called by whoever makes one, which holds the engine: it is never freed meanwhile.</summary>
    /// <returns>The setup.</returns>
    /// <exception cref="HttpRequestException">The system's trust anchors did not load.</exception>
    /// <exception cref="InvalidOperationException">A trusted root is no anchor the library can use.</exception>
    private TlsClient TlsSetup()
    {
        if (Volatile.Read(ref _tls) is { } ready)
            return ready;
        lock (_tlsGate)
        {
            // A failed creation leaves the field empty: the next https request tries again.
            if (_tls is null)
                Volatile.Write(ref _tls, TlsClient.Create(_options.Tls));
            return _tls;
        }
    }

    /// <summary>One request's exchange on a pooled client, retried once on a new connection when a reused one turns
    /// out closed before anything was sent (the library's -ECONNRESET and -EPROTO for an idle connection: safe to
    /// send again, RFC 9112 9.3.1).</summary>
    /// <param name="request">The request.</param>
    /// <param name="origin">Its origin.</param>
    /// <param name="hop">(C5) What answers a challenge, or null.</param>
    /// <param name="pool">The origin's pool, with room taken for this request.</param>
    /// <param name="pinned">(C5) The client to go over, or over none; null: over any.</param>
    /// <param name="body">The whole body, read: the content's own memory or a pooled copy; null for a request without
    /// content. Pinned by <c>fixed</c> around each send, which returns before this does.</param>
    /// <param name="cancellationToken">(C5) Ends the exchange from another thread, whatever this one waits for in the library then - the connect, the TLS handshake, room to send, the answer's next octet -
    /// and its connection with it. Until 2026-12-24 nothing did: a server that never answered held the request, its thread and its place in the pool for good, and HttpClient.Timeout ran out unheard.</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">The connect failed, the request was refused by the writer, or the
    /// exchange failed (its -errno or rule named).</exception>
    /// <exception cref="OperationCanceledException">The token ended it.</exception>
    private static unsafe HttpResponseMessage Exchange(HttpRequestMessage request, Origin origin, RequestHop? hop, ClientPool pool, PinnedClient? pinned, RequestBody? body,
        CancellationToken cancellationToken)
    {
        var scratch = t_scratch ??= new RequestScratch();
        scratch.Encode(request, origin, body?.BodyLength, pool.Codings, hop, pool.Cookies);
        // (C1) Without reuse (a zero idle timeout or lifetime) each request asks the server to close - (C5) but a message of NTLM's or Negotiate's, whose answer may ask for one more over that
        // connection -, as does a request whose own Connection field asked to (HttpRequestHeaders.ConnectionClose).
        var closes = scratch.CloseRequested || (!pool.Reuses && hop is not { Converses: true });
        var octets = body is null ? default : body.Memory.Span;
        var fieldCount = scratch.FieldCount;
        // The field records live on this thread's stack for the call alone; a request with more fields than a
        // stack can sensibly hold takes the heap.
        Span<HttpAsmField> fields = fieldCount <= 64 ? stackalloc HttpAsmField[fieldCount] : new HttpAsmField[fieldCount];
        // (C5) Set where a request that may have been sent goes again: over a new connection then, for whatever closed one that idled may have closed them all.
        var fresh = false;
        while (true)
        {
            var lease = pinned?.Claim() ?? pool.Rent(fresh);
            var (client, reused) = (lease.Client, lease.Reused);
            HttpAsmRequest native;
            HttpAsmClientResponse answer = default;                         // (what a client that did not open leaves)
            int opened, result;
            // (C5) While this thread is in the library, the token cancels the client. Not a moment longer: the registration's end waits for a callback that runs, so that nobody cancels a client that is
            // freed, or carries another request by then. (A token that is cancelled already calls back here and now, and the library answers for it.)
            using (cancellationToken.UnsafeRegister(static handle => Native.ClientCancel((nint)handle!), lease.Handle))
            {
                opened = reused ? 0 : pool.Open(client);
                result = opened;
                if (opened == 0)
                {
                    fixed (byte* text = scratch.Text)
                    fixed (HttpAsmField* f = fields)
                    fixed (byte* b = octets)
                    {
                        scratch.Fill(&native, f, text, close: closes);
                        result = Native.ClientSend(client, &native, b, (nuint)octets.Length, &answer);
                    }
                }
            }
            if (result == 0)
            {
                try
                {
                    // The response's pointers are into the client's buffer: copy the body and build the message before
                    // the client goes back to the pool, where another thread may use it at once.
                    // A large body into a pooled array its content gives back once read (ResponseBuilder.Content).
                    var copy = ResponseBuilder.Content(new ReadOnlySpan<byte>(answer.Body, checked((int)answer.BodyLength)));
                    var response = ResponseBuilder.Build(request, &answer.Head, copy, pool.Cookies);
                    if (answer.TrailerCount != 0)
                        Trailers.Add(response, answer.Trailers, answer.TrailerCount);
                    // (C1) A request that asked to close (no reuse) leaves its client closed whatever the answer said: the
                    // library closes the socket after it, and a client kept would answer the next request -ENOTCONN.
                    // (C5) Nor is one kept, for anybody, whose token was cancelled: the callback may have come behind the answer, and a cancelled client is so for good - the next request's would fail by it.
                    var lives = (answer.Head.Flags & Native.HeadKeepAlive) != 0 && !closes && !cancellationToken.IsCancellationRequested;
                    // (C5) A word of NTLM's or Negotiate's: its client waits, in the hop's hands, for the next message or for a look at the server's proof.
                    if (hop is not null && Speaks(&answer.Head))
                    {
                        hop.EndPoint = EndPointOf(client);
                        if (lives)
                        {
                            hop.Kept = new PinnedClient(pool, lease, origin);
                            return response;
                        }
                    }
                    if (lives && pool.Reuses)
                        pool.Return(lease);
                    else
                        pool.Discard(client);
                    return response;
                }
                catch
                {
                    // (C5) Nothing was made of what came: there is no memory for its content, as a rule. The client goes, and its connection with it: it holds all of that answer, and nobody else knows of it. (Until 2026-12-25 it
                    // stayed, socket and answer, for as long as the process: with the program that has no memory to lose.)
                    pool.Discard(client);
                    throw;
                }
            }
            pool.Discard(client);
            if (result == Ecanceled)
                throw Errors.Cancelled(cancellationToken);
            // (C5) What the hop hears: of a connection that waited, that it was gone before anything was sent, where the code says so much - -EPROTO does, as the next lines have it.
            if (hop is not null)
                hop.Error = pinned is not null && result == -71 ? Errors.NotConnected : result;
            if (opened != 0)
                throw Errors.Failure(Errors.OfDial(opened), $"HttpAsm's client could not connect to {origin.Authority}", timed: pool.Timed);
            // A client that waited in the pool may have lost its connection there: a server closes what idles past its own timeout, and says nothing. (C5) Not one that waited for this request:
            // over another connection the message would mean nothing, and its stage begins the conversation anew.
            if (pinned is null && reused)
            {
                // The library looks before it sends. What it finds then - the connection gone (-ENOTCONN), octets that nobody had asked for (-EPROTO) - it tells apart from what comes later, so any request
                // goes on to the next client, as .NET's pool passes over such connections. It ends: each look takes a client out of the pool, and one that connects anew is not reused.
                // (Until 2026-12-25 -ECONNRESET was said for both: a POST failed at the first such client, a GET at the second, over nothing but a server's keep-alive timeout.)
                if (result is -71 or Errors.NotConnected)
                    continue;
                // The connection broke with the request on it, or a TLS failure ended it (C1): the server may have acted on it, so only an idempotent one goes again (RFC 9112 9.3.1), once.
                if ((result is -104 or -32 || Errors.IsTlsFailure(result)) && IsIdempotent(request.Method))
                {
                    fresh = true;
                    continue;
                }
            }
            // (C5) A request that breaks a rule of HTTP - a control character in a field, an Upgrade - is refused before anything of it is sent, with the codes that an answer has which does. The one is the program's own mistake,
            // and the other its server's, so the library's writer is asked which it was. (Until 2026-12-25 both were InvalidResponse here, where the workers' engine refuses the first.)
            if (-result is >= Errors.Rule and < Errors.Rule + 0x1000 && scratch.IsRefused(closes))
                throw new HttpRequestException($"HttpAsm's client refused the request: {Errors.Describe(result)}.");
            throw Errors.Failure(result, "HttpAsm's client failed the request");
        }
    }

    /// <summary>(C5) -ECANCELED: the library's answer for a client that was cancelled, which only this engine's own registration does.</summary>
    private const int Ecanceled = -125;

    /// <summary>(C5) Whether an answer has a word of NTLM's or Negotiate's, for which its connection waits: the rule by which the library's workers keep theirs.</summary>
    /// <param name="head">The answer's head.</param>
    /// <returns>True for a 401 or a 407 whose field of its own offers either, whose next message goes over the connection it came by; and for any other answer with a token of theirs, the server's last word, by which it proves
    /// itself: where that is wrong the connection is good for nothing more.</returns>
    private static unsafe bool Speaks(HttpAsmResponseHead* head)
    {
        return head->Status switch
        {
            401 => Says(head, Native.FieldWwwAuthenticate, token: false),
            407 => Says(head, Native.FieldProxyAuthenticate, token: false),
            _ => Says(head, Native.FieldWwwAuthenticate, token: true) || Says(head, Native.FieldProxyAuthenticate, token: true),
        };

        static bool Says(HttpAsmResponseHead* head, uint field, bool token)
        {
            HttpAsmChallenge challenge;
            return Native.AuthChoose(head->Fields, head->FieldCount, field, Native.AuthNtlm | Native.AuthNegotiate, &challenge) != 0 && (!token || challenge.TextLength != 0);
        }
    }

    /// <summary>(C5) What binds a token to a client's TLS connection (<see cref="RequestHop.EndPoint"/>).</summary>
    /// <param name="client">The client, its answer read and nothing closed yet.</param>
    /// <returns>The hash of the server's certificate; null in the clear, and for a certificate that RFC 5929 gives none.</returns>
    private static unsafe byte[]? EndPointOf(nint client)
    {
        var connection = Native.ClientTls(client);
        if (connection == 0)
            return null;
        byte* list;
        nuint length;
        // The server's own certificate is the list's first, its length in three octets before it.
        if (Native.TlsPeerCertificates(connection, &list, &length) < 1 || length < 3)
            return null;
        var size = (nuint)((list[0] << 16) | (list[1] << 8) | list[2]);
        if (size > length - 3)
            return null;
        var end = stackalloc byte[Native.EndPointMost];
        var octets = Native.TlsServerEndPoint(list + 3, size, end);
        return octets > 0 ? new ReadOnlySpan<byte>(end, octets).ToArray() : null;
    }

    /// <summary>Whether a method is idempotent (RFC 9110 9.2.2): a request the server may have received can be sent
    /// again only then.</summary>
    /// <param name="method">The request's method.</param>
    /// <returns>True for GET, HEAD, OPTIONS, TRACE, PUT and DELETE.</returns>
    internal static bool IsIdempotent(HttpMethod method) =>
        method == HttpMethod.Get || method == HttpMethod.Head || method == HttpMethod.Options
        || method == HttpMethod.Trace || method == HttpMethod.Put || method == HttpMethod.Delete;

    /// <inheritdoc/>
    /// <remarks>(C1) Until C1 this disposed every pool at once: a request still in its exchange then met a disposed
    /// semaphore at its end (ObjectDisposedException in place of its response) and kept its client open for good - and
    /// with TLS, would have read a freed configuration.</remarks>
    public void Dispose() => _pools.Dispose();

    /// <summary>
    /// (C5) The engine's end: every client is closed, with its pool, and the TLS setup that they read goes behind them. On the thread of whoever held it last, for it waits for nobody.
    /// </summary>
    private void End()
    {
        GC.SuppressFinalize(this);
        lock (_tlsGate)
        {
            _tls?.Dispose();
            _tls = null;
        }
        Ended?.Invoke();
    }

    /// <summary>
    /// (C4h) A handler that nobody disposed and nobody holds: its engine's idle connections close, and the TLS setup that they read is freed after them. No exchange runs then - each holds the engine
    /// from its thread -, and no look through the pools, which holds it too.
    /// </summary>
    /// <remarks>On .NET's pool, not here: closing a connection says goodbye to its server, and every other finalizer of the process would wait with it. But the handler is let go of here (<see cref="IClientEngine.TellForgotten"/>), which waits for nobody.</remarks>
    ~BlockingEngine()
    {
        IClientEngine.TellForgotten(this);
        ThreadPool.UnsafeQueueUserWorkItem(static engine => engine.Forgotten(), this, preferLocal: false);
    }

    /// <summary>(C4h) What <see cref="Dispose"/> and <see cref="End"/> do, for an engine that the collector found: each pool's idle clients through <see cref="ClientPool.CloseForsaken"/>, since what
    /// the pools are made of may have been finalized already. An exception is kept from ending the process, whose program made no call here: what it leaves behind leaks, as the whole engine
    /// would have.</summary>
    private void Forgotten()
    {
        try
        {
            _pools.Forsake();
            _pools.CloseAll();
            End();
        }
        catch (Exception)
        {
            // Nobody asked for this, so nobody can be told.
        }
    }

    /// <summary>(C1) A client rented for one exchange.</summary>
    /// <param name="Client">The native client.</param>
    /// <param name="Handle">(C5) The same as an object, for a token's registration: made once a connection, not once a request.</param>
    /// <param name="Reused">Whether it came from the idle clients (only such a one may be found closed and retried). A new one is not connected yet: <see cref="ClientPool.Open"/>.</param>
    /// <param name="Born">Its dial's time (Environment.TickCount64): its lifetime's start, kept across its leases.</param>
    private readonly record struct Lease(nint Client, object Handle, bool Reused, long Born);

    /// <summary>
    /// (C5) A client that waits for the next message of NTLM or Negotiate. No request finds it meanwhile, for it is not among its pool's idle ones; its room there stays taken, as a connection in use takes it; and it holds the pool, so that
    /// what it reads as long as it is open - the TLS configuration - outlives it, whenever the engine is disposed.
    /// </summary>
    private sealed class PinnedClient : KeptConnection
    {
        /// <summary>Its lease.</summary>
        private readonly Lease _lease;

        /// <summary>A client that waits from now on.</summary>
        /// <param name="pool">Its pool, whose room goes with it.</param>
        /// <param name="lease">Its lease, whose answer was read.</param>
        /// <param name="origin">Its pool's origin.</param>
        internal PinnedClient(ClientPool pool, in Lease lease, Origin origin)
            : base(origin)
        {
            (Pool, _lease) = (pool, lease);
            // (never in vain: the request whose answer it came with holds the pool)
            pool.TryHold();
        }

        /// <summary>The pool it goes back to.</summary>
        internal ClientPool Pool { get; }

        /// <summary>The client is the request's that it waited for; the room is that request's to give back.</summary>
        /// <returns>Its lease, as one that was used before.</returns>
        internal Lease Claim()
        {
            Take();
            // (never the last one: the request that claims it holds the pool itself)
            Pool.LetGo();
            return _lease with { Reused = true };
        }

        /// <inheritdoc/>
        protected override void GiveBack()
        {
            // (without reuse the conversation alone kept it open)
            if (Pool.Reuses)
                Pool.Return(_lease);
            else
                Pool.Discard(_lease.Client);
            Leave();
        }

        /// <inheritdoc/>
        protected override void Drop()
        {
            Pool.Discard(_lease.Client);
            Leave();
        }

        /// <summary>The client is gone from here: so is its room, and its hold on the pool.</summary>
        private void Leave()
        {
            Pool.Release();
            Pool.LetGo();
        }
    }

    /// <summary>
    /// One origin's connected clients: idle ones to reuse, and a count of open ones held under the options'
    /// <see cref="HttpAsmClientOptions.MaxConnectionsPerOrigin"/> by a semaphore each request waits on.
    /// </summary>
    private sealed class ClientPool : OriginPool
    {
        /// <summary>(C1) An idle client: when it was dialled and since when it idles (Environment.TickCount64).</summary>
        /// <param name="Client">The native client.</param>
        /// <param name="Handle">(C5) Its lease's.</param>
        /// <param name="Born">Its dial's time.</param>
        /// <param name="Since">When it was given back.</param>
        private readonly record struct Idle(nint Client, object Handle, long Born, long Since);

        private readonly ConcurrentBag<Idle> _idle = new();

        /// <summary>(C5) How many clients there are, idle ones and those that requests have: from <see cref="Rent"/> on, which makes them, until <see cref="Close(nint)"/>.</summary>
        private int _clients;

        private readonly SemaphoreSlim _room;
        private readonly Origin _origin;
        private readonly uint _connectTimeout;

        /// <summary>(C1) The engine's TLS setup, for an https origin's connects; null in the clear.</summary>
        private readonly TlsClient? _tls;

        /// <summary>(C5) TLS's options for the origin's host (<see cref="TlsClient.HostOptions"/>), read by its connects; 0 in the clear.</summary>
        private nint _tlsOptions;

        /// <summary>(C1) 1 once the engine was disposed: a client given back is closed, not kept.</summary>
        private int _retired;

        /// <summary>(C1) An idle client older than this since it was given back is closed, not reused; 0: no limit
        /// (<see cref="HttpAsmClientOptions.IdleTimeout"/> infinite).</summary>
        private readonly long _idleMs;

        /// <summary>(C1) A client older than this since its dial is closed, not reused; 0: no limit
        /// (<see cref="HttpAsmClientOptions.ConnectionLifetime"/> infinite).</summary>
        private readonly long _lifetimeMs;

        /// <summary>(C5) Whether the program gave its connects a time.</summary>
        internal bool Timed => _connectTimeout != 0;

        /// <summary>A pool for one origin.</summary>
        /// <param name="origin">The origin.</param>
        /// <param name="engine">The engine (its options, and its TLS setup for an https origin).</param>
        /// <exception cref="HttpRequestException">(https) The system's trust anchors did not load: no pool is kept, and the next request tries again.</exception>
        /// <exception cref="InvalidOperationException">(https) A trusted root is no anchor the library can use.</exception>
        internal ClientPool(Origin origin, BlockingEngine engine)
            : base(origin, engine._pools)
        {
            _origin = origin;
            if (origin.Tls)
            {
                _tls = engine.TlsSetup();
                _tlsOptions = TlsClient.HostOptions(origin.Host, origin.HostIsAddress);
            }
            var options = engine._options;
            _room = new SemaphoreSlim(options.MaxConnectionsPerOrigin, options.MaxConnectionsPerOrigin);
            // (0: none.) The connect's bound, over TLS the handshake's too; Open takes it off the connection behind them.
            _connectTimeout = options.ConnectTimeout == Timeout.InfiniteTimeSpan ? 0u : (uint)Math.Max(1, (long)options.ConnectTimeout.TotalMilliseconds);     // (0 is none)
            Reuses = options.ReusesConnections;
            Codings = options.AskedCodings;
            Cookies = options.Cookies;
            // (a window of less than a millisecond is one, as the workers' engine has it: 0 is none)
            _idleMs = options.IdleTimeout == Timeout.InfiniteTimeSpan ? 0 : Math.Max(1, (long)options.IdleTimeout.TotalMilliseconds);
            _lifetimeMs = options.ConnectionLifetime == Timeout.InfiniteTimeSpan ? 0 : Math.Max(1, (long)options.ConnectionLifetime.TotalMilliseconds);
        }

        /// <summary>(C1) Whether a client may carry another request (no zero window): when not, each request asks the
        /// server to close, and its client is closed after the answer.</summary>
        internal bool Reuses { get; }

        /// <summary>(C5) What the requests' heads ask for (<see cref="HttpAsmClientOptions.AskedCodings"/>).</summary>
        internal string? Codings { get; }

        /// <summary>(C5) The handler's cookies: what is for a request goes with it, and what its answer sets goes there; null for none.</summary>
        internal HttpAsmCookies? Cookies { get; }

        /// <summary>Waits until a connection may be used: one per request in flight, at most the option's count.</summary>
        /// <param name="cancellationToken">Cancels the wait.</param>
        /// <returns>When room was taken.</returns>
        internal Task WaitForRoomAsync(CancellationToken cancellationToken) => _room.WaitAsync(cancellationToken);

        /// <summary>Gives back the room <see cref="WaitForRoomAsync"/> took.</summary>
        internal void Release() => _room.Release();

        /// <summary>An idle client, or a new one, whose connection <see cref="Open"/> makes (C5: until then this did, and nothing could end it). (C1) An idle client past its windows is closed on the
        /// way.</summary>
        /// <param name="fresh">(C5) A new one, whatever idles: for a request that a reused connection broke under. The pool never has more open by it than it may, for that connection was one of them.</param>
        /// <returns>The lease: the client, whether it was reused (only a reused one may be found closed and retried),
        /// and its dial's time (its lifetime's start). Whoever has it gives it to <see cref="Return"/> or <see cref="Discard"/>.</returns>
        /// <exception cref="HttpRequestException">The library has no memory for a client.</exception>
        internal Lease Rent(bool fresh)
        {
            var now = Environment.TickCount64;
            while (!fresh && _idle.TryTake(out var idle))
            {
                if (!Expired(idle, now))
                    return new Lease(idle.Client, idle.Handle, true, idle.Born);
                Close(idle.Client);
            }
            var client = Native.ClientCreate();
            if (client == 0)
                throw Errors.Failure(-12, $"HttpAsm's client could not connect to {_origin.Authority}");
            Interlocked.Increment(ref _clients);
            // (C5) An answer is read whole here, into the library's memory first: one that no array of .NET's can hold ends as soon as it is known for one, where it would else grow for as long as its server sends. (HttpClient's own bound,
            // MaxResponseContentBufferSize, is as large by default, and sees an answer only once it is here.)
            Native.ClientLimit(client, (nuint)Array.MaxLength, 0);
            return new Lease(client, client, false, now);
        }

        /// <summary>(C5) A new client's connection - (C1) over TLS for an https origin: the connect, then the whole handshake, inside the connect timeout.</summary>
        /// <param name="client">The client, from <see cref="Rent"/>, not reused.</param>
        /// <returns>0; or the library's code: the client is <see cref="Discard"/>'s then.</returns>
        internal unsafe int Open(nint client)
        {
            // (2026-12-18) The library's one address type: IPv4 or IPv6, read during the connect only.
            var address = HttpAsmAddress.From(_origin.Address, _origin.Port);
            var opened = _tls is null
                ? Native.ClientOpen(client, &address, _connectTimeout, null, null)
                : Native.ClientOpen(client, &address, _connectTimeout, _tls.Config, (HttpAsmTlsClientOptions*)_tlsOptions);
            // (C5) The library keeps the connect's bound for every later wait. Until 2026-12-25 it stayed, and an answer that took longer than a connect may failed its request.
            if (opened == 0 && Timed)
                _ = Native.ClientTimeout(client, 0);                        // (refused only for a connection that is gone, as the send will be)
            return opened;
        }

        /// <summary>Keeps a client whose connection stays open for the next request; (C1) once the engine was disposed,
        /// or when the client is past its lifetime, closes it instead.</summary>
        /// <param name="lease">The client's lease, from <see cref="Rent"/>.</param>
        internal void Return(in Lease lease)
        {
            var now = Environment.TickCount64;
            if (_lifetimeMs != 0 && now - lease.Born >= _lifetimeMs)
            {
                Close(lease.Client);
                return;
            }
            _idle.Add(new Idle(lease.Client, lease.Handle, lease.Born, now));
            // Added, then the flag read behind a full fence (Retire sets it with one, then drains): either Retire's drain
            // sees this client, or this sees the flag and drains it - never kept open by a disposed engine.
            Interlocked.MemoryBarrier();
            if (Volatile.Read(ref _retired) != 0)
                CloseIdle();
        }

        /// <summary>(C1) Whether an idle client is past either window: idle longer than the idle timeout, or older than
        /// the lifetime.</summary>
        /// <param name="idle">The idle client.</param>
        /// <param name="now">Environment.TickCount64 now.</param>
        /// <returns>True when it must be closed rather than reused.</returns>
        private bool Expired(in Idle idle, long now) =>
            (_idleMs != 0 && now - idle.Since >= _idleMs) || (_lifetimeMs != 0 && now - idle.Born >= _lifetimeMs);

        /// <inheritdoc/>
        /// <remarks>(C5) An idle client past its windows is none: a request would close it and dial. So it is asked of each, on a copy of the bag, by the engine's look every few seconds, and by a request whose name's minute is over.</remarks>
        protected override bool IsUnused
        {
            get
            {
                var now = Environment.TickCount64;
                foreach (var idle in _idle)
                {
                    if (!Expired(idle, now))
                        return false;
                }
                return true;
            }
        }

        /// <inheritdoc/>
        protected override bool IsEmpty => Volatile.Read(ref _clients) == 0;

        /// <inheritdoc/>
        /// <remarks>(C1) Every idle client past its windows is closed, the rest kept. A request
        /// renting meanwhile may find the bag empty for those microseconds and dial: never a client used twice. (C5) That is seldom: where nobody is past a window, as at most looks, nobody is taken out. Until 2026-12-26 every
        /// look emptied the bag for a moment, and who asked in it whether a connection was open (<see cref="IsUnused"/>) heard no.</remarks>
        internal override void LookAfter()
        {
            var now = Environment.TickCount64;
            var past = false;
            foreach (var idle in _idle)                                     // (a copy of the bag, which stays as it is)
                past |= Expired(idle, now);
            if (!past)
                return;
            var keep = new List<Idle>();
            while (_idle.TryTake(out var idle))
            {
                if (Expired(idle, now))
                    Close(idle.Client);
                else
                    keep.Add(idle);
            }
            foreach (var idle in keep)
                _idle.Add(idle);
            // As Return: a pool retired meanwhile closes what was put back.
            Interlocked.MemoryBarrier();
            if (Volatile.Read(ref _retired) != 0)
                CloseIdle();
        }

        /// <summary>Closes a client whose connection may not be reused.</summary>
        /// <param name="client">The client.</param>
        internal void Discard(nint client) => Close(client);

        /// <summary>(C5) Closes a client, which is gone from the count then. Every way that one goes leads here, but the end of an engine that nobody disposed (<see cref="CloseForsaken"/>).</summary>
        /// <param name="client">The client.</param>
        private void Close(nint client)
        {
            Native.ClientClose(client);
            Interlocked.Decrement(ref _clients);
        }

        /// <inheritdoc/>
        /// <remarks>(C1) Every idle client closes here, and every one given back later.</remarks>
        internal override void Retire(bool last)
        {
            Interlocked.Exchange(ref _retired, 1);
            CloseIdle();
        }

        /// <summary>Closes every idle client (safe from several threads at once: each client is taken once).</summary>
        private void CloseIdle()
        {
            while (_idle.TryTake(out var idle))
                Close(idle.Client);
        }

        /// <inheritdoc/>
        /// <remarks>(C4h) Every idle client is closed, with nobody else at the pool. Not by taking them: a ConcurrentBag finds a thread's own part through a ThreadLocal, whose
        /// finalizer may have run by now, and a look at it throws then. A copy of the bag needs none.</remarks>
        internal override void CloseForsaken()
        {
            foreach (var idle in _idle.ToArray())
                Native.ClientClose(idle.Client);
            FreeOptions();
        }

        /// <inheritdoc/>
        protected override void Close()
        {
            CloseIdle();
            _room.Dispose();
            FreeOptions();
        }

        /// <summary>(C5) Frees TLS's options for the origin's host, once every client that read them is closed.</summary>
        private unsafe void FreeOptions()
        {
            NativeMemory.Free((void*)_tlsOptions);
            _tlsOptions = 0;
        }
    }
}

/// <summary>The library's error codes in words, for exception messages.</summary>
internal static class Errors
{
    /// <summary>HTTPASM_ERROR_RULE: a rule broken by a response or a refused request, as -(this + the rule).</summary>
    internal const int Rule = 0x3000;

    /// <summary>(C5) EAGAIN: over HTTP/2 or HTTP/3 the server said every time that it had not processed the request (REFUSED_STREAM, a GOAWAY, H3_REQUEST_REJECTED).</summary>
    internal const int Unprocessed = 11;

    /// <summary>(C5) ETIMEDOUT of a connection that was open: the server left a keep-alive ping unanswered, or over HTTP/3 said nothing for as long as QUIC waits.</summary>
    internal const int Silent = 110;

    /// <summary>(C5) EPROTO: over TLS the server chose another protocol than the request may be carried by, or octets came that nobody asked for.</summary>
    private const int Eproto = 71;

    /// <summary>(C5) -ENOTCONN: the connection that a request had to go over was gone, and nothing was sent.</summary>
    internal const int NotConnected = -107;

    /// <summary>(C5) A failed dial's errno as the workers' engine tells it, for the blocking client's connect, which returns the errno alone.</summary>
    /// <param name="code">What it returned, below 0.</param>
    /// <returns>An errno with <see cref="Native.ErrorConnect"/>; a TLS failure's code as it is, for it says by itself what it is.</returns>
    internal static int OfDial(int code) => code > -0x1000 ? code - Native.ErrorConnect : code;

    /// <summary>A negative code as text: the errno's name for the usual ones, the rule's number for an HTTP rule, (C1)
    /// the alert's name and sender for a TLS failure.</summary>
    /// <param name="code">A negative code from the library.</param>
    /// <param name="carried">(C5) The protocols that the request could go over, for an error code of HTTP/2's or HTTP/3's that is in it.</param>
    /// <returns>Its description.</returns>
    internal static string Describe(int code, ProtocolKind carried = ProtocolKind.Any) => -code switch
    {
        104 => "the connection was reset (ECONNRESET)",
        32 => "the server had closed the connection (EPIPE)",
        Silent => "timed out (ETIMEDOUT)",
        111 => "connection refused (ECONNREFUSED)",
        107 => "the server had closed the connection before the request was sent (ENOTCONN)",
        Eproto => "the server sent octets no request asked for, or chose a protocol other than http/1.1 over TLS (EPROTO)",
        90 => "the response is too large (EMSGSIZE)",
        12 => "out of memory (ENOMEM)",
        // (C5) no connection for want of a descriptor: nobody was asked, and nobody refused
        24 => "this process has as many files and sockets open as it may (EMFILE; ulimit -n)",
        23 => "this machine has as many files and sockets open as it can (ENFILE)",
        105 => "the system has no buffer space for another socket (ENOBUFS)",
        125 => "it was given up: a read of it was cancelled, or its handler disposed (ECANCELED)",
        22 => "invalid argument (EINVAL)",
        // (C1) a dial's own failures, which a request now fails with at once (HTTPASM_UPSTREAM_FAIL_FAST)
        97 => "this machine has no such address family (EAFNOSUPPORT)",
        99 => "this machine has no address to connect from (EADDRNOTAVAIL)",
        101 => "the network is unreachable (ENETUNREACH)",
        113 => "no route to the host (EHOSTUNREACH)",
        Unprocessed => "the server said, as often as the request was sent, that it had not processed it: it may safely be sent again (EAGAIN)",
        // (C5) a dial's: the errno says it, but for a server that closed, which says more where it is told when
        Native.ErrorConnect + 104 or Native.ErrorConnect + 32 => "the server closed the connection inside the handshake (ECONNRESET)",
        >= Native.ErrorConnect and < Native.ErrorConnect + 0x1000 => Describe(code + Native.ErrorConnect),
        >= Native.ErrorTlsAlert and < Native.ErrorTlsAlert + 2 * Native.ErrorTlsPeer => TlsFailure(-code - Native.ErrorTlsAlert),
        Native.ErrorHttp11Required => "the server takes this request over HTTP/1.1 alone (HTTP_1_1_REQUIRED), and its version policy allows nothing so low: use HttpVersionPolicy.RequestVersionOrLower",
        >= Rule and < Rule + 0x1000 => $"an HTTP rule was broken{RuleOf(-code - Rule)} (HTTPASM_ERROR {-code - Rule})",
        >= Native.ErrorProxy and < 2 * Native.ErrorProxy => $"the way through the proxy failed: {ProxyErrors.Describe(code)}",
        >= Native.ErrorStreamReset => ProtocolErrors.Describe(code, carried),
        _ => $"error {code}",
    };

    /// <summary>(C5) A broken rule in words, for whoever has the message and not the library's header: each that an answer can break, and those of a request that a program can write.</summary>
    /// <param name="rule">The rule's number, one of httpasm.h's HTTPASM_ERROR_*.</param>
    /// <returns>": " and what is wrong; nothing for a number that no request over this handler ends with.</returns>
    private static string RuleOf(int rule) => rule switch
    {
        1 => ": a line of the head ended with LF alone",
        6 => ": the target's form does not suit the method",
        7 => ": the answer does not begin with HTTP/1.x",
        9 => ": a line of the head begins with whitespace",
        10 => ": a field's name is empty, or has an octet that none may have",
        11 => ": there is whitespace before a field's colon",
        12 => ": a field's value has a control character",
        Native.ErrorHeadTooLarge => ": the head is too large",
        Native.ErrorTooManyFields => ": there are too many fields",
        18 => ": Content-Length is no number, was given twice with two values, or is not what came",
        20 => ": there is a Transfer-Encoding in HTTP/1.0",
        24 => ": a field that only the handler may write, for it frames the message or concerns the connection",
        25 => ": there is no valid status line, or its status is not from 100 to 599",
        26 => ": the content's chunks are malformed",
        34 => ": a pseudo-field is unknown, came twice, or stands where none may",
        35 => ": a pseudo-field that has to be there is missing",
        36 => ": a field speaks of the connection, which none may over HTTP/2 and HTTP/3",
        Native.ErrorPeerFieldLimit => ": the request's header fields come to more than its server takes",
        _ => "",
    };

    /// <summary>
    /// What a program catches for a request that failed: an <see cref="HttpRequestException"/> whose <see cref="HttpRequestException.HttpRequestError"/> says what kind of failure it was, as .NET's
    /// handler says it, so that a program which decides by it - again, elsewhere, not at all - decides alike over either handler; with the exception inside that .NET's has there.
    /// </summary>
    /// <param name="code">The library's negative code.</param>
    /// <param name="what">What failed, the message's beginning.</param>
    /// <param name="timed">Whether the program gave its connects a time (<see cref="HttpAsmClientOptions.ConnectTimeout"/>), which is what passed then when a dial ends with ETIMEDOUT.</param>
    /// <param name="carried">The protocols that the request could go over. Where that was HTTP/3 alone the handshake is no TLS of its own to .NET's handler, but the connection's.</param>
    /// <returns>The exception, not thrown yet: an <see cref="HttpRequestException"/>, or where the program's ConnectTimeout passed a <see cref="TaskCanceledException"/> with a
    /// <see cref="TimeoutException"/> inside, as .NET's handler and <see cref="HttpClient.Timeout"/> have it.</returns>
    /// <remarks>What the library does not tell apart is not told apart here: a server that closes before its answer and one that resets the connection are both
    /// <see cref="HttpRequestError.ResponseEnded"/>, where .NET's handler leaves the second <see cref="HttpRequestError.Unknown"/>. The exception inside an
    /// <see cref="HttpRequestError.HttpProtocolError"/> is .NET's <see cref="HttpProtocolException"/>, with the error code in it; or its base, where an HTTP/3 connection went silent, for nobody gave a code then.</remarks>
    internal static Exception Failure(int code, string what, bool timed = false, ProtocolKind carried = ProtocolKind.Http11)
    {
        // (Whatever else an HTTP/2 server does wrong has a code: EPROTO is left for the choice it made in the handshake.)
        var isLower = -code == Eproto && carried is ProtocolKind.Http2 or ProtocolKind.Http3Or2;
        var text = $"{what}: {(isLower ? "the server did not choose HTTP/2 in the TLS handshake (ALPN), and the request's version policy allows nothing lower: use HttpVersionPolicy.RequestVersionOrLower" : Describe(code, carried))}.";
        if (timed && -code == Native.ErrorConnect + Silent)
            return new TaskCanceledException(text, new TimeoutException("No connection was made within the handler's ConnectTimeout."));
        var kind = KindOf(code);
        if (isLower || carried is ProtocolKind.Http3 && -code == Native.ErrorHttp11Required)
            kind = HttpRequestError.VersionNegotiationError;
        else if (carried is ProtocolKind.Http3 && kind == HttpRequestError.SecureConnectionError && !IsTlsFailure(code))
            kind = HttpRequestError.ConnectionError;
        return new HttpRequestException(kind, text, CauseOf(kind, code, text, carried));
    }

    /// <summary>
    /// (C5) What a program catches for a request that was not sent because its header fields come to more than its server says that it takes (HTTP/2's SETTINGS_MAX_HEADER_LIST_SIZE, HTTP/3's SETTINGS_MAX_FIELD_SECTION_SIZE). It is
    /// the request's fault and nobody else's, so it has no kind, as with .NET's handler, and the message has the number: whoever wrote the request has to know how much is too much.
    /// </summary>
    /// <param name="where">Where the request went.</param>
    /// <param name="limit">The server's limit; <see cref="ulong.MaxValue"/> where another connection's server has meanwhile said that it has none.</param>
    /// <returns>The exception, not thrown yet.</returns>
    internal static HttpRequestException TooLargeFor(string where, ulong limit) =>
        new($"HttpAsm's client engine refused the request {where}: its header fields are too large together. This server takes {(limit == ulong.MaxValue ? "fewer" : limit)} octets, each field's name and value and 32 more counted for it.");

    /// <summary>What .NET's handler has inside the exception of a request that failed so: a program that looks there for the socket's word, or for TLS's, finds it over either handler.</summary>
    /// <param name="kind">The kind of failure.</param>
    /// <param name="code">The library's negative code, the way through a proxy taken off it.</param>
    /// <param name="text">The outer exception's message, which this one repeats: the library tells no more.</param>
    /// <param name="carried">As <see cref="Failure"/>'s.</param>
    /// <returns>The exception, not thrown yet; null for a kind that .NET's has nothing inside of.</returns>
    internal static Exception? CauseOf(HttpRequestError kind, int code, string text, ProtocolKind carried = ProtocolKind.Http11) => kind switch
    {
        HttpRequestError.ConnectionError => new SocketException((int)SocketErrorOf(code)),
        HttpRequestError.SecureConnectionError => new AuthenticationException(text),
        HttpRequestError.HttpProtocolError or HttpRequestError.VersionNegotiationError when ProtocolErrors.CodeOf(code, carried) is { } told => new HttpProtocolException(told, text, null),
        HttpRequestError.ResponseEnded or HttpRequestError.InvalidResponse or HttpRequestError.HttpProtocolError => new HttpIOException(kind, text),
        _ => null,
    };

    /// <summary>
    /// (C5) What a request under way, or a read, ends with whose token was cancelled: a <see cref="TaskCanceledException"/> wherever it was, as .NET's handler has it, for there are programs that catch it by this name.
    /// Its base class, which <see cref="CancellationToken.ThrowIfCancellationRequested"/> throws, would pass them by.
    /// </summary>
    /// <param name="token">The token.</param>
    /// <returns>The exception, not thrown yet; its message is .NET's own for a cancellation.</returns>
    /// <remarks>Seen by whoever disposes the <see cref="HttpClient"/> under a request, or has no HttpClient around the handler: a token of the caller's own HttpClient tells with an exception of its own, whatever came.</remarks>
    internal static TaskCanceledException Cancelled(CancellationToken token) => new(new OperationCanceledException().Message, null, token);

    /// <summary>(C5) Ends what a cancelled token wants ended (<see cref="Cancelled"/>): in the place of the token's own method.</summary>
    /// <param name="token">The token.</param>
    /// <exception cref="TaskCanceledException">It is cancelled.</exception>
    internal static void ThrowIfCancelled(CancellationToken token)
    {
        if (token.IsCancellationRequested)
            throw Cancelled(token);
    }

    /// <summary>(C5) What a read or a copy ends with whose response, or whose stream, another thread disposed while it was under way: an <see cref="IOException"/>, as with .NET's handler over any protocol. A program that reads in a loop and
    /// disposes elsewhere to stop it has a catch for that around the loop; an <see cref="ObjectDisposedException"/>, which tells of a mistake in the program, would go past it. What is read after the disposal is that mistake.</summary>
    /// <returns>The exception, not thrown yet; the other one is inside.</returns>
    internal static HttpIOException DisposedMeanwhile() =>
        new(HttpRequestError.Unknown, "HttpAsm's client engine: the response's body was disposed while it was read.", new ObjectDisposedException(nameof(StreamedContent)));

    /// <summary>What kind of failure a code is, in .NET's words for a failed request.</summary>
    /// <param name="code">The library's negative code, of a request that was sent or a connection that was dialled; a request that the library refused before that is the caller's mistake, and
    /// none of these.</param>
    /// <returns>The kind; <see cref="HttpRequestError.Unknown"/> for what none of them says (no memory).</returns>
    internal static HttpRequestError KindOf(int code) => -code switch
    {
        Native.ErrorConnect + 104 or Native.ErrorConnect + 32 => HttpRequestError.SecureConnectionError,
        >= Native.ErrorConnect and < Native.ErrorConnect + 0x1000 => HttpRequestError.ConnectionError,
        104 or 32 or -NotConnected => HttpRequestError.ResponseEnded,
        Eproto => HttpRequestError.InvalidResponse,
        Unprocessed or Silent => HttpRequestError.HttpProtocolError,
        90 or Rule + Native.ErrorHeadTooLarge or Rule + Native.ErrorTooManyFields => HttpRequestError.ConfigurationLimitExceeded,
        >= Native.ErrorTlsAlert and < Native.ErrorTlsAlert + 2 * Native.ErrorTlsPeer => HttpRequestError.SecureConnectionError,
        >= Rule and < Rule + 0x1000 => HttpRequestError.InvalidResponse,
        Native.ErrorHttp11Required or >= Native.ErrorStreamReset => HttpRequestError.HttpProtocolError,
        _ => HttpRequestError.Unknown,
    };

    /// <summary>The errno of a failed connect as .NET names it, for the <see cref="SocketException"/> that a program may look for.</summary>
    /// <param name="code">One of <see cref="KindOf"/>'s connection errors, or the reset of a connection that nothing was asked over yet (<see cref="ProxyErrors"/>).</param>
    /// <returns>Its name.</returns>
    private static SocketError SocketErrorOf(int code) => (-code & 0xFFF) switch                 // (without Native.ErrorConnect)
    {
        111 => SocketError.ConnectionRefused,
        110 => SocketError.TimedOut,
        113 => SocketError.HostUnreachable,
        101 => SocketError.NetworkUnreachable,
        99 => SocketError.AddressNotAvailable,
        97 => SocketError.AddressFamilyNotSupported,
        104 or 32 => SocketError.ConnectionReset,
        23 or 24 => SocketError.TooManyOpenSockets,
        105 => SocketError.NoBufferSpaceAvailable,
        _ => SocketError.SocketError,                                       // (what no connect says as a rule)
    };

    /// <summary>(C1) Whether a code is a TLS failure, -(HTTPASM_ERROR_TLS_ALERT + alert [+ HTTPASM_ERROR_TLS_PEER]): a
    /// connection that failed so is closed, and a reused one's request may go again by the idempotent rule.</summary>
    /// <param name="code">A negative code from the library.</param>
    /// <returns>True for a TLS failure's code.</returns>
    internal static bool IsTlsFailure(int code) => -code is >= Native.ErrorTlsAlert and < Native.ErrorTlsAlert + 2 * Native.ErrorTlsPeer;

    /// <summary>(C1) A TLS failure's code (HTTPASM_ERROR_TLS_ALERT taken off) as text: who sent the alert and which.
    /// Our engine's alert means it refused the server's (its certificate - unknown_ca, bad_certificate,
    /// certificate_expired - or its records); the server's means it refused ours.</summary>
    /// <param name="value">The alert's description, plus HTTPASM_ERROR_TLS_PEER when the server sent it.</param>
    /// <returns>The text.</returns>
    private static string TlsFailure(int value)
    {
        var alert = value & 0xff;
        var name = alert switch
        {
            0 => "close_notify",
            10 => "unexpected_message",
            20 => "bad_record_mac",
            22 => "record_overflow",
            40 => "handshake_failure",
            42 => "bad_certificate",
            43 => "unsupported_certificate",
            44 => "certificate_revoked",
            45 => "certificate_expired",
            46 => "certificate_unknown",
            47 => "illegal_parameter",
            48 => "unknown_ca",
            49 => "access_denied",
            50 => "decode_error",
            51 => "decrypt_error",
            70 => "protocol_version",
            71 => "insufficient_security",
            80 => "internal_error",
            86 => "inappropriate_fallback",
            90 => "user_canceled",
            109 => "missing_extension",
            110 => "unsupported_extension",
            112 => "unrecognized_name",
            113 => "bad_certificate_status_response",
            115 => "unknown_psk_identity",
            116 => "certificate_required",
            120 => "no_application_protocol",
            _ => "alert",
        };
        if ((value & Native.ErrorTlsPeer) != 0)
            return $"the TLS server refused the connection with the alert {name} ({alert})";
        // Our engine's refusals of a certificate: the usual causes named, since they are the caller's to fix.
        var hint = alert is 42 or 43 or 44 or 45 or 46 or 48
            ? " - the server's certificate is not trusted (HttpAsmClientOptions.Tls), does not name the request's host, or is outside its validity dates"
            : "";
        return $"HttpAsm's TLS client refused the server with the alert {name} ({alert}){hint}";
    }
}
