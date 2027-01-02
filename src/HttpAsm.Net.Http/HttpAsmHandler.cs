using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Net.Http;

/// <summary>
/// An <see cref="HttpMessageHandler"/> whose connections and protocol work are HttpAsm's (libhttpasm.so, x86-64
/// assembly): give it to an <see cref="HttpClient"/>, or to IHttpClientFactory's clients with <c>UseHttpAsm</c> (the
/// package HttpAsm.Extensions.Http), in place of .NET's own <see cref="SocketsHttpHandler"/>.
/// </summary>
/// <remarks>
/// <para>
/// It speaks HTTP/1.1, HTTP/2 - over TLS when the server chooses it, in the clear by prior knowledge - and HTTP/3 over https, for requests
/// whose version and policy ask for them, as .NET's handler reads them. A request that HTTP/3 or a lower version may carry finds out
/// which from the first: both are dialled, and the one that opens first answers. TLS 1.3 or 1.2, the handshake and every record HttpAsm's, each
/// server's chain validated against the system's trust anchors or <see cref="HttpAsmClientOptions.Tls"/>'s roots. Of a name's addresses one is used:
/// its first IPv4 one, or its first IPv6 one where it has no other.
/// </para>
/// <para>
/// What lies above the connection is there too: an answer's content codings are undone, gzip, deflate, Brotli and Zstandard
/// (<see cref="HttpAsmClientOptions.Decompression"/>), redirects are followed (<see cref="HttpAsmClientOptions.MaxRedirects"/>), cookies kept and sent
/// (<see cref="HttpAsmClientOptions.Cookies"/>), and a server's challenge is answered (<see cref="HttpAsmClientOptions.Credentials"/>), as a proxy's is.
/// The servers are reached through the proxies that <see cref="HttpAsmClientOptions.Proxy"/> or the machine's settings name, over HTTP and SOCKS.
/// Not there yet: client certificates, a connect callback, WebSockets and other upgrades, metrics and traces.
/// </para>
/// <para>
/// Two engines carry the requests (<see cref="HttpAsmClientOptions.Engine"/>): HttpAsm's own event loops by default,
/// or the library's blocking client on the thread pool for a process that sends one request at a time.
/// </para>
/// <para>
/// Linux x64 only, like the library: on any other OS or CPU the first request throws
/// <see cref="PlatformNotSupportedException"/>, naming the fix. Building the handler never fails for that reason, so
/// a configuration that only creates handlers runs everywhere.
/// </para>
/// <para>
/// Like .NET's own handler, one instance is meant to be shared for the application's life: its pools are its own,
/// so a handler per request opens a connection per request.
/// </para>
/// <para>
/// Dispose it where its life ends, and every response where nobody reads it any more. (C5) A disposal is the end of new requests, as with .NET's own handler, and of none that is under way: it returns at once, and what was begun goes on for as long as it
/// takes - an answer that is read slowly, an upload, a redirect's next hop. The workers' threads and the connections end with the last of it. What nobody disposed goes when the garbage collector finds that nobody can reach it, as with .NET's too -
/// (C4h) a handler with its workers' threads and its connections, a response with its connection or its stream -, and holds all of that until then.
/// </para>
/// </remarks>
[DebuggerDisplay("{DebuggerToString(),nq}")]
public sealed class HttpAsmHandler : HttpMessageHandler
{
    /// <summary>The options, copied at construction.</summary>
    private readonly HttpAsmClientOptions _options;

    /// <summary>The engine, made at the first request (after the platform and the library are checked).</summary>
    private IClientEngine? _engine;

    /// <summary>(C5) The outermost stage a request goes through, made with the engine; null until then.</summary>
    private HttpMessageHandlerStage? _stages;

    /// <summary>(C5) The credentials' stage, which keeps what is as good as a password; null without credentials.</summary>
    private AuthenticationHandler? _authentication;

    /// <summary>(C5) The connection's stage, which keeps the same of its proxies; null until the first request.</summary>
    private HttpConnectionHandler? _connection;

    /// <summary>Guards the engine's creation and <see cref="_disposed"/>.</summary>
    private readonly Lock _gate = new();

    /// <summary>(C1) The hosts' addresses, each kept a minute rather than looked up for every request (which cost the
    /// workers engine 83 us a request: <see cref="HostResolver"/>'s remarks).</summary>
    private readonly HostResolver _names;

    private bool _disposed;

    /// <summary>A handler with the default options.</summary>
    public HttpAsmHandler() : this(new HttpAsmClientOptions())
    {
    }

    /// <summary>A handler with these options, copied: later changes to <paramref name="options"/> change nothing here.</summary>
    /// <param name="options">The options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="options"/>' trusted roots (<see cref="HttpAsmClientOptions.Tls"/>)
    /// are an empty collection: nothing could be trusted.</exception>
    /// <exception cref="ObjectDisposedException">A certificate among the trusted roots was disposed.</exception>
    public HttpAsmHandler(HttpAsmClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options.Clone();
        _names = new HostResolver(limit: _options.ConnectTimeout, connections: _options.ConnectionLifetime);
    }

    /// <summary>Whether this process can use the handler at all: Linux on x64, the only build of libhttpasm.so.</summary>
    public static bool IsSupported => Native.IsSupported;

    /// <summary>The handler's own copy of its options, for the tests (HttpClientFactoryTests reads what UseHttpAsm
    /// built): never change it - the engine read it once, when the first request made it.</summary>
    internal HttpAsmClientOptions Options => _options;

    /// <summary>(C5) The engine, for the tests: whether it has ended, and what it keeps. Null until the first request.</summary>
    internal IClientEngine? Engine => _engine;

    /// <summary>What a debugger shows of the handler: which engine carries its requests, and for how many places it keeps connections (an origin, as it is reached: another version or another proxy is another place). It asks nobody and waits for
    /// nobody, for a debugger calls it while every other thread of the process stands still, one that holds the gate among them.</summary>
    /// <returns>One line.</returns>
    private string DebuggerToString() => this switch
    {
        { _disposed: true } => "disposed",
        { _engine: null } => $"{_options.Engine}, no request yet",
        { _engine.Pools.CountForADebugger: 1 } => $"{_options.Engine}, 1 place",
        _ => $"{_options.Engine}, {_engine.Pools.CountForADebugger} places",
    };

    /// <summary>(C5) The handler's resolver, for the tests: that it has its time from the options.</summary>
    internal HostResolver Names => _names;

    /// <summary>Whether the handler was disposed, for the tests (whether IHttpClientFactory ever disposes the handler
    /// UseHttpAsm gave it).</summary>
    internal bool IsDisposed
    {
        get
        {
            // Under the gate that Dispose sets it under: a read racing a Dispose sees it whole either way, but the gate
            // orders it with the engine's creation as every other reader of the flag does.
            lock (_gate)
                return _disposed;
        }
    }

    /// <summary>Sends a request; its response is there once the head of the answer has come, and the body follows as the caller reads it.</summary>
    /// <param name="request">The request. A redirect or a refusal that is answered changes it, as with .NET's handler: afterwards its URI is the last place asked.</param>
    /// <param name="cancellationToken">Cancels the request, wherever it is on its way.</param>
    /// <returns>The response, for the caller to dispose: until then, or until its body was read to the end, it holds its connection or its stream. (Under
    /// <see cref="HttpAsmClientEngine.Blocking"/> its body has come whole.)</returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The handler was disposed.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="NotSupportedException">The request's scheme or version is none that HTTP has; or it needs HTTP/2, HTTP/3 or a proxy, and the engine is
    /// <see cref="HttpAsmClientEngine.Blocking"/>.</exception>
    /// <exception cref="InvalidOperationException">The loaded libhttpasm.so is not the one this assembly was built
    /// for, or the request's URI is not absolute, or a trusted root is none that the library can use.</exception>
    /// <exception cref="HttpRequestException">The connect or the exchange failed: <see cref="HttpRequestException.HttpRequestError"/> says at what, as .NET's handler says it.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled; or <see cref="HttpAsmClientOptions.ConnectTimeout"/> passed, and a <see cref="TimeoutException"/> is inside.</exception>
    /// <remarks>The first three, and a library of another version, are thrown at the call; whatever else fails the task. What a content, the credentials or a proxy of the program's own throw may come out as it was thrown.</remarks>
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var stages = Stages();
        // A program that has given its request up already gets no answer, so its server must not get the request: a POST would be carried out for nobody. (.NET's handler asks here too; until
        // 2026-12-24 the workers engine sent it, and the cancel only ended the wait for its answer.)
        if (cancellationToken.IsCancellationRequested)
            return Task.FromCanceled<HttpResponseMessage>(cancellationToken);
        return Refusal(request) is { } refusal
            ? Task.FromException<HttpResponseMessage>(refusal)
            : stages.SendAsync(request, async: true, cancellationToken).AsTask();
    }

    /// <summary>Sends a request, blocking the calling thread until the head of its answer has come (what <see cref="HttpClient.Send(HttpRequestMessage)"/> calls).</summary>
    /// <param name="request">The request, as <see cref="SendAsync"/> takes it.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The response, as <see cref="SendAsync"/> returns it.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The handler was disposed.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="NotSupportedException">As <see cref="SendAsync"/>.</exception>
    /// <exception cref="InvalidOperationException">As <see cref="SendAsync"/>.</exception>
    /// <exception cref="HttpRequestException">The connect or the exchange failed.</exception>
    /// <exception cref="OperationCanceledException">As <see cref="SendAsync"/>.</exception>
    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        // The engines are asynchronous at heart (the blocking one too: its exchange runs on the pool); a synchronous
        // send waits for that. Footgun, as for any sync-over-async: never call it on a thread the response needs.
        var stages = Stages();
        cancellationToken.ThrowIfCancellationRequested();                   // (nothing is sent for a request given up already: SendAsync says why)
        if (Refusal(request) is { } refusal)
            throw refusal;
        return stages.SendAsync(request, async: false, cancellationToken).AsTask().GetAwaiter().GetResult();
    }

    /// <summary>(C5) Why no stage could send a request, asked before any of them sees it (a redirect resolves its Location against
    /// this URI); null for one that can go. The questions, their order and their answers are .NET's (its SocketsHttpHandler.ValidateAndNormalizeRequest).</summary>
    /// <param name="request">The caller's request.</param>
    /// <returns>A <see cref="NotSupportedException"/> for a version that is none of HTTP's, and for 1.0 with a chunked content; an <see cref="HttpRequestException"/> with an <see cref="InvalidOperationException"/> inside for one that says it
    /// is chunked and has no content; an <see cref="InvalidOperationException"/> for a request without a URI, or with a relative one; a
    /// <see cref="NotSupportedException"/> for a scheme other than http and https; or null. The asynchronous send fails its task with
    /// it, as .NET's handler does, and the synchronous one throws it.</returns>
    private static Exception? Refusal(HttpRequestMessage request)
    {
        // (An exception that nobody threw has no stack trace of its own: this one's says where the request was judged.)
        var version = request.Version;
        if (version != HttpVersion.Version11 && version != HttpVersion.Version20 && version != HttpVersion.Version30 && version != HttpVersion.Version10)
            return ExceptionDispatchInfo.SetCurrentStackTrace(new NotSupportedException($"There is no HTTP/{version}: set HttpRequestMessage.Version to 1.1, 2.0 or 3.0 (1.0 goes out as 1.1), and VersionPolicy to what else may carry the request."));
        // Two contents contradict what this field says of them: none at all, which nothing could be sent of in chunks, and any at all in HTTP/1.0, which knows no chunks.
        if ((request.Content is null || version == HttpVersion.Version10) && request.Headers.TransferEncodingChunked == true)
            return request.Content is null
                ? ExceptionDispatchInfo.SetCurrentStackTrace(new HttpRequestException("The request cannot be sent: Headers.TransferEncodingChunked is set and there is no Content.",
                    ExceptionDispatchInfo.SetCurrentStackTrace(new InvalidOperationException("A request without content has no transfer coding: leave Headers.TransferEncodingChunked unset, or set Content."))))
                : ExceptionDispatchInfo.SetCurrentStackTrace(new NotSupportedException("HTTP/1.0 has no chunked transfer coding: set Version to 1.1, or leave Headers.TransferEncodingChunked unset."));
        if (request.RequestUri is not { } uri)
            return ExceptionDispatchInfo.SetCurrentStackTrace(new InvalidOperationException("The request has no URI: set RequestUri, or the HttpClient's BaseAddress."));
        if (!uri.IsAbsoluteUri)
            return ExceptionDispatchInfo.SetCurrentStackTrace(new InvalidOperationException($"The request's URI '{uri}' is not absolute: set an absolute RequestUri, or the HttpClient's BaseAddress."));
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            return ExceptionDispatchInfo.SetCurrentStackTrace(new NotSupportedException($"HttpAsmHandler serves http:// and https://; '{uri.Scheme}' is not a scheme it speaks."));
        return null;
    }

    /// <summary>What a request goes through (<see cref="HttpMessageHandlerStage"/>), made at the first one with the engine under it, once the
    /// platform and the library are known good.</summary>
    /// <returns>The outermost stage.</returns>
    /// <exception cref="ObjectDisposedException">The handler was disposed.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="InvalidOperationException">The library is not the one this assembly mirrors.</exception>
    private HttpMessageHandlerStage Stages()
    {
        if (Volatile.Read(ref _stages) is { } ready && !_disposed)
            return ready;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_stages is not null)
                return _stages;
            if (!Native.IsSupported)
                throw new PlatformNotSupportedException(
                    "HttpAsmHandler runs on Linux x64 only (libhttpasm.so); " + Native.Elsewhere("use SocketsHttpHandler here", "use new HttpClient() here, whose requests the browser sends"));
            Native.CheckLayouts();
            // (C5) The proxy and its credentials are read once, as .NET's handler reads them, and before the engine is made: a program's own proxy may
            // throw here, and an engine that nobody was given would never be disposed. The system's proxy is the one it has now.
            var proxy = _options.Proxy;
            var proxyCredentials = proxy is null ? null : proxy.Credentials ?? _options.DefaultProxyCredentials;
            // The options' setter admits only the enum's two values, so the last arm never runs.
            IClientEngine engine = _options.Engine switch
            {
                HttpAsmClientEngine.Workers => new WorkersEngine(_options, _names),
                HttpAsmClientEngine.Blocking => new BlockingEngine(_options, _names),
                _ => throw new System.Diagnostics.UnreachableException($"engine {_options.Engine}"),
            };
            _engine = engine;
            engine.Ended = Wipe;
            // Innermost first; .NET's order (HttpMessageHandlerStage's remarks). Each part of C5 puts its stage in its place here.
            var connection = _connection = new HttpConnectionHandler(engine, _names, proxy, proxyCredentials);
            HttpMessageHandlerStage stages = connection;
            // -- credentials: around the connection, so that each hop of a redirect is challenged and answered on its own. (This stage or the connection's, whichever waits for the first answer, holds the engine until nothing more comes of it.)
            if (_options.Credentials is { } credentials)
                stages = _authentication = new AuthenticationHandler(connection, credentials, _options.PreAuthenticate, engine.Pools);

            // -- redirects: around the credentials
            RedirectHandler? redirects = null;
            if (_options.MaxRedirects > 0)
                stages = redirects = new RedirectHandler(_options.MaxRedirects, stages, disableAuthOnRedirect: _options.Credentials is not (null or CredentialCache));

            // -- content codings: outermost, so that what a redirect or a challenge carried is never decoded
            DecompressionHandler? codings = null;
            if ((_options.Decompression & DecompressionHandler.Known) != 0)
                stages = codings = new DecompressionHandler(_options.Decompression, _options.DecompressionIsSet, stages);

            // -- and one stage for both, which costs a request that needs neither one look, in the credentials' stage or in the connection's
            if (redirects is not null || codings is not null)
                stages = new AnswerStage((IAnswerSource?)_authentication ?? connection, redirects, codings);

            Volatile.Write(ref _stages, stages);
            return stages;
        }
    }

    /// <summary>
    /// Closes the idle connections and refuses later requests (<see cref="ObjectDisposedException"/>); (C5) whatever is under way goes on as if nothing had happened, without a limit of its own, and the workers' threads end with the last of it. It returns
    /// at once, may be called from inside a request - from its content, the credentials, a proxy -, and more than once.
    /// </summary>
    /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
    /// <remarks>It is <see cref="HttpClient"/>'s own disposal that cancels the sends it still waits for, not an answer's body whose head it has handed over. Footgun: a program that ends its handler to end its requests has to cancel them; and one that waits for
    /// their end has to await them, for this does not.</remarks>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            IClientEngine? engine;
            lock (_gate)
            {
                if (_disposed)
                    return;
                _disposed = true;
                engine = _engine;
            }
            engine?.Dispose();
        }
        base.Dispose(disposing);
    }

    /// <summary>(C5) The engine has ended (<see cref="IClientEngine.Ended"/>), so no request asks for credentials any more, and no server and no proxy takes any: what is as good as a password is wiped.</summary>
    private void Wipe()
    {
        _authentication?.Dispose();
        _connection?.Dispose();
    }
}
