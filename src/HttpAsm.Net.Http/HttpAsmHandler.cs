using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Net.Http;

/// <summary>
/// An <see cref="HttpMessageHandler"/> whose connections and protocol work are HttpAsm's (libhttpasm.so, x86-64
/// assembly): give it to an <see cref="HttpClient"/>, or to IHttpClientFactory's clients with <c>UseHttpAsm</c> (the
/// package HttpAsm.Extensions.Http), in place of .NET's own <see cref="SocketsHttpHandler"/>.
/// </summary>
/// <remarks>
/// <para>
/// Phase C0 (docs/DESIGN.md, section 7, "M5's client"): plain HTTP/1.1 to an IPv4 or (2026-12-18) IPv6 address, or a
/// name that resolves to one (its first IPv4 address, else its first IPv6 one), whole bodies both ways, connections
/// pooled per origin; C1 adds https - HTTP/1.1 over TLS 1.3 or 1.2, the handshake and every record HttpAsm's, each
/// server's chain validated against the system's trust anchors or <see cref="HttpAsmClientOptions.Tls"/>'s roots;
/// C2 streams bodies both ways; (C3c) the workers engine speaks HTTP/2 - over TLS when ALPN chooses it, in the clear by
/// prior knowledge - and (C4d) HTTP/3 over https, for requests whose version and policy ask for them, as .NET's handler
/// reads them. A request that HTTP/3 or a lower version may carry finds out which from the first: both are dialled, and
/// the one that opens first answers (the owner's pick of 2026-12-22).
/// Everything else - redirects, cookies, decompression, credentials, proxies - comes with the later phases and is refused
/// until then with an exception naming the phase, never served some other way (the owner's rule for the server, kept
/// for the client).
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
/// Dispose it where its life ends, and every response where nobody reads it any more. What nobody disposed goes when the garbage collector finds that nobody can reach it, as with .NET's own handler -
/// (C4h) a handler with its workers' threads and its connections, a response with its connection or its stream -, and holds all of that until then.
/// </para>
/// </remarks>
public sealed class HttpAsmHandler : HttpMessageHandler
{
    /// <summary>The options, copied at construction.</summary>
    private readonly HttpAsmClientOptions _options;

    /// <summary>The engine, made at the first request (after the platform and the library are checked).</summary>
    private IClientEngine? _engine;

    /// <summary>Guards the engine's creation and <see cref="_disposed"/>.</summary>
    private readonly Lock _gate = new();

    /// <summary>(C1) The hosts' addresses, each kept a minute rather than looked up for every request (which cost the
    /// workers engine 83 us a request: <see cref="HostResolver"/>'s remarks).</summary>
    private readonly HostResolver _names = new();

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
    }

    /// <summary>Whether this process can use the handler at all: Linux on x64, the only build of libhttpasm.so.</summary>
    public static bool IsSupported => Native.IsSupported;

    /// <summary>The handler's own copy of its options, for the tests (HttpClientFactoryTests reads what UseHttpAsm
    /// built): never change it - the engine read it once, when the first request made it.</summary>
    internal HttpAsmClientOptions Options => _options;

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

    /// <summary>Sends a request asynchronously.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The response, its body read whole.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The handler was disposed.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="NotSupportedException">The request needs what phase C0 does not do yet (the message names the
    /// phase that brings it).</exception>
    /// <exception cref="InvalidOperationException">The loaded libhttpasm.so is not the one this assembly was built
    /// for, or the request's URI is not absolute.</exception>
    /// <exception cref="HttpRequestException">The connect or the exchange failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var engine = Engine();
        return SendCoreAsync(engine, _names, request, cancellationToken);
    }

    /// <summary>Sends a request, blocking the calling thread until its response is whole.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The response.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The handler was disposed.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="NotSupportedException">The request needs a later phase.</exception>
    /// <exception cref="InvalidOperationException">The library does not match, or the URI is not absolute.</exception>
    /// <exception cref="HttpRequestException">The connect or the exchange failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        // C0's engines are asynchronous at heart (the blocking one too: its exchange runs on the pool); a synchronous
        // send waits for that. Footgun, as for any sync-over-async: never call it on a thread the response needs.
        return SendCoreAsync(Engine(), _names, request, cancellationToken).GetAwaiter().GetResult();
    }

    /// <summary>Validates a request against what the handler serves so far, resolves its origin and hands it to the
    /// engine.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="names">(C1) The handler's kept host addresses.</param>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="InvalidOperationException">The request has no URI, or a relative one; or (an https request)
    /// a trusted root of the options is no anchor the library can use.</exception>
    /// <exception cref="NotSupportedException">A scheme other than http and https; (C3c) a request that must be HTTP/2 or
    /// (C4d) HTTP/3 to the blocking engine (which speaks HTTP/1.1): each names its fix.</exception>
    /// <exception cref="HttpRequestException">(C4d) Version 3.0 with no lower version allowed, in the clear
    /// (<see cref="KindOf"/>); or the name did not resolve (or resolved to no IPv4 or IPv6 address), the
    /// system's trust anchors did not load (an
    /// https request), or the engine's exchange failed - a TLS failure with its alert named. (C1) A failure forgets the
    /// host's kept address, so the next request looks the name up again.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async Task<HttpResponseMessage> SendCoreAsync(IClientEngine engine, HostResolver names, HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException("The request has no URI: set RequestUri, or the HttpClient's BaseAddress.");
        if (!uri.IsAbsoluteUri)
            throw new InvalidOperationException($"The request's URI '{uri}' is not absolute: set an absolute RequestUri, or the HttpClient's BaseAddress.");
        // (C1) https: HTTP/1.1 over TLS 1.3 or 1.2, by HttpAsm's engine in either of the handler's engines.
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            throw new NotSupportedException($"HttpAsmHandler serves http:// and https://; '{uri.Scheme}' is not a scheme it speaks.");
        // (C3c) The protocol the request asks for, from its version and policy (KindOf). The blocking engine speaks
        // HTTP/1.1 alone: a request that may go lower goes as HTTP/1.1 there, and one that must be HTTP/2 or HTTP/3 is
        // refused with the fix named - never sent as something else.
        var tls = uri.Scheme == Uri.UriSchemeHttps;
        var kind = KindOf(request.Version, request.VersionPolicy, tls);
        if (!engine.SpeaksHttp2)
        {
            if (kind is ProtocolKind.Http2 or ProtocolKind.Http3Or2 or ProtocolKind.Http3)
                throw new NotSupportedException($"HttpAsmHandler's blocking engine speaks HTTP/1.1 alone; HTTP/{request.Version} with {request.VersionPolicy} allows nothing so low: use HttpAsmClientEngine.Workers.");
            kind = ProtocolKind.Http11;
        }
        var origin = (await ResolveAsync(uri, names, cancellationToken).ConfigureAwait(false)) with { Kind = kind };
        // (C1) Over https, a request's own Host header names the server as .NET's handler takes it: the name sent
        // (SNI) and the one the certificate must carry - the connection still goes to the URI's address. Its port, if
        // any, is no part of the name; a header that does not read as a host leaves the URI's.
        if (origin.Tls && request.Headers.Host is { Length: > 0 } hostHeader
            && Uri.TryCreate("https://" + hostHeader, UriKind.Absolute, out var named))
            origin = origin with
            {
                Host = HostOf(named),
                HostIsAddress = named.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6,
            };
        try
        {
            return await engine.SendAsync(request, origin, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException) when (uri.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6))
        {
            // (C1) The kept address may be the cause (a server that moved): the next request resolves the name again -
            // the URI's name, the one looked up (a Host header's names the server, not where it is).
            names.Forget(uri.IdnHost);
            throw;
        }
    }

    /// <summary>
    /// (C3c) The protocols a request may be carried in, as .NET's <see cref="SocketsHttpHandler"/> tries them. HTTP/2: for a
    /// version of 2.0 or above under any policy, or a lower one under <see cref="HttpVersionPolicy.RequestVersionOrHigher"/> -
    /// the latter over https alone -, and in the clear only when no lower version is allowed (prior knowledge: neither
    /// handler upgrades h2c). (C4d) HTTP/3, over https alone: for 3.0 under any policy, or a lower version under
    /// RequestVersionOrHigher. Where HTTP/1.1 is allowed too, over TLS the server chooses (ALPN "h2" and "http/1.1").
    /// </summary>
    /// <param name="version">The request's version.</param>
    /// <param name="policy">Its policy.</param>
    /// <param name="tls">An https request.</param>
    /// <returns>The kind.</returns>
    /// <exception cref="HttpRequestException">(C4d) Version 3.0 or above with no lower version allowed, in the clear: HTTP/3 is
    /// QUIC's, which always encrypts (RFC 9114 3.1) - <see cref="HttpRequestError.VersionNegotiationError"/>, as .NET's handler
    /// fails it.</exception>
    /// <remarks>
    /// <para>
    /// Every case, by version and policy (OrLower, Exact, OrHigher), https then http: 1.x - Http11, Http11, Any; and
    /// Http11 in the clear for all three. 2.0 - Either, Http2, Http3Or2; in the clear Http11, Http2, Http2. 3.0 - Any, Http3,
    /// Http3; in the clear Http11, refused, refused. HttpClient's default request (1.1, OrLower) is Http11.
    /// </para>
    /// <para>
    /// Where this differs from .NET's handler: that one speaks HTTP/3 where a lower version is allowed only to an origin whose
    /// answer named it (Alt-Svc), so its first request, and often its first seconds, go lower; this one dials both ways at once,
    /// and remembers for ten minutes an origin that has no HTTP/3 (the owner's pick of 2026-12-22, "Race from the first
    /// request").
    /// </para>
    /// </remarks>
    internal static ProtocolKind KindOf(Version version, HttpVersionPolicy policy, bool tls)
    {
        var higher = policy == HttpVersionPolicy.RequestVersionOrHigher;
        // A lower version allowed than the request's own.
        var lower = policy == HttpVersionPolicy.RequestVersionOrLower;
        if (!tls)
        {
            if (version.Major >= 3 && !lower)
                throw new HttpRequestException(HttpRequestError.VersionNegotiationError,
                    $"HTTP/{version} with {policy} needs an https URI: HTTP/3 runs over QUIC, which encrypts every connection. Allow a lower version (RequestVersionOrLower) to reach an http one.");
            // .NET's handler prefers HTTP/1.1 in the clear when it may: no prior knowledge is assumed.
            return version.Major >= 2 && !lower ? ProtocolKind.Http2 : ProtocolKind.Http11;
        }
        return version.Major switch
        {
            >= 3 => lower ? ProtocolKind.Any : ProtocolKind.Http3,
            2 => lower ? ProtocolKind.Either : higher ? ProtocolKind.Http3Or2 : ProtocolKind.Http2,
            _ => higher ? ProtocolKind.Any : ProtocolKind.Http11,
        };
    }

    /// <summary>The request's origin: its host's address (an IPv4 or IPv6 literal, or the address its name resolves to:
    /// the first IPv4 one, else the first IPv6 one), its port, its Host field's value, and (C1) for https the host the
    /// server's certificate must name - the name as resolved (its A-labels), or the address literal itself.</summary>
    /// <param name="uri">The absolute URI.</param>
    /// <param name="names">(C1) The handler's kept host addresses: a name is looked up once a minute, not per request.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    /// <returns>The origin.</returns>
    /// <exception cref="HttpRequestException">The name did not resolve, or resolved to no IPv4 or IPv6 address.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async ValueTask<Origin> ResolveAsync(Uri uri, HostResolver names, CancellationToken cancellationToken)
    {
        IPAddress? address;
        if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
            // (2026-12-18, the owner's "one address type everywhere": IPv6 literals refused before.) DnsSafeHost is the
            // literal without an IPv6 one's brackets but its zone still percent-encoded ("fe80::1%25eth0", read on .NET
            // 10): unescaped, IPAddress takes the zone as the scope ("%eth0" by name, "%2" by index).
            address = IPAddress.Parse(Uri.UnescapeDataString(uri.DnsSafeHost));
        else
            // (C1) Until 2026-12-16 every request looked its name up here (Dns.GetHostAddressesAsync): 83 us a request on
            // worker1, 3.4 times SocketsHttpHandler's whole request - the cache keeps each answer a minute.
            address = await names.ResolveAsync(uri.IdnHost, cancellationToken).ConfigureAwait(false);
        var host = HostOf(uri);
        var authority = uri.IsDefaultPort ? host : $"{host}:{uri.Port}";
        // (C1) The TLS identity rides in the origin, so connections to two hosts at one address never share: each
        // connection's certificate was judged for its own host.
        return new Origin(address, (ushort)uri.Port, authority, uri.Scheme == Uri.UriSchemeHttps, host,
                          uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6);
    }

    /// <summary>A URI's host as a request names it: a DNS name's A-labels (<see cref="Uri.IdnHost"/>), an IPv4 literal
    /// as written, and (2026-12-18) an IPv6 literal in brackets without its zone (<see cref="Uri.Host"/>) - what Host
    /// must carry (RFC 9110 7.2's uri-host is an IP-literal; RFC 6874 4 keeps the zone, which names an interface of the
    /// client's, out of it) and what the library's TLS identity reads as the address (httpasm_identity_host takes the
    /// bracketed form). IdnHost drops an IPv6 literal's brackets and keeps its zone (read on .NET 10), which the
    /// HTTP/1.1 writer refused as an authority (HTTPASM_ERROR_AUTHORITY: "::1:8080" is no uri-host).</summary>
    /// <param name="uri">An absolute URI.</param>
    /// <returns>The host.</returns>
    private static string HostOf(Uri uri) => uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost;

    /// <summary>The engine, made at the first request once the platform and the library are known good.</summary>
    /// <returns>The engine.</returns>
    /// <exception cref="ObjectDisposedException">The handler was disposed.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="InvalidOperationException">The library is not the one this assembly mirrors.</exception>
    private IClientEngine Engine()
    {
        if (Volatile.Read(ref _engine) is { } ready && !_disposed)
            return ready;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_engine is not null)
                return _engine;
            if (!Native.IsSupported)
                throw new PlatformNotSupportedException(
                    $"HttpAsmHandler runs on Linux x64 only (libhttpasm.so); this is {RuntimeInformation.OSDescription} on {RuntimeInformation.ProcessArchitecture}: use SocketsHttpHandler here.");
            Native.CheckLayouts();
            // The options' setter admits only the enum's two values, so the last arm never runs.
            IClientEngine engine = _options.Engine switch
            {
                HttpAsmClientEngine.Workers => new WorkersEngine(_options, _names),
                HttpAsmClientEngine.Blocking => new BlockingEngine(_options),
                _ => throw new System.Diagnostics.UnreachableException($"engine {_options.Engine}"),
            };
            Volatile.Write(ref _engine, engine);
            return engine;
        }
    }

    /// <summary>Closes the idle connections and refuses later requests; requests in flight finish.</summary>
    /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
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
}
