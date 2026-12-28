// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// (Changed since for HttpAsm: THIRD-PARTY-NOTICES.txt says where it comes from, the history how.)

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) The innermost stage: one request to its origin and its answer back, over the engine's connections. Every hop of a
/// redirect and every repeat with credentials comes through here as a request of its own, so what belongs to an exchange and
/// not to the caller's request - its protocol, its origin's address, its cookies, its proxy - is decided here, each time anew.
/// </summary>
/// <param name="engine">What carries the requests; the handler's, which disposes it.</param>
/// <param name="names">(C1) The handler's kept host addresses.</param>
/// <param name="proxy">(C5) What stands between the handler and its servers, asked for each exchange; null for nothing.</param>
/// <param name="proxyCredentials">(C5) What answers a proxy that asks who is there; null for nothing.</param>
/// <remarks>.NET's stage of this name hands a request to its pool manager, which chooses the proxy and the pool; here the pools are the engine's, in
/// assembly, and the choice and what the connections are kept apart by (<see cref="Origin"/>) are made here.</remarks>
internal sealed class HttpConnectionHandler(IClientEngine engine, HostResolver names, IWebProxy? proxy, ICredentials? proxyCredentials) : HttpMessageHandlerStage, IAnswerSource, IDisposable
{
    /// <summary>(C5) Every proxy that was named so far, made at its first request and kept for as long as the handler lives: connections are kept apart by
    /// the object. .NET's handler compares the URIs, which finds the same ones equal.</summary>
    private readonly ConcurrentDictionary<Uri, ProxyServer> _proxies = new();

    /// <summary>(C5) Whether the proxy is a class of the program's own, which may do anything when it is asked, dispose this handler too: the request that asks it has to be under way by then (<see cref="FindPlaceAsync"/>). .NET's own ones answer, and
    /// nearly every request is asked for through one that knows no proxy at all.</summary>
    private readonly bool _asksProgram = proxy?.GetType() is { } type && type != typeof(WebProxy) && type.Assembly != typeof(HttpClient).Assembly;

    /// <summary>(C5) How many places are kept (<see cref="_places"/>); a power of two.</summary>
    private const int PlacesKept = 64;

    /// <summary>
    /// (C5) The origins that requests went to lately without a proxy: most requests go where one went before, and take its origin as it is, for a look at the slot that their host, port and protocol name. An origin that comes to a taken slot takes
    /// it over, so nothing grows here, nobody waits, and a program that goes to more places than that at once pays for each as every request did before (finding one costs some 1,300 instructions).
    /// </summary>
    private readonly Place?[] _places = new Place?[PlacesKept];

    /// <summary>(C5) An origin that is kept, by the URI it was made of.</summary>
    /// <param name="Name">The URI's host (<see cref="Uri.IdnHost"/>, an IPv6 literal's zone with it).</param>
    /// <param name="Origin">The origin; the rest of the key is in it.</param>
    /// <param name="Kept">The name's address, which says whether the origin holds; null for an address literal, which holds for good.</param>
    private sealed record Place(string Name, Origin Origin, KeptAddress? Kept);

    /// <summary>(C5) Where a request goes, and what carries it there.</summary>
    /// <param name="Origin">Its origin, as it was found; the engine may have routed it since.</param>
    /// <param name="Pool">The origin's pool, held for the request.</param>
    private readonly record struct Held(Origin Origin, OriginPool Pool);

    /// <summary>(C5) The handler is disposed, and the engine has ended: what the handler's proxies took before is wiped (<see cref="ProxyAuthentication.Dispose"/>). Footgun: never before the engine's end (<see cref="IClientEngine.Ended"/>), behind which no
    /// request can name a proxy that this would miss, and no proxy can take anything more. The engine is not this stage's to dispose.</summary>
    public void Dispose()
    {
        foreach (var known in _proxies.Values)
            known.Authentication?.Dispose();
    }

    /// <inheritdoc/>
    /// <remarks><paramref name="async"/> changes nothing yet: the engines are asynchronous at heart (the blocking one too: its
    /// exchange runs on the pool), and a synchronous caller waits for that.</remarks>
    internal override ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken) =>
        new(SendCoreAsync(request, null, null, async, cancellationToken));

    /// <summary>The same for a handler without credentials: the stages above this one are asked about the answer here, where it is in hand, and not each by an await of its own.</summary>
    /// <param name="request">The request.</param>
    /// <param name="above">Whom to ask, and who goes on with an answer that concerns it.</param>
    /// <param name="async">As <see cref="SendAsync(HttpRequestMessage, bool, CancellationToken)"/> takes it.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">As <see cref="SendCoreAsync"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, AnswerStage above, bool async, CancellationToken cancellationToken) =>
        new(SendCoreAsync(request, null, above, async, cancellationToken));

    /// <summary>The same for a request that may be challenged and sent again: its credentials' stage (<see cref="AuthenticationHandler"/>) calls this one, for each sending.</summary>
    /// <param name="request">The request.</param>
    /// <param name="hop">What the sendings of this request to this place share. Whatever is chosen for the first one - the proxy above all - holds for the others: a connection that waits for the next message is found nowhere else.</param>
    /// <param name="async">As <see cref="SendAsync(HttpRequestMessage, bool, CancellationToken)"/> takes it.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">As <see cref="SendCoreAsync"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    internal ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, RequestHop hop, bool async, CancellationToken cancellationToken) =>
        new(SendCoreAsync(request, hop, null, async, cancellationToken));

    /// <summary>Finds a request's protocol, its proxy and its origin and hands it to the engine: one exchange, whatever stage asked for it - or (C5) more
    /// than one, where a proxy that reads the request wants to know who asks. It holds the origin's pool from before the first of them until the last one's answer needs nothing more, a redirect's later hops among them: so the engine is there for all,
    /// though the handler be disposed meanwhile.</summary>
    /// <param name="request">The request.</param>
    /// <param name="hop">What answers a challenge, or null: a request that no credentials stand behind, but perhaps the proxy's.</param>
    /// <param name="above">Who looks at the answer before the caller gets it, or null.</param>
    /// <param name="async">False for a caller that blocks its own thread until the answer.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="ObjectDisposedException">(C5) The handler was disposed before the request was under way, and the engine has ended.</exception>
    /// <exception cref="InvalidOperationException">(An https request) A trusted root of the options is no anchor the library can use; or (C5) a proxy's URI
    /// is relative.</exception>
    /// <exception cref="NotSupportedException">(C3c) A request that must be HTTP/2 or (C4d) HTTP/3 to the blocking engine (which speaks HTTP/1.1), or (C5) one that
    /// a proxy stands before, which that engine goes through none of, or a proxy of a scheme that nobody knows: the message names the fix.</exception>
    /// <exception cref="HttpRequestException">(C4d) Version 3.0 with no lower version allowed, in the clear
    /// (<see cref="KindOf"/>) or (C5) through a proxy; or the name did not resolve (or resolved to no IPv4 or IPv6 address), the
    /// system's trust anchors did not load (an
    /// https request), or the engine's exchange failed - a TLS failure with its alert named, (C5) a failure on the way through a proxy with the proxy
    /// (<see cref="ProxyErrors"/>). (C1) A failure ends the time of the
    /// host's kept address, so the next request looks the name up again - (C5) that has to connect, where this one had reached the server (<see cref="Mistrust"/>).</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private async Task<HttpResponseMessage> SendCoreAsync(HttpRequestMessage request, RequestHop? hop, AnswerStage? above, bool async, CancellationToken cancellationToken)
    {
        // Absolute, and of a scheme the handler speaks: HttpAsmHandler judged the caller's URI, and a redirect names no other.
        var uri = request.RequestUri!;
        // (C5) Chosen once for a place, however often credentials send the request there: a connection that waits for the next message is found on its own way
        // alone, and .NET's handler asks a program's proxy no more often.
        var (origin, pool) = hop?.Place is { } place ? Again(place, request, hop) : await PlaceOfAsync(request, uri, cancellationToken).ConfigureAwait(false);
        try
        {
            if (hop is not null)
            {
                hop.Place ??= origin;
                hop.ReadByProxy = origin.Way is { IsTunnel: false };
            }
            // Asked for every sending, and not for the caller's first one alone (HttpAsmHandler): a redirect's next hop, the request that goes again with its credentials, one whose host's name took a while. The
            // workers' engine posts a request at once and hears of its cancel behind that: the server would carry out what nobody waits for.
            Errors.ThrowIfCancelled(cancellationToken);
            HttpResponseMessage response;
            try
            {
                // (C5) A proxy that reads the request may answer 407, and is then told who asks: that is its credentials' matter, which send the request again
                // over the same way. (One await for both, so that a request without a proxy carries nothing of the other.)
                response = await (origin.Way is { IsTunnel: false, Proxy.Authentication: { } authentication }
                    ? KnownToProxyAsync(authentication, request, hop, origin, pool, async, cancellationToken)
                    : engine.SendAsync(request, origin, pool, hop, cancellationToken)).ConfigureAwait(false);
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException { InnerException: TimeoutException })
            {
                Mistrust(uri, origin.Way, isReached: e is HttpRequestException { HttpRequestError: not (HttpRequestError.ConnectionError or HttpRequestError.SecureConnectionError) });
                throw;                                                      // (a connect whose time passed is a failed one, whatever .NET calls it)
            }
            // (C5) Behind the catch: what a redirect's next hop meets is another place's failure, and says nothing against an address of this one.
            return above is null || !above.Concerns(response) ? response : await above.GoOnAsync(request, response, async, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            pool.LetGo();
        }
    }

    /// <summary>(C5) A later sending of a request to the place that was chosen for the first one.</summary>
    /// <param name="place">The place.</param>
    /// <param name="request">The request.</param>
    /// <param name="hop">What its sendings share.</param>
    /// <returns>Where it goes, and the pool. (The engine is there: whoever sends more often than once holds it.)</returns>
    private Held Again(Origin place, HttpRequestMessage request, RequestHop hop)
    {
        // A server that challenged with NTLM or Negotiate over HTTP/2 or HTTP/3 is answered over HTTP/1.1, where the policy allows that.
        var origin = hop.Http11 ? place with { Kind = ProtocolKind.Http11 } : place;
        return new(origin, engine.Hold(origin, request));
    }

    /// <summary>(C5) Sends a request through a proxy that reads it and has credentials: as often as the proxy asks who is there, and they have an answer.</summary>
    /// <param name="authentication">The proxy's credentials, and what it took of them before.</param>
    /// <param name="request">The request.</param>
    /// <param name="hop">The request's own, where credentials for its server stand behind it: the two share it, each with a field of its own. Null: one is made here, and wiped
    /// before the answer goes out.</param>
    /// <param name="origin">Where the request goes, and through which proxy.</param>
    /// <param name="pool">The proxy's pool, held by the caller.</param>
    /// <param name="async">False for a caller that blocks its own thread until the answer.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The response: the server's, or the proxy's 407 where nothing can be said to it.</returns>
    /// <exception cref="HttpRequestException">An exchange failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private async Task<HttpResponseMessage> KnownToProxyAsync(ProxyAuthentication authentication, HttpRequestMessage request, RequestHop? hop, Origin origin, OriginPool pool, bool async,
        CancellationToken cancellationToken)
    {
        using var own = hop is null ? new RequestHop() : null;
        var shared = hop ?? own!;
        return await authentication.SendAsync(request, shared, async, new Exchange(engine, origin, pool, shared), cancellationToken).ConfigureAwait(false);
    }

    /// <summary>(C5) One exchange over a way that is chosen already: what a proxy's credentials send a request through, each time they send it.</summary>
    /// <param name="engine">What carries it.</param>
    /// <param name="origin">Where it goes, and through which proxy.</param>
    /// <param name="pool">The proxy's pool, held until the last of them.</param>
    /// <param name="hop">What the sendings share.</param>
    private sealed class Exchange(IClientEngine engine, Origin origin, OriginPool pool, RequestHop hop) : HttpMessageHandlerStage
    {
        /// <inheritdoc/>
        /// <exception cref="TaskCanceledException">The token was cancelled, while the program's credentials were asked perhaps: nothing was sent.</exception>
        internal override ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken)
        {
            Errors.ThrowIfCancelled(cancellationToken);
            return new(engine.SendAsync(request, origin, pool, hop, cancellationToken));
        }
    }

    /// <summary>(C1) A request failed, and the addresses that it was sent by may be the cause (a server that moved): their time is over, so the next request looks its
    /// names up again.</summary>
    /// <param name="uri">The request's URI.</param>
    /// <param name="way">(C5) Its way through a proxy, or null.</param>
    /// <param name="isReached">(C5) Whether it had a connection there, and failed behind that: then whoever finds one open goes on over it, and who has to connect asks first (<see cref="HostResolver.Doubt"/>). Else everybody asks (<see cref="HostResolver.Forget"/>).
    /// A proxy that opened no tunnel was reached; where it failed at an address that this side had told it (SOCKS 4), the next tunnel is a connect, and asks.</param>
    private void Mistrust(Uri uri, ProxyWay? way, bool isReached)
    {
        // The URI's name, the one looked up (a Host header's names the server, not where it is) - but not behind a proxy, which looks it up itself, except
        // for one of SOCKS 4, which can only be told an address.
        if (way is null or { Kind: Native.ProxySocks4 } && uri.HostNameType is not (UriHostNameType.IPv4 or UriHostNameType.IPv6))
            MistrustName(uri.IdnHost, isReached);
        if (way is { Proxy.HostIsAddress: false })
            MistrustName(way.Proxy.Host, isReached);
    }

    /// <summary>(C5) The same of one name.</summary>
    /// <param name="name">The name.</param>
    /// <param name="isReached">Whether the request had a connection there.</param>
    private void MistrustName(string name, bool isReached)
    {
        if (isReached)
            names.Doubt(name);
        else
            names.Forget(name);
    }

    /// <summary>
    /// The origin a request goes to, everything that its connections are kept apart by: the address to dial, the protocol, the name its certificate must
    /// carry, and (C5) the proxy that leads there. It is asked once for each place a request is sent to: what is said here once - the proxy a program
    /// chose, an address that was looked up - may be said otherwise a moment later.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="uri">Its URI, absolute.</param>
    /// <param name="cancellationToken">Cancels a lookup.</param>
    /// <returns>The origin, for <see cref="IClientEngine.SendAsync"/>, and its pool, held.</returns>
    /// <exception cref="ObjectDisposedException">As <see cref="SendCoreAsync"/>.</exception>
    /// <exception cref="InvalidOperationException">As <see cref="SendCoreAsync"/>.</exception>
    /// <exception cref="NotSupportedException">As <see cref="SendCoreAsync"/>.</exception>
    /// <exception cref="HttpRequestException">As <see cref="SendCoreAsync"/>, but for a failed exchange.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private ValueTask<Held> PlaceOfAsync(HttpRequestMessage request, Uri uri, CancellationToken cancellationToken)
    {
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
        var through = _asksProgram ? null : ProxyOf(uri);
        if (!_asksProgram && through is null && KnownOrigin(uri, tls, kind) is { } known)
        {
            // (C5) What most requests come to: nothing is made, nothing waits.
            var origin = Judged(known, request);
            return new(new Held(origin, engine.Hold(origin, request)));
        }
        return FindPlaceAsync(request, uri, tls, kind, through, cancellationToken);
    }

    /// <summary>The rest of <see cref="PlaceOfAsync"/>, for a request that goes where none went lately, or through a proxy. (C5) It is under way from here on, whoever disposes the handler while a name is looked up, or inside the
    /// program's own <see cref="IWebProxy"/>: it holds the engine until it has a pool.</summary>
    /// <param name="request">The request.</param>
    /// <param name="uri">Its URI.</param>
    /// <param name="tls">Whether it is https.</param>
    /// <param name="kind">What it may be carried in without a proxy.</param>
    /// <param name="through">(C5) The proxy, or null: for none, or where the program has still to be asked (<see cref="_asksProgram"/>).</param>
    /// <param name="cancellationToken">Cancels a lookup.</param>
    /// <returns>The origin, and its pool, held.</returns>
    /// <exception cref="ObjectDisposedException">As <see cref="SendCoreAsync"/>.</exception>
    /// <exception cref="InvalidOperationException">As <see cref="SendCoreAsync"/>.</exception>
    /// <exception cref="NotSupportedException">As <see cref="SendCoreAsync"/>.</exception>
    /// <exception cref="HttpRequestException">As <see cref="SendCoreAsync"/>, but for a failed exchange.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private async ValueTask<Held> FindPlaceAsync(HttpRequestMessage request, Uri uri, bool tls, ProtocolKind kind, ProxyServer? through, CancellationToken cancellationToken)
    {
        engine.Pools.Enter();
        try
        {
            if (_asksProgram)
                through = ProxyOf(uri);
            Origin found;
            // (C5) Behind a proxy it is the proxy that is dialled, HTTP/3 is out, and most proxies look the server's name up themselves.
            if (through is not null)
            {
                if (!engine.GoesThroughProxies)
                    throw new NotSupportedException($"{uri.Scheme}://{uri.Authority} is behind the proxy {through.Name}, and HttpAsmHandler's blocking engine goes through none: use HttpAsmClientEngine.Workers, or set HttpAsmClientOptions.Proxy to null to go there directly.");
                found = await ThroughAsync(request, through, uri, KindBehind(kind, request), cancellationToken).ConfigureAwait(false);
            }
            else
                found = KnownOrigin(uri, tls, kind) ?? await ResolveAsync(request, uri, kind, cancellationToken).ConfigureAwait(false);
            var origin = Judged(found, request);
            return new(origin, engine.Hold(origin, request));
        }
        finally
        {
            engine.Pools.LetGo();
        }
    }

    /// <summary>(C1) An origin as this request has it judged: over https, a request's own Host header names the server as .NET's handler takes it, the name sent (SNI) and the one the certificate must carry - the connection still
    /// goes to the URI's address. Its port, if any, is no part of the name; a header that does not read as a host leaves the URI's.</summary>
    /// <param name="origin">The URI's origin.</param>
    /// <param name="request">The request.</param>
    /// <returns>The origin, or one that differs from it in what is judged.</returns>
    private static Origin Judged(Origin origin, HttpRequestMessage request) =>
        origin.Tls && request.Headers.Host is { Length: > 0 } hostHeader && Uri.TryCreate("https://" + hostHeader, UriKind.Absolute, out var named)
            ? origin with { Host = HostOf(named), HostIsAddress = named.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 }
            : origin;

    /// <summary>(C5) The origin of a request that goes where one went before.</summary>
    /// <param name="uri">The request's URI.</param>
    /// <param name="tls">Whether it is https.</param>
    /// <param name="kind">What the request may be carried in.</param>
    /// <returns>The origin; null where none is kept, or its name's address is to be looked up again.</returns>
    private Origin? KnownOrigin(Uri uri, bool tls, ProtocolKind kind)
    {
        var name = uri.IdnHost;
        var port = uri.Port;
        return Volatile.Read(ref _places[SlotOf(name, port, kind)]) is { } place && place.Origin.Port == port && place.Origin.Kind == kind && place.Origin.Tls == tls && place.Name == name
               && (place.Kept is null || names.Holds(place.Kept))
            ? place.Origin
            : null;
    }

    /// <summary>(C5) The slot of <see cref="_places"/> that is an origin's.</summary>
    /// <param name="name">Its host.</param>
    /// <param name="port">Its port.</param>
    /// <param name="kind">What its requests may be carried in.</param>
    /// <returns>The slot's index. (http and https at one port of a host would take turns in one: no server has both.)</returns>
    private static int SlotOf(string name, int port, ProtocolKind kind) => (name.GetHashCode() + port + (int)kind) & (PlacesKept - 1);

    /// <summary>(C5) The proxy a request goes through, by .NET's own rules: the program's <see cref="IWebProxy"/>, or the system's, is asked for each
    /// place.</summary>
    /// <param name="uri">Where the request goes.</param>
    /// <returns>The proxy, or null: directly.</returns>
    /// <exception cref="InvalidOperationException">What it named is relative.</exception>
    /// <exception cref="NotSupportedException">What it named has a scheme that no proxy is spoken to in.</exception>
    /// <remarks>The lookup of .NET's HttpConnectionPoolManager.SendAsync, but for lists of proxies to be tried one after another: only Windows' and macOS'
    /// settings make one, and no other assembly than .NET's own can. Footgun, .NET's own: a program's <see cref="IWebProxy"/> that throws means no
    /// proxy, and the request goes to the server directly.</remarks>
    private ProxyServer? ProxyOf(Uri uri)
    {
        if (proxy is null)
            return null;

        // Do proxy lookup.
        Uri? proxyUri = null;
        try
        {
            if (!proxy.IsBypassed(uri))
                proxyUri = proxy.GetProxy(uri);
        }
        catch (Exception)
        {
            // Eat any exception from the IWebProxy and just treat it as no proxy.
            // This matches the behavior of other handlers.
        }
        return proxyUri is null ? null : _proxies.GetOrAdd(proxyUri, static (known, credentials) => new ProxyServer(known, credentials), proxyCredentials);
    }

    /// <summary>
    /// (C5) The protocols a request may be carried in where a proxy stands between: those of <see cref="KindOf"/> without HTTP/3, which runs over UDP, where
    /// a proxy passes TCP on. So nothing is raced there, and no server's word about its HTTP/3 is listened to.
    /// </summary>
    /// <param name="kind">What the request may be carried in without a proxy.</param>
    /// <param name="request">The request.</param>
    /// <returns>The kind.</returns>
    /// <exception cref="HttpRequestException">HTTP/3 with no lower version allowed: <see cref="HttpRequestError.VersionNegotiationError"/>, as .NET's
    /// handler fails it.</exception>
    private static ProtocolKind KindBehind(ProtocolKind kind, HttpRequestMessage request) => kind switch
    {
        ProtocolKind.Any => ProtocolKind.Either,
        ProtocolKind.Http3Or2 => ProtocolKind.Http2,
        ProtocolKind.Http3 => throw new HttpRequestException(HttpRequestError.VersionNegotiationError,
            $"HTTP/{request.Version} with {request.VersionPolicy} goes through no proxy: HTTP/3 runs over UDP, and proxies pass TCP on. Allow a lower version (RequestVersionOrLower), or let the proxy be bypassed for this server."),
        _ => kind,
    };

    /// <summary>
    /// (C5) A request's origin where a proxy leads to it: the proxy's address and port are what is dialled, and what is spoken with the server stays what it
    /// is without one. An http request is handed to an HTTP proxy as it is, every other one goes through a tunnel.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="through">The proxy.</param>
    /// <param name="uri">The request's URI.</param>
    /// <param name="kind">What it is carried in.</param>
    /// <param name="cancellationToken">Cancels a lookup.</param>
    /// <returns>The origin.</returns>
    /// <exception cref="HttpRequestException">The proxy's name did not resolve; or a SOCKS proxy cannot be told where the request goes, or as whom
    /// (<see cref="HttpRequestError.ProxyTunnelError"/>).</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <remarks>
    /// <para>
    /// Two names are looked up here at the most: the proxy's, and, for one of SOCKS 4, which can only be told an address, the server's. Where both have been looked up before and connections are open there, the request goes over them, as
    /// <see cref="ResolveAsync"/> has it without a proxy.
    /// </para>
    /// <para>
    /// .NET's kinds of a pool (its GetConnectionKey), told by what is in the origin: directly (Http, Https) - no way; Proxy - a way without a tunnel, its key the
    /// proxy alone; SslProxyTunnel, SocksTunnel and SslSocksTunnel - a tunnel, its key the proxy, the server, the name of its certificate and
    /// (which .NET's has not, for it asks at each connection) the SOCKS user.
    /// </para>
    /// <para>
    /// A request in the clear that must be HTTP/2 goes through a tunnel of an HTTP proxy, which reads HTTP/1.1 alone: gRPC's other clients do the same,
    /// where .NET's handler fails it with <see cref="HttpRequestError.VersionNegotiationError"/>.
    /// </para>
    /// </remarks>
    private async ValueTask<Origin> ThroughAsync(HttpRequestMessage request, ProxyServer through, Uri uri, ProtocolKind kind, CancellationToken cancellationToken)
    {
        var user = default((string? User, string? Password));
        if (!through.ReadsRequests)
        {
            ThrowIfTooLong(HostOf(uri));                                    // (before anything is looked up)
            user = SocksUserOf(through);
        }
        var proxysName = through.HostIsAddress ? null : through.Uri.IdnHost;
        var serversName = through.Kind == Native.ProxySocks4 && !IsAddress(uri) ? uri.IdnHost : null;
        KeptAddress? proxys = proxysName is null ? null : names.Known(proxysName), servers = serversName is null ? null : names.Known(serversName);
        if ((proxysName is null || proxys is not null) && (serversName is null || servers is not null))
        {
            var there = Behind(through, uri, kind, user, proxys?.Address ?? AddressIn(through.Uri), servers?.Address);
            if (((proxys is null || names.Holds(proxys)) && (servers is null || names.Holds(servers))) || engine.IsOpen(Judged(there, request)))
            {
                if (proxys is not null)
                    names.GoOn(proxysName!, proxys);
                if (servers is not null)
                    names.GoOn(serversName!, servers);
                return there;
            }
        }
        var address = proxysName is null ? AddressIn(through.Uri) : await names.ResolveAsync(proxysName, cancellationToken).ConfigureAwait(false);
        var server = serversName is null ? null : await ServerForSocks4Async(through, serversName, cancellationToken).ConfigureAwait(false);
        return Behind(through, uri, kind, user, address, server);
    }

    /// <summary>(C5) The origin of a URI behind a proxy that is at an address.</summary>
    /// <param name="through">The proxy.</param>
    /// <param name="uri">The URI, absolute.</param>
    /// <param name="kind">What its request is carried in.</param>
    /// <param name="user">Who a SOCKS proxy is told asks.</param>
    /// <param name="dialled">The proxy's address.</param>
    /// <param name="server">The server's, where the proxy can be told nothing else and it had to be looked up; else null.</param>
    /// <returns>The origin.</returns>
    /// <exception cref="HttpRequestException">The proxy cannot be told where the request goes: <see cref="HttpRequestError.ProxyTunnelError"/>.</exception>
    private static Origin Behind(ProxyServer through, Uri uri, ProtocolKind kind, (string? User, string? Password) user, IPAddress dialled, IPAddress? server)
    {
        var host = HostOf(uri);
        var authority = uri.IsDefaultPort ? host : $"{host}:{uri.Port}";
        var tls = uri.Scheme == Uri.UriSchemeHttps;
        if (through.ReadsRequests && !tls && kind == ProtocolKind.Http11)
            return new Origin(dialled, through.Port, authority, Kind: kind, Way: new ProxyWay(through));
        ThrowIfTooLong(host);
        var told = through.Kind is Native.ProxySocks4 or Native.ProxySocks4A ? Socks4HostOf(through, uri, server) : host;
        return new Origin(dialled, through.Port, authority, tls, host, IsAddress(uri), kind, new ProxyWay(through, told, (ushort)uri.Port, user.User, user.Password));
    }

    /// <summary>(C5) Refuses a server's name that no proxy can be told. (No name in the DNS is as long; but .NET's Uri takes one.)</summary>
    /// <param name="host">The name.</param>
    /// <exception cref="HttpRequestException">It is longer than a tunnel's texts may be: <see cref="HttpRequestError.ProxyTunnelError"/>.</exception>
    private static void ThrowIfTooLong(string host)
    {
        if (host.Length > WorkersEngine.TunnelTextMost)
            throw NoTunnel($"the server's name has {host.Length} octets, and a proxy can be told {WorkersEngine.TunnelTextMost}");
    }

    /// <summary>(C5) Who a SOCKS proxy is told asks: its credentials' word, asked for with every request, for a tunnel is opened without one - .NET's handler asks at
    /// each connection -, so a name or a password that changed is used from the next request on.</summary>
    /// <param name="through">The proxy.</param>
    /// <returns>The user, null for none, and SOCKS 5's password.</returns>
    /// <exception cref="HttpRequestException">The credentials threw, or named a user that SOCKS cannot be told:
    /// <see cref="HttpRequestError.ProxyTunnelError"/>, as .NET's handler fails it.</exception>
    private static (string? User, string? Password) SocksUserOf(ProxyServer through)
    {
        NetworkCredential? credential;
        try
        {
            credential = through.Credentials?.GetCredential(through.Uri, through.Uri.Scheme);
        }
        catch (Exception e)
        {
            throw NoTunnel($"the credentials of the proxy {through.Name} threw when they were asked", e);
        }
        if (credential is null)
            return default;
        var user = credential.UserName;
        // SOCKS 4 has a user, and no password.
        var password = through.Kind == Native.ProxySocks5 ? credential.Password : "";
        if (user.Length == 0)
            return password.Length == 0 ? default : throw NoTunnel($"the credentials of the proxy {through.Name} have a password and no user name, which SOCKS 5 cannot be told");
        if (Encoding.UTF8.GetByteCount(user) > WorkersEngine.TunnelTextMost || Encoding.UTF8.GetByteCount(password) > WorkersEngine.TunnelTextMost)
            throw NoTunnel($"the credentials of the proxy {through.Name} have a user name or a password of more than {WorkersEngine.TunnelTextMost} octets, the most that SOCKS can be told");
        if (through.Kind != Native.ProxySocks5 && user.Contains('\0'))
            throw NoTunnel($"the credentials of the proxy {through.Name} have a user name with a NUL in it, which ends it for SOCKS 4");
        return (user, password.Length == 0 ? null : password);
    }

    /// <summary>(C5) Looks a server's name up for a proxy of SOCKS 4, which can only be told an address.</summary>
    /// <param name="through">The proxy.</param>
    /// <param name="name">The name.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    /// <returns>The address.</returns>
    /// <exception cref="HttpRequestException">The name did not resolve: <see cref="HttpRequestError.ProxyTunnelError"/>, as .NET's handler fails it.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private async ValueTask<IPAddress> ServerForSocks4Async(ProxyServer through, string name, CancellationToken cancellationToken)
    {
        try
        {
            return await names.ResolveAsync(name, cancellationToken).ConfigureAwait(false);
        }
        catch (HttpRequestException e)
        {
            throw NoTunnel($"the proxy {through.Name} can only be told an address ({through.Uri.Scheme}), and {name} has none that is known here", e);
        }
    }

    /// <summary>(C5) The server as a SOCKS 4 proxy is told it: an IPv4 address, or for SOCKS 4a its name.</summary>
    /// <param name="through">The proxy, of either version.</param>
    /// <param name="uri">The request's URI.</param>
    /// <param name="server">What the URI's name was looked up to (<see cref="ServerForSocks4Async"/>); null for an address, and for SOCKS 4a.</param>
    /// <returns>The host.</returns>
    /// <exception cref="HttpRequestException">There is no IPv4 address to tell it: <see cref="HttpRequestError.ProxyTunnelError"/>, as .NET's
    /// handler fails it.</exception>
    private static string Socks4HostOf(ProxyServer through, Uri uri, IPAddress? server)
    {
        if (server is null && !IsAddress(uri))
            return HostOf(uri);
        var address = server ?? AddressIn(uri);
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        return address.AddressFamily == AddressFamily.InterNetwork
            ? address.ToString()
            : throw NoTunnel($"the proxy {through.Name} reaches IPv4 addresses alone ({through.Uri.Scheme}), and {uri.IdnHost} has none: a socks5 proxy reaches it");
    }

    /// <summary>(C5) The failure of a tunnel that was never asked for.</summary>
    /// <param name="why">Why, in words.</param>
    /// <param name="inner">What it follows from, or null.</param>
    /// <returns>The exception, for the caller to throw.</returns>
    private static HttpRequestException NoTunnel(string why, Exception? inner = null) =>
        new(HttpRequestError.ProxyTunnelError, $"HttpAsm's client engine opened no tunnel: {why}.", inner);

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
    /// server's certificate must name - the name as resolved (its A-labels), or the address literal itself. (C5) It is kept for the requests that go
    /// there next (<see cref="KnownOrigin"/>).</summary>
    /// <param name="request">(C5) The request.</param>
    /// <param name="uri">Its URI, absolute.</param>
    /// <param name="kind">(C5) What the request may be carried in.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    /// <returns>The origin.</returns>
    /// <exception cref="HttpRequestException">The name did not resolve, or resolved to no IPv4 or IPv6 address.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <remarks>
    /// (C1) A name is looked up once a minute, not for every request: until 2026-12-16 each one did (Dns.GetHostAddressesAsync), 83 us a request on a Xeon E5-2690 v2, 3.4 times SocketsHttpHandler's whole request.
    /// (C5) And no request waits for that whose connections are open: it goes over them, by the address that the name had, and the name is looked up beside it (<see cref="HostResolver.GoOn"/>).
    /// </remarks>
    private async ValueTask<Origin> ResolveAsync(HttpRequestMessage request, Uri uri, ProtocolKind kind, CancellationToken cancellationToken)
    {
        if (IsAddress(uri))
            return Placed(uri, OriginAt(uri, kind, AddressIn(uri)), null);
        var name = uri.IdnHost;
        if (names.Known(name) is { } known)
        {
            var there = OriginAt(uri, kind, known.Address);
            if (names.Holds(known) || engine.IsOpen(Judged(there, request)))
            {
                names.GoOn(name, known);
                return Placed(uri, there, known);
            }
        }
        var kept = await names.KeptAsync(name, cancellationToken).ConfigureAwait(false);
        return Placed(uri, OriginAt(uri, kind, kept.Address), kept);
    }

    /// <summary>(C5) The origin of a URI whose host is at an address, without a proxy.</summary>
    /// <param name="uri">The URI, absolute.</param>
    /// <param name="kind">What its request may be carried in.</param>
    /// <param name="address">The address.</param>
    /// <returns>The origin.</returns>
    private static Origin OriginAt(Uri uri, ProtocolKind kind, IPAddress address)
    {
        var host = HostOf(uri);
        var authority = uri.IsDefaultPort ? host : $"{host}:{uri.Port}";
        // (C1) The TLS identity rides in the origin, so connections to two hosts at one address never share: each
        // connection's certificate was judged for its own host.
        return new Origin(address, (ushort)uri.Port, authority, uri.Scheme == Uri.UriSchemeHttps, host, IsAddress(uri), kind);
    }

    /// <summary>(C5) Keeps an origin for the requests that go there next (<see cref="KnownOrigin"/>).</summary>
    /// <param name="uri">The URI that it was made of.</param>
    /// <param name="origin">The origin.</param>
    /// <param name="kept">Its name's address; null for an address literal.</param>
    /// <returns>The origin, as the engine knows it already where one like it was kept before.</returns>
    private Origin Placed(Uri uri, Origin origin, KeptAddress? kept)
    {
        // An address with a zone is found anew for each request: the interface that the zone names may be another one by then.
        if (origin.Address is { AddressFamily: AddressFamily.InterNetworkV6, ScopeId: not 0 })
            return origin;
        var name = uri.IdnHost;
        ref var slot = ref _places[SlotOf(name, uri.Port, origin.Kind)];
        // The object that the engine knows already, where the lookup brought the same address: it finds the connections by the reference then.
        if (Volatile.Read(ref slot) is { } before && before.Origin == origin)
            origin = before.Origin;
        Volatile.Write(ref slot, new Place(name, origin, kept));
        return origin;
    }

    /// <summary>Whether a URI's host is an address, and no name that has to be looked up.</summary>
    /// <param name="uri">An absolute URI: a request's, or (C5) a proxy's.</param>
    /// <returns>True for an IPv4 or IPv6 literal.</returns>
    private static bool IsAddress(Uri uri) => uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6;

    /// <summary>The address that a URI's host is.</summary>
    /// <param name="uri">An absolute URI whose host is an IPv4 or IPv6 literal.</param>
    /// <returns>It.</returns>
    /// <remarks>(2026-12-18, the owner's "one address type everywhere": IPv6 literals refused before.) DnsSafeHost is the literal without an IPv6 one's brackets but its zone still percent-encoded ("fe80::1%25eth0", read on .NET
    /// 10): unescaped, IPAddress takes the zone as the scope ("%eth0" by name, "%2" by index).</remarks>
    private static IPAddress AddressIn(Uri uri) => IPAddress.Parse(Uri.UnescapeDataString(uri.DnsSafeHost));

    /// <summary>A URI's host as a request names it: a DNS name's A-labels (<see cref="Uri.IdnHost"/>), an IPv4 literal
    /// as written, and (2026-12-18) an IPv6 literal in brackets without its zone (<see cref="Uri.Host"/>) - what Host
    /// must carry (RFC 9110 7.2's uri-host is an IP-literal; RFC 6874 4 keeps the zone, which names an interface of the
    /// client's, out of it) and what the library's TLS identity reads as the address (httpasm_identity_host takes the
    /// bracketed form). IdnHost drops an IPv6 literal's brackets and keeps its zone (read on .NET 10), which the
    /// HTTP/1.1 writer refused as an authority (HTTPASM_ERROR_AUTHORITY: "::1:8080" is no uri-host).</summary>
    /// <param name="uri">An absolute URI.</param>
    /// <returns>The host.</returns>
    internal static string HostOf(Uri uri) => uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost;

    /// <summary>(C5) <see cref="HostOf"/> for a URI that somebody else wrote and no request went to yet: a Location's, a cookie's. .NET's Uri parses hosts that have no name, and says so only where it is asked for the name: what
    /// IDNA makes a "/" or an "@" of (U+FF0F and U+FF20, as wide as a CJK letter), or nothing at all, has <see cref="Uri.IdnHost"/> throw; and a label that would pass 63 octets as its A-label comes back in its own letters, which no
    /// field holds and no lookup takes.</summary>
    /// <param name="uri">An absolute URI.</param>
    /// <returns>The host; null when it has no name.</returns>
    internal static string? HostOrNull(Uri uri)
    {
        try
        {
            var host = HostOf(uri);
            return Ascii.IsValid(host) ? host : null;
        }
        catch (UriFormatException)
        {
            return null;                                                    // (Uri has no question that would not throw)
        }
    }
}
