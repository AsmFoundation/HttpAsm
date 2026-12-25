// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// (Changed since for HttpAsm: THIRD-PARTY-NOTICES.txt says where it comes from, the history how.)

using System.Net;
using System.Net.Sockets;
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
/// <remarks>.NET's stage of this name hands a request to its pool manager; here the pools are the engine's, in assembly, and the
/// stage keeps what the handler itself did until C5.</remarks>
internal sealed class HttpConnectionHandler(IClientEngine engine, HostResolver names) : HttpMessageHandlerStage
{
    /// <inheritdoc/>
    /// <remarks><paramref name="async"/> changes nothing yet: the engines are asynchronous at heart (the blocking one too: its
    /// exchange runs on the pool), and a synchronous caller waits for that.</remarks>
    internal override ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken) =>
        new(SendCoreAsync(request, null, cancellationToken));

    /// <summary>The same for a request that may be challenged and sent again: its credentials' stage (<see cref="AuthenticationHandler"/>) calls this one, for each sending.</summary>
    /// <param name="request">The request.</param>
    /// <param name="hop">What the sendings of this request to this place share. Whatever is chosen for the first one - the proxy above all - holds for the others: a connection that waits for the next message is found nowhere else.</param>
    /// <param name="async">As <see cref="SendAsync(HttpRequestMessage, bool, CancellationToken)"/> takes it.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="HttpRequestException">As <see cref="SendCoreAsync"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    internal ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, RequestHop hop, bool async, CancellationToken cancellationToken) =>
        new(SendCoreAsync(request, hop, cancellationToken));

    /// <summary>Finds a request's protocol and its origin and hands it to the engine: one exchange, whatever stage asked for it.</summary>
    /// <param name="request">The request.</param>
    /// <param name="hop">What answers a challenge, or null: a request that no credentials stand behind.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="InvalidOperationException">(An https request) A trusted root of the options is no anchor the library can use.</exception>
    /// <exception cref="NotSupportedException">(C3c) A request that must be HTTP/2 or (C4d) HTTP/3 to the blocking engine (which speaks HTTP/1.1): the message names the fix.</exception>
    /// <exception cref="HttpRequestException">(C4d) Version 3.0 with no lower version allowed, in the clear
    /// (<see cref="KindOf"/>); or the name did not resolve (or resolved to no IPv4 or IPv6 address), the
    /// system's trust anchors did not load (an
    /// https request), or the engine's exchange failed - a TLS failure with its alert named. (C1) A failure forgets the
    /// host's kept address, so the next request looks the name up again.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private async Task<HttpResponseMessage> SendCoreAsync(HttpRequestMessage request, RequestHop? hop, CancellationToken cancellationToken)
    {
        // Absolute, and of a scheme the handler speaks: HttpAsmHandler judged the caller's URI, and a redirect names no other.
        var uri = request.RequestUri!;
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
        // (C5) A server that challenged with NTLM or Negotiate over HTTP/2 or HTTP/3 is answered over HTTP/1.1, where the policy allows that.
        if (hop is { Http11: true })
            kind = ProtocolKind.Http11;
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
        // Asked for every sending, and not for the caller's first one alone (HttpAsmHandler): a redirect's next hop, the request that goes again with its credentials, one whose host's name took a while. The
        // workers' engine posts a request at once and hears of its cancel behind that: the server would carry out what nobody waits for.
        Errors.ThrowIfCancelled(cancellationToken);
        try
        {
            return await engine.SendAsync(request, origin, hop, cancellationToken).ConfigureAwait(false);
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
    internal static string HostOf(Uri uri) => uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost;
}
