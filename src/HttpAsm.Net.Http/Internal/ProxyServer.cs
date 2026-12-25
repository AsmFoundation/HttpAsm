using System.Net;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C5) One proxy that a handler's requests go through, read out of its URI once. The handler makes one object for each proxy it is told of and
/// keeps it for as long as it lives, so that connections can be kept apart by the object itself, and what the proxy's credentials found out about
/// it is found out once.
/// </summary>
/// <remarks>Equal only to itself. Two URIs that differ in nothing but the user they name are one proxy, as for .NET's handler, which reads no name
/// and no password there: a proxy's credentials are its <see cref="IWebProxy.Credentials"/>.</remarks>
internal sealed class ProxyServer
{
    /// <summary>SOCKS' registered port, for a URI that names none. .NET's <see cref="System.Uri"/> knows no default for these schemes (its port is
    /// -1 then) and its handler fails such a proxy with an <see cref="ArgumentOutOfRangeException"/>; other clients (curl, Go's) read 1080.</summary>
    private const ushort SocksPort = 1080;

    /// <summary>Reads a proxy's URI.</summary>
    /// <param name="uri">The URI, as the <see cref="IWebProxy"/> gave it.</param>
    /// <param name="credentials">What answers the proxy when it asks who is there; null: nothing does.</param>
    /// <exception cref="InvalidOperationException"><paramref name="uri"/> is relative (<see cref="System.Uri.Scheme"/>'s own refusal, which .NET's
    /// handler meets too).</exception>
    /// <exception cref="NotSupportedException">Its scheme is none that a proxy is spoken to in.</exception>
    internal ProxyServer(Uri uri, ICredentials? credentials)
    {
        Kind = uri.Scheme switch
        {
            "http" or "https" => Native.ProxyConnect,
            "socks4" => Native.ProxySocks4,
            "socks4a" => Native.ProxySocks4A,
            // (curl's second name for it says that the proxy looks the server's name up, as every one does here. .NET 11's handler takes it too, and its HttpClient.DefaultProxy hands it on from ALL_PROXY; .NET 10's refuses it.)
            "socks5" or "socks5h" => Native.ProxySocks5,
            _ => throw new NotSupportedException(
                $"HttpAsmHandler goes through http, https, socks4, socks4a, socks5 and socks5h proxies; '{uri.Scheme}' is not a scheme it knows."),
        };
        Uri = uri;
        Host = HttpConnectionHandler.HostOf(uri);
        HostIsAddress = uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6;
        Port = uri.Port < 0 ? SocksPort : (ushort)uri.Port;
        Tls = uri.Scheme == Uri.UriSchemeHttps;
        Name = $"{uri.Scheme}://{Host}:{Port}";
        Credentials = credentials;
        if (ReadsRequests && credentials is not null)
        {
            Authentication = new ProxyAuthentication(uri, credentials);
            Answers = Authentication.AnswerTunnelAsync;
            Over = Authentication.TunnelOver;
        }
    }

    /// <summary>The URI as it was given: what its credentials are looked up by.</summary>
    internal Uri Uri { get; }

    /// <summary>What a tunnel through it is made with: <see cref="Native.ProxyConnect"/> for an HTTP proxy, or its SOCKS version.</summary>
    internal uint Kind { get; }

    /// <summary>An HTTP proxy: it can read a request and send it on by itself, which a SOCKS one cannot.</summary>
    internal bool ReadsRequests => Kind == Native.ProxyConnect;

    /// <summary>Its host as a certificate names it and as it is looked up (an IPv6 literal in brackets).</summary>
    internal string Host { get; }

    /// <summary>Whether <see cref="Host"/> is an address literal: nothing is looked up, and no server name is sent to it.</summary>
    internal bool HostIsAddress { get; }

    /// <summary>Its port.</summary>
    internal ushort Port { get; }

    /// <summary>An https proxy: spoken to over TLS itself, below whatever is spoken with the origin, its certificate judged as every server's.</summary>
    internal bool Tls { get; }

    /// <summary>Its scheme, host and port, for a message. Never its URI: that may name a user and a password.</summary>
    internal string Name { get; }

    /// <summary>Its credentials: a SOCKS proxy's are asked for with every request (<see cref="ProxyWay.User"/>), an HTTP one's by
    /// <see cref="Authentication"/> alone.</summary>
    internal ICredentials? Credentials { get; }

    /// <summary>What answers an HTTP proxy's 407; null for a proxy without credentials, and for a SOCKS one.</summary>
    internal ProxyAuthentication? Authentication { get; }

    /// <summary>What answers for a CONNECT's Proxy-Authorization (<see cref="ProxyAuthentication.AnswerTunnelAsync"/>, or a test's own); null: the
    /// engine asks nobody, and a refused tunnel stays refused.</summary>
    internal Func<TunnelQuestion, CancellationToken, ValueTask<byte[]?>>? Answers { get; init; }

    /// <summary>What hears how each dial ended that asked <see cref="Answers"/> anything (<see cref="ProxyAuthentication.TunnelOver"/>, or a test's own), and says
    /// whether an open tunnel may be used; null: nobody, and every open one may.</summary>
    /// <remarks>It runs on the engine's thread, which waits for it.</remarks>
    internal Func<TunnelEnd, bool>? Over { get; init; }

    /// <summary>
    /// What the program's credentials threw when they were last asked for this proxy: what the requests that get no tunnel for it throw in turn, as with
    /// .NET's handler. Nobody else would ever see it, for the credentials are asked on a thread of no request. Null once they answered again.
    /// </summary>
    /// <remarks>Several dials may ask at once, so at worst a request hears of another's failure, or of the proxy's 407 instead of its own: a hint, never a
    /// state.</remarks>
    internal Exception? Failure
    {
        get => Volatile.Read(ref _failure);
        set => Volatile.Write(ref _failure, value);
    }

    /// <summary><see cref="Failure"/>.</summary>
    private Exception? _failure;
}

/// <summary>
/// (C5) How a request reaches its origin when a proxy stands between: part of <see cref="Origin"/>, and so of what connections are kept apart by -
/// never two proxies' together, nor two SOCKS users'.
/// </summary>
/// <param name="Proxy">The proxy.</param>
/// <param name="Host">The origin as the proxy is told it for a tunnel: a name, which the proxy looks up, an IPv4 address, or an IPv6 one in brackets.
/// Null: no tunnel - an HTTP proxy reads each request and sends it on, and every http origin shares the connections to it.</param>
/// <param name="Port">The origin's port; 0 without a tunnel.</param>
/// <param name="User">SOCKS 5's user name, or SOCKS 4's user id; null for none. As the credentials had it when this request asked: whoever changes
/// them gets connections of their own, and one opened for a user never carries another's request.</param>
/// <param name="Password">SOCKS 5's password beside <paramref name="User"/>; null for none.</param>
/// <remarks>Footgun: a record prints all its members, and one of these is a password. <see cref="ToString"/> is written by hand for that
/// reason.</remarks>
internal sealed record ProxyWay(ProxyServer Proxy, string? Host = null, ushort Port = 0, string? User = null, string? Password = null)
{
    /// <summary>A tunnel to one origin, rather than a proxy that reads the requests.</summary>
    internal bool IsTunnel => Host is not null;

    /// <summary>The library's kind of it (<see cref="HttpAsmUpstreamProxy.Kind"/>).</summary>
    internal uint Kind => IsTunnel ? Proxy.Kind : Native.ProxyForward;

    /// <summary>A tunnel's origin as CONNECT names it: its port is always there (RFC 9110 9.3.6).</summary>
    internal string Target => $"{Host}:{Port}";

    /// <summary>The way in words, for a message: without the user and the password.</summary>
    /// <returns>"to www.example.org:443 through the proxy http://10.0.0.1:3128", or without the origin where there is no tunnel.</returns>
    public override string ToString() => IsTunnel ? $"to {Target} through the proxy {Proxy.Name}" : $"through the proxy {Proxy.Name}";
}
