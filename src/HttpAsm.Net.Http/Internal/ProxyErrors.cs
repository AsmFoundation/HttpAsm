using System.Net;
using System.Net.Http;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C5) What a request hears when the way through a proxy failed (httpasm.h's HTTPASM_ERROR_PROXY codes): the exception that .NET's handler throws for
/// the same failure, with the proxy named in its message. Whatever of these it is, the same request may go another way, whatever its method: nothing
/// of it went to the origin, or the origin had said of an earlier connection that it had not processed it.
/// </summary>
internal static class ProxyErrors
{
    /// <summary>Linux's errno values that a dial to a proxy may end with: closed or reset by it, and refused by this side, whom an open tunnel did not
    /// convince.</summary>
    private const int Epipe = 32, Econnreset = 104, Eacces = 13;

    /// <summary>Two more: a proxy that speaks a protocol over TLS that it was not asked in; and a connection, a tunnel or a handshake that took longer than a connect may.</summary>
    private const int Eproto = 71, Etimedout = 110;

    /// <summary>Whether a failure lies between this client and the origin: only then has <see cref="Failure"/> a word to say about it.</summary>
    /// <param name="error">A code of the library's: 0, or below it.</param>
    /// <returns>True for a code with <see cref="Native.ErrorProxy"/> in it.</returns>
    internal static bool Is(int error) => (-error & Native.ErrorProxy) != 0;

    /// <summary>The exception of a request whose way through a proxy failed.</summary>
    /// <param name="error">The library's code; <see cref="Is"/> says that it is one of these.</param>
    /// <param name="way">The way; null where the request did not keep it (the message then names no proxy).</param>
    /// <param name="timed">Whether the program gave its connects a time (<see cref="HttpAsmClientOptions.ConnectTimeout"/>), which holds for the whole way.</param>
    /// <returns>An <see cref="HttpRequestException"/>: its <see cref="HttpRequestException.HttpRequestError"/> as .NET's handler sets it, the status
    /// with which the proxy refused a tunnel as its <see cref="HttpRequestException.StatusCode"/>, and inside it what .NET's has there. Or what the
    /// program's own credentials threw when they were asked for that proxy (<see cref="ProxyServer.Failure"/>), as it is: .NET's handler lets it out of
    /// the request too, and a program that catches its vault's exception there goes on doing so. Or, where the program's ConnectTimeout passed, a
    /// <see cref="TaskCanceledException"/> with a <see cref="TimeoutException"/> inside, as without a proxy (<see cref="Errors.Failure"/>).</returns>
    internal static Exception Failure(int error, ProxyWay? way, bool timed)
    {
        HttpStatusCode? status = -error is >= Native.ErrorProxyStatus and < Native.ErrorProxySocks5 ? (HttpStatusCode)(-error - Native.ErrorProxyStatus)
            : -error == Native.ErrorProxy + Eacces ? HttpStatusCode.Unauthorized        // (.NET's handler says 401 there, of a proxy too)
            : null;
        if (status == HttpStatusCode.ProxyAuthenticationRequired && way?.Proxy.Failure is { } thrown)
            return thrown;
        var kind = KindOf(error, way);
        var text = $"HttpAsm's client engine found no way {(way is null ? "through the proxy" : way.ToString())}: {Describe(error)}.";
        if (timed && -error == Native.ErrorProxy + Etimedout)
            return new TaskCanceledException(text, new TimeoutException("No way through the proxy was open within the handler's ConnectTimeout."));
        // (A SOCKS server's refusal has an IOException inside: the type of .NET's is private to it, and this is what it derives from.)
        var inner = kind != HttpRequestError.ProxyTunnelError ? Errors.CauseOf(kind, error + Native.ErrorProxy, text)
            : status is null ? new IOException(text)
            : null;
        return new HttpRequestException(kind, text, inner, status);
    }

    /// <summary>What .NET's callers branch on. A proxy that refused is told from one that was not reached, was not trusted, or answered in no
    /// HTTP.</summary>
    /// <param name="error">The code.</param>
    /// <param name="way">The way, or null.</param>
    /// <returns>The kind of failure.</returns>
    /// <remarks>A proxy that closes before its answer is whole: .NET's handler reads CONNECT's answer as any response, so it has ended too soon
    /// (<see cref="HttpRequestError.ResponseEnded"/>); a SOCKS server's end is one more failure of the tunnel; and where the proxy reads the requests,
    /// nothing was asked of it yet, so that is its TLS handshake, or the connection itself. All else means what it means without a proxy.</remarks>
    private static HttpRequestError KindOf(int error, ProxyWay? way)
    {
        if (-error >= Native.ErrorProxyStatus)
            return HttpRequestError.ProxyTunnelError;
        var code = error + Native.ErrorProxy;
        return (-code, way) switch
        {
            (Eacces, _) => HttpRequestError.UserAuthenticationError,
            (Epipe or Econnreset, { Proxy.ReadsRequests: false }) => HttpRequestError.ProxyTunnelError,
            (Epipe or Econnreset, { IsTunnel: false, Proxy.Tls: true }) => HttpRequestError.SecureConnectionError,
            (Epipe or Econnreset, { IsTunnel: false }) => HttpRequestError.ConnectionError,
            // A CONNECT that was not answered as one: the answer's own kinds. Every other errno is the dial's.
            (Epipe or Econnreset or Eproto, _) => Errors.KindOf(code),
            _ => Errors.KindOf(Errors.OfDial(code)),
        };
    }

    /// <summary>A code in words, with what to do about it where the caller can do something.</summary>
    /// <param name="error">The library's code; <see cref="Is"/> says that it is one of these.</param>
    /// <returns>The words, to follow the proxy's name.</returns>
    internal static string Describe(int error) => -error switch
    {
        >= Native.ErrorProxySocksAnswer => "what answered there speaks no SOCKS, or another version of it",
        >= Native.ErrorProxySocksUser => $"it does not accept the user name and the password (status {-error - Native.ErrorProxySocksUser})",
        Native.ErrorProxySocksMethod + 255 => "it takes none of the ways to say who asks that it was offered: it wants a user name and a password (the proxy's Credentials), or some other proof",
        >= Native.ErrorProxySocksMethod => $"it chose a way to say who asks that it was not offered (method {-error - Native.ErrorProxySocksMethod})",
        >= Native.ErrorProxySocks4 => Socks4(-error - Native.ErrorProxySocks4),
        >= Native.ErrorProxySocks5 => Socks5(-error - Native.ErrorProxySocks5),
        >= Native.ErrorProxyStatus => Refused(-error - Native.ErrorProxyStatus),
        Native.ErrorProxy + Eacces => "it opened the tunnel and did not prove that it knows the credentials, so nothing was sent into it",
        // Below them a code means what it means without a proxy, but of the connection with the proxy.
        _ => $"the connection with it failed: {Errors.Describe(error + Native.ErrorProxy)}",
    };

    /// <summary>The status with which a proxy refused CONNECT.</summary>
    /// <param name="status">It.</param>
    /// <returns>The words.</returns>
    private static string Refused(int status) => status switch
    {
        407 => "it wants to know who asks (407 Proxy Authentication Required), or did not accept what it was told: the proxy's Credentials, or HttpAsmClientOptions.DefaultProxyCredentials, answer it",
        403 => "it does not allow a tunnel there (403 Forbidden)",
        502 or 503 or 504 => $"it did not reach the server ({status})",
        _ => $"it refused with the status {status}",
    };

    /// <summary>SOCKS 5's reply (RFC 1928 6).</summary>
    /// <param name="reply">It.</param>
    /// <returns>The words.</returns>
    private static string Socks5(int reply) => reply switch
    {
        1 => "it failed, and says no more (SOCKS 5 reply 1)",
        2 => "its rules do not allow this connection (SOCKS 5 reply 2)",
        3 => "it cannot reach the server's network (SOCKS 5 reply 3)",
        4 => "it cannot reach the server (SOCKS 5 reply 4)",
        5 => "the server refused its connection (SOCKS 5 reply 5)",
        6 => "its way to the server was too long (SOCKS 5 reply 6)",
        7 => "it opens no tunnels (SOCKS 5 reply 7)",
        8 => "it cannot connect to an address of this kind (SOCKS 5 reply 8)",
        _ => $"it refused (SOCKS 5 reply {reply})",
    };

    /// <summary>SOCKS 4's result.</summary>
    /// <param name="result">It.</param>
    /// <returns>The words.</returns>
    private static string Socks4(int result) => result switch
    {
        91 => "it rejected the request, or failed (SOCKS 4 result 91)",
        92 => "it could not ask this machine who its user is (SOCKS 4 result 92)",
        93 => "this machine names another user than the user name it was given (SOCKS 4 result 93)",
        _ => $"it refused (SOCKS 4 result {result})",
    };
}
