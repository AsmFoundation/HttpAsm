using System.Runtime.InteropServices;

namespace HttpAsm.Net.Http.Interop;

/// <summary>
/// (C5) How an upstream's member, which is a proxy then, leads to the origin (httpasm.h's httpasm_upstream_proxy, 104 octets):
/// <see cref="HttpAsmUpstreamOptions.Proxy"/>. create copies it with every octet its pointers name, but for the two TLS ones, which it keeps
/// as they are: those must outlive the upstream.
/// </summary>
/// <remarks>A field that a kind does not have must be zero, or create refuses the whole (-EINVAL).</remarks>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmUpstreamProxy
{
    /// <summary>httpasm_upstream_proxy_kind: <see cref="Native.ProxyForward"/> to <see cref="Native.ProxySocks5"/>.</summary>
    public uint Kind;
    /// <summary>The origin's port, 1 to 65535; 0 for <see cref="Native.ProxyForward"/>, which has no origin of its own.</summary>
    public uint Port;
    /// <summary>The origin's host as the proxy is told it: a name, which the proxy looks up, an IPv4 address, an IPv6 one in brackets; null for
    /// <see cref="Native.ProxyForward"/>.</summary>
    public byte* Host;
    /// <summary>A Proxy-Authorization value sent with everything, unasked; null, always: the handler answers by <see cref="OnTunnel"/>, or in the
    /// request itself, only where the proxy asked.</summary>
    public byte* Authorization;
    /// <summary>SOCKS 5's user name, offered beside no authentication at all; SOCKS 4's user id; null for none.</summary>
    public byte* User;
    /// <summary>SOCKS 5's password; null for none.</summary>
    public byte* Password;
    /// <summary>CONNECT's other fields: a User-Agent, or null.</summary>
    public HttpAsmField* Fields;
    /// <summary>1 to 255.</summary>
    public uint HostLength;
    /// <summary>0: <see cref="Authorization"/> is null.</summary>
    public uint AuthorizationLength;
    /// <summary>255 at most.</summary>
    public uint UserLength;
    /// <summary>255 at most, 0 without a user.</summary>
    public uint PasswordLength;
    /// <summary>How many fields.</summary>
    public uint FieldCount;
    /// <summary>Zero.</summary>
    public uint Reserved;
    /// <summary>An HTTP proxy that is itself spoken to over TLS (https://): the configuration of that layer (httpasm_tls13_client_config),
    /// which may offer no h2; null in the clear. Kept by pointer.</summary>
    public nint Tls;
    /// <summary>Its options (httpasm_tls13_client_options): the proxy's own name, sent and judged; null in the clear. Kept by pointer.</summary>
    public nint TlsOptions;
    /// <summary>httpasm_upstream_tunnel_fn: asked on a worker before each CONNECT; null: nobody is, and a refusal stands.</summary>
    public nint OnTunnel;
    /// <summary>Its first argument.</summary>
    public nint TunnelContext;
}

// (C5) The library's calls and constants for the way through a proxy (httpasm.h, "Upstreams").
internal static unsafe partial class Native
{
    /// <summary>httpasm_struct_size's id of <see cref="HttpAsmUpstreamProxy"/>.</summary>
    internal const uint StructUpstreamProxy = 118;

    /// <summary>HTTPASM_UPSTREAM_PROXY_FORWARD: an HTTP proxy reads each request, whose line names the whole URI, and sends it on: one upstream for
    /// every http origin, HTTP/1.1 alone.</summary>
    internal const uint ProxyForward = 1;

    /// <summary>HTTPASM_UPSTREAM_PROXY_CONNECT: an HTTP proxy opens a tunnel to one origin, in which any protocol over TCP goes.</summary>
    internal const uint ProxyConnect = 2;

    /// <summary>HTTPASM_UPSTREAM_PROXY_SOCKS4: a tunnel to an IPv4 address; create refuses a name (-EINVAL).</summary>
    internal const uint ProxySocks4 = 3;

    /// <summary>HTTPASM_UPSTREAM_PROXY_SOCKS4A: or to a name, which the proxy looks up.</summary>
    internal const uint ProxySocks4A = 4;

    /// <summary>HTTPASM_UPSTREAM_PROXY_SOCKS5: to a name, an IPv4 or an IPv6 address.</summary>
    internal const uint ProxySocks5 = 5;

    /// <summary>HTTPASM_ERROR_PROXY: the bit of every code that says that the way to the origin failed, and that nothing of the request was sent towards
    /// it. Below <see cref="ErrorProxyStatus"/> the rest of the code says what, with the proxy where the origin would be.</summary>
    internal const int ErrorProxy = 0x10000;

    /// <summary>HTTPASM_ERROR_PROXY_STATUS: + the status with which the proxy refused CONNECT.</summary>
    internal const int ErrorProxyStatus = 0x14000;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS5: + SOCKS 5's reply (RFC 1928 6).</summary>
    internal const int ErrorProxySocks5 = 0x15000;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS4: + SOCKS 4's result.</summary>
    internal const int ErrorProxySocks4 = 0x15100;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS_METHOD: + the method that SOCKS 5's server chose, 255 for none of those offered.</summary>
    internal const int ErrorProxySocksMethod = 0x15200;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS_USER: + the status with which SOCKS 5's server refused the user name and the password.</summary>
    internal const int ErrorProxySocksUser = 0x15300;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS_ANSWER: what answered speaks no SOCKS, or another version.</summary>
    internal const int ErrorProxySocksAnswer = 0x15400;

    /// <summary>HTTPASM_TARGET_ABSOLUTE: a request-target that is a whole URI, "http://host/path".</summary>
    internal const byte TargetAbsolute = 2;

    /// <summary>
    /// The answer to on_tunnel's question: the Proxy-Authorization value for the CONNECT that waits for it, copied, or none after all. From any
    /// thread, on_tunnel's own call included.
    /// </summary>
    /// <param name="server">The server whose worker asks: it must outlive the call, as for a post.</param>
    /// <param name="tunnel">The question's number; one that nobody waits for any more is no error.</param>
    /// <param name="value">The value, or null: the CONNECT goes without one, a refusal stands.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0; -EINVAL: a number that is none, or a value no field may have; -ECANCELED: the server does not run; -ENOMEM. After any refusal the dial
    /// waits on, to the end of its window: say null then.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_tunnel_authorize")]
    internal static partial int UpstreamTunnelAuthorize(nint server, ulong tunnel, byte* value, nuint length);

    /// <summary>
    /// What binds a token to the TLS connection an answer came over (RFC 5929's tls-server-end-point), inside the callback that brought the answer: for
    /// on_tunnel's refusal, the connection with the proxy.
    /// </summary>
    /// <param name="answer">The answer, as the callback got it.</param>
    /// <param name="endPoint">64 octets of room.</param>
    /// <returns>The octets written, 32, 48 or 64; 0: in the clear, or a certificate that gives none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_end_point")]
    internal static partial int UpstreamEndPoint(HttpAsmClientResponse* answer, byte* endPoint);
}
