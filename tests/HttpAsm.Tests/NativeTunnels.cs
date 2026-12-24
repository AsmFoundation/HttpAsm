using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) libhttpasm.so's calls for the way through a proxy (httpasm.h, "SOCKS, a client's side" and the proxy block of
/// "Upstreams"): kept apart from Native.cs so that the part's imports, its structures and its codes read as one block.
/// </summary>
internal static unsafe partial class Native
{
    /// <summary>int httpasm_socks_write(httpasm_socks *socks, uint8_t *out, size_t capacity): the SOCKS message that is due.</summary>
    /// <param name="socks">The handshake; its state moves on when a message was written.</param>
    /// <param name="output">Receives the message.</param>
    /// <param name="capacity">Its room; <see cref="TunnelAbi.SocksMessageMax"/> fits every message.</param>
    /// <returns>The message's octets; 0: none is due; -1: refused, the state as it was.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_socks_write")]
    internal static partial int SocksWrite(Socks* socks, byte* output, nuint capacity);

    /// <summary>int httpasm_socks_read(httpasm_socks *socks, const uint8_t *in, size_t length): the answer that is due, so far.</summary>
    /// <param name="socks">The handshake; its state moves on once the answer is whole, or refuses.</param>
    /// <param name="input">All that came of the answer.</param>
    /// <param name="length">Its octets: nothing past them is read.</param>
    /// <returns>The answer's octets; 0: not whole yet, or none is due; below 0: -HTTPASM_ERROR_PROXY_SOCKS*, the handshake's end.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_socks_read")]
    internal static partial int SocksRead(Socks* socks, byte* input, nuint length);

    /// <summary>int httpasm_upstream_tunnel_authorize(httpasm_server *server, uint64_t tunnel, const uint8_t *value, size_t length): the
    /// answer to on_tunnel's question, from any thread.</summary>
    /// <param name="server">The server whose worker asks.</param>
    /// <param name="tunnel">The question's number.</param>
    /// <param name="value">Proxy-Authorization's value (copied), or null: none after all.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0: posted, whether a dial still waits or not; -EINVAL, -ECANCELED or -ENOMEM: nothing posted.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_tunnel_authorize")]
    internal static partial int UpstreamTunnelAuthorize(nint server, ulong tunnel, byte* value, nuint length);
}

/// <summary>httpasm_upstream_proxy (httpasm.h, M5's client C5; struct id 118), 104 octets: how an upstream's members, which are proxies
/// then, lead to the origin. Copied by create, but for the two TLS pointers.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct UpstreamProxy
{
    /// <summary>httpasm_upstream_proxy_kind: <see cref="TunnelAbi.Forward"/> to <see cref="TunnelAbi.Socks5Proxy"/>.</summary>
    public uint Kind;

    /// <summary>The origin's port; 0 for <see cref="TunnelAbi.Forward"/>.</summary>
    public uint Port;

    /// <summary>The origin's name or address; null for <see cref="TunnelAbi.Forward"/>.</summary>
    public byte* Host;

    /// <summary>Proxy-Authorization's value, or null.</summary>
    public byte* Authorization;

    /// <summary>SOCKS 5's user name, SOCKS 4's user id, or null.</summary>
    public byte* User;

    /// <summary>SOCKS 5's password, or null.</summary>
    public byte* Password;

    /// <summary>CONNECT's other fields, or null.</summary>
    public HttpField* Fields;

    /// <summary>1 to 255; 0 for <see cref="TunnelAbi.Forward"/>.</summary>
    public uint HostLength;

    /// <summary>1 MiB at most.</summary>
    public uint AuthorizationLength;

    /// <summary>255 at most.</summary>
    public uint UserLength;

    /// <summary>255 at most, 0 without a user.</summary>
    public uint PasswordLength;

    /// <summary>How many fields.</summary>
    public uint FieldCount;

    /// <summary>Zero.</summary>
    public uint Reserved;

    /// <summary>TLS to the proxy itself: its configuration, kept by pointer, or null.</summary>
    public TlsClientConfig* Tls;

    /// <summary>Its options (the proxy's name), kept by pointer, or null.</summary>
    public TlsClientOptions* TlsOptions;

    /// <summary>int (*)(void *context, httpasm_upstream *, uint64_t tunnel, const httpasm_client_response *refusal), on a worker, or
    /// null.</summary>
    public delegate* unmanaged[Cdecl]<nint, nint, ulong, ClientResponse*, int> OnTunnel;

    /// <summary>Its first argument.</summary>
    public nint TunnelContext;
}

/// <summary>httpasm_socks (httpasm.h, M5's client C5; struct id 119), 40 octets: a SOCKS client's handshake - where to and as whom,
/// and how far it is. What its pointers name must stay until the tunnel is open.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Socks
{
    /// <summary>The origin: a name, an IPv4 address, or an IPv6 one, bare or in brackets.</summary>
    public byte* Host;

    /// <summary>SOCKS 5's user name, SOCKS 4's user id; null with a length of 0.</summary>
    public byte* User;

    /// <summary>SOCKS 5's password; null with a length of 0.</summary>
    public byte* Password;

    /// <summary>1 to 255 for a name.</summary>
    public uint HostLength;

    /// <summary>255 at most; 0: none.</summary>
    public uint UserLength;

    /// <summary>255 at most; 0 for SOCKS 4 and 4a, and without a user name.</summary>
    public uint PasswordLength;

    /// <summary>The origin's port in host byte order, not 0.</summary>
    public ushort Port;

    /// <summary><see cref="TunnelAbi.Socks4"/>, <see cref="TunnelAbi.Socks4A"/> or <see cref="TunnelAbi.Socks5"/>.</summary>
    public byte Version;

    /// <summary>0 to begin with, <see cref="TunnelAbi.SocksOpen"/> once the tunnel is open; every other value is the library's own.</summary>
    public byte State;
}

/// <summary>What httpasm.h names for the way through a proxy: the codes of its failures and SOCKS' versions.</summary>
internal static class TunnelAbi
{
    /// <summary>How long a test waits, in milliseconds, for what must come: a minute, past every stall of a machine that others share (a thread of it was
    /// seen seconds late), so that only what hangs fails. No test may take such a wait for a measure of time.</summary>
    public const int Patience = 60_000;

    /// <summary>HTTPASM_ERROR_PROXY: the bit of every code that says that nothing of the request went to the origin.</summary>
    public const int Error = 0x10000;

    /// <summary>HTTPASM_ERROR_PROXY_STATUS, + the status that refused CONNECT.</summary>
    public const int ErrorStatus = 0x14000;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS5, + RFC 1928 6's reply.</summary>
    public const int ErrorSocks5 = 0x15000;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS4, + SOCKS 4's result.</summary>
    public const int ErrorSocks4 = 0x15100;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS_METHOD, + the method chosen, which was not offered (255: none will do).</summary>
    public const int ErrorSocksMethod = 0x15200;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS_USER, + the status that refused the user name and password.</summary>
    public const int ErrorSocksUser = 0x15300;

    /// <summary>HTTPASM_ERROR_PROXY_SOCKS_ANSWER: an answer that is none of SOCKS'.</summary>
    public const int ErrorSocksAnswer = 0x15400;

    /// <summary>HTTPASM_SOCKS_4: addresses alone.</summary>
    public const byte Socks4 = 4;

    /// <summary>HTTPASM_SOCKS_5.</summary>
    public const byte Socks5 = 5;

    /// <summary>HTTPASM_SOCKS_4A: SOCKS 4 with names.</summary>
    public const byte Socks4A = 0x4A;

    /// <summary>HTTPASM_SOCKS_OPEN: <see cref="Socks.State"/> once the tunnel is open.</summary>
    public const byte SocksOpen = 6;

    /// <summary>HTTPASM_SOCKS_MESSAGE_MAX: the longest message.</summary>
    public const int SocksMessageMax = 520;

    /// <summary>httpasm_struct_size's index of httpasm_socks.</summary>
    public const uint SocksStruct = 119;

    /// <summary>httpasm_struct_size's index of httpasm_upstream_proxy.</summary>
    public const uint ProxyStruct = 118;

    /// <summary>HTTPASM_UPSTREAM_PROXY_FORWARD: an HTTP proxy that reads the requests.</summary>
    public const uint Forward = 1;

    /// <summary>HTTPASM_UPSTREAM_PROXY_CONNECT: a tunnel through an HTTP proxy.</summary>
    public const uint Connect = 2;

    /// <summary>HTTPASM_UPSTREAM_PROXY_SOCKS4.</summary>
    public const uint Socks4Proxy = 3;

    /// <summary>HTTPASM_UPSTREAM_PROXY_SOCKS4A.</summary>
    public const uint Socks4AProxy = 4;

    /// <summary>HTTPASM_UPSTREAM_PROXY_SOCKS5.</summary>
    public const uint Socks5Proxy = 5;
}
