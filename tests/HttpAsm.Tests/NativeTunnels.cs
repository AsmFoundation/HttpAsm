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
}
