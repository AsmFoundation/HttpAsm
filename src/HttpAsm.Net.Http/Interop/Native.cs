using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace HttpAsm.Net.Http.Interop;

// The C ABI's structures the client needs, mirrored octet for octet (httpasm.h). The server's project mirrors some of
// the same ones (src/HttpAsm.AspNetCore.Kestrel/Interop/Native.cs): whether the C ABI's .NET bindings get a package of
// their own, shared by both, is an open item of docs/DESIGN.md section 7. Until then each project keeps its own copy,
// and each checks its copies against httpasm_struct_size before its first call (Native.CheckLayouts), so a library
// whose structures moved is refused rather than misread.

/// <summary>
/// One field line as libhttpasm.so hands it over and takes it back (httpasm.h's httpasm_field, 32 octets): pointers
/// into the caller's or the response's memory, not NUL-terminated.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmField
{
    /// <summary>The name's octets.</summary>
    public byte* Name;
    /// <summary>The value's octets.</summary>
    public byte* Value;
    /// <summary>The name's length.</summary>
    public uint NameLength;
    /// <summary>The value's length.</summary>
    public uint ValueLength;
    /// <summary>The field's HTTPASM_FIELD_* id (httpasm_fields.h), 0 for a field it does not know.</summary>
    public ushort Id;
    /// <summary>HTTPASM_FIELD_FLAG_* (a trailer, never indexed, not indexed).</summary>
    public ushort Flags;
    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>
/// One request's head (httpasm.h's httpasm_request, 96 octets), as the client fills it for the request writer
/// (httpasm_h1_write_request) and the clients (httpasm_client_send): method, target, authority (sent first as Host),
/// fields, and the framing flags.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmRequest
{
    /// <summary>The method's octets.</summary>
    public byte* Method;
    /// <summary>The request-target: HTTP/1.1's origin form, or (C5) for a proxy a whole URI.</summary>
    public byte* Target;
    /// <summary>The authority, written as the Host field; null for none.</summary>
    public byte* Authority;
    /// <summary>The scheme; null (HTTP/1.1's writer does not send it).</summary>
    public byte* Scheme;
    /// <summary>The request's fields, <see cref="FieldCount"/> of them.</summary>
    public HttpAsmField* Fields;
    /// <summary>The body's length, with <see cref="Native.RequestContentLength"/>.</summary>
    public ulong ContentLength;
    /// <summary>The method's length.</summary>
    public uint MethodLength;
    /// <summary>The target's length.</summary>
    public uint TargetLength;
    /// <summary>The authority's length.</summary>
    public uint AuthorityLength;
    /// <summary>The scheme's length.</summary>
    public uint SchemeLength;
    /// <summary>How many fields.</summary>
    public uint FieldCount;
    /// <summary>HTTPASM_REQUEST_* flags (CONTENT_LENGTH, CHUNKED, CLOSE, EXPECT_CONTINUE, PIN).</summary>
    public uint Flags;
    /// <summary>Unused by the writer.</summary>
    public uint HeadLength;
    /// <summary>HTTPASM_METHOD_*, 0 for any other method.</summary>
    public ushort MethodId;
    /// <summary>11.</summary>
    public byte Version;
    /// <summary><see cref="Native.TargetOrigin"/>, or (C5) <see cref="Native.TargetAbsolute"/>.</summary>
    public byte TargetForm;
    /// <summary>Zero.</summary>
    public ushort Error;
    /// <summary>Zero.</summary>
    public ushort Reserved0;
    /// <summary>Zero.</summary>
    public uint Reserved1;
    /// <summary>(C5) A post to an upstream: the pinned connection it goes over, by the number an answer's head gave it
    /// (<see cref="HttpAsmResponseHead.Connection"/>); 0: any.</summary>
    public ulong Connection;
}

/// <summary>What one HTTP/1.1 head may take (httpasm_h1_limits, 32 octets); a zero field takes its default. The
/// workers engine's server options carry one (<see cref="HttpAsmServerOptions.Limits"/>), left zero.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HttpAsmH1Limits
{
    /// <summary>The head's octets (default 65,536).</summary>
    public uint MaxHead;
    /// <summary>The request-target's octets.</summary>
    public uint MaxTarget;
    /// <summary>Field lines (default 128).</summary>
    public uint MaxFields;
    /// <summary>(C5) HTTPASM_H1_JOIN_FOLDS, for whoever reads a trailer section by itself (httpasm_h1_parse_trailers); 0 here: a server's options have no use for it.</summary>
    public uint Flags;
    /// <summary>A server's: the octets of a request-line, its CRLF counted; 0: no limit but <see cref="MaxTarget"/>'s.</summary>
    public uint MaxLine;
    /// <summary>A server's: the octets of a request's field lines together; 0: no limit but <see cref="MaxHead"/>'s.</summary>
    public uint MaxSection;
    /// <summary>A server's, over HTTP/2: the octets of one name or value; 0: no limit but <see cref="MaxHead"/>'s.</summary>
    public uint MaxHttp2Field;
    /// <summary>The same over HTTP/3.</summary>
    public uint MaxHttp3Field;
}

/// <summary>
/// A response's head as a client reads it (httpasm.h's httpasm_response_head, 64 octets). Its pointers are into the
/// buffer the head was parsed from, valid while that buffer is.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmResponseHead
{
    /// <summary>The reason phrase's octets.</summary>
    public byte* Reason;
    /// <summary>The caller's field array, filled.</summary>
    public HttpAsmField* Fields;
    /// <summary>The body's length, with <see cref="Native.HeadContentLength"/>.</summary>
    public ulong ContentLength;
    /// <summary>The reason phrase's length.</summary>
    public uint ReasonLength;
    /// <summary>How many fields were read.</summary>
    public uint FieldCount;
    /// <summary>HTTPASM_RESPONSE_HEAD_* (how the body is framed, whether the connection is kept).</summary>
    public uint Flags;
    /// <summary>The head's octets.</summary>
    public uint HeadLength;
    /// <summary>The status code as received.</summary>
    public ushort Status;
    /// <summary>10 or 11; 20 for an answer over HTTP/2 (httpasm_h2_response).</summary>
    public byte Version;
    /// <summary>Zero.</summary>
    public byte Reserved0;
    /// <summary>HTTPASM_ERROR_* when parsing failed.</summary>
    public ushort Error;
    /// <summary>(C5) For how many seconds the server keeps the connection idle, by its Keep-Alive field (timeout=N); 0: it does not say. The library's pool closes a second before; the handler does not read it.</summary>
    public ushort IdleSeconds;
    /// <summary>(C5) A number whose meaning the callback says. An upstream's answer to a request with <see cref="Native.RequestPin"/>: the connection it
    /// came over, pinned, which waits for the request that names it once this answer is whole; 0: none waits. In on_tunnel: the question
    /// whose CONNECT this answers.</summary>
    public ulong Connection;
    /// <summary>(C5) The library's own, zero to everyone else: what <see cref="Native.UpstreamEndPoint"/> finds the answer's connection
    /// by, valid during the callback alone.</summary>
    public ulong Library;
}

/// <summary>
/// What httpasm_client_send reads (httpasm.h's httpasm_client_response, 96 octets). Every pointer is into the
/// client's own input buffer, valid until the next call on that client: copy what is kept before the client is
/// used again or closed.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmClientResponse
{
    /// <summary>The status, reason, fields and framing flags.</summary>
    public HttpAsmResponseHead Head;
    /// <summary>The decoded body (chunked framing removed).</summary>
    public byte* Body;
    /// <summary>The body's octets.</summary>
    public nuint BodyLength;
    /// <summary>A chunked body's trailer fields, kept apart; null for none.</summary>
    public HttpAsmField* Trailers;
    /// <summary>How many trailer fields.</summary>
    public uint TrailerCount;
    /// <summary>This response's own answer (httpasm_client_send_many's); 0 after httpasm_client_send's success.</summary>
    public int Result;
}

/// <summary>
/// The server's settings (httpasm_server_options, 272 octets), as the workers engine fills them: a server that never
/// listens (HTTPASM_SERVER_NO_LISTEN) whose workers carry the handler's requests to upstreams. A zero field takes its
/// default. The ASP.NET Core server's project mirrors the same structure for its own use.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmServerOptions
{
    /// <summary>The request handler; null for a server that never listens.</summary>
    public nint Handler;
    /// <summary>The handler's first argument; null here.</summary>
    public nint Context;
    /// <summary>Request bodies past this get 413; unused without listeners.</summary>
    public ulong MaxBody;
    /// <summary>Worker threads; default: the CPUs the process may run on.</summary>
    public uint Workers;
    /// <summary>The idle window in milliseconds; default 60000.</summary>
    public uint IdleTimeoutMs;
    /// <summary>The IPv4 listeners' address; unused without listeners.</summary>
    public uint Address4;
    /// <summary>The port; unused without listeners.</summary>
    public ushort Port;
    /// <summary>HTTPASM_SERVER_* flags: <see cref="Native.ServerNoListen"/>, <see cref="Native.ServerUring"/>.</summary>
    public ushort Flags;
    /// <summary>The heads' limits; unused without listeners.</summary>
    public HttpAsmH1Limits Limits;
    /// <summary>Octets a second a transfer must keep; unused without listeners.</summary>
    public uint MinDataRate;
    /// <summary>The IPv6 address's interface index; unused.</summary>
    public uint ScopeId;
    /// <summary>A TLS server configuration; null.</summary>
    public nint Tls;
    /// <summary>Ring delivery's slots; 0.</summary>
    public uint RingSlots;
    /// <summary>A full ring's status; 0.</summary>
    public ushort RefusalStatus;
    /// <summary>A full ring's Retry-After; 0.</summary>
    public ushort RefusalRetryAfter;
    /// <summary>The IPv6 listeners' address; unused.</summary>
    public fixed byte Address6[16];
    /// <summary>A QUIC configuration; null.</summary>
    public nint Quic;
    /// <summary>QUIC's connection limit; 0.</summary>
    public uint QuicConnections;
    /// <summary>QUIC's Retry threshold; 0.</summary>
    public uint QuicRetryAbove;
    /// <summary>AF_XDP's interface; 0. The 4 octets after it are C's padding.</summary>
    public uint XdpIfindex;
    /// <summary>A TLS configuration chooser; null.</summary>
    public nint TlsSelect;
    /// <summary>Its context; null.</summary>
    public nint TlsSelectContext;
    /// <summary>A judge of clients' certificates; null, for this engine has no clients of its own.</summary>
    public nint TlsJudge;
    /// <summary>Its context; null.</summary>
    public nint TlsJudgeContext;
    /// <summary>Who gets back what is kept with a client's connection; null.</summary>
    public nint ConnectionEnd;
    /// <summary>Its context; null.</summary>
    public nint ConnectionEndContext;
    /// <summary>What one of its clients' HTTP/2 connections may take (httpasm_h2_limits); 0, for it has none.</summary>
    public fixed uint Http2[8];
    /// <summary>How long its clients are waited for (httpasm_server_times); 0, for it has none.</summary>
    public fixed uint Times[8];
    /// <summary>How many of them there may be at once; 0, and the library refuses anything else without listeners.</summary>
    public uint MaxConnections;
    /// <summary>How many may wait to be accepted; 0, likewise.</summary>
    public uint Backlog;
    /// <summary>Who hears of one that is sent away for want of a place; null.</summary>
    public nint ConnectionRefused;
    /// <summary>Its context; null.</summary>
    public nint ConnectionRefusedContext;
}

/// <summary>
/// The library's one socket address (httpasm_address, 24 octets; the owner's "one address type everywhere" of
/// 2026-12-17, httpasm_quic_address before): what the TCP clients connect to and an upstream member names, IPv4 or IPv6.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmAddress
{
    /// <summary>2 (AF_INET) or 10 (AF_INET6).</summary>
    public ushort Family;
    /// <summary>Host byte order.</summary>
    public ushort Port;
    /// <summary>A link-local IPv6 address's interface index; 0 otherwise.</summary>
    public uint ScopeId;
    /// <summary>Network byte order: IPv4's four octets first (the library never reads the other twelve).</summary>
    public fixed byte Address[16];

    /// <summary>AF_INET, Linux's value.</summary>
    internal const ushort Inet = 2;

    /// <summary>AF_INET6, Linux's value (.NET's own AddressFamily.InterNetworkV6 is 23, Windows').</summary>
    internal const ushort Inet6 = 10;

    /// <summary>An address and port as the library takes them: the family by the address's, an IPv6 address's scope
    /// kept (a link-local address names its interface by it).</summary>
    /// <param name="address">An IPv4 or IPv6 address.</param>
    /// <param name="port">The port, host byte order.</param>
    /// <returns>The address.</returns>
    /// <exception cref="ArgumentException"><paramref name="address"/> is neither IPv4 nor IPv6.</exception>
    internal static HttpAsmAddress From(IPAddress address, ushort port)
    {
        var native = new HttpAsmAddress { Port = port };
        switch (address.AddressFamily)
        {
            case AddressFamily.InterNetwork:
                native.Family = Inet;
                address.TryWriteBytes(new Span<byte>(native.Address, 4), out _);
                break;
            case AddressFamily.InterNetworkV6:
                native.Family = Inet6;
                // ScopeId is a long only for the API's sake: an interface index is 32 bits (sin6_scope_id).
                native.ScopeId = (uint)address.ScopeId;
                address.TryWriteBytes(new Span<byte>(native.Address, 16), out _);
                break;
            default:
                throw new ArgumentException($"{address} is neither IPv4 nor IPv6", nameof(address));
        }
        return native;
    }
}

/// <summary>One server an upstream's requests may go to (httpasm_upstream_member, 32 octets since 2026-12-18; 16, IPv4
/// alone, before).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HttpAsmUpstreamMember
{
    /// <summary>IPv4 or IPv6, and its port (not 0).</summary>
    public HttpAsmAddress Address;
    /// <summary>
    /// HTTPASM_UPSTREAM_MEMBER_PLAIN (0): HTTP/1.1 in the clear; <see cref="Native.UpstreamMemberTls"/> (1): over TLS,
    /// the handshake run in the worker's loop under <see cref="HttpAsmUpstreamOptions.Tls"/> - HTTP/1.1, or (C3c)
    /// HTTP/2 when the configuration offers h2 and the server chooses it; <see cref="Native.UpstreamMemberH2c"/> (2):
    /// HTTP/2 in the clear by prior knowledge, and with TLS (3) HTTP/2 over TLS alone.
    /// </summary>
    public uint Flags;
    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>
/// (M5's client, C2: the owner's pick of 2026-12-18, "The rest of C2") An upload's piece (httpasm_upstream_piece, 48
/// octets): native memory the handler owns (<see cref="Internal.UploadPiece"/>), lent to the library from
/// <see cref="Native.UpstreamSend"/> until on_sent gives it back - the struct and the octets it names both.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmUploadPiece
{
    /// <summary>The library's first word while lent (its link on the worker's stack and lists).</summary>
    public nint Library0;
    /// <summary>The library's second word while lent (the upload's record).</summary>
    public nint Library1;
    /// <summary>The library's third word while lent (its mark).</summary>
    public nint Library2;
    /// <summary>The piece's octets: null only with a length of 0.</summary>
    public byte* Octets;
    /// <summary>Their count.</summary>
    public nuint Length;
    /// <summary><see cref="Native.PieceLast"/> for the body's last piece, else 0.</summary>
    public uint Flags;
    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>An upstream's settings (httpasm_upstream_options, 96 octets since C4a's QUIC configuration); a zero field takes
/// its default.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmUpstreamOptions
{
    /// <summary>The members, copied by create.</summary>
    public HttpAsmUpstreamMember* Members;
    /// <summary>1 to 64.</summary>
    public uint MemberCount;
    /// <summary>HTTPASM_UPSTREAM_FIRST (0).</summary>
    public uint Policy;
    /// <summary>A dial that takes longer fails; default 3000 ms.</summary>
    public uint ConnectTimeoutMs;
    /// <summary>The answer's head, and a body's next octets, within this; default 30000 ms.</summary>
    public uint ResponseTimeoutMs;
    /// <summary>An idle connection closes after this; default 5000 ms.</summary>
    public uint KeepaliveMs;
    /// <summary>A member whose dial failed rests this long; default 30000 ms.</summary>
    public uint FailDurationMs;
    /// <summary>While no member can take a request it is tried again for this long; default 5000 ms.</summary>
    public uint TryDurationMs;
    /// <summary>Connections per member and worker, idle ones included; default 64.</summary>
    public uint MaxConnections;
    /// <summary>The largest answer read whole, its body's octets; default 64 MiB.</summary>
    public ulong MaxResponse;
    /// <summary>
    /// The TLS members' client configuration (httpasm_tls13_client_config), required when any member has
    /// <see cref="Native.UpstreamMemberTls"/> and null otherwise (create refuses either mismatch). Kept by pointer: the
    /// memory must outlive the upstream and every worker that uses it (the handler's <c>TlsClientConfig</c> does).
    /// A configuration without a trust store accepts any certificate.
    /// </summary>
    public nint Tls;
    /// <summary>
    /// Every TLS connection's options (httpasm_tls13_client_options): the server name sent and judged; null for none.
    /// No session and no early data (create refuses both): each connection shakes hands in full. Kept by pointer, as
    /// <see cref="Tls"/>.
    /// </summary>
    public nint TlsOptions;
    /// <summary>(C1) A connection older than this from its dial closes once its request is answered, never reused;
    /// 0: no limit.</summary>
    public uint LifetimeMs;
    /// <summary>(C1) HTTPASM_UPSTREAM_*: <see cref="Native.UpstreamFailFast"/>, the handler's always; (C3c) on an
    /// upstream that may speak HTTP/2, <see cref="Native.UpstreamMultipleHttp2Connections"/> and
    /// <see cref="Native.UpstreamPingAlways"/> as the options say.</summary>
    public uint Flags;
    /// <summary>(C2) How long a request that expects 100 (Continue) holds its body for the server's word
    /// (<see cref="HttpAsmClientOptions.Expect100ContinueTimeout"/>); 0: the library's 1000 ms.</summary>
    public uint ExpectTimeoutMs;
    /// <summary>(C3c) An HTTP/2 connection silent this long sends a PING
    /// (<see cref="HttpAsmClientOptions.KeepAlivePingDelay"/>); 0: no pings.</summary>
    public uint PingDelayMs;
    /// <summary>(C3c) The ping's ACK must come within this, or the connection breaks (-ETIMEDOUT)
    /// (<see cref="HttpAsmClientOptions.KeepAlivePingTimeout"/>); 0: the library's 20000 ms.</summary>
    public uint PingTimeoutMs;
    /// <summary>Zero (create refuses anything else).</summary>
    public uint Reserved;
    /// <summary>(C4a) The HTTP/3 members' QUIC configuration (<see cref="HttpAsmQuicConfig"/>), kept by pointer; null with
    /// no such member (create refuses either mismatch).</summary>
    public nint Quic;
    /// <summary>(C4c) httpasm_upstream_alternative_fn: hears, on a worker's thread, that a raced member's server has HTTP/3 on
    /// another host, whose name the handler must resolve (<see cref="Native.UpstreamAlternative"/> takes its address);
    /// null: such an alternative is passed over.</summary>
    public nint OnAlternative;
    /// <summary>(C4c) <see cref="OnAlternative"/>'s first argument; null with it.</summary>
    public nint AlternativeContext;
    /// <summary>(C5) How members that are proxies lead to the origin; null: they are the origin. Copied by create with what its pointers name,
    /// but for its two TLS pointers.</summary>
    public HttpAsmUpstreamProxy* Proxy;
}

/// <summary>
/// (C4d) A QUIC client's settings (httpasm.h's httpasm_quic_config, 496 octets), shared by every HTTP/3 connection a handler
/// opens and read-only while they run. httpasm_quic_config_h3_client fills it whole with the library's own choices for an
/// HTTP/3 client; the handler changes one of them, the idle timeout, and has the library check it again. Every other
/// field is carried as octets, so the size check covers the structure; the handler never moves it (the connections keep a
/// pointer to it).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmQuicConfig
{
    /// <summary>HTTPASM_QUIC_CF_*; the library's choice.</summary>
    public uint Flags;
    /// <summary>Our connection IDs' octets; the library's choice.</summary>
    public uint CidLength;
    /// <summary>A server's TLS configuration: null.</summary>
    public nint TlsServer;
    /// <summary>The TLS configuration (<see cref="Native.TlsQuic"/>, offering "h3"), kept by pointer.</summary>
    public nint TlsClient;
    /// <summary>params.max_idle_timeout, milliseconds: a connection on which nothing came for this long, or for the server's
    /// own when that is shorter, is gone (RFC 9000 10.1).</summary>
    public ulong MaxIdleTimeout;
    /// <summary>The rest of params, and the fields after them.</summary>
    public fixed ulong Rest[58];
}

/// <summary>
/// (C4d) An alternative service as the library reads it out of Alt-Svc (httpasm.h's httpasm_alt_svc, 528 octets), given to the
/// handler for a host it must resolve and taken back with that host's address.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmAltSvc
{
    /// <summary>For how long it may be used, seconds.</summary>
    public uint MaxAge;
    /// <summary>Its port, host byte order.</summary>
    public ushort Port;
    /// <summary>1: it outlives a change of network (RFC 7838 3.1's persist).</summary>
    public byte Persist;
    /// <summary>The protocol's octets.</summary>
    public byte ProtocolLength;
    /// <summary>The host's octets; 0: the origin's own host.</summary>
    public byte HostLength;
    /// <summary>Zero.</summary>
    public fixed byte Reserved[7];
    /// <summary>The protocol's ALPN name ("h3").</summary>
    public fixed byte Protocol[256];
    /// <summary>The host, a uri-host: a DNS name, an IPv4 address, an IPv6 address in brackets.</summary>
    public fixed byte Host[256];
}

/// <summary>
/// (C1) A TLS client's settings (httpasm.h's httpasm_tls13_client_config, 552 octets), shared by every https
/// connection a handler opens and read-only while they run: the handler fills the "in" fields it uses - the library's
/// random source and clock, the protocol offered ("http/1.1"), the trust store - and httpasm_tls13_client_config_init
/// the rest. Every field is mirrored, the ones the handler leaves zero included, so the size check covers the layout;
/// the handler never moves it once initialized (the connections keep pointers into it).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmTlsClientConfig
{
    /// <summary>In: our key for client authentication; null (the handler offers none: a CertificateRequest is
    /// declined).</summary>
    public nint Key;
    /// <summary>In: the random source, int (*)(void *context, uint8_t *out, size_t length): httpasm_tls_random.</summary>
    public nint Random;
    /// <summary>In: its first argument; null.</summary>
    public nint RandomContext;
    /// <summary>In: NamedGroups in our order; none (the library's order).</summary>
    public fixed ushort Groups[16];
    /// <summary>In: 0, the library's order.</summary>
    public uint GroupCount;
    /// <summary>In: cipher suites in our order; none (the library's).</summary>
    public fixed ushort Suites[4];
    /// <summary>In: 0, the library's order.</summary>
    public uint SuiteCount;
    /// <summary>In: HTTPASM_TLS_CLIENT_*; 0.</summary>
    public uint Flags;
    /// <summary>In: the largest handshake message gathered; 0, the default.</summary>
    public uint MaxMessage;
    /// <summary>Out: our Certificate message; null without a key.</summary>
    public nint Certificate;
    /// <summary>Out: its octets.</summary>
    public nuint CertificateLength;
    /// <summary>Out: the schemes our key makes; 0 without one.</summary>
    public ulong Schemes;
    /// <summary>Out: the output span a connection needs at least.</summary>
    public nuint OutputMin;
    /// <summary>Out: a connection's memory, which the workers engine allocates per connection (and the blocking
    /// client per client) beside the TLS input.</summary>
    public nuint Memory;
    /// <summary>In: key shares in the first ClientHello; 0, the library's choice.</summary>
    public uint ShareCount;
    /// <summary>Zero.</summary>
    public uint Reserved0;
    /// <summary>Zero.</summary>
    public ulong Reserved;
    /// <summary>In: a delegated credential; null.</summary>
    public nint Dc;
    /// <summary>In: its octets; 0.</summary>
    public nuint DcLength;
    /// <summary>In: the clock, uint64_t (*)(void *context): httpasm_tls_time - required with a trust store
    /// (certificates' validity is judged by it).</summary>
    public nint Time;
    /// <summary>In: its argument; null.</summary>
    public nint TimeContext;
    /// <summary>In: ticket_request's new_session_count; 0.</summary>
    public byte TicketsNew;
    /// <summary>In: its resumption_count; 0.</summary>
    public byte TicketsResumed;
    /// <summary>Zero.</summary>
    public fixed byte Reserved1[6];
    /// <summary>Zero.</summary>
    public fixed ulong Reserved2[6];
    /// <summary>In: the key log; null, always (a key log in production gives every session's keys away).</summary>
    public nint KeyLog;
    /// <summary>In: its first argument; null.</summary>
    public nint KeyLogContext;
    /// <summary>In: the protocols offered over ALPN, a ProtocolNameList's contents, kept by pointer.</summary>
    public byte* Alpn;
    /// <summary>In: their octets.</summary>
    public uint AlpnLength;
    /// <summary>In: certificate compression offered; 0.</summary>
    public uint Compression;
    /// <summary>In: the delegated credential's key; null.</summary>
    public nint DcKey;
    /// <summary>Out: its expiry; 0.</summary>
    public ulong DcExpiry;
    /// <summary>Out: its schemes; 0.</summary>
    public ulong DcSchemes;
    /// <summary>Zero.</summary>
    public fixed ulong Reserved5[4];
    /// <summary>Out: our compressed Certificate messages; null.</summary>
    public nint Compressed;
    /// <summary>Out: their octets.</summary>
    public fixed uint CompressedLengths[24];
    /// <summary>Out: the stapled variants; 0.</summary>
    public ulong Stapled;
    /// <summary>In: the anchors a server's chain must reach (httpasm_trust_store); the engine then validates every
    /// server's chain and holds its leaf to the connection's reference identity. Must outlive every connection.</summary>
    public nint Trust;
    /// <summary>In: the most certificates a server's chain may hold; 0, the default.</summary>
    public uint ChainMax;
    /// <summary>In: path validation's flags; 0.</summary>
    public uint VerifyFlags;
    /// <summary>In: policies required; null.</summary>
    public nint Policies;
    /// <summary>In: their octets; 0.</summary>
    public nuint PoliciesLength;
    /// <summary>In: a CRL store; null.</summary>
    public nint Crls;
    /// <summary>In: revocation checking; 0.</summary>
    public uint Revocation;
    /// <summary>Zero.</summary>
    public uint Reserved6;
    /// <summary>In: our OCSP staples; null.</summary>
    public nint Ocsp;
    /// <summary>In: their octets; null.</summary>
    public nint OcspLengths;
    /// <summary>In: an online verifier; null.</summary>
    public nint Verify;
    /// <summary>In: its first argument; null.</summary>
    public nint VerifyContext;
    /// <summary>In: its work room; 0.</summary>
    public nuint VerifyRoom;
    /// <summary>In: Certificate Transparency logs; null.</summary>
    public nint CtLogs;
    /// <summary>In: their count; 0.</summary>
    public nuint CtLogCount;
    /// <summary>In: the CT policy; null.</summary>
    public nint CtPolicy;
    /// <summary>In: our SCTs; null.</summary>
    public nint Scts;
    /// <summary>In: their octets; 0.</summary>
    public nuint SctsLength;
}

/// <summary>
/// (C1) What one TLS connection offers beyond the configuration (httpasm.h's httpasm_tls13_client_options, 80
/// octets): the server name sent (SNI) and the identity the server's certificate must name. The workers engine keeps
/// one per https origin for the upstream's life (the upstream holds it by pointer); the blocking client reads it once,
/// at its connect.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmTlsClientOptions
{
    /// <summary>A session to resume; null - the handler resumes none (each connection shakes hands in full).</summary>
    public nint Session;
    /// <summary>Its octets; 0.</summary>
    public nuint SessionLength;
    /// <summary>The server's DNS name as sent in server_name (ASCII, its IDN as A-labels, no trailing dot), not
    /// NUL-terminated; null when the host is an address (RFC 6066 3 has no server_name for one).</summary>
    public byte* ServerName;
    /// <summary>Its octets.</summary>
    public nuint ServerNameLength;
    /// <summary>HTTPASM_TLS_RESUME_EARLY_DATA, HTTPASM_TLS_GREASE_ECH; 0.</summary>
    public uint Flags;
    /// <summary>Zero.</summary>
    public uint Reserved0;
    /// <summary>An ECHConfigList; null.</summary>
    public nint EchConfigs;
    /// <summary>Its octets; 0.</summary>
    public nuint EchConfigsLength;
    /// <summary>The reference identity the server's certificate must name when it is not the server name: an
    /// address host's text, or a name with its trailing dot; null otherwise.</summary>
    public byte* Identity;
    /// <summary>Its octets.</summary>
    public nuint IdentityLength;
    /// <summary>Zero.</summary>
    public ulong Reserved;
}

/// <summary>
/// libhttpasm.so's C ABI, as far as the client uses it (httpasm.h). Every function here is documented there; the
/// comments say only what matters to the managed side.
/// </summary>
/// <remarks>
/// The two calls that only read the library's constants (<see cref="AbiVersionOfLibrary"/>, <see cref="StructSize"/>)
/// never block, so they run with [SuppressGCTransition]. The blocking client calls (<see cref="ClientOpen"/>,
/// <see cref="ClientSend"/>, <see cref="ClientClose"/>) wait on the network and keep the normal transition, so a GC
/// never waits for a server's answer; so do the server and upstream calls, which allocate and may wake a worker.
/// The HTTP/1.1 codec's sans-I/O functions (httpasm_h1_write_request, _parse_response, _chunked_decode,
/// _parse_trailers) were bound here for the sockets engine, which C0 measured and the owner removed on 2026-12-14; (C5) the first of them is here again, for a request that failed.
/// </remarks>
internal static unsafe partial class Native
{
    /// <summary>The library's name for the loader: libhttpasm.so, from runtimes/linux-x64/native/.</summary>
    private const string Library = "httpasm";

    /// <summary>The C ABI version this assembly was written against (httpasm_abi_version(), HTTPASM_ABI_VERSION: 0
    /// before the first release, when any change may break the ABI).</summary>
    internal const uint AbiVersion = 0;

    /// <summary>httpasm_struct_size's ids of the structures mirrored above (httpasm.h's list).</summary>
    internal const uint StructField = 1, StructRequest = 2, StructH1Limits = 3, StructResponseHead = 5,
                        StructServerOptions = 7, StructClientResponse = 9, StructTlsClientConfig = 34,
                        StructTlsClientOptions = 38, StructTrustStore = 59, StructAddress = 87, StructQuicConfig = 89,
                        StructUpstreamMember = 99, StructUpstreamOptions = 100, StructAltSvc = 105;

    /// <summary>(C1) HTTPASM_UPSTREAM_MEMBER_TLS: a member spoken to over TLS (the upstream's
    /// <see cref="HttpAsmUpstreamOptions.Tls"/> configuration).</summary>
    internal const uint UpstreamMemberTls = 1;

    /// <summary>(C3c) HTTPASM_UPSTREAM_MEMBER_H2C: a member spoken to in HTTP/2 - in the clear by prior knowledge, or with
    /// <see cref="UpstreamMemberTls"/> over TLS alone (the configuration must offer h2; a server choosing anything else
    /// fails the request, -EPROTO).</summary>
    internal const uint UpstreamMemberH2c = 2;

    /// <summary>(C4a) HTTPASM_UPSTREAM_MEMBER_H3: a member spoken to in HTTP/3 over QUIC (the upstream's
    /// <see cref="HttpAsmUpstreamOptions.Quic"/> configuration) - alone, or (C4c) beside <see cref="UpstreamMemberTls"/>
    /// raced against what TLS over TCP chooses, or with <see cref="UpstreamMemberH2c"/> too against HTTP/2 alone.</summary>
    internal const uint UpstreamMemberH3 = 4;

    /// <summary>(C4d) HTTPASM_TLS_QUIC: a TLS configuration for QUIC's handshake (RFC 9001), which no connection over TCP
    /// may use, nor QUIC one without it.</summary>
    internal const uint TlsQuic = 32768;

    /// <summary>(C1) HTTPASM_UPSTREAM_FAIL_FAST: a failed dial - a connect refused or timed out, a TLS handshake cut
    /// short or timed out - fails its request at once with its own error, and no member rests: a client's semantics
    /// (as .NET's handler fails a request whose connect failed, and dials again for the next), where the upstream's
    /// default is a proxy's (the member rests, the request waits for another).</summary>
    internal const uint UpstreamFailFast = 1;

    /// <summary>(C3c) HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS: .NET's EnableMultipleHttp2Connections - the requests
    /// past an HTTP/2 server's MAX_CONCURRENT_STREAMS open another connection on the worker (within max_connections)
    /// instead of waiting for a stream.</summary>
    internal const uint UpstreamMultipleHttp2Connections = 2;

    /// <summary>(C3c) HTTPASM_UPSTREAM_PING_ALWAYS: .NET's HttpKeepAlivePingPolicy.Always, its default - an HTTP/2
    /// connection pings while idle too (with <see cref="HttpAsmUpstreamOptions.PingDelayMs"/> set); without it
    /// (WithActiveRequests), only while a stream is open.</summary>
    internal const uint UpstreamPingAlways = 4;

    /// <summary>(C3c) HTTPASM_UPSTREAM_ONE_WORKER: every post of the upstream goes to one worker (a turn taken at its
    /// creation), so its HTTP/2 connections are one per origin, as .NET's handler keeps them, rather than one per
    /// worker - the workers engine's default since C3e's measurement
    /// (<see cref="HttpAsmClientOptions.Http2ConnectionPerWorker"/> turns it off).</summary>
    internal const uint UpstreamOneWorker = 8;

    /// <summary>(C4a) HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS: .NET's EnableMultipleHttp3Connections - the requests past
    /// the streams an HTTP/3 server allows open another connection on the worker (within max_connections) instead of
    /// waiting for one.</summary>
    internal const uint UpstreamMultipleHttp3Connections = 16;

    /// <summary>(C4e) HTTPASM_UPSTREAM_NO_RESUMPTION: .NET's AllowTlsResume, false - an HTTP/3 member's connections keep nothing of
    /// what their server gives them for later ones (tickets, address tokens), and each handshake is a full one.</summary>
    internal const uint UpstreamNoResumption = 32;

    /// <summary>(C4e) HTTPASM_UPSTREAM_EARLY_DATA: safe requests without content that wait for an HTTP/3 connection to resume go in its
    /// early data (<see cref="HttpAsmClientOptions.EnableEarlyData"/>). Footgun: early data can be replayed.</summary>
    internal const uint UpstreamEarlyData = 64;

    /// <summary>(C5) HTTPASM_ERROR_CONNECT: a failed dial's errno as the workers tell it, -(this + the errno), which without it is that of a connection that was open. The blocking client's own
    /// connect returns the errno alone (<see cref="Internal.Errors.OfDial"/>).</summary>
    internal const int ErrorConnect = 0x8000;

    /// <summary>(C5) HTTPASM_ERROR_STREAM_RESET, HTTPASM_ERROR_CONNECTION_ENDED and HTTPASM_ERROR_PROTOCOL: whose error code ended a request over HTTP/2 or HTTP/3, the code added - the server's for the stream or for the
    /// connection, or the one it was told as it broke a rule. No other error is as large (<see cref="Internal.ProtocolErrors"/>).</summary>
    internal const int ErrorStreamReset = 0x100000, ErrorConnectionEnded = 0x200000, ErrorProtocol = 0x300000;

    /// <summary>(C5) HTTPASM_ERROR_CODE_OTHER: the code's bits in one of those, and what they are for a code that has no room there: a server's own, for no RFC has one so large.</summary>
    internal const int ErrorCodeOther = 0x7FFF;

    /// <summary>(C1) HTTPASM_ERROR_TLS_ALERT: a TLS failure as an error code, -(this + the alert's description
    /// [+ <see cref="ErrorTlsPeer"/>]).</summary>
    internal const int ErrorTlsAlert = 0x1000;

    /// <summary>(C1) HTTPASM_ERROR_TLS_PEER: added when the server sent the alert (it refused something of ours)
    /// rather than our engine (which refused the server's certificate or records).</summary>
    internal const int ErrorTlsPeer = 0x0100;

    /// <summary>HTTPASM_ERROR_HEAD_TOO_LARGE: a rule's number, for an answer whose head passes the library's limit.</summary>
    internal const int ErrorHeadTooLarge = 13;

    /// <summary>HTTPASM_ERROR_TOO_MANY_FIELDS: likewise, for one with too many fields.</summary>
    internal const int ErrorTooManyFields = 14;

    /// <summary>HTTPASM_ERROR_PEER_FIELD_LIMIT: a request that was not sent, for its fields come to more than its server said that it takes (<see cref="UpstreamFieldLimit"/>).</summary>
    internal const int ErrorPeerFieldLimit = 43;

    /// <summary>HTTPASM_SERVER_URING: every worker on its own io_uring (epoll when the kernel refuses).</summary>
    internal const ushort ServerUring = 0x0001;

    /// <summary>HTTPASM_SERVER_NO_LISTEN: a server that opens no listener - its workers carry posted upstream requests
    /// alone (httpasm_upstream_post); M5's client engine.</summary>
    internal const ushort ServerNoListen = 0x0040;

    /// <summary>HTTPASM_METHOD_* ids the writer and the response parser take (HEAD and CONNECT decide a response's
    /// framing).</summary>
    internal const ushort MethodGet = 1, MethodHead = 2, MethodPost = 3, MethodPut = 4, MethodDelete = 5,
                          MethodConnect = 6, MethodOptions = 7, MethodTrace = 8, MethodPatch = 9;

    /// <summary>HTTPASM_REQUEST_* flags the writer reads.</summary>
    internal const uint RequestContentLength = 0x0002, RequestChunked = 0x0004, RequestExpectContinue = 0x0008,
                        RequestClose = 0x0080;

    /// <summary>HTTPASM_TARGET_ORIGIN: "/path?query".</summary>
    internal const byte TargetOrigin = 1;

    /// <summary>HTTPASM_RESPONSE_HEAD_* flags: how a response's body is framed and whether its connection stays.</summary>
    internal const uint HeadContentLength = 0x0001, HeadChunked = 0x0002, HeadUntilClose = 0x0004,
                        HeadNoBody = 0x0008, HeadTunnel = 0x0010, HeadKeepAlive = 0x0020;

    /// <summary>The C ABI's version; a binding written for another refuses to run.</summary>
    /// <returns>The version of the loaded library.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_abi_version")]
    [SuppressGCTransition]
    internal static partial uint AbiVersionOfLibrary();

    /// <summary>The size of one of the ABI's structures, to check these mirrors against.</summary>
    /// <param name="which">The structure's id.</param>
    /// <returns>Its size in octets, or 0 for an unknown id.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_struct_size")]
    [SuppressGCTransition]
    internal static partial uint StructSize(uint which);

    /// <summary>(C5) Makes a blocking HTTP/1.1 client without a connection: <see cref="ClientOpen"/> gives it its one. Two steps, so that there is a client to cancel while it connects.</summary>
    /// <returns>The client, <see cref="ClientClose"/>'s to free; 0: no memory.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_create")]
    internal static partial nint ClientCreate();

    /// <summary>
    /// (C5) Connects a blocking client of <see cref="ClientCreate"/>'s to an address, IPv4 or IPv6, and its port - over TLS with a configuration: the whole handshake too, the server's chain validated by the
    /// configuration's trust store against the options' reference identity.
    /// </summary>
    /// <param name="client">The client, not opened before.</param>
    /// <param name="address">The address and port (read during the call only).</param>
    /// <param name="timeoutMilliseconds">Bounds the connect, each wait of the handshake and, until <see cref="ClientTimeout"/> says otherwise, every later read and write; 0: none.</param>
    /// <param name="config">The TLS configuration, initialized and kept by pointer for the client's life; null: in the clear.</param>
    /// <param name="options">The connection's TLS options (read during the call), or null.</param>
    /// <returns>0; -errno; -EPROTO (the server chose another protocol than http/1.1); the TLS failure, -(HTTPASM_ERROR_TLS_ALERT + alert [+ HTTPASM_ERROR_TLS_PEER]); -ECANCELED
    /// (<see cref="ClientCancel"/>). After a failure the client is good for <see cref="ClientClose"/> alone.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_open")]
    internal static partial int ClientOpen(nint client, HttpAsmAddress* address, uint timeoutMilliseconds,
                                           HttpAsmTlsClientConfig* config, HttpAsmTlsClientOptions* options);

    /// <summary>(C5) From any thread: what another thread waits for in a call on this client ends, and every later call on it, each with -ECANCELED.</summary>
    /// <param name="client">The client. Footgun: never one that is being closed, or was.</param>
    /// <returns>0 (a QUIC client's -EOPNOTSUPP: there is none here).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_cancel")]
    internal static partial int ClientCancel(nint client);

    /// <summary>(C5) What each later wait of a connected client may take, in the place of what <see cref="ClientOpen"/> gave the connect.</summary>
    /// <param name="client">The client, connected.</param>
    /// <param name="timeoutMilliseconds">The bound; 0: none.</param>
    /// <returns>0; -ENOTCONN, or the socket's own -errno.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_timeout")]
    internal static partial int ClientTimeout(nint client, uint timeoutMilliseconds);

    /// <summary>(C5) Bounds each later request of a client: past either bound the send fails, and its connection is closed.</summary>
    /// <param name="client">The client.</param>
    /// <param name="maxResponse">The most octets of an answer, its head and a chunked body's framing with them: -EMSGSIZE past it, at once where a Content-Length says so; 0: none.</param>
    /// <param name="totalMilliseconds">The time for the whole of it, request and answer: -ETIMEDOUT; 0: none.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_client_limit")]
    internal static partial void ClientLimit(nint client, nuint maxResponse, uint totalMilliseconds);

    /// <summary>(C5) Writes a request's head as HTTP/1.1 has it, for what it says of a request that no rule allows (<see cref="Internal.RequestScratch.IsRefused"/>).</summary>
    /// <param name="head">Where it goes.</param>
    /// <param name="capacity">The room there.</param>
    /// <param name="request">The request.</param>
    /// <returns>The head's length; 0: there is too little room; -HTTPASM_ERROR_*: the rule that it breaks.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_write_request")]
    internal static partial long H1WriteRequest(byte* head, nuint capacity, HttpAsmRequest* request);

    /// <summary>Sends a request and reads its final response whole on a blocking client.</summary>
    /// <param name="client">The client.</param>
    /// <param name="request">The request (the writer's framing: Content-Length from the body).</param>
    /// <param name="body">The body's octets, or null.</param>
    /// <param name="length">Their count.</param>
    /// <param name="response">The response, its pointers into the client's buffer until its next call.</param>
    /// <returns>0; -(HTTPASM_ERROR_RULE + rule) for a refused request or an invalid response; -errno for I/O;
    /// -ENOTCONN once the connection is closed; -ECANCELED once <see cref="ClientCancel"/> was called.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_send")]
    internal static partial int ClientSend(nint client, HttpAsmRequest* request, byte* body, nuint length,
                                           HttpAsmClientResponse* response);

    /// <summary>Closes a blocking client's connection and frees it; 0 does nothing.</summary>
    /// <param name="client">The client.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_client_close")]
    internal static partial void ClientClose(nint client);

    /// <summary>A server with these options, not started.</summary>
    /// <param name="options">The options; copied.</param>
    /// <param name="error">-errno on failure.</param>
    /// <returns>The server, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_create")]
    internal static partial nint ServerCreate(HttpAsmServerOptions* options, int* error);

    /// <summary>Starts the workers (and, for a listening server, opens the listeners).</summary>
    /// <param name="server">The server.</param>
    /// <returns>0, or -errno.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_start")]
    internal static partial int ServerStart(nint server);

    /// <summary>
    /// Stops the workers and returns once every one has exited: requests on their way finish within the stop's grace
    /// (5 s), the rest end with -ECANCELED in their done(), and a post racing the stop is either refused (-ECANCELED,
    /// nothing posted) or ends in done() - never lost. The server stays allocated, so a post that comes later is
    /// refused rather than reading freed memory: the step a client takes before waiting for its posters to leave and
    /// destroying the server.
    /// </summary>
    /// <param name="server">The server; a server not running is left as it is.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_server_stop")]
    internal static partial void ServerStop(nint server);

    /// <summary>Stops and frees the server: requests in flight end (an upstream request still waiting gets
    /// -ECANCELED in its done()). No call may use the server during or after it.</summary>
    /// <param name="server">The server; 0 does nothing.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_server_destroy")]
    internal static partial void ServerDestroy(nint server);

    /// <summary>An upstream with these settings, shared by every worker.</summary>
    /// <param name="options">The members and settings.</param>
    /// <param name="error">-EINVAL or -ENOMEM on failure.</param>
    /// <returns>The upstream, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_create")]
    internal static partial nint UpstreamCreate(HttpAsmUpstreamOptions* options, int* error);

    /// <summary>Releases the caller's reference to an upstream; it goes once no worker holds it.</summary>
    /// <param name="upstream">The upstream; 0 does nothing.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_destroy")]
    internal static partial void UpstreamDestroy(nint upstream);

    /// <summary>(C5) Whether anything but the caller's own reference holds an upstream: a worker with a connection of it or a request for it, a post on its way there. One that nobody can post to any more, and that says no here, goes at
    /// <see cref="UpstreamDestroy"/> there and then, and what its options named by pointer may go behind it.</summary>
    /// <param name="upstream">The upstream, not destroyed.</param>
    /// <returns>1 or 0; a 0 holds until something is posted to it.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_in_use")]
    internal static partial int UpstreamInUse(nint upstream);

    /// <summary>(C5) How large a request's fields a member's server takes, as its last connection heard: each one's name and value and 32 octets more.</summary>
    /// <param name="upstream">The upstream, not destroyed.</param>
    /// <param name="member">Which member.</param>
    /// <returns>The octets; <see cref="ulong.MaxValue"/> where none said so.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_field_limit")]
    internal static partial ulong UpstreamFieldLimit(nint upstream, uint member);

    /// <summary>(C5) From now on no connection of an upstream is kept: those that idle close, each other one once its requests are over; requests go on, and more may be posted, each over a new connection. There is no way back.</summary>
    /// <param name="server">The server, whose workers are woken to do it now; 0: each does it at its next turn, whenever that comes.</param>
    /// <param name="upstream">The upstream, not destroyed.</param>
    /// <returns>0; -EINVAL for no upstream.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_retire")]
    internal static partial int UpstreamRetire(nint server, nint upstream);

    /// <summary>
    /// (C4d) Where a raced member's HTTP/3 is, said by the handler: at an address, for the alternative's lifetime - its answer
    /// to on_alternative, from any thread. The next request starts a dial there in the background; TLS goes on asking for
    /// the origin's name and judging the certificate by it.
    /// </summary>
    /// <param name="upstream">The upstream, not destroyed.</param>
    /// <param name="member">The member's index.</param>
    /// <param name="alternative">The alternative, or null with <paramref name="address"/>: there is none any more.</param>
    /// <param name="address">Where its host resolved to, with its port.</param>
    /// <returns>0; -EINVAL (a member that is not raced, a protocol other than "h3", a port of 0).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_alternative")]
    internal static partial int UpstreamAlternative(nint upstream, uint member, HttpAsmAltSvc* alternative, HttpAsmAddress* address);

    /// <summary>(C4d) The machine's network changed: the upstream forgets the alternatives that do not persist and every failure
    /// it remembers (RFC 7838 2.2). Open connections stay. From any thread.</summary>
    /// <param name="upstream">The upstream, not destroyed.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_network_changed")]
    internal static partial void UpstreamNetworkChanged(nint upstream);

    /// <summary>(C4d) Fills a QUIC configuration with the library's own choices for an HTTP/3 client, and checks it.</summary>
    /// <param name="config">The configuration.</param>
    /// <param name="tls">The TLS configuration, initialized with <see cref="TlsQuic"/>; kept by pointer.</param>
    /// <returns>0, or -1 (a TLS configuration not made for QUIC).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_config_h3_client")]
    internal static partial int QuicConfigH3Client(HttpAsmQuicConfig* config, HttpAsmTlsClientConfig* tls);

    /// <summary>(C4d) Checks a QUIC configuration a field of which changed, and works out again what follows from it.</summary>
    /// <param name="config">The configuration.</param>
    /// <returns>0, or -1 (a value the library does not take).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_config_init")]
    internal static partial int QuicConfigInit(HttpAsmQuicConfig* config);

    /// <summary>
    /// (C1) Ends a posted request early, from any thread: the worker holding the request whose done() would get this
    /// context drops it from its wait for a connection or closes the connection it is on, then calls done() with
    /// -ECANCELED - after which a lent body may go. A request already answered is left as it is. The context is the
    /// key: reuse it only once done() ran and the last cancel for it returned.
    /// </summary>
    /// <param name="server">The server the request was posted to.</param>
    /// <param name="context">The request's done() context.</param>
    /// <returns>0; -EINVAL; -ECANCELED (the server is not running: the stop ends every request itself); -ENOMEM
    /// (nothing done: the request goes on to its own end).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_cancel")]
    internal static partial int UpstreamCancel(nint server, nint context);

    /// <summary>(M5's client, C2) HTTPASM_UPSTREAM_STREAM_PULL: the body pulled into buffers <see cref="UpstreamRead"/>
    /// lends; without it, pushed to on_body as the worker decodes it.</summary>
    internal const uint StreamPull = 1;

    /// <summary>(C2) HTTPASM_UPSTREAM_STREAM_LENT: the request's body lent until the answer's head (or the request's
    /// failure before it), as httpasm_upstream_post_borrowed lends it until done() - read from the caller's memory by
    /// every attempt, a retry included.</summary>
    internal const uint StreamLent = 2;

    /// <summary>
    /// (C2) httpasm_upstream_post whose answer streams - the handler's one post since C2's measurement (2026-12-18)
    /// removed the whole path, httpasm_upstream_post and _post_borrowed, which the library keeps: head() on the
    /// worker as soon as the answer's head is whole -
    /// (context, the stream, the response, 0) with the body still on its way, or (context, NULL, the whole response, 0)
    /// when it came whole, or (context, NULL, NULL, error) - then the body to on_body: pushed as decoded (a nonzero return
    /// pauses until httpasm_upstream_resume, which the handler does not bind: it pulls every body) or pulled one
    /// <see cref="UpstreamRead"/> at a time. A failure, a cancel (<see cref="UpstreamCancel"/> with the context), a
    /// drain's outcome (<see cref="UpstreamDrain"/>) or the stop ends it with that status in on_body; nothing follows a
    /// final status, and no read or drain may follow one (the record is freed with it).
    /// </summary>
    /// <param name="server">A started server.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="request">The request (the writer's framing); may go on return.</param>
    /// <param name="body">The body's octets: copied, or (<see cref="StreamLent"/>) lent until head() - pinned until
    /// then; or null.</param>
    /// <param name="length">Their count.</param>
    /// <param name="flags"><see cref="StreamPull"/>, <see cref="StreamLent"/>.</param>
    /// <param name="head">void (*)(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *, int).</param>
    /// <param name="onBody">int (*)(void *context, const uint8_t *octets, size_t length, int status): status 0 more,
    /// 1 the end, &lt; 0 the failure.</param>
    /// <param name="context">Both callbacks' first argument, and the cancel's key.</param>
    /// <returns>0 (head() will be called exactly once); -EINVAL (a NULL argument or callback, an unknown flag, a body
    /// pointer missing for its length); -ECANCELED (the server is not running, or the worker in turn has ended:
    /// nothing posted); -(HTTPASM_ERROR_RULE + a rule) (the writer refused the request: nothing posted); -ENOMEM. Every refusal leaves
    /// head() uncalled.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_post_streamed")]
    internal static partial int UpstreamPostStreamed(nint server, nint upstream, HttpAsmRequest* request, byte* body, nuint length,
                                                     uint flags, nint head, nint onBody, nint context);

    /// <summary>(C2) Lends a buffer for a pulled body's next octets: on_body then gets them on the worker, octets this
    /// buffer - (C5) all that one turn of the connection brings, at least one, or status 1 at the end, or the failure, which
    /// comes alone: what the connection brought before it was the read's before; with <see cref="ReadFill"/>
    /// only once it is full, the body ended or it failed. One read at a time; the buffer stays pinned until on_body
    /// returns; never after the final status.</summary>
    /// <param name="server">The server the request was posted to.</param>
    /// <param name="stream">The stream head() gave.</param>
    /// <param name="buffer">The buffer.</param>
    /// <param name="capacity">Its room (at least 1).</param>
    /// <param name="flags"><see cref="ReadFill"/>, or 0.</param>
    /// <returns>0; -EINVAL (a NULL argument, a capacity of 0, a flag not known, a pushed stream); -EBUSY (a read already
    /// on its way); -ECANCELED (the worker ended).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_read")]
    internal static partial int UpstreamRead(nint server, nint stream, byte* buffer, nuint capacity, uint flags);

    /// <summary>(C2) HTTPASM_UPSTREAM_READ_FILL: a read answered only once its buffer is full, the body ended or it
    /// failed - a whole body (up to the buffer) in one hand-off from the worker.</summary>
    internal const uint ReadFill = 1;

    /// <summary>(C2: the owner's pick of 2026-12-18, "Drain, then reuse") Gives a body up before its end: its worker
    /// reads the rest and drops it - no more than max of its octets, within timeoutMs - and keeps the connection;
    /// on_body's final status is 1 then, else the failure that closed the connection (-EMSGSIZE past max, -ECANCELED for
    /// a body the close delimits or a read taken and not answered, -ETIMEDOUT). Never after the final status; no call
    /// on the stream after it.</summary>
    /// <param name="server">The server the request was posted to.</param>
    /// <param name="stream">The stream head() gave.</param>
    /// <param name="max">The most of the body's octets dropped (framing and TLS records not counted).</param>
    /// <param name="timeoutMs">The drain's window, ms, from the worker's taking it.</param>
    /// <returns>0; -EINVAL (a NULL argument); -EBUSY (a read posted and not taken yet); -ECANCELED (the worker
    /// ended).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_drain")]
    internal static partial int UpstreamDrain(nint server, nint stream, nuint max, uint timeoutMs);

    /// <summary>(C5) The trailer fields behind a streamed body, asked for inside on_body's call with status 1 and nowhere else: the stream is freed once that call returned, and a question that comes later reads freed
    /// memory. Whoever keeps a field copies it there.</summary>
    /// <param name="stream">The stream head() gave.</param>
    /// <param name="count">How many came: 0 without any.</param>
    /// <returns>The records, valid until on_body returns; null where none came, or before the body's end.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_trailers")]
    [SuppressGCTransition]
    internal static partial HttpAsmField* UpstreamTrailers(nint stream, uint* count);

    /// <summary>(C2: the owner's pick of 2026-12-18, "The rest of C2") HTTPASM_UPSTREAM_PIECE_LAST: the upload's body
    /// ends with this piece (any length, 0 too).</summary>
    internal const uint PieceLast = 1;

    /// <summary>(C2) HTTPASM_UPSTREAM_LENGTH_UNKNOWN: <see cref="UpstreamPostUpload"/>'s length for a body that goes
    /// chunked ((size_t)-1; a field, as nuint's largest value is no compile-time constant).</summary>
    internal static readonly nuint LengthUnknown = nuint.MaxValue;

    /// <summary>
    /// (C2) <see cref="UpstreamPostStreamed"/> whose request body follows the post in pieces (<see cref="UpstreamSend"/>):
    /// framed by its length (the pieces must add up to it, else -EMSGSIZE) or chunked (<see cref="LengthUnknown"/>);
    /// *stream is the upload's handle at once, and the one head() names when the answer streams. The worker writes the
    /// head when it has a connection, each piece as it comes, and reads the answer once the last one left; a failure
    /// gives the pieces it holds back (on_sent, the status) before head() hears it.
    /// </summary>
    /// <param name="server">A started server.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="request">The request (its framing the library's); may go on return.</param>
    /// <param name="length">The body's length, or <see cref="LengthUnknown"/>.</param>
    /// <param name="flags"><see cref="StreamPull"/> for the answer's body, or 0.</param>
    /// <param name="head">head(), as <see cref="UpstreamPostStreamed"/>'s.</param>
    /// <param name="onBody">on_body, as <see cref="UpstreamPostStreamed"/>'s.</param>
    /// <param name="onSent">void (*)(void *context, httpasm_upstream_piece *, int status): a lent piece given back.</param>
    /// <param name="context">The callbacks' first argument, and the cancel's key.</param>
    /// <param name="stream">Where the upload's handle goes; NULL unless 0 is returned.</param>
    /// <returns>0 (head() will be called exactly once); -EINVAL; -ECANCELED (not running); -(HTTPASM_ERROR_RULE + a rule); -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_post_upload")]
    internal static partial int UpstreamPostUpload(nint server, nint upstream, HttpAsmRequest* request, nuint length, uint flags,
                                                   nint head, nint onBody, nint onSent, nint context, nint* stream);

    /// <summary>(C2) Lends an upload's next piece: written in the order sent; on_sent gives it back exactly once. Never
    /// after the upload's final status.</summary>
    /// <param name="server">The server the upload was posted to.</param>
    /// <param name="stream">The upload's handle.</param>
    /// <param name="piece">The piece (it and its octets kept until on_sent).</param>
    /// <returns>0; -EINVAL (a bad piece or stream); -ECANCELED (the worker ended).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_send")]
    internal static partial int UpstreamSend(nint server, nint stream, HttpAsmUploadPiece* piece);

    /// <summary>(C1) Checks a TLS client configuration and fills its "out" fields (no key, so no chain).</summary>
    /// <param name="config">The configuration, its "in" fields set.</param>
    /// <param name="chain">Our certificates; null (none).</param>
    /// <param name="lengths">Their octets; null.</param>
    /// <param name="count">0.</param>
    /// <param name="buffer">Our Certificate message's room; unused without a key.</param>
    /// <param name="capacity">Its octets.</param>
    /// <returns>0; -1 for a field the engine refuses; -2, -3 only with a key (never here).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_client_config_init")]
    internal static partial int TlsClientConfigInit(HttpAsmTlsClientConfig* config, byte** chain, nuint* lengths, nuint count,
                                                    byte* buffer, nuint capacity);

    /// <summary>(C1) The system's trust anchors (the distributions' bundles; SSL_CERT_FILE and SSL_CERT_DIR choose
    /// instead when set), read from disk on every call - the handler calls it once per engine.</summary>
    /// <param name="error">0, or -1 (a bundle's PEM is malformed), -3 (nothing read), -5 (memory).</param>
    /// <returns>The store (httpasm_trust_store, malloc'd: <see cref="TrustStoreFree"/>), or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_load_system")]
    internal static partial nint TrustStoreLoadSystem(int* error);

    /// <summary>(C1) Frees a store the library allocated; 0 does nothing. Never a store over the caller's room.</summary>
    /// <param name="store">The store.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_free")]
    internal static partial void TrustStoreFree(nint store);

    /// <summary>(C1) The room a store of <paramref name="anchors"/> certificates of <paramref name="derOctets"/> in all
    /// needs.</summary>
    /// <param name="anchors">The certificates.</param>
    /// <param name="derOctets">Their DER's octets in all.</param>
    /// <returns>The capacity; nuint.MaxValue when it passes 64 bits.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_room")]
    [SuppressGCTransition]
    internal static partial nuint TrustStoreRoom(nuint anchors, nuint derOctets);

    /// <summary>(C1) An empty store over the caller's room, which must outlive it.</summary>
    /// <param name="store">The store's own structure (httpasm_struct_size(59) octets).</param>
    /// <param name="room">The room.</param>
    /// <param name="capacity">Its octets.</param>
    /// <returns>0; -1 when the room does not hold the index.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_init")]
    internal static partial int TrustStoreInit(nint store, byte* room, nuint capacity);

    /// <summary>(C1) Adds one certificate's DER as an anchor, copied into the room.</summary>
    /// <param name="store">The store.</param>
    /// <param name="der">The certificate.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>1 (added); 0 (held already); -1 (no anchor: it does not read, or its key is of no kind the library
    /// verifies with); -2 (the room is full).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_add")]
    internal static partial int TrustStoreAdd(nint store, byte* der, nuint length);

    /// <summary>Whether this process may call the library at all: Linux on x64, the only build there is.</summary>
    internal static bool IsSupported => OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64;

    /// <summary>The end of a message for a process that the library does not run in: where that process is, and what to use there instead. A browser is told something
    /// else than every other system, for .NET has no <see cref="SocketsHttpHandler"/> in one: it throws the same exception there, and until 2027-01-02 our messages sent people to it.</summary>
    /// <param name="instead">What to use on a system that has sockets, as the end of a sentence: "use SocketsHttpHandler here".</param>
    /// <param name="inBrowser">What to use in a browser, in the same way. It has to be something that works over the browser's own fetch, as .NET's default handler does.</param>
    /// <returns>The message's end, with its full stop.</returns>
    internal static string Elsewhere(string instead, string inBrowser) => OperatingSystem.IsBrowser()
        ? $"this is a browser: {inBrowser}."
        : $"this is {RuntimeInformation.OSDescription} on {RuntimeInformation.ProcessArchitecture}: {instead}.";

    /// <summary>Refuses a library whose ABI version or structures differ from these mirrors. Called once, before a
    /// handler's first native call; a mismatch would otherwise be read as garbage.</summary>
    /// <exception cref="InvalidOperationException">The library's ABI version, or one mirrored structure's size, is
    /// not this assembly's - the message names the library to rebuild against.</exception>
    internal static void CheckLayouts()
    {
        if (AbiVersionOfLibrary() != AbiVersion)
            throw new InvalidOperationException(
                $"libhttpasm.so's C ABI version is {AbiVersionOfLibrary()}, HttpAsm.Net.Http was built for {AbiVersion}: use the library this package ships.");
        Check(StructField, sizeof(HttpAsmField), nameof(HttpAsmField));
        Check(StructRequest, sizeof(HttpAsmRequest), nameof(HttpAsmRequest));
        Check(StructH1Limits, sizeof(HttpAsmH1Limits), nameof(HttpAsmH1Limits));
        Check(StructResponseHead, sizeof(HttpAsmResponseHead), nameof(HttpAsmResponseHead));
        Check(StructClientResponse, sizeof(HttpAsmClientResponse), nameof(HttpAsmClientResponse));
        Check(StructServerOptions, sizeof(HttpAsmServerOptions), nameof(HttpAsmServerOptions));
        Check(StructAddress, sizeof(HttpAsmAddress), nameof(HttpAsmAddress));
        Check(StructUpstreamMember, sizeof(HttpAsmUpstreamMember), nameof(HttpAsmUpstreamMember));
        Check(StructUpstreamOptions, sizeof(HttpAsmUpstreamOptions), nameof(HttpAsmUpstreamOptions));
        Check(StructUpstreamProxy, sizeof(HttpAsmUpstreamProxy), nameof(HttpAsmUpstreamProxy));
        Check(StructTlsClientConfig, sizeof(HttpAsmTlsClientConfig), nameof(HttpAsmTlsClientConfig));
        Check(StructTlsClientOptions, sizeof(HttpAsmTlsClientOptions), nameof(HttpAsmTlsClientOptions));
        Check(StructQuicConfig, sizeof(HttpAsmQuicConfig), nameof(HttpAsmQuicConfig));
        Check(StructAltSvc, sizeof(HttpAsmAltSvc), nameof(HttpAsmAltSvc));
        Check(StructDecoderIo, sizeof(HttpAsmDecoderIo), nameof(HttpAsmDecoderIo));
        Check(StructRedirect, sizeof(HttpAsmRedirect), nameof(HttpAsmRedirect));
        Check(StructCookieRequest, sizeof(HttpAsmCookieRequest), nameof(HttpAsmCookieRequest));
        Check(StructCookie, sizeof(HttpAsmStoredCookie), nameof(HttpAsmStoredCookie));
        Check(StructCookiesOptions, sizeof(HttpAsmCookiesOptions), nameof(HttpAsmCookiesOptions));
        Check(StructContentHash, sizeof(HttpAsmContentHash), nameof(HttpAsmContentHash));
        Check(StructChallenge, sizeof(HttpAsmChallenge), nameof(HttpAsmChallenge));
        Check(StructAuthParam, sizeof(HttpAsmAuthParam), nameof(HttpAsmAuthParam));
        Check(StructDigestRequest, sizeof(HttpAsmDigestRequest), nameof(HttpAsmDigestRequest));

        // One structure's mirror against the library's own size for it.
        static void Check(uint id, int managed, string name)
        {
            var native = StructSize(id);
            if (native != (uint)managed)
                throw new InvalidOperationException(
                    $"libhttpasm.so's {name} is {native} octets, HttpAsm.Net.Http's mirror {managed}: use the library this package ships.");
        }
    }
}
