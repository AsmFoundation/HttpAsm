using System.Net;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace HttpAsm.AspNetCore.Kestrel.Interop;

/// <summary>
/// One field line as libhttpasm.so hands it over and takes it back (httpasm.h's httpasm_field, 32
/// octets): pointers into the request's or the caller's memory, not NUL-terminated.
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
/// One request's head as every HTTP version presents it (httpasm.h's httpasm_request, 96 octets).
/// Its pointers stay valid until the request's exchange is answered.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmRequest
{
    /// <summary>The method's octets.</summary>
    public byte* Method;
    /// <summary>The request-target (HTTP/1.1) or :path (HTTP/2).</summary>
    public byte* Target;
    /// <summary>Host's value, an absolute- or authority-form target's authority, or :authority; null if none.</summary>
    public byte* Authority;
    /// <summary>An absolute-form target's scheme, or :scheme; null if none.</summary>
    public byte* Scheme;
    /// <summary>The request's fields, <see cref="FieldCount"/> of them.</summary>
    public HttpAsmField* Fields;
    /// <summary>The body's length, with HTTPASM_REQUEST_CONTENT_LENGTH.</summary>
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
    /// <summary>HTTPASM_REQUEST_* flags.</summary>
    public uint Flags;
    /// <summary>HTTP/1.x: the head's octets.</summary>
    public uint HeadLength;
    /// <summary>HTTPASM_METHOD_*, 0 for any other method.</summary>
    public ushort MethodId;
    /// <summary>10, 11 or 20.</summary>
    public byte Version;
    /// <summary>HTTPASM_TARGET_*.</summary>
    public byte TargetForm;
    /// <summary>HTTPASM_ERROR_* when parsing failed, else 0.</summary>
    public ushort Error;
    /// <summary>Zero.</summary>
    public ushort Reserved0;
    /// <summary>Zero.</summary>
    public uint Reserved1;
    /// <summary>Zero.</summary>
    public ulong Reserved2;
}

/// <summary>
/// A socket address as libhttpasm.so has it everywhere (httpasm.h's httpasm_address, 24 octets): here the client's end of a request's
/// connection. All zero is no address.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmAddress
{
    /// <summary>2 (AF_INET) or 10 (AF_INET6), as Linux numbers them; 0: no address.</summary>
    public ushort Family;
    /// <summary>The port, in host byte order.</summary>
    public ushort Port;
    /// <summary>The interface of a link-local IPv6 address; 0 for any other.</summary>
    public uint ScopeId;
    /// <summary>The address in network byte order; an IPv4 one's are the first four octets.</summary>
    public fixed byte Address[16];

    /// <summary>The address as .NET has it, a new object each time.</summary>
    /// <returns>The address; null where there is none.</returns>
    internal readonly IPAddress? ToIPAddress()
    {
        fixed (byte* octets = Address)
            return Family switch
            {
                2 => new IPAddress(new ReadOnlySpan<byte>(octets, 4)),
                10 => new IPAddress(new ReadOnlySpan<byte>(octets, 16), ScopeId),
                _ => null,
            };
    }
}

/// <summary>What a request's head may take, and the parts of it (httpasm_h1_limits, 32 octets); a zero takes its default, which for a part is no limit.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HttpAsmH1Limits
{
    /// <summary>The head's octets; default 65536 (431 beyond).</summary>
    public uint MaxHead;
    /// <summary>The request-target's octets; default 8192 (414 beyond).</summary>
    public uint MaxTarget;
    /// <summary>Header lines; default 128 (431 beyond). <see cref="Native.MostFields"/> at the most, or the library refuses to make the server.</summary>
    public uint MaxFields;
    /// <summary><see cref="Native.H1RawTargets"/> in a server's options, or 0; the library refuses to make a server with any other.</summary>
    public uint Flags;
    /// <summary>The request line's octets, its CRLF counted (414 beyond). Over HTTP/2 and HTTP/3: the method's, the scheme's, the authority's and the path's together.</summary>
    public uint MaxLine;
    /// <summary>The octets of all header lines together, their CRLFs counted, and the trailers' with them (431 beyond). Over HTTP/2 and HTTP/3: those of all names and values, which clients are told as well; the trailers' by themselves.</summary>
    public uint MaxSection;
    /// <summary>HTTP/2: the octets of one name, or of one value (431 beyond).</summary>
    public uint MaxHttp2Field;
    /// <summary>The same over HTTP/3.</summary>
    public uint MaxHttp3Field;
}

/// <summary>What one HTTP/2 connection may take (httpasm_h2_limits, 32 octets): what the server tells its clients, and holds them to. A zero takes the library's default, which is not always Kestrel's.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HttpAsmH2Limits
{
    /// <summary>Requests that a client may have open at once; default 100. One beyond is refused with REFUSED_STREAM.</summary>
    public uint MaxStreams;
    /// <summary>Octets of content that it may send ahead on one stream; default 262144.</summary>
    public uint StreamWindow;
    /// <summary>The same for a connection's streams together; default 16 MiB, 65535 at the least.</summary>
    public uint ConnectionWindow;
    /// <summary>Octets in a frame, its header not counted: 16384, the default, to 16777215.</summary>
    public uint MaxFrame;
    /// <summary>Octets of HPACK's table, for each direction; default 4096, <see cref="Native.MostTable"/> at the most, or the library refuses to make the server. Footgun: 0 is the default, and <see cref="Native.H2NoTable"/> is none.</summary>
    public uint Table;
    /// <summary><see cref="Native.H2PlainFields"/> and <see cref="Native.H2PingIsActivity"/>, or 0.</summary>
    public uint Flags;
    /// <summary>Behind so many milliseconds without a frame of the client's the server sends it a PING; 0: never.</summary>
    public uint PingDelayMs;
    /// <summary>And so long the client has for a frame then, or its connection ends; default 20000, <see cref="Native.NoLimit"/>: nothing comes of its silence. Without a <see cref="PingDelayMs"/> the library refuses to make the server.</summary>
    public uint PingTimeoutMs;
}

/// <summary>How long clients are waited for, by what for (httpasm_server_times, 32 octets), over TCP and over QUIC. A zero goes by <see cref="NativeServerOptions.IdleTimeoutMs"/>, and <see cref="Native.NoLimit"/> waits for as long as it takes.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HttpAsmServerTimes
{
    /// <summary>TLS's handshake, and QUIC's with it, all of it, in milliseconds.</summary>
    public uint HandshakeMs;
    /// <summary>The next request's first octet; over HTTP/2 and HTTP/3 for as long as no request is open.</summary>
    public uint KeepAliveMs;
    /// <summary>The rest of a head, from its first octet on; over HTTP/2 of a field block that takes more than one frame, and over HTTP/3 the type of a unidirectional stream as well.</summary>
    public uint HeadMs;
    /// <summary>Octets a second that a request's content has to bring, all of it taken together since it began.</summary>
    public uint BodyRate;
    /// <summary>With a rate: for so many milliseconds nobody judges it. Footgun: a rate without a grace, or a grace without a rate, and the library refuses to make the server; with <see cref="Native.NoLimit"/> there is no grace.</summary>
    public uint BodyGraceMs;
    /// <summary>Octets a second at which a client has to take an answer that waits for it.</summary>
    public uint AnswerRate;
    /// <summary>With a rate: the least time that the client has for the next piece of one. As with <see cref="BodyGraceMs"/>, both or neither.</summary>
    public uint AnswerGraceMs;
    /// <summary>0.</summary>
    public uint Reserved;
}

/// <summary>The server's settings (httpasm_server_options, 272 octets since the limit on connections, 248 since the clients' times, 216 since HTTP/2's own limits and 184 since those on a part of a head, all 2027-01-01; 168 since the
/// judge of clients' certificates and the connection's end, 2026-12-31; 136 from phase G's two pointers on, which joined after M4
/// step 11b's xdp_ifindex, 2026-12-12); a zero field takes its default.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct NativeServerOptions
{
    /// <summary>The handler, called on a worker for each complete request (Inlined). Exactly one of
    /// this and <see cref="RingSlots"/> is set, or create says -EINVAL.</summary>
    public delegate* unmanaged[Cdecl]<void*, nint, void> Handler;
    /// <summary>Passed to the handler: a <see cref="GCHandle"/> to the server's dispatcher.</summary>
    public void* Context;
    /// <summary>Request bodies past this get 413; default 1 MiB.</summary>
    public ulong MaxBody;
    /// <summary>Worker threads; default: the CPUs the process may run on.</summary>
    public uint Workers;
    /// <summary>How long a client is waited for where <see cref="Times"/> says nothing, in milliseconds; default 60000.</summary>
    public uint IdleTimeoutMs;
    /// <summary>The IPv4 address, network byte order; 0 is 0.0.0.0. (M4 step 6a: which families listen is
    /// HTTPASM_SERVER_IPV4's rule - <see cref="Native.ServerIpv4"/>.)</summary>
    public uint Address4;
    /// <summary>The port; 0 lets the kernel choose.</summary>
    public ushort Port;
    /// <summary>HTTPASM_SERVER_* flags.</summary>
    public ushort Flags;
    /// <summary>The heads' limits.</summary>
    public HttpAsmH1Limits Limits;
    /// <summary>Octets a second a transfer must keep in each window of <see cref="IdleTimeoutMs"/>, where <see cref="Times"/> has no rate for it; default 240.</summary>
    public uint MinDataRate;
    /// <summary>(M4 step 6a) <see cref="Address6"/>'s interface index, for a link-local address; 0 otherwise.</summary>
    public uint ScopeId;
    /// <summary>HTTPS: a TLS 1.3 server configuration, or null for cleartext.</summary>
    public void* Tls;
    /// <summary>
    /// SinglethreadDecoupled: a power of two from 16 to 65536 - each worker publishes its turn's deferred
    /// requests into a ring of this many slots, taken by one thread per worker with <see cref="Native.RingTake"/>.
    /// </summary>
    public uint RingSlots;
    /// <summary>A full ring's HTTP/1.1 answer: 0 for 503, or 400-599 (HTTP/2 gets REFUSED_STREAM).</summary>
    public ushort RefusalStatus;
    /// <summary>The full ring's answer's Retry-After in seconds; 0 sends none.</summary>
    public ushort RefusalRetryAfter;
    /// <summary>(M4 step 6a) The IPv6 address, network byte order (all zero: ::); listened on only under
    /// HTTPASM_SERVER_IPV6's rule (<see cref="Native.ServerIpv6"/>).</summary>
    public fixed byte Address6[16];
    /// <summary>(M4 step 6b) A QUIC server configuration (httpasm_quic_config) for HTTP/3, on the UDP side of the same port, or null:
    /// TCP alone. With <see cref="Native.ServerHttp3Only"/> it is QUIC alone.</summary>
    public HttpAsmQuicConfig* Quic;
    /// <summary>(M4 step 6b) QUIC connections a worker holds at once at most; 0: 1024. Unused while <see cref="Quic"/>
    /// is null, and refused then.</summary>
    public uint QuicConnections;
    /// <summary>(M4 step 6b) Handshakes in progress per worker past which a new QUIC client is asked to prove its address first, by a
    /// Retry; 0: once they hold half of the places that are left. Refused while <see cref="Quic"/> is null.</summary>
    public uint QuicRetryAbove;
    /// <summary>(M4 step 11b) The interface for AF_XDP's datapath (QUIC's datagrams on the NIC's rings); 0: none. This
    /// server leaves it 0: it needs root, and Kestrel has no word for it. The 4 octets after it are C's padding, before the pointers that
    /// follow.</summary>
    public uint XdpIfindex;
    /// <summary>(Phase G) An httpasm_tls_select_fn choosing each connection's TLS configuration by its client's
    /// address, or null: the options' TLS configuration for every connection. This server leaves it null (Kestrel's
    /// per-connection choice is its own SNI and callbacks, P4).</summary>
    public void* TlsSelect;
    /// <summary>(Phase G) <see cref="TlsSelect"/>'s first argument; null here.</summary>
    public void* TlsSelectContext;
    /// <summary>httpasm_tls_judge_fn: asked on a worker about each client that showed a certificate, over TCP or QUIC, before anything else that it says is
    /// acted on. Null: nobody is asked. The library refuses one without <see cref="Tls"/> and <see cref="Quic"/>.</summary>
    public delegate* unmanaged[Cdecl]<void*, nint, nint, nint, int> TlsJudge;
    /// <summary><see cref="TlsJudge"/>'s first argument.</summary>
    public void* TlsJudgeContext;
    /// <summary>httpasm_connection_end_fn: gets back what the program keeps with a connection, on its worker, once it is gone. Null: nobody does.</summary>
    public delegate* unmanaged[Cdecl]<void*, nint, void> ConnectionEnd;
    /// <summary><see cref="ConnectionEnd"/>'s first argument.</summary>
    public void* ConnectionEndContext;
    /// <summary>HTTP/2's own limits.</summary>
    public HttpAsmH2Limits Http2;
    /// <summary>How long clients are waited for.</summary>
    public HttpAsmServerTimes Times;
    /// <summary>Connections that there may be at once, over all workers: of TCP's and of QUIC's each so many; 0: no such limit. One more is closed as it comes, and <see cref="ConnectionRefused"/> hears of it.</summary>
    public uint MaxConnections;
    /// <summary>Connections over TCP that may wait in the kernel until a worker accepts them, for each worker and each family; 0: 4,096. The kernel has a limit of its own (net.core.somaxconn). Refused where nothing listens over TCP.</summary>
    public uint Backlog;
    /// <summary>httpasm_connection_refused_fn: called on a worker for each client that is sent away for want of a place, with its address (for the length of the call) and 0, or 1 where it came over QUIC. Null, as this server has it: it asks for their number
    /// (<see cref="Native.ServerConnectionsRefused"/>). A call into .NET would hold the worker up for as long as a garbage collection takes, and a client has it called as often as it connects.</summary>
    public delegate* unmanaged[Cdecl]<void*, void*, uint, void> ConnectionRefused;
    /// <summary><see cref="ConnectionRefused"/>'s first argument.</summary>
    public void* ConnectionRefusedContext;
    /// <summary>httpasm_event_fn, where a <see cref="Handler"/> gets the requests: called on a worker as its turn ends, with the server's <see cref="Context"/> and the word that <see cref="Native.ExchangeWatch"/> was given, once something has happened that this asked for. Null: nobody
    /// can ask. Beside a ring it has to be null: a ring brings the events itself.</summary>
    public delegate* unmanaged[Cdecl]<void*, void*, void> Event;
}

/// <summary>What a ring's taker gets (httpasm.h's httpasm_ring_entry, 16 octets).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HttpAsmRingEntry
{
    /// <summary>A request, deferred; 0: something has happened that <see cref="Native.ExchangeWatch"/> asked for.</summary>
    public nint Exchange;
    /// <summary>The word that it was given.</summary>
    public nint Context;
}

/// <summary>One part of an answer (httpasm.h's httpasm_answer_part, 72 octets).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmAnswerPart
{
    /// <summary>HTTPASM_PART_BEGIN: the first part, which has the head.</summary>
    public const uint Begin = 1;
    /// <summary>HTTPASM_PART_END: the last one. Behind it the exchange is not the caller's any more.</summary>
    public const uint End = 2;
    /// <summary>HTTPASM_PART_LENT: its content is sent from where it lies, and stays as it is until the library says so.</summary>
    public const uint Lent = 4;
    /// <summary>HTTPASM_LENGTH_UNKNOWN.</summary>
    public const ulong Unknown = ulong.MaxValue;

    /// <summary><see cref="Begin"/>, <see cref="End"/>, <see cref="Lent"/>.</summary>
    public uint Flags;
    /// <summary>With <see cref="Begin"/>: 200 to 599.</summary>
    public ushort Status;
    /// <summary>0.</summary>
    public ushort Reserved;
    /// <summary>With <see cref="Begin"/>: the fields, without those that the library adds.</summary>
    public HttpAsmField* Fields;
    /// <summary>How many.</summary>
    public uint FieldCount;
    /// <summary>With <see cref="End"/>: how many fields stand behind the content. HTTP/1.1 leaves them out.</summary>
    public uint TrailerCount;
    /// <summary>And which.</summary>
    public HttpAsmField* Trailers;
    /// <summary>With <see cref="Begin"/>: the content's octets, all parts' together, or <see cref="Unknown"/>.</summary>
    public ulong Length;
    /// <summary>This part's content.</summary>
    public byte* Octets;
    /// <summary>Its octets.</summary>
    public nuint Size;
    /// <summary>With <see cref="Lent"/>: called on a worker once nothing reads the content any more. Null, as this server has it: the uint at <see cref="Context"/> becomes 1 instead.</summary>
    public delegate* unmanaged[Cdecl]<void*, void> Done;
    /// <summary>That uint, or null.</summary>
    public void* Context;
}

/// <summary>
/// A TLS server configuration (httpasm.h's httpasm_tls13_server_config, 552 octets), as far as the server sets it or reads it: what is between is zero, and the library's default. Connections keep a pointer to it, so it
/// stays where it is, and as it is, until the last of them is gone.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 552)]
internal unsafe struct HttpAsmTlsServerConfig
{
    /// <summary>In: the private key, loaded (<see cref="Native.PrivateKeyLoad"/>); read by every handshake.</summary>
    [FieldOffset(0)]
    public void* Key;
    /// <summary>In: the random source: httpasm_tls_random.</summary>
    [FieldOffset(8)]
    public nint Random;
    /// <summary>In: HTTPASM_TLS_* flags (<see cref="Native.TlsClientAuthRequest"/> and its siblings).</summary>
    [FieldOffset(72)]
    public uint Flags;
    /// <summary>Out: the octets of the Certificate message, or of the room that it needs where there was too little.</summary>
    [FieldOffset(88)]
    public nuint CertificateLength;
    /// <summary>Out: the room for its own messages that a handshake under this configuration needs.</summary>
    [FieldOffset(104)]
    public nuint OutputMin;
    /// <summary>Out: the memory that a connection gets for its handshake, <see cref="OutputMin"/> among it. The one that a connection starts with has room for whichever it goes on with: it may be raised before the first
    /// connection, and never behind it.</summary>
    [FieldOffset(112)]
    public nuint Memory;
    /// <summary>In: called with the name that a client asks for, before its handshake is answered; it may put another configuration in this one's place. Null: this one serves every name.</summary>
    [FieldOffset(120)]
    public delegate* unmanaged<void*, byte*, nuint, HttpAsmTlsServerConfig**, int> Sni;
    /// <summary>In: its first argument.</summary>
    [FieldOffset(128)]
    public void* SniContext;
    /// <summary>In: the clock, httpasm_tls_time: tickets need one.</summary>
    [FieldOffset(152)]
    public nint Time;
    /// <summary>In: the keys that seal the tickets by which a client goes on with a session (112 octets: <see cref="Native.TicketKeysAdd"/>); null: no tickets.</summary>
    [FieldOffset(168)]
    public void* TicketKeys;
    /// <summary>In: the protocols that a client may choose among (ALPN), the server's favorite first, each behind an octet with its length.</summary>
    [FieldOffset(240)]
    public byte* Alpn;
    /// <summary>In: their octets in all.</summary>
    [FieldOffset(248)]
    public uint AlpnLength;
}

/// <summary>
/// How a server's connections over QUIC behave (httpasm.h's httpasm_quic_config, 496 octets), as far as the server sets it: what is between is zero, and the library's default. Every connection reads it, so it stays where it
/// is, and as it is, until the last of them is gone.
/// </summary>
/// <remarks>What a client may send at once goes to it with the handshake, as QUIC's transport parameters (RFC 9000 18.2), each of which counts only with its bit in <see cref="Present"/>.</remarks>
[StructLayout(LayoutKind.Explicit, Size = 496)]
internal unsafe struct HttpAsmQuicConfig
{
    /// <summary>HTTPASM_QUIC_CF_*: <see cref="Native.QuicServer"/>.</summary>
    [FieldOffset(0)]
    public uint Flags;
    /// <summary>The TLS that a connection starts with: a configuration with <see cref="Native.TlsQuic"/>, ready. Its <see cref="HttpAsmTlsServerConfig.Memory"/> is read as this one is made ready, so the room for others comes before that.</summary>
    [FieldOffset(8)]
    public HttpAsmTlsServerConfig* TlsServer;
    /// <summary>Milliseconds after which a connection is over on which nothing came or went (0: it never is, and a client that has vanished keeps its place). The client's own counts where it is shorter.</summary>
    [FieldOffset(24)]
    public ulong MaxIdleTimeout;
    /// <summary>Octets that a client may send on all streams together before the server has read some.</summary>
    [FieldOffset(40)]
    public ulong MaxData;
    /// <summary>The same for one stream that the server opened both ways: HTTP/3 has none.</summary>
    [FieldOffset(48)]
    public ulong MaxStreamDataBidiLocal;
    /// <summary>For one that the client opened both ways: a request.</summary>
    [FieldOffset(56)]
    public ulong MaxStreamDataBidiRemote;
    /// <summary>For one that goes from the client to the server alone: HTTP/3's own, of which each needs 1,024 octets.</summary>
    [FieldOffset(64)]
    public ulong MaxStreamDataUni;
    /// <summary>Requests that a client may have open at once.</summary>
    [FieldOffset(72)]
    public ulong MaxStreamsBidi;
    /// <summary>Streams of its own: HTTP/3 takes three, and the library refuses fewer.</summary>
    [FieldOffset(80)]
    public ulong MaxStreamsUni;
    /// <summary>Which of the above are said to the client: a bit for each, by its number in RFC 9000 18.2.</summary>
    [FieldOffset(120)]
    public ulong Present;
    /// <summary>The version of QUIC that the server likes best.</summary>
    [FieldOffset(296)]
    public uint FirstVersion;
    /// <summary>The next one; 0: no other.</summary>
    [FieldOffset(300)]
    public uint SecondVersion;
    /// <summary>The random source: httpasm_tls_random.</summary>
    [FieldOffset(320)]
    public nint Random;
    /// <summary>32 random octets, a secret: by them a client of a server that is no more is told so, and by nobody else.</summary>
    [FieldOffset(336)]
    public byte* ResetKey;
    /// <summary>The key that a client's proofs of its address are sealed with (<see cref="Native.AesGcmInit"/>); null: none is ever asked for.</summary>
    [FieldOffset(344)]
    public void* TokenKey;
}

/// <summary>
/// libhttpasm.so's C ABI, as far as the server uses it (httpasm.h). Every function here is
/// documented there; the comments say only what matters to the managed side.
/// </summary>
/// <remarks>
/// Getters that only read a field ([SuppressGCTransition]) skip the transition into preemptive
/// mode: they cannot block or call back, so a GC never waits on them.
/// </remarks>
internal static unsafe partial class Native
{
    /// <summary>The library's name for the loader: libhttpasm.so, from runtimes/linux-x64/native/.</summary>
    private const string Library = "httpasm";

    /// <summary>The C ABI version this assembly was written against (httpasm_abi_version(), HTTPASM_ABI_VERSION:
    /// 0 before the first release, when any change may break the ABI).</summary>
    internal const uint AbiVersion = 0;

    /// <summary>httpasm_struct_size's ids of the structures mirrored above.</summary>
    internal const uint StructField = 1, StructRequest = 2, StructServerOptions = 7, StructAesGcmKey = 15, StructPrivateKey = 25, StructTlsServerConfig = 31, StructTicketKeys = 35, StructAddress = 87, StructQuicConfig = 89,
        StructAnswerPart = 124, StructRingEntry = 125;

    /// <summary>(M4 step 6a) HTTPASM_SERVER_IPV4: listen on <see cref="NativeServerOptions.Address4"/> alone (without
    /// it, an all-zero address with no IPv6 address listens on both families).</summary>
    internal const ushort ServerIpv4 = 0x0002;

    /// <summary>(M4 step 6a) HTTPASM_SERVER_IPV6: listen on <see cref="NativeServerOptions.Address6"/>, where IPv4 clients never come as mapped addresses.</summary>
    internal const ushort ServerIpv6 = 0x0004;

    /// <summary>HTTPASM_SERVER_HTTP1_ONLY and HTTPASM_SERVER_HTTP2_ONLY: a server without TLS that speaks one version of HTTP alone, and tells the other's clients so. Never beside <see cref="NativeServerOptions.Tls"/>, whose
    /// protocols say what is spoken.</summary>
    internal const ushort ServerHttp1Only = 0x0080, ServerHttp2Only = 0x0100;

    /// <summary>The most that <see cref="HttpAsmH1Limits.MaxFields"/> may say: every buffer has room for so many records, of 32 octets each.</summary>
    internal const int MostFields = 65536;

    /// <summary>HTTPASM_SERVER_HTTP3_ONLY: QUIC's sockets, and no listener over TCP. Only with <see cref="NativeServerOptions.Quic"/>, and never beside <see cref="NativeServerOptions.Tls"/>.</summary>
    internal const ushort ServerHttp3Only = 0x0200;

    /// <summary>HTTPASM_SERVER_NO_ALT_SVC: clients over TCP are not told that there is HTTP/3. Only where there is both, or the library refuses it.</summary>
    internal const ushort ServerNoAltSvc = 0x0010;

    /// <summary>HTTPASM_SERVER_NAGLE: an answer's last octets wait over TCP for the client's acknowledgment of what went before them (Nagle's algorithm), as with Kestrel's <c>NoDelay = false</c>. The library refuses it where nothing listens over TCP.</summary>
    internal const ushort ServerNagle = 0x0400;

    /// <summary>Flags of <see cref="HttpAsmTlsServerConfig.Flags"/>: a client is asked for a certificate, or gets no connection without one.</summary>
    internal const uint TlsClientAuthRequest = 1, TlsClientAuthRequire = 2;

    /// <summary>Likewise: TLS 1.3 alone, or TLS 1.2 alone; neither: both.</summary>
    internal const uint TlsOnly13 = 8192, TlsOnly12 = 16384;

    /// <summary>Likewise: HTTPASM_TLS_QUIC, TLS as QUIC carries it, which is 1.3 and has no records. Such a configuration serves no connection over TCP, and no other one a connection over QUIC.</summary>
    internal const uint TlsQuic = 32768;

    /// <summary>Likewise: HTTPASM_TLS_NO_ALT_SVC, for a name that is not served in HTTP/3 by a server that has it: clients who asked for that name are not told of it. (For a whole server: <see cref="ServerNoAltSvc"/>.)</summary>
    internal const uint TlsNoAltSvc = 65536;

    /// <summary>What <see cref="HttpAsmTlsServerConfig.Sni"/> ends a handshake with (TLS' alerts): a name that is not served, one that is not served over this transport, and a failure of the server's own.</summary>
    internal const int AlertUnrecognizedName = 112, AlertNoApplicationProtocol = 120, AlertInternalError = 80;

    /// <summary>HTTPASM_QUIC_CF_SERVER, of <see cref="HttpAsmQuicConfig.Flags"/>.</summary>
    internal const uint QuicServer = 1;

    /// <summary>QUIC's versions, 1 (RFC 9000) and 2 (RFC 9369), which differ in a few constants alone.</summary>
    internal const uint QuicVersion1 = 1, QuicVersion2 = 0x6b3343cf;

    /// <summary>What a client is told whose certificate is refused (RFC 9846 6.2): something is wrong with it; its issuer took it back; its time is over, or has not come; whatever else speaks against it; nobody here knows who
    /// issued it.</summary>
    internal const int AlertBadCertificate = 42, AlertCertificateRevoked = 44, AlertCertificateExpired = 45, AlertCertificateUnknown = 46, AlertUnknownCa = 48;

    /// <summary>HTTPASM_TLS_LATER: the judge's word that <see cref="TlsAnswer"/> will say it.</summary>
    internal const int TlsLater = -1;

    /// <summary>HTTPASM_TLS_FORGET, of <see cref="TlsAnswer"/>: the client's certificates are read, and over TLS 1.3 its connection gives back the 20 KiB that it would hold them in for as long as it lives.</summary>
    internal const uint TlsForget = 1;

    /// <summary>HTTPASM_H1_RAW_TARGETS, of <see cref="HttpAsmH1Limits.Flags"/>: a target may hold every visible ASCII character but '#', and a '%' that
    /// begins no escape, whatever the version. Without it the library answers such a request with 400, before any app sees it.</summary>
    internal const uint H1RawTargets = 2;

    /// <summary>HTTPASM_HPACK_MAX_LIMIT: the largest table that HPACK keeps of the heads before, in octets.</summary>
    internal const int MostTable = 0x1000000;

    /// <summary>HTTPASM_H2_NO_TABLE: no table at all, in either direction.</summary>
    internal const uint H2NoTable = 0xFFFFFFFF;

    /// <summary>HTTPASM_H2_PLAIN_FIELDS: an answer's fields are written out each time, and nobody can tell from its length what was in the one before.</summary>
    internal const uint H2PlainFields = 1;

    /// <summary>HTTPASM_H2_PING_IS_ACTIVITY: a PING begins an idle connection's time anew, the ACK to one of the server's own as well. Kestrel's rule, by which a client can hold an idle connection for as long as it likes.</summary>
    internal const uint H2PingIsActivity = 2;

    /// <summary>HTTPASM_NO_LIMIT: for as long as it takes (<see cref="HttpAsmServerTimes"/>, <see cref="HttpAsmH2Limits.PingTimeoutMs"/>).</summary>
    internal const uint NoLimit = 0xFFFFFFFF;

    /// <summary>HTTPASM_REQUEST_* flags the server reads.</summary>
    internal const uint RequestKeepAlive = 0x0001, RequestContentLength = 0x0002, RequestChunked = 0x0004,
                        RequestEarlyData = 0x0100;

    /// <summary>HTTPASM_LENGTH_UNKNOWN: the length of an answer to HEAD whose app did not say how long GET's would be.</summary>
    internal static readonly nuint LengthUnknown = nuint.MaxValue;

    /// <summary>HTTPASM_FIELD_HOST (httpasm_fields.h).</summary>
    internal const ushort FieldHost = 29;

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

    /// <summary>A server with these options, not started.</summary>
    /// <param name="options">The options; copied.</param>
    /// <param name="error">-errno on failure.</param>
    /// <returns>The server, or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_create")]
    internal static partial nint ServerCreate(NativeServerOptions* options, int* error);

    /// <summary>Opens the listeners and starts the workers.</summary>
    /// <param name="server">The server.</param>
    /// <returns>0, or -errno.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_start")]
    internal static partial int ServerStart(nint server);

    /// <summary>The port the server listens on (the kernel's choice for port 0).</summary>
    /// <param name="server">The server.</param>
    /// <returns>The port.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_port")]
    [SuppressGCTransition]
    internal static partial ushort ServerPort(nint server);

    /// <summary>
    /// Stops accepting, lets exchanges in flight finish for up to 5 seconds, closes every
    /// connection and returns when every worker has exited. Blocks: never call it on a worker.
    /// </summary>
    /// <param name="server">The server.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_server_stop")]
    internal static partial void ServerStop(nint server);

    /// <summary>
    /// Frees the server. Footgun: every deferred exchange must be answered first; an answer after
    /// this uses freed memory.
    /// </summary>
    /// <param name="server">The server.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_server_destroy")]
    internal static partial void ServerDestroy(nint server);

    /// <summary>How many workers the server has (fixed at create): one ring taker each under ring delivery.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The count, at least 1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_workers")]
    [SuppressGCTransition]
    internal static partial uint ServerWorkers(nint server);

    /// <summary>How many clients the server has sent away since it was made because every place was taken, TCP's and QUIC's together. Counted by the workers, without a word to .NET: none of them waits for a garbage collection because somebody
    /// came too late.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The count; it never goes back.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_connections_refused")]
    [SuppressGCTransition]
    internal static partial ulong ServerConnectionsRefused(nint server);

    /// <summary>
    /// SinglethreadDecoupled: takes up to <paramref name="max"/> entries from a worker's ring, deferred exchanges and events,
    /// waiting while it is empty. One thread per ring. Footgun: it blocks in the kernel, so it is a
    /// normal P/Invoke (never [SuppressGCTransition]): a GC must not wait for it.
    /// </summary>
    /// <param name="server">The server (ring delivery).</param>
    /// <param name="worker">The ring's worker, 0 to <see cref="ServerWorkers"/> less 1.</param>
    /// <param name="entries">Receives them.</param>
    /// <param name="max">The room in <paramref name="entries"/>.</param>
    /// <param name="timeoutMs">0: no wait; below 0: until one comes; else milliseconds.</param>
    /// <returns>How many it took; 0 when the time ran out; -ECANCELED (-125) once the server stopped and
    /// the ring is empty (the taker ends); -EINVAL (-22) for refused arguments.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ring_take")]
    internal static partial int RingTake(nint server, uint worker, HttpAsmRingEntry* entries, uint max, int timeoutMs);

    /// <summary>
    /// Gives one part of an answer, for a deferred exchange, from any thread, one call at a time. What it brings leaves as soon as the client takes it. Footgun: nobody but the caller limits how much waits, so look at what it returns.
    /// </summary>
    /// <param name="exchange">The exchange. Behind a part with <see cref="HttpAsmAnswerPart.End"/> it is not the caller's any more.</param>
    /// <param name="part">The part; what it points to is copied, but for lent content.</param>
    /// <returns>The octets of the answer that wait for the client, this part's with them. Less than 0: nothing was taken. -EPIPE (-32): the client is gone, and the end is still asked for; -EMSGSIZE (-90): the parts do not come to the length that was declared; -EINVAL (-22): no part may
    /// come now; -ENOMEM (-12); or -(HTTPASM_ERROR_RULE + a rule's number), less than -12,288: the status or a field breaks that rule.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_part")]
    internal static partial long ExchangePart(nint exchange, HttpAsmAnswerPart* part);

    /// <summary>Asks to be told of a deferred exchange, once of each event. An event says "look again" and no more, and none comes behind the exchange's last word but for one that had been handed out by then.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="events"><see cref="EventRoom"/>, <see cref="EventGone"/> and <see cref="EventLeft"/>.</param>
    /// <param name="room">How many octets of the answer may wait at the most for <see cref="EventRoom"/>.</param>
    /// <param name="context">What the event brings back: the same with every call for one exchange.</param>
    /// <returns>Those that are so already, of which nobody hears any more; <see cref="EventFailed"/>: no memory, and nobody hears of anything.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_watch")]
    [SuppressGCTransition]
    internal static partial uint ExchangeWatch(nint exchange, uint events, nuint room, nint context);

    /// <summary>HTTPASM_EVENT_ROOM: no more octets of the answer wait than was said.</summary>
    internal const uint EventRoom = 1;
    /// <summary>HTTPASM_EVENT_GONE: the client is gone, or wants no more of the answer.</summary>
    internal const uint EventGone = 2;
    /// <summary>HTTPASM_EVENT_LEFT: the client has ended its side of the connection. It may still read; but most that do so have closed the connection, of which nobody hears before something is sent.</summary>
    internal const uint EventLeft = 4;
    /// <summary>HTTPASM_EVENT_FAILED.</summary>
    internal const uint EventFailed = 0x80000000;

    /// <summary>Whether a deferred exchange's client is there: a look at the exchange alone, and nobody is asked for anything.</summary>
    /// <param name="exchange">The exchange, before its last word.</param>
    /// <returns>0: it is there. <see cref="EventLeft"/>: it has ended its side of the connection; with <see cref="EventGone"/> beside that: it is gone, or wants no more of the answer.</returns>
    internal static uint ExchangeClient(nint exchange) => ExchangeWatch(exchange, 0, 0, 0);

    /// <summary>Ends a deferred exchange without the rest of its answer, or without any of it.</summary>
    /// <param name="exchange">The exchange; not the caller's any more.</param>
    /// <param name="error">HTTP/2's or HTTP/3's code, which the stream is reset with. HTTP/1.1: 0 closes the connection behind what was given before, any other at once.</param>
    /// <returns>0; -EINVAL (-22): it was ended before; -ENOMEM (-12): nothing happened, and only where nothing was asked of the exchange before.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_abort")]
    internal static partial int ExchangeAbort(nint exchange, ulong error);

    /// <summary>The exchange's request; valid until the exchange is answered.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <returns>The request.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_request")]
    [SuppressGCTransition]
    internal static partial HttpAsmRequest* ExchangeRequest(nint exchange);

    /// <summary>The request's body, decoded; valid until the exchange is answered.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="length">Its length.</param>
    /// <returns>Its octets (any pointer when the length is 0).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_body")]
    [SuppressGCTransition]
    internal static partial byte* ExchangeBody(nint exchange, nuint* length);

    /// <summary>The trailer fields of a chunked request (count 0 when none).</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="count">How many.</param>
    /// <returns>The fields.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_trailers")]
    [SuppressGCTransition]
    internal static partial HttpAsmField* ExchangeTrailers(nint exchange, uint* count);

    /// <summary>
    /// In the handler: the answer comes later, from any thread. Outside the handler: -EINVAL.
    /// </summary>
    /// <param name="exchange">The exchange.</param>
    /// <returns>0, or -EINVAL outside the handler.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_defer")]
    [SuppressGCTransition]
    internal static partial int ExchangeDefer(nint exchange);

    /// <summary>
    /// Answers the exchange: status, fields (the library adds Date, Content-Length or chunked and
    /// Connection) and body, copied before it returns. From another thread it serializes the
    /// answer, posts it to the worker and wakes the worker (a system call).
    /// </summary>
    /// <param name="exchange">The exchange; invalid once answered.</param>
    /// <param name="status">100-599.</param>
    /// <param name="fields">The fields.</param>
    /// <param name="count">How many.</param>
    /// <param name="body">The body's octets.</param>
    /// <param name="length">Its length.</param>
    /// <returns>0; -(0x3000 + HTTPASM_ERROR_*) for a refused status or field (nothing sent: answer
    /// again); -EINVAL when already answered; -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_respond")]
    internal static partial int ExchangeRespond(nint exchange, ushort status, HttpAsmField* fields, uint count,
                                                byte* body, nuint length);

    /// <summary>
    /// <see cref="ExchangeRespond"/> with the body lent, not copied: the library sends it from where it lies, and says in <paramref name="over"/> when nothing reads it
    /// any more. One that a copy serves better it copies all the same (a short one, as a rule), and says so before this returns, as for one that the answer does not have (204, 304).
    /// </summary>
    /// <param name="exchange">The exchange; invalid once answered.</param>
    /// <param name="status">100-599.</param>
    /// <param name="fields">The fields, copied before this returns.</param>
    /// <param name="count">How many.</param>
    /// <param name="body">The body's octets. Footgun: they have to stay where they are, pinned and unchanged, until <paramref name="over"/> says otherwise.</param>
    /// <param name="length">How many.</param>
    /// <param name="done">0. (A function of the program's, called on a worker, for which every connection of that worker's waits: not for .NET.)</param>
    /// <param name="over">Four octets of native memory that become 1, once for each call that returned 0: from a worker's thread, or before this returns.</param>
    /// <returns>As <see cref="ExchangeRespond"/>. Anything but 0: nothing was sent, the body is the caller's, and <paramref name="over"/> stays as it is.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_respond_borrowed")]
    internal static partial int ExchangeRespondBorrowed(nint exchange, ushort status, HttpAsmField* fields, uint count,
                                                        byte* body, nuint length, nint done, uint* over);

    /// <summary>
    /// Refuses the request unprocessed, the way its version refuses (the owner's pick for overload):
    /// HTTP/1.1 answers <paramref name="status"/> with no content and a Retry-After when
    /// <paramref name="retryAfter"/> is not 0; HTTP/2 resets the stream with REFUSED_STREAM, which
    /// lets the client retry it. Inside the handler or after a defer, from any thread; once, as an answer.
    /// Footgun: only before the app saw the request (RFC 9113 8.7: a stream may be called unprocessed
    /// only when that is guaranteed, since the client may send it again).
    /// </summary>
    /// <param name="exchange">The exchange; invalid once refused.</param>
    /// <param name="status">400-599 (503 or 429).</param>
    /// <param name="retryAfter">Retry-After in seconds; 0 sends none.</param>
    /// <returns>0; -EINVAL for a status outside 400-599 or an exchange already answered; -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_refuse")]
    internal static partial int ExchangeRefuse(nint exchange, ushort status, uint retryAfter);

    /// <summary>
    /// Who the exchange's connection came from, as the kernel said it when the worker accepted it: 24 octets copied, so it is asked
    /// for with every request. The same for each request of a connection over TCP; over QUIC a client may move, and this is where it was when the request had come. Footgun: behind a proxy this is the proxy.
    /// </summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="peer">Receives the address.</param>
    /// <returns>0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_peer")]
    [SuppressGCTransition]
    internal static partial int ExchangePeer(nint exchange, HttpAsmAddress* peer);

    /// <summary>
    /// Which of this machine's addresses the exchange's client speaks to. Over TCP the kernel is asked, a system call each time: only for an app that asks.
    /// </summary>
    /// <param name="exchange">The exchange, unanswered.</param>
    /// <param name="local">Receives the address.</param>
    /// <returns>0; -ENOTCONN over TCP where the client has left already, and nothing is written then.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_local")]
    [SuppressGCTransition]
    internal static partial int ExchangeLocal(nint exchange, HttpAsmAddress* local);

    /// <summary>The TLS state of the exchange's connection, or null on a cleartext one.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <returns>The connection's TLS state.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_tls")]
    [SuppressGCTransition]
    internal static partial nint ExchangeTls(nint exchange);

    /// <summary>
    /// What the program keeps with the exchange's connection: what <see cref="TlsAnswer"/> gave it, or a call of this. <see cref="NativeServerOptions.ConnectionEnd"/> gets it back once the connection is gone and no request
    /// of it is open.
    /// </summary>
    /// <param name="exchange">The exchange, unanswered.</param>
    /// <param name="state">0: only to look; else kept, if nothing is yet.</param>
    /// <returns>What is kept now; 0: nothing.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_connection_state")]
    [SuppressGCTransition]
    internal static partial nint ExchangeConnectionState(nint exchange, nint state);

    /// <summary>A connection's version of TLS, once it is settled.</summary>
    /// <param name="tls">The connection's TLS (<see cref="ExchangeTls"/>).</param>
    /// <returns>0x0304 (1.3), 0x0303 (1.2), or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_version")]
    [SuppressGCTransition]
    internal static partial int TlsVersion(nint tls);

    /// <summary>What a connection's handshake chose.</summary>
    /// <param name="tls">The connection's TLS.</param>
    /// <param name="suite">The cipher suite, by its number.</param>
    /// <param name="group">The group of the key exchange; null: nobody asks.</param>
    /// <param name="scheme">The signature's scheme; likewise.</param>
    /// <returns>How far the handshake is: 2 behind its end.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_negotiated")]
    [SuppressGCTransition]
    internal static partial int TlsNegotiated(nint tls, uint* suite, uint* group, uint* scheme);

    /// <summary>The name that a connection's client asked for ("SNI"), as it came.</summary>
    /// <param name="tls">The connection's TLS.</param>
    /// <param name="name">Its octets, which are the connection's memory.</param>
    /// <returns>How many, 255 at the most; 0: it asked for none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_server_name")]
    [SuppressGCTransition]
    internal static partial nuint TlsServerName(nint tls, byte** name);

    /// <summary>The protocol that a connection's handshake agreed on (ALPN), of those that its configuration names.</summary>
    /// <param name="tls">The connection's TLS.</param>
    /// <param name="protocol">Its octets, which are the configuration's memory; null: nobody asks.</param>
    /// <returns>How many; 0: the client offered none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_alpn")]
    [SuppressGCTransition]
    internal static partial nuint TlsAlpn(nint tls, byte** protocol);

    /// <summary>The certificates that a connection's client showed, for who judges them.</summary>
    /// <param name="tls">The connection's TLS.</param>
    /// <param name="list">They, the client's own first, as TLS 1.3 has them in its Certificate message (RFC 9846 4.5.1): each behind its length in three octets, and behind each its extensions behind theirs in two.</param>
    /// <param name="length">The octets of all.</param>
    /// <returns>How many certificates.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_peer_certificates")]
    [SuppressGCTransition]
    internal static partial int TlsPeerCertificates(nint tls, byte** list, nuint* length);

    /// <summary>
    /// Says what becomes of a client whose certificate the server asked about (<see cref="NativeServerOptions.TlsJudge"/>), once, from any thread; its worker is woken for it. Footgun: every question has to be
    /// answered before <see cref="ServerDestroy"/>, whatever became of its client.
    /// </summary>
    /// <param name="question">The question, over behind this.</param>
    /// <param name="alert">0: the client may go on; else it is refused with this alert.</param>
    /// <param name="flags">0, or <see cref="TlsForget"/>. (The library's other one lets a client come back with a ticket and without its certificate, unasked: no app of Kestrel's expects such a one.)</param>
    /// <param name="state">What is kept with the connection from here on (<see cref="ExchangeConnectionState"/>); 0: nothing.</param>
    /// <returns>0; -EINVAL for an alert or a flag that is none, and the question is open still.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_answer")]
    internal static partial int TlsAnswer(nint question, uint alert, uint flags, nint state);

    /// <summary>Prepares a private key for the library's signatures.</summary>
    /// <param name="key">Where the prepared key goes: <see cref="StructPrivateKey"/>'s octets, a secret from here on.</param>
    /// <param name="data">The key as PKCS#8 has it.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>Its kind, above 0; or below 0: the library does not sign with such a key.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_private_key_load")]
    internal static partial int PrivateKeyLoad(void* key, byte* data, nuint length);

    /// <summary>Checks a TLS configuration, and puts its Certificate message together.</summary>
    /// <param name="config">The configuration, what goes in set.</param>
    /// <param name="chain">The certificates, the server's own first.</param>
    /// <param name="lengths">Their octets.</param>
    /// <param name="count">How many.</param>
    /// <param name="buffer">Where the message goes, for as long as the configuration lives; null to ask how much room it needs.</param>
    /// <param name="capacity">The room there.</param>
    /// <returns>0; -3: too little room (<see cref="HttpAsmTlsServerConfig.CertificateLength"/> says how much it takes); -2: a certificate does not parse, or the key is not the first one's; -1: a setting that means nothing.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_server_config_init")]
    internal static partial int TlsServerConfigInit(HttpAsmTlsServerConfig* config, byte** chain, nuint* lengths, nuint count, byte* buffer, nuint capacity);

    /// <summary>Makes a key the one that new tickets are sealed with; the one before still opens its own. Safe while workers read them, for one caller at a time.</summary>
    /// <param name="keys">The keys, zero at first.</param>
    /// <param name="name">16 random octets, never used before.</param>
    /// <param name="secret">32 likewise.</param>
    /// <returns>0; -1: the name is the current key's.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_ticket_keys_add")]
    internal static partial int TicketKeysAdd(void* keys, byte* name, byte* secret);

    /// <summary>Checks a server's side of QUIC, and makes it ready.</summary>
    /// <param name="config">It, what goes in set, its TLS ready.</param>
    /// <returns>0; -1: a setting that means nothing.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_quic_config_init")]
    internal static partial int QuicConfigInit(HttpAsmQuicConfig* config);

    /// <summary>Prepares a key of AES-GCM.</summary>
    /// <param name="key">Where it goes: <see cref="StructAesGcmKey"/>'s octets at a multiple of 16, a secret from here on.</param>
    /// <param name="octets">The key.</param>
    /// <param name="length">Its octets: 16 or 32.</param>
    /// <returns>0; -1: another length.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_aes_gcm_init")]
    internal static partial int AesGcmInit(void* key, byte* octets, nuint length);

    /// <summary>A function of the library's as C has it, for a structure that the library calls it by.</summary>
    /// <param name="name">Its name.</param>
    /// <returns>Its address.</returns>
    /// <exception cref="EntryPointNotFoundException">The library has none of that name.</exception>
    internal static nint FunctionOf(string name) => NativeLibrary.GetExport(NativeLibrary.Load(Library, typeof(Native).Assembly, null), name);

    /// <summary>
    /// Checks that the loaded library is the one these bindings were written for, as .NET checks a
    /// native library's architecture: the ABI's version and the size of every mirrored structure.
    /// </summary>
    /// <exception cref="BadImageFormatException">The library is another version or its structures differ.</exception>
    /// <exception cref="DllNotFoundException">libhttpasm.so is not next to the app (runtimes/linux-x64/native).</exception>
    internal static void CheckAbi()
    {
        uint version = AbiVersionOfLibrary();
        if (version != AbiVersion)
            throw new BadImageFormatException($"libhttpasm.so's C ABI is version {version}; HttpAsm.AspNetCore.Kestrel was built for {AbiVersion}");
        Check(StructField, sizeof(HttpAsmField), nameof(HttpAsmField));
        Check(StructRequest, sizeof(HttpAsmRequest), nameof(HttpAsmRequest));
        Check(StructServerOptions, sizeof(NativeServerOptions), nameof(NativeServerOptions));
        Check(StructAddress, sizeof(HttpAsmAddress), nameof(HttpAsmAddress));
        Check(StructTlsServerConfig, sizeof(HttpAsmTlsServerConfig), nameof(HttpAsmTlsServerConfig));
        Check(StructQuicConfig, sizeof(HttpAsmQuicConfig), nameof(HttpAsmQuicConfig));
        Check(StructAnswerPart, sizeof(HttpAsmAnswerPart), nameof(HttpAsmAnswerPart));
        Check(StructRingEntry, sizeof(HttpAsmRingEntry), nameof(HttpAsmRingEntry));

        // One structure: the library's size against this mirror's.
        static void Check(uint id, int managed, string name)
        {
            uint native = StructSize(id);
            if (native != (uint)managed)
                throw new BadImageFormatException($"libhttpasm.so's {name} is {native} octets; this binding's is {managed}");
        }
    }
}
