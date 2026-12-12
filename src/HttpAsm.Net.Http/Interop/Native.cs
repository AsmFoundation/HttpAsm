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
    /// <summary>The request-target (HTTP/1.1's origin form for the clients here).</summary>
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
    /// <summary>HTTPASM_REQUEST_* flags (CONTENT_LENGTH, CHUNKED, CLOSE, EXPECT_CONTINUE).</summary>
    public uint Flags;
    /// <summary>Unused by the writer.</summary>
    public uint HeadLength;
    /// <summary>HTTPASM_METHOD_*, 0 for any other method.</summary>
    public ushort MethodId;
    /// <summary>11.</summary>
    public byte Version;
    /// <summary>HTTPASM_TARGET_ORIGIN.</summary>
    public byte TargetForm;
    /// <summary>Zero.</summary>
    public ushort Error;
    /// <summary>Zero.</summary>
    public ushort Reserved0;
    /// <summary>Zero.</summary>
    public uint Reserved1;
    /// <summary>Zero.</summary>
    public ulong Reserved2;
}

/// <summary>What one HTTP/1.1 head may take (httpasm_h1_limits, 16 octets); a zero field takes its default.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HttpAsmH1Limits
{
    /// <summary>The head's octets (default 65,536).</summary>
    public uint MaxHead;
    /// <summary>The request-target's octets (unused for a response).</summary>
    public uint MaxTarget;
    /// <summary>Field lines; the fields array must hold this many (default 128).</summary>
    public uint MaxFields;
    /// <summary>Zero.</summary>
    public uint Reserved;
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
    /// <summary>10 or 11.</summary>
    public byte Version;
    /// <summary>Zero.</summary>
    public byte Reserved0;
    /// <summary>HTTPASM_ERROR_* when parsing failed.</summary>
    public ushort Error;
    /// <summary>Zero.</summary>
    public ushort Reserved1;
    /// <summary>Zero.</summary>
    public ulong Reserved2;
    /// <summary>Zero.</summary>
    public ulong Reserved3;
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

/// <summary>The chunked decoder's state between calls (httpasm_h1_chunked, 32 octets): zeroed before each body.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HttpAsmH1Chunked
{
    /// <summary>Data octets left in the current chunk.</summary>
    public ulong Remaining;
    /// <summary>Data octets decoded so far.</summary>
    public ulong Total;
    /// <summary>HTTPASM_CHUNKED_*: <see cref="Native.ChunkedTrailers"/> once the last chunk's line was read.</summary>
    public uint State;
    /// <summary>The current chunk extension's octets.</summary>
    public uint ExtensionLength;
    /// <summary>The current chunk-size's digits.</summary>
    public uint SizeDigits;
    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>
/// The server's settings (httpasm_server_options, 136 octets), as the workers engine fills them: a server that never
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
}

/// <summary>One server an upstream's requests may go to (httpasm_upstream_member, 16 octets).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HttpAsmUpstreamMember
{
    /// <summary>IPv4, network byte order.</summary>
    public uint Address;
    /// <summary>Host byte order.</summary>
    public ushort Port;
    /// <summary>Zero.</summary>
    public ushort Reserved0;
    /// <summary>HTTPASM_UPSTREAM_MEMBER_PLAIN (0): HTTP/1.1 in the clear.</summary>
    public uint Flags;
    /// <summary>Zero.</summary>
    public uint Reserved1;
}

/// <summary>An upstream's settings (httpasm_upstream_options, 56 octets); a zero field takes its default.</summary>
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
    /// <summary>Zero.</summary>
    public ulong Reserved;
}

/// <summary>
/// libhttpasm.so's C ABI, as far as the client uses it (httpasm.h). Every function here is documented there; the
/// comments say only what matters to the managed side.
/// </summary>
/// <remarks>
/// The codec functions (<see cref="H1WriteRequest"/>, <see cref="H1ParseResponse"/>, <see cref="H1ChunkedDecode"/>)
/// only read and write the memory they are given and never block, so they run with [SuppressGCTransition]: a GC
/// never waits on them, and the transition's cost - a large share of a call this short - is skipped. The blocking
/// client calls (<see cref="ClientConnect"/>, <see cref="ClientSend"/>, <see cref="ClientClose"/>) wait on the network
/// and keep the normal transition, so a GC never waits for a server's answer.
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
                        StructH1Chunked = 6, StructServerOptions = 7, StructClientResponse = 9,
                        StructUpstreamMember = 99, StructUpstreamOptions = 100;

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

    /// <summary>HTTPASM_CHUNKED_TRAILERS: the decoder read the last chunk's line; the trailer section follows.</summary>
    internal const uint ChunkedTrailers = 6;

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

    /// <summary>A client's request head into out[0..cap): method, target, Host from the authority, fields, the
    /// framing the flags say. Always HTTP/1.1.</summary>
    /// <param name="output">Where the head goes.</param>
    /// <param name="capacity">Its room.</param>
    /// <param name="request">The request.</param>
    /// <returns>The head's length, 0 when <paramref name="capacity"/> is too small, or -HTTPASM_ERROR_* (a field the
    /// writer refuses: nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_write_request")]
    [SuppressGCTransition]
    internal static partial long H1WriteRequest(byte* output, nuint capacity, HttpAsmRequest* request);

    /// <summary>One response head from buf[0..len); buf is writable (an obs-fold becomes SP in place).</summary>
    /// <param name="buffer">The octets received.</param>
    /// <param name="length">How many.</param>
    /// <param name="scanFrom">Where the search for the head's end resumes: 0 before each new response.</param>
    /// <param name="limits">The head's limits; null for every default.</param>
    /// <param name="requestMethod">The request's HTTPASM_METHOD_*: HEAD and CONNECT decide the framing.</param>
    /// <param name="head">The head, filled.</param>
    /// <param name="fields">Room for the limits' field count (default 128).</param>
    /// <returns>The head's length, 0 when incomplete, -400 (close; head->Error names the rule) or -431.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_parse_response")]
    [SuppressGCTransition]
    internal static partial long H1ParseResponse(byte* buffer, nuint length, nuint* scanFrom, HttpAsmH1Limits* limits,
                                                 uint requestMethod, HttpAsmResponseHead* head, HttpAsmField* fields);

    /// <summary>Decodes a chunked body in place: the data octets are moved to in[0..*produced).</summary>
    /// <param name="state">The decoder's state, zeroed before the body.</param>
    /// <param name="input">Body octets as received.</param>
    /// <param name="length">How many.</param>
    /// <param name="produced">The data octets produced.</param>
    /// <returns>The octets consumed, or -400 (the state stays in error).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_chunked_decode")]
    [SuppressGCTransition]
    internal static partial long H1ChunkedDecode(HttpAsmH1Chunked* state, byte* input, nuint length, nuint* produced);

    /// <summary>The trailer section after a chunked body's last chunk; its fields are flagged as trailers.</summary>
    /// <param name="buffer">The octets after the last chunk's line.</param>
    /// <param name="length">How many.</param>
    /// <param name="scanFrom">Where the search for the section's end resumes: 0 at first.</param>
    /// <param name="limits">The limits; null for every default.</param>
    /// <param name="fields">Room for the limits' field count (default 128).</param>
    /// <param name="count">How many fields were read.</param>
    /// <returns>The section's length (2 when empty), 0 when incomplete, -400 or -431.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_parse_trailers")]
    [SuppressGCTransition]
    internal static partial long H1ParseTrailers(byte* buffer, nuint length, nuint* scanFrom, HttpAsmH1Limits* limits,
                                                 HttpAsmField* fields, uint* count);

    /// <summary>Connects a blocking HTTP/1.1 client to an IPv4 address (network order) and port.</summary>
    /// <param name="address">The address, network byte order.</param>
    /// <param name="port">The port, host byte order.</param>
    /// <param name="timeoutMilliseconds">Bounds the connect and every later read and write; 0: none.</param>
    /// <param name="error">-errno on failure.</param>
    /// <returns>The client, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_connect")]
    internal static partial nint ClientConnect(uint address, ushort port, uint timeoutMilliseconds, int* error);

    /// <summary>Sends a request and reads its final response whole on a blocking client.</summary>
    /// <param name="client">The client.</param>
    /// <param name="request">The request (the writer's framing: Content-Length from the body).</param>
    /// <param name="body">The body's octets, or null.</param>
    /// <param name="length">Their count.</param>
    /// <param name="response">The response, its pointers into the client's buffer until its next call.</param>
    /// <returns>0; -(HTTPASM_ERROR_RULE + rule) for a refused request or an invalid response; -errno for I/O;
    /// -ENOTCONN once the connection is closed.</returns>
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

    /// <summary>
    /// Posts a request to one of a server's workers from any thread: serialized and copied before this returns (the
    /// request and body may go), sent by the worker over its pooled connections to the upstream, and answered by done
    /// on that worker - (context, NULL exchange, the response or NULL, the error). Normal transition: it allocates and
    /// may wake a worker.
    /// </summary>
    /// <param name="server">A started server.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="request">The request (the writer's framing: Content-Length from the body).</param>
    /// <param name="body">The body's octets, or null.</param>
    /// <param name="length">Their count.</param>
    /// <param name="done">void (*)(void *context, httpasm_exchange *exchange, const httpasm_client_response *, int).</param>
    /// <param name="context">done's first argument.</param>
    /// <returns>0 (done() will be called exactly once); -EINVAL; -ECANCELED (the server is not running, or the worker
    /// in turn has ended: nothing posted); -HTTPASM_ERROR_* (the writer refused the request: nothing posted); -ENOMEM.
    /// Every refusal leaves done() uncalled.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_post")]
    internal static partial int UpstreamPost(nint server, nint upstream, HttpAsmRequest* request, byte* body, nuint length,
                                             nint done, nint context);

    /// <summary>Whether this process may call the library at all: Linux on x64, the only build there is.</summary>
    internal static bool IsSupported => OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64;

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
        Check(StructH1Chunked, sizeof(HttpAsmH1Chunked), nameof(HttpAsmH1Chunked));
        Check(StructClientResponse, sizeof(HttpAsmClientResponse), nameof(HttpAsmClientResponse));
        Check(StructServerOptions, sizeof(HttpAsmServerOptions), nameof(HttpAsmServerOptions));
        Check(StructUpstreamMember, sizeof(HttpAsmUpstreamMember), nameof(HttpAsmUpstreamMember));
        Check(StructUpstreamOptions, sizeof(HttpAsmUpstreamOptions), nameof(HttpAsmUpstreamOptions));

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
