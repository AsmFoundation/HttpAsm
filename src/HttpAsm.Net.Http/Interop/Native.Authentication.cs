using System.Runtime.InteropServices;

namespace HttpAsm.Net.Http.Interop;

/// <summary>
/// (C5) One challenge of a WWW-Authenticate or a Proxy-Authenticate field (httpasm.h's httpasm_challenge, 32 octets): its pointers are into the field's value, so it is worth nothing once that memory goes.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmChallenge
{
    /// <summary>The scheme's name as the server spells it.</summary>
    public byte* Scheme;
    /// <summary>Its token (NTLM's, Negotiate's) or its parameters (Digest's, Basic's); null when the scheme stands alone, as NTLM's first challenge does.</summary>
    public byte* Text;
    /// <summary>The name's octets.</summary>
    public uint SchemeLength;
    /// <summary>The text's octets.</summary>
    public uint TextLength;
    /// <summary>HTTPASM_AUTH_*: <see cref="Native.AuthBasic"/> and the three others; 0 for any other scheme.</summary>
    public uint Id;
    /// <summary>HTTPASM_CHALLENGE_*: a token68, a proxy's.</summary>
    public uint Flags;
}

/// <summary>(C5) One parameter of a challenge (httpasm.h's httpasm_auth_param, 32 octets), its pointers into the text read.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmAuthParam
{
    /// <summary>The name as the server spells it.</summary>
    public byte* Name;
    /// <summary>The value: a quoted-string's octets without its quotes, the quoted-pairs in it as they came.</summary>
    public byte* Value;
    /// <summary>The name's octets.</summary>
    public uint NameLength;
    /// <summary>The value's octets.</summary>
    public uint ValueLength;
    /// <summary>HTTPASM_AUTH_PARAM_*; 0 for a name the library does not know.</summary>
    public uint Id;
    /// <summary>HTTPASM_AUTH_PARAM_QUOTED, _ESCAPED.</summary>
    public uint Flags;
}

/// <summary>(C5) The request that a Digest answer is made for, and later checked with (httpasm.h's httpasm_digest_request, 40 octets).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmDigestRequest
{
    /// <summary>The method as sent.</summary>
    public byte* Method;
    /// <summary>The request-target that the answer names as its uri.</summary>
    public byte* Target;
    /// <summary>The digest of the content, where the server wants it covered (auth-int); null without one.</summary>
    public byte* Content;
    /// <summary>The method's octets.</summary>
    public uint MethodLength;
    /// <summary>The target's octets.</summary>
    public uint TargetLength;
    /// <summary>Out: the nonce count this request was given; the proof in its answer is for this one alone.</summary>
    public uint Count;
    /// <summary>Out: the quality of protection it was answered with.</summary>
    public uint Qop;
}

/// <summary>(C5) A running hash of a content, any of Digest's (httpasm.h's httpasm_sha512_ctx, 208 octets: the largest of them).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmContentHash
{
    /// <summary>The hash's state.</summary>
    public fixed ulong State[8];
    /// <summary>The octets fed so far.</summary>
    public ulong Length;
    /// <summary>The next block's first octets.</summary>
    public fixed byte Buffer[128];
    /// <summary>How many of them.</summary>
    public uint Buffered;
    /// <summary>Zero.</summary>
    public uint Reserved;
}

// (C5) HTTP authentication: the choice among an answer's challenges, Basic's and Digest's answers, and the connections that NTLM and
// Negotiate need. Apart from Native.cs, so that the bindings of C5's four parts never meet in one file.
internal static unsafe partial class Native
{
    /// <summary>httpasm_struct_size's ids of the four structures above.</summary>
    internal const uint StructContentHash = 12, StructChallenge = 115, StructAuthParam = 116, StructDigestRequest = 117;

    /// <summary>HTTPASM_AUTH_*: the schemes with an id, a bit each, the stronger the higher.</summary>
    internal const uint AuthBasic = 1, AuthDigest = 2, AuthNtlm = 4, AuthNegotiate = 8;

    /// <summary>HTTPASM_AUTH_PARAM_CHARSET: the parameter by which a server asks for UTF-8 in Unicode's form C.</summary>
    internal const uint AuthParamCharset = 8;

    /// <summary>HTTPASM_DIGEST_AUTH_INT: the quality of protection that covers the content.</summary>
    internal const uint DigestAuthInt = 2;

    /// <summary>HTTPASM_FIELD_*: the ids of the two fields that challenge.</summary>
    internal const ushort FieldProxyAuthenticate = 39, FieldWwwAuthenticate = 52;

    /// <summary>HTTPASM_REQUEST_PIN: an answer with a word of NTLM's or Negotiate's keeps the connection it came over - a challenge for the request that answers it, the server's last word until somebody judged it. Footgun: each one that is kept is
    /// the caller's to let go, by a request that names it, by <see cref="UpstreamUnpin"/> or by <see cref="UpstreamUnpinClose"/>.</summary>
    internal const uint RequestPin = 0x0400;

    /// <summary>HTTPASM_ERROR_HTTP11_REQUIRED: the server did nothing of a request but say that it takes it over HTTP/1.1 alone.</summary>
    internal const int ErrorHttp11Required = 0x20000;

    /// <summary>The most octets <see cref="UpstreamEndPoint"/> and <see cref="TlsServerEndPoint"/> write: a SHA-512 digest.</summary>
    internal const int EndPointMost = 64;

    /// <summary>The octets a content's digest has room for: SHA-256's, the longest of Digest's.</summary>
    internal const int ContentDigestMost = 32;

    /// <summary>Random octets from the kernel, for a Digest session's cnonce.</summary>
    /// <param name="buffer">Where they go.</param>
    /// <param name="length">How many.</param>
    /// <returns>0; or -errno, and then the buffer must not be used: nothing weaker takes their place.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_random")]
    internal static partial int Random(byte* buffer, nuint length);

    /// <summary>The strongest challenge among an answer's fields that credentials for some schemes can answer.</summary>
    /// <param name="fields">The fields; their ids and values are read.</param>
    /// <param name="count">How many.</param>
    /// <param name="field"><see cref="FieldWwwAuthenticate"/> or <see cref="FieldProxyAuthenticate"/>.</param>
    /// <param name="schemes">The schemes' bits. A scheme there turns out to be no credential for is taken out, and the question asked again.</param>
    /// <param name="challenge">Receives it, its pointers into the fields' values; untouched without one.</param>
    /// <returns>Its scheme's bit; 0: none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_auth_choose")]
    internal static partial uint AuthChoose(HttpAsmField* fields, uint count, uint field, uint schemes, HttpAsmChallenge* challenge);

    /// <summary>The next parameter of a challenge's text.</summary>
    /// <param name="text">The text.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="offset">Where to read on: 0 at first, moved by each call.</param>
    /// <param name="param">Receives the parameter.</param>
    /// <returns>1: one; 0: the end; -1: nothing that can be read.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_auth_param_next")]
    internal static partial int AuthParamNext(byte* text, nuint length, nuint* offset, HttpAsmAuthParam* param);

    /// <summary>The octets of Basic's value for a user name and a password of these lengths.</summary>
    /// <param name="userLength">The user name's octets.</param>
    /// <param name="passwordLength">The password's.</param>
    /// <returns>The octets; <see cref="nuint.MaxValue"/> where either has 1 GiB.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_basic_text_length")]
    internal static partial nuint BasicTextLength(nuint userLength, nuint passwordLength);

    /// <summary>Writes Basic's value. Footgun: Base64 hides nothing, so the value is the password: wipe it.</summary>
    /// <param name="output">Where it goes.</param>
    /// <param name="capacity">The room there.</param>
    /// <param name="user">The user name, UTF-8.</param>
    /// <param name="userLength">Its octets.</param>
    /// <param name="password">The password, UTF-8.</param>
    /// <param name="passwordLength">Its octets.</param>
    /// <returns>The octets written; 0: too little room; below 0: a user name with a colon or a control character, a password with one: Basic cannot carry them.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_basic_write")]
    internal static partial long BasicWrite(byte* output, nuint capacity, byte* user, nuint userLength, byte* password, nuint passwordLength);

    /// <summary>Whether a request may carry, unasked, the Basic credentials that another one at the same origin was let in with (RFC 7617 2.2).</summary>
    /// <param name="authenticated">That one's path and query.</param>
    /// <param name="authenticatedLength">Its octets.</param>
    /// <param name="target">The new request's.</param>
    /// <param name="targetLength">Its octets.</param>
    /// <returns>1 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_basic_covers")]
    internal static partial int BasicCovers(byte* authenticated, nuint authenticatedLength, byte* target, nuint targetLength);

    /// <summary>Whether a Digest challenge says that the nonce was too old rather than the password wrong.</summary>
    /// <param name="challenge">The challenge.</param>
    /// <returns>1 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_stale")]
    internal static partial int DigestStale(HttpAsmChallenge* challenge);

    /// <summary>The octets a Digest session of this challenge needs at most.</summary>
    /// <param name="challenge">The challenge.</param>
    /// <param name="userLength">The user name's octets.</param>
    /// <returns>The octets; <see cref="nuint.MaxValue"/> past 16 MiB.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_size")]
    internal static partial nuint DigestSize(HttpAsmChallenge* challenge, nuint userLength);

    /// <summary>Makes a Digest session (<see cref="Stages.DigestSession"/>, which every call below is made for, by a holder of it). Neither the challenge nor the password is needed after it.</summary>
    /// <param name="digest">Its memory, 8-octet aligned.</param>
    /// <param name="size">The memory's octets.</param>
    /// <param name="challenge">The challenge.</param>
    /// <param name="user">The user name, UTF-8.</param>
    /// <param name="userLength">Its octets.</param>
    /// <param name="password">The password, UTF-8.</param>
    /// <param name="passwordLength">Its octets.</param>
    /// <param name="random">What the cnonce is made of (<see cref="Random"/>).</param>
    /// <param name="randomLength">Its octets, 12 at least.</param>
    /// <returns>0; below 0, the memory untouched: a challenge that cannot be answered, a user name Digest cannot carry, too little memory.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_init")]
    internal static partial int DigestInit(nint digest, nuint size, HttpAsmChallenge* challenge, byte* user, nuint userLength, byte* password, nuint passwordLength,
                                           byte* random, nuint randomLength);

    /// <summary>Zeros over a session: what it is made of answers in the user's name as well as the password does.</summary>
    /// <param name="digest">It, used by no thread.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_wipe")]
    internal static partial void DigestWipe(nint digest);

    /// <summary>The qualities of protection the server offers.</summary>
    /// <param name="digest">The session.</param>
    /// <returns>1 (auth), 2 (auth-int), 3 (either), 0 (neither).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_qop")]
    internal static partial uint DigestQop(nint digest);

    /// <summary>Begins a content's digest by the session's own hash.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="hash">The running hash.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_content_init")]
    internal static partial void DigestContentInit(nint digest, HttpAsmContentHash* hash);

    /// <summary>Feeds the content's next piece.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="hash">The running hash.</param>
    /// <param name="data">The piece.</param>
    /// <param name="length">Its octets.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_content_update")]
    internal static partial void DigestContentUpdate(nint digest, HttpAsmContentHash* hash, byte* data, nuint length);

    /// <summary>Ends a content's digest.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="hash">The running hash; wiped.</param>
    /// <param name="output">Receives it: room for <see cref="ContentDigestMost"/> octets, though MD5 writes 16.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_content_final")]
    internal static partial void DigestContentFinal(nint digest, HttpAsmContentHash* hash, byte* output);

    /// <summary>The octets of one request's Digest value at most.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="targetLength">The target's octets.</param>
    /// <returns>The octets.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_text_length")]
    internal static partial nuint DigestTextLength(nint digest, nuint targetLength);

    /// <summary>Writes one request's Digest value. Each call uses up one of the nonce's counts, whichever thread calls: one for a request that is sent, a new one when it is sent again.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="request">The request; its count and its quality of protection are written.</param>
    /// <param name="output">Where the value goes.</param>
    /// <param name="capacity">The room there.</param>
    /// <returns>The octets; 0: too little room; below 0, nothing written: a target no request may have, a nonce counted to its end, a content the server wants covered and that has no digest here.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_write")]
    internal static partial long DigestWrite(nint digest, HttpAsmDigestRequest* request, byte* output, nuint capacity);

    /// <summary>Whether an answer's Authentication-Info proves that the server knows the password.</summary>
    /// <param name="digest">The session the request was sent in.</param>
    /// <param name="request">The request as <see cref="DigestWrite"/> left it, its content the answer's now, or null.</param>
    /// <param name="info">The field's value.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>1: proven; 0: the server gives no proof, as it may; <see cref="DigestProofWrong"/>: a wrong one; another below 0: it covers a content whose digest is not given.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_verify")]
    internal static partial int DigestVerify(nint digest, HttpAsmDigestRequest* request, byte* info, nuint length);

    /// <summary>-HTTPASM_ERROR_AUTH_PROOF: <see cref="DigestVerify"/>'s answer to a proof that is wrong, or another request's.</summary>
    internal const int DigestProofWrong = -65;

    /// <summary>The octets that the session after this one needs at most.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="length">The Authentication-Info value's octets.</param>
    /// <returns>The octets; <see cref="nuint.MaxValue"/> past 16 MiB.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_next_size")]
    internal static partial nuint DigestNextSize(nint digest, nuint length);

    /// <summary>Makes the session for the requests after an answer whose Authentication-Info names another nonce, beside the one it was sent in.</summary>
    /// <param name="digest">That one: it goes on for whoever still writes in it.</param>
    /// <param name="info">The value.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="next">The new one's memory, 8-octet aligned.</param>
    /// <param name="size">Its octets.</param>
    /// <returns>1: made; 0: the value names no nonce, or the one in use; below 0: too little memory.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_next")]
    internal static partial int DigestNext(nint digest, byte* info, nuint length, nint next, nuint size);

    /// <summary>Whether a request may carry the session's credentials unasked: whether it lies in the protection space that the challenge named (RFC 7616 3.3's domain), the whole origin where it named none.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="origin">The origin that gave the challenge, "https://www.example.org": small letters, no port that is the scheme's own.</param>
    /// <param name="originLength">Its octets.</param>
    /// <param name="target">The request's path and query.</param>
    /// <param name="targetLength">Their octets.</param>
    /// <returns>1 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_covers")]
    internal static partial int DigestCovers(nint digest, byte* origin, nuint originLength, byte* target, nuint targetLength);

    /// <summary>Gives a pinned connection back to its pool, from any thread: nobody will name it.</summary>
    /// <param name="server">The server whose worker keeps it, not destroyed.</param>
    /// <param name="connection">Its number.</param>
    /// <returns>0, also for one that is gone; -EINVAL; -ECANCELED: the server is not running; -ENOMEM: it closes when its wait ends.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_unpin")]
    internal static partial int UpstreamUnpin(nint server, ulong connection);

    /// <summary>Closes a pinned connection instead, from any thread: at once where it waits, and where its answer is still on its way once that is whole, its reader hearing nothing of it.</summary>
    /// <param name="server">The server whose worker keeps it, not destroyed.</param>
    /// <param name="connection">Its number.</param>
    /// <returns>As <see cref="UpstreamUnpin"/>'s.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_unpin_close")]
    internal static partial int UpstreamUnpinClose(nint server, ulong connection);

    /// <summary>What binds a token to the TLS connection an answer came over (RFC 5929's tls-server-end-point). Footgun: inside the callback that brought the answer alone - head(), for a request with <see cref="RequestPin"/>, or
    /// on_tunnel, whose refusal came over the connection with the proxy.</summary>
    /// <param name="answer">The answer.</param>
    /// <param name="output">Receives it: room for <see cref="EndPointMost"/> octets.</param>
    /// <returns>Its octets; 0: nothing binds.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_end_point")]
    internal static partial int UpstreamEndPoint(HttpAsmClientResponse* answer, byte* output);

    /// <summary>The same of a certificate: its hash by its own signature's algorithm, SHA-256 where that is MD5 or SHA-1.</summary>
    /// <param name="certificate">The certificate the server showed, DER.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="output">Receives it: room for <see cref="EndPointMost"/> octets.</param>
    /// <returns>Its octets; 0: the RFC gives this certificate none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_server_end_point")]
    internal static partial int TlsServerEndPoint(byte* certificate, nuint length, byte* output);

    /// <summary>A blocking client's TLS connection, to read alone.</summary>
    /// <param name="client">The client.</param>
    /// <returns>It, valid until the client is closed; 0 in the clear.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_tls")]
    internal static partial nint ClientTls(nint client);

    /// <summary>The certificates a server showed over TLS, its own first, as its Certificate message lists them: before each, its length in three octets.</summary>
    /// <param name="connection">The TLS connection, its handshake complete.</param>
    /// <param name="list">Receives the list, valid as long as the connection.</param>
    /// <param name="length">Receives its octets.</param>
    /// <returns>How many there are; -1 before the handshake came that far.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_peer_certificates")]
    internal static partial int TlsPeerCertificates(nint connection, byte** list, nuint* length);
}
