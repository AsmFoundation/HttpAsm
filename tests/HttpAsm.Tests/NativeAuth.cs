using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// libhttpasm.so's HTTP authentication (httpasm.h, "HTTP authentication"; M5's client, C5) and the MD5 that Digest needs: apart from
/// Native.cs, so that the imports of C5's four parts, written side by side, never meet in one place.
/// </summary>
internal static unsafe partial class Native
{
    /// <summary>void httpasm_md5_init(httpasm_md5_ctx *h): starts an MD5 hash (RFC 1321), or starts it over.</summary>
    /// <param name="h">The context: its buffer keeps what it held, of which nothing is read.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_md5_init")]
    internal static partial void Md5Init(Md5Context* h);

    /// <summary>void httpasm_md5_update(httpasm_md5_ctx *h, const uint8_t *data, size_t n): feeds octets.</summary>
    /// <param name="h">The context.</param>
    /// <param name="data">The octets; anything when <paramref name="n"/> is 0.</param>
    /// <param name="n">Their count.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_md5_update")]
    internal static partial void Md5Update(Md5Context* h, byte* data, nuint n);

    /// <summary>void httpasm_md5_final(httpasm_md5_ctx *h, uint8_t digest[16]): the digest; the context is wiped.</summary>
    /// <param name="h">The context: zeros afterwards.</param>
    /// <param name="digest">Receives 16 octets.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_md5_final")]
    internal static partial void Md5Final(Md5Context* h, byte* digest);

    /// <summary>void httpasm_md5(const uint8_t *data, size_t n, uint8_t digest[16]): the digest at once.</summary>
    /// <param name="data">The message; anything when <paramref name="n"/> is 0.</param>
    /// <param name="n">Its octets.</param>
    /// <param name="digest">Receives 16 octets.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_md5")]
    internal static partial void Md5(byte* data, nuint n, byte* digest);

    /// <summary>int httpasm_challenge_next(value, length, offset, challenge): the next challenge of a WWW-Authenticate or
    /// Proxy-Authenticate value (RFC 9110 11.6.1).</summary>
    /// <param name="value">The value's octets.</param>
    /// <param name="length">Their count; 2 GiB or more is refused unread.</param>
    /// <param name="offset">Where to read on: 0 for the first call; moved past what was read, but not past what cannot be.</param>
    /// <param name="challenge">Receives the challenge; scratch for every answer but 1.</param>
    /// <returns>1: a challenge; 0: the value's end; -1: nothing that can be read, the walk's end.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_challenge_next")]
    internal static partial int ChallengeNext(byte* value, nuint length, nuint* offset, Challenge* challenge);

    /// <summary>int httpasm_auth_param_next(text, length, offset, param): the next parameter of a challenge's text or of an
    /// Authentication-Info value.</summary>
    /// <param name="text">The text's octets.</param>
    /// <param name="length">Their count.</param>
    /// <param name="offset">Where to read on, as <see cref="ChallengeNext"/>'s.</param>
    /// <param name="param">Receives the parameter; scratch for every answer but 1.</param>
    /// <returns>1: a parameter; 0: the end; -1: nothing that can be read.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_auth_param_next")]
    internal static partial int AuthParamNext(byte* text, nuint length, nuint* offset, AuthParam* param);

    /// <summary>size_t httpasm_auth_param_value(param, out, capacity): a parameter's value, its quoted-pairs undone.</summary>
    /// <param name="param">The parameter.</param>
    /// <param name="output">Receives the value's first <paramref name="capacity"/> octets; may be null for none.</param>
    /// <param name="capacity">Its room.</param>
    /// <returns>The value's octets, all told: more than <paramref name="capacity"/> means that a part is missing.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_auth_param_value")]
    internal static partial nuint AuthParamValue(AuthParam* param, byte* output, nuint capacity);

    /// <summary>uint32_t httpasm_auth_choose(fields, count, field, schemes, challenge): the strongest challenge that credentials for
    /// some schemes can answer, of all of an answer's fields.</summary>
    /// <param name="fields">The answer's fields.</param>
    /// <param name="count">Their count.</param>
    /// <param name="field">The known field's id: WWW-Authenticate's or Proxy-Authenticate's.</param>
    /// <param name="schemes">HTTPASM_AUTH_* bits.</param>
    /// <param name="challenge">Receives it; untouched for an answer of 0.</param>
    /// <returns>The scheme's bit, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_auth_choose")]
    internal static partial uint AuthChoose(HttpField* fields, uint count, uint field, uint schemes, Challenge* challenge);

    /// <summary>size_t httpasm_basic_text_length(user_length, password_length): the octets of Basic's credentials.</summary>
    /// <param name="userLength">The user name's octets.</param>
    /// <param name="passwordLength">The password's.</param>
    /// <returns>The length; SIZE_MAX when either has 1 GiB or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_basic_text_length")]
    internal static partial nuint BasicTextLength(nuint userLength, nuint passwordLength);

    /// <summary>int64_t httpasm_basic_write(out, capacity, user, user_length, password, password_length): Basic's credentials (RFC
    /// 7617).</summary>
    /// <param name="output">Receives them.</param>
    /// <param name="capacity">Its room.</param>
    /// <param name="user">The user name, UTF-8.</param>
    /// <param name="userLength">Its octets.</param>
    /// <param name="password">The password, UTF-8.</param>
    /// <param name="passwordLength">Its octets.</param>
    /// <returns>The octets written; 0: more than the room; -61 or -62: a user name or a password that cannot be sent.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_basic_write")]
    internal static partial long BasicWrite(byte* output, nuint capacity, byte* user, nuint userLength, byte* password, nuint passwordLength);

    /// <summary>int httpasm_basic_covers(authenticated, authenticated_length, target, target_length): whether a target lies in the
    /// authentication scope of another (RFC 7617 2.2).</summary>
    /// <param name="authenticated">The target that was let in.</param>
    /// <param name="authenticatedLength">Its octets.</param>
    /// <param name="target">The one asked about.</param>
    /// <param name="targetLength">Its octets.</param>
    /// <returns>1 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_basic_covers")]
    internal static partial int BasicCovers(byte* authenticated, nuint authenticatedLength, byte* target, nuint targetLength);

    /// <summary>int httpasm_digest_strength(challenge): whether a Digest challenge can be answered, and with what.</summary>
    /// <param name="challenge">The challenge.</param>
    /// <returns>0: not; 1: with MD5; 2: with a SHA-2.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_strength")]
    internal static partial int DigestStrength(Challenge* challenge);

    /// <summary>int httpasm_digest_stale(challenge): whether it says stale=true.</summary>
    /// <param name="challenge">The challenge.</param>
    /// <returns>1 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_stale")]
    internal static partial int DigestStale(Challenge* challenge);

    /// <summary>size_t httpasm_digest_size(challenge, user_length): the most octets a session takes.</summary>
    /// <param name="challenge">The challenge.</param>
    /// <param name="userLength">The user name's octets.</param>
    /// <returns>The size; SIZE_MAX when either has 16 MiB or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_size")]
    internal static partial nuint DigestSize(Challenge* challenge, nuint userLength);

    /// <summary>int httpasm_digest_init(...): a session (RFC 7616 3.6) made of a challenge, a user name and a password.</summary>
    /// <param name="digest">The session's memory, 8-octet aligned.</param>
    /// <param name="size">Its size.</param>
    /// <param name="challenge">The challenge.</param>
    /// <param name="user">The user name, UTF-8.</param>
    /// <param name="userLength">Its octets.</param>
    /// <param name="password">The password, UTF-8.</param>
    /// <param name="passwordLength">Its octets.</param>
    /// <param name="random">What the cnonce is made of.</param>
    /// <param name="randomLength">Its octets, 12 at least.</param>
    /// <returns>0; or -60, -61, -66 (HTTPASM_ERROR_AUTH_CHALLENGE, _USER, _MEMORY), the memory untouched.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_init")]
    internal static partial int DigestInit(void* digest, nuint size, Challenge* challenge, byte* user, nuint userLength, byte* password,
        nuint passwordLength, byte* random, nuint randomLength);

    /// <summary>void httpasm_digest_wipe(digest): zeros over a session.</summary>
    /// <param name="digest">The session.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_wipe")]
    internal static partial void DigestWipe(void* digest);

    /// <summary>uint32_t httpasm_digest_qop(digest): the qualities of protection the server offers.</summary>
    /// <param name="digest">The session.</param>
    /// <returns>1 (auth), 2 (auth-int), 3 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_qop")]
    internal static partial uint DigestQop(void* digest);

    /// <summary>void httpasm_digest_content_init(digest, h): starts a content's digest by the session's hash.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="h">A context: SHA-512's has room for any.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_content_init")]
    internal static partial void DigestContentInit(void* digest, Sha512Context* h);

    /// <summary>void httpasm_digest_content_update(digest, h, data, n): feeds a piece of the content.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="h">The context.</param>
    /// <param name="data">The piece.</param>
    /// <param name="n">Its octets.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_content_update")]
    internal static partial void DigestContentUpdate(void* digest, Sha512Context* h, byte* data, nuint n);

    /// <summary>void httpasm_digest_content_final(digest, h, out): the content's digest.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="h">The context: wiped.</param>
    /// <param name="output">Receives 16 octets, or 32.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_content_final")]
    internal static partial void DigestContentFinal(void* digest, Sha512Context* h, byte* output);

    /// <summary>size_t httpasm_digest_text_length(digest, target_length): the most octets one request's credentials take.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="targetLength">The request-target's octets.</param>
    /// <returns>The length.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_text_length")]
    internal static partial nuint DigestTextLength(void* digest, nuint targetLength);

    /// <summary>int64_t httpasm_digest_write(digest, request, out, capacity): the credentials of one request.</summary>
    /// <param name="digest">The session; any number of threads at once.</param>
    /// <param name="request">The request; its count and qop are written.</param>
    /// <param name="output">Receives them.</param>
    /// <param name="capacity">Its room.</param>
    /// <returns>The octets written; 0: more than the room; -4, -63 or -64 (HTTPASM_ERROR_TARGET, _AUTH_COUNT, _AUTH_CONTENT).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_write")]
    internal static partial long DigestWrite(void* digest, DigestRequest* request, byte* output, nuint capacity);

    /// <summary>int httpasm_digest_verify(digest, request, info, length): whether an Authentication-Info value proves that the
    /// server knows the password.</summary>
    /// <param name="digest">The session the request was answered in.</param>
    /// <param name="request">The request as <see cref="DigestWrite"/> left it, its content now the answer's.</param>
    /// <param name="info">The value.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>1: proven; 0: no proof given; -65: a wrong one; -64: it covers a content whose digest is not given.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_verify")]
    internal static partial int DigestVerify(void* digest, DigestRequest* request, byte* info, nuint length);

    /// <summary>size_t httpasm_digest_next_size(digest, length): the most octets the session after this one takes.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="length">The Authentication-Info value's octets.</param>
    /// <returns>The size; SIZE_MAX for 16 MiB or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_next_size")]
    internal static partial nuint DigestNextSize(void* digest, nuint length);

    /// <summary>int httpasm_digest_next(digest, info, length, next, size): the session with the nonce an Authentication-Info value
    /// names.</summary>
    /// <param name="digest">The session.</param>
    /// <param name="info">The value.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="next">The new session's memory.</param>
    /// <param name="size">Its size.</param>
    /// <returns>1: made; 0: no nonce, or the one in use; -66: too small.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_next")]
    internal static partial int DigestNext(void* digest, byte* info, nuint length, void* next, nuint size);

    /// <summary>int httpasm_digest_covers(digest, origin, origin_length, target, target_length): whether a request lies in the
    /// protection space the challenge named (RFC 7616 3.3's domain).</summary>
    /// <param name="digest">The session.</param>
    /// <param name="origin">The challenger's origin, as RFC 6454 6.2 writes it.</param>
    /// <param name="originLength">Its octets.</param>
    /// <param name="target">The request's path and query.</param>
    /// <param name="targetLength">Their octets.</param>
    /// <returns>1 or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_digest_covers")]
    internal static partial int DigestCovers(void* digest, byte* origin, nuint originLength, byte* target, nuint targetLength);

    /// <summary>int httpasm_tls_server_end_point(certificate, length, out[64]): the certificate's hash that RFC 5929 4 binds a token with.</summary>
    /// <param name="certificate">The certificate's DER.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="output">Receives the hash; untouched where there is none.</param>
    /// <returns>The hash's octets: 32, 48 or 64; 0: none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_server_end_point")]
    internal static partial int TlsServerEndPoint(byte* certificate, nuint length, byte* output);

    /// <summary>int shutdown(int fd, int how) of any descriptor of this process: a test ends the library's own side of a connection with it.</summary>
    /// <param name="fd">The socket.</param>
    /// <param name="how">1: nothing more is sent; the next write fails with EPIPE.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "shutdown", SetLastError = true)]
    internal static partial int ShutdownSocket(int fd, int how);

    /// <summary>int httpasm_upstream_unpin(server, connection): gives a pinned connection back to its pool, from any thread.</summary>
    /// <param name="server">The server whose worker holds it.</param>
    /// <param name="connection">The number an answer's head named.</param>
    /// <returns>0, -EINVAL, -ECANCELED or -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_unpin")]
    internal static partial int UpstreamUnpin(nint server, ulong connection);

    /// <summary>int httpasm_upstream_unpin_close(server, connection): closes a pinned connection instead, from any thread: at once, or at its answer's end.</summary>
    /// <param name="server">The server whose worker holds it.</param>
    /// <param name="connection">The number an answer's head named.</param>
    /// <returns>0, -EINVAL, -ECANCELED or -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_unpin_close")]
    internal static partial int UpstreamUnpinClose(nint server, ulong connection);

    /// <summary>int httpasm_upstream_end_point(answer, out[64]): what binds a token to the TLS connection an answer came over. Inside the
    /// callback that brought the answer alone.</summary>
    /// <param name="answer">The answer, or null.</param>
    /// <param name="output">Receives the hash.</param>
    /// <returns>Its octets, or 0: nothing binds.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_end_point")]
    internal static partial int UpstreamEndPoint(ClientResponse* answer, byte* output);
}

/// <summary>httpasm_md5_ctx (httpasm.h, struct id 114), 112 octets: a running MD5 hash. A copy forks it.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Md5Context
{
    /// <summary>A to D, then four zeros.</summary>
    public fixed uint State[8];

    /// <summary>The octets fed so far.</summary>
    public ulong Length;

    /// <summary>The next block's first octets.</summary>
    public fixed byte Buffer[64];

    /// <summary>How many of them.</summary>
    public uint Buffered;

    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>httpasm_challenge (httpasm.h, struct id 115), 32 octets: one challenge, its pointers into the value read.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Challenge
{
    /// <summary>The scheme's name as the server spells it.</summary>
    public byte* Scheme;

    /// <summary>Its token68 or its parameters; null when the scheme stands alone.</summary>
    public byte* Text;

    /// <summary>The name's octets.</summary>
    public uint SchemeLength;

    /// <summary>The text's octets.</summary>
    public uint TextLength;

    /// <summary>HTTPASM_AUTH_*: 1 Basic, 2 Digest, 4 NTLM, 8 Negotiate; 0 for any other.</summary>
    public uint Id;

    /// <summary>1: the text is a token68; 2: a proxy's challenge.</summary>
    public uint Flags;
}

/// <summary>httpasm_auth_param (httpasm.h, struct id 116), 32 octets: one parameter, its pointers into the text read.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct AuthParam
{
    /// <summary>The name as the server spells it.</summary>
    public byte* Name;

    /// <summary>The value: a quoted-string's octets without its DQUOTEs, its quoted-pairs as they came.</summary>
    public byte* Value;

    /// <summary>The name's octets.</summary>
    public uint NameLength;

    /// <summary>The value's octets.</summary>
    public uint ValueLength;

    /// <summary>HTTPASM_AUTH_PARAM_*, 1 to 13; 0 for any other name.</summary>
    public uint Id;

    /// <summary>1: the value was a quoted-string; 2: it holds quoted-pairs.</summary>
    public uint Flags;
}

/// <summary>httpasm_digest_request (httpasm.h, struct id 117), 40 octets: the request that credentials are for.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DigestRequest
{
    /// <summary>The method.</summary>
    public byte* Method;

    /// <summary>The request-target.</summary>
    public byte* Target;

    /// <summary>The content's digest for qop=auth-int, or null.</summary>
    public byte* Content;

    /// <summary>The method's octets.</summary>
    public uint MethodLength;

    /// <summary>The target's octets.</summary>
    public uint TargetLength;

    /// <summary>Out: the nonce count; 0 without a qop.</summary>
    public uint Count;

    /// <summary>Out: 1 auth, 2 auth-int, 0 RFC 2069's form.</summary>
    public uint Qop;
}
