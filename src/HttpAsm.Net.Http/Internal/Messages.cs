using System.Buffers;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Unicode;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// Where a request goes, as the engines pool connections: an IPv4 or (2026-12-18) IPv6 address, a port, the authority
/// written as Host, and (C1) whether it is spoken to over TLS, with the host the server's certificate must name. Two
/// requests with equal origins may share a connection - never an http and an https one, nor two https ones whose hosts
/// differ (each connection's certificate was judged for its own host); <see cref="IPAddress"/>'s equality holds an IPv6
/// address's scope, so two interfaces' link-local addresses never share either.
/// </summary>
/// <param name="Address">The address that is dialled, IPv4 or IPv6 (the engines give the library <see cref="HttpAsmAddress.From"/> of
/// it and <paramref name="Port"/>): the origin's, or (C5) with a <paramref name="Way"/> the proxy's.</param>
/// <param name="Port">Its port, host byte order.</param>
/// <param name="Authority">The Host field's value: the URI's host, and its port when it is not the scheme's
/// default.</param>
/// <param name="Tls">(C1) An https origin: its connections shake hands first, and the server's certificate is judged
/// for <paramref name="Host"/>.</param>
/// <param name="Host">(C1) The URI's host as sent and judged (<see cref="Uri.IdnHost"/>: an IDN as its A-labels).</param>
/// <param name="HostIsAddress">(C1) <paramref name="Host"/> is an address literal: no server name is sent for it
/// (RFC 6066 3), and the certificate must name the address itself.</param>
/// <param name="Kind">(C3c) The protocol the request asked for (<see cref="ProtocolKind"/>): part of the key, so the
/// requests of each kind have connections of their own, as .NET's handler keeps its HTTP/1.1 and HTTP/2 ones apart.</param>
/// <param name="Way">(C5) How it is reached through a proxy; null: directly. Part of the key: connections through two proxies, or as two SOCKS users,
/// never mix, nor with direct ones.</param>
/// <remarks>(C5) An object that never changes, so that the requests to one place can share it (<see cref="HttpConnectionHandler"/> keeps the last ones): each request's way through the handler carries a reference, and a pool is found by a
/// hash that was computed once. Until 2026-12-25 it was a struct, made for each request, copied from one asynchronous method to the next, and hashed whole.</remarks>
internal sealed record Origin(IPAddress Address, ushort Port, string Authority, bool Tls = false, string Host = "",
                              bool HostIsAddress = false, ProtocolKind Kind = ProtocolKind.Http11, ProxyWay? Way = null)
{
    /// <summary>(C5) The hash of all of the above, once somebody asked for it; 0 before.</summary>
    private int _hash;

    /// <summary>(C5) The copy that <c>with</c> changes: without the hash, which will be another.</summary>
    /// <param name="other">The original.</param>
    private Origin(Origin other) => (Address, Port, Authority, Tls, Host, HostIsAddress, Kind, Way) = other;

    /// <summary>(C5) Whether two are the same place, reached the same way: connections to the one may carry requests to the other. The same object says so at once.</summary>
    /// <param name="other">The other one.</param>
    /// <returns>True when all that they were made of is equal.</returns>
    public bool Equals(Origin? other) =>
        ReferenceEquals(this, other)
        || (other is not null && GetHashCode() == other.GetHashCode() && Port == other.Port && Kind == other.Kind && Tls == other.Tls && HostIsAddress == other.HostIsAddress && Authority == other.Authority
            && Host == other.Host && Address.Equals(other.Address) && Equals(Way, other.Way));

    /// <summary>(C5) The hash of all that <see cref="Equals(Origin)"/> compares, computed at the first call. (Two threads may compute it at once: they find the same.)</summary>
    /// <returns>It.</returns>
    public override int GetHashCode()
    {
        if (_hash == 0)
        {
            var hash = HashCode.Combine(Address, Port, Authority, Tls, Host, HostIsAddress, Kind, Way);
            _hash = hash == 0 ? 1 : hash;
        }
        return _hash;
    }

    /// <summary>(C5) What its connections are kept by: the origin itself, but behind a proxy that reads the requests, whose connections carry those
    /// to every http origin: there <see cref="Authority"/> is left out, and the proxy remains.</summary>
    internal Origin Pool => Way is { IsTunnel: false } ? this with { Authority = "" } : this;
}

/// <summary>
/// (C3c) The protocols a request may be carried in, chosen from its version and policy as .NET's
/// <see cref="SocketsHttpHandler"/> tries HTTP/2 and (C4d) HTTP/3 (<see cref="HttpAsmHandler"/>'s KindOf): each is an
/// upstream member's kind, and over TLS an ALPN list of its own.
/// </summary>
internal enum ProtocolKind : byte
{
    /// <summary>HTTP/1.1 alone: a plain member, or a TLS one offering "http/1.1" - HttpClient's default (1.1 under
    /// <see cref="HttpVersionPolicy.RequestVersionOrLower"/>), and every request the blocking engine carries.</summary>
    Http11,

    /// <summary>The server's choice, over TLS only: a TLS member offering "h2" and "http/1.1" (2.0 under
    /// <see cref="HttpVersionPolicy.RequestVersionOrLower"/>); the answer's version says which it spoke.</summary>
    Either,

    /// <summary>HTTP/2 alone: in the clear by prior knowledge (an H2C member), over TLS offering "h2" alone (TLS with
    /// H2C) - 2.0 under <see cref="HttpVersionPolicy.RequestVersionExact"/>, and in the clear under
    /// <see cref="HttpVersionPolicy.RequestVersionOrHigher"/> too. A TLS server that chooses anything else fails the
    /// request.</summary>
    Http2,

    /// <summary>(C4d) HTTP/3, or what the server chooses over TCP, "h2" or "http/1.1": over https alone, 3.0 under
    /// <see cref="HttpVersionPolicy.RequestVersionOrLower"/> and 1.x under
    /// <see cref="HttpVersionPolicy.RequestVersionOrHigher"/>. Raced from the first request (a TLS member marked H3), what
    /// the origin turned out to do remembered.</summary>
    Any,

    /// <summary>(C4d) HTTP/3 or HTTP/2, nothing lower: 2.0 under <see cref="HttpVersionPolicy.RequestVersionOrHigher"/> over
    /// https. Raced likewise (a TLS member marked H2C and H3, "h2" alone offered over TCP).</summary>
    Http3Or2,

    /// <summary>(C4d) HTTP/3 alone: 3.0 with no lower version allowed, over https (RFC 9114 3.1: there is no other). No TCP
    /// connection is made; an origin without HTTP/3 fails the request.</summary>
    Http3,
}

/// <summary>
/// One request's head encoded for the library's HTTP/1.1 writer: the method, target, authority and fields as octets
/// in one buffer, with their offsets, filled into an <see cref="HttpAsmRequest"/> and its field array at the native
/// call. Reused request after request by its owner (a connection, or one thread), so encoding allocates nothing once
/// the buffers have grown to the requests' size.
/// </summary>
/// <remarks>
/// Not thread-safe: one request at a time. The pointers <see cref="Fill"/> writes are into <see cref="Text"/>, so its
/// caller must hold the buffer pinned (fixed) until the native call that reads them returns.
/// </remarks>
internal sealed class RequestScratch
{
    /// <summary>The method's, target's, authority's and every field's octets, back to back. (C5) In memory that the garbage collector never moves: a hop's credentials are written here, and moving them would leave a copy
    /// behind that nobody wipes. So it grows by <see cref="Reserve"/> alone.</summary>
    internal byte[] Text { get; private set; } = GC.AllocateUninitializedArray<byte>(1024, pinned: true);

    /// <summary>Octets used in <see cref="Text"/>.</summary>
    private int _used;

    /// <summary>Each field's name and value as offsets and lengths into <see cref="Text"/>.</summary>
    private (int Name, int NameLength, int Value, int ValueLength)[] _fields = new (int, int, int, int)[16];

    /// <summary>How many fields <see cref="Encode"/> wrote.</summary>
    internal int FieldCount { get; private set; }

    private int _method, _methodLength, _target, _targetLength, _authority, _authorityLength;

    /// <summary>(C5) The target's form (HTTPASM_TARGET_*): the origin's, but where <see cref="Encode"/> wrote a whole URI.</summary>
    private byte _targetForm;

    /// <summary>(C5) Where the URI's path and query begin in <see cref="Text"/>: with the target, or behind its authority where that is a whole URI. The cookies are chosen by them.</summary>
    private int _path;

    /// <summary>(C5) Where a hop's credentials begin in <see cref="Text"/>, the last of what is used there; <see cref="_used"/> without any. What <see cref="Wipe"/> wipes.</summary>
    private int _secrets;

    /// <summary>The request's HTTPASM_METHOD_* id (0 for a method the library does not number); the response parser
    /// needs it, since HEAD and CONNECT decide a response's framing.</summary>
    internal ushort MethodId { get; private set; }

    /// <summary>The octets of a body that is at hand whole, which the writer frames
    /// with Content-Length; null for a request without content (no framing at all), and for one whose content follows in pieces (the library frames that by itself).</summary>
    internal long? BodyLength { get; private set; }

    /// <summary>(C1) Whether the request's own Connection field asked to close (HttpRequestHeaders.ConnectionClose): the
    /// engines then send it with the writer's close (Fill's close) and never keep its connection - the library closes
    /// the socket after the answer.</summary>
    internal bool CloseRequested { get; private set; }

    /// <summary>(C2: Expect: 100-continue) Whether the request expects 100 (Continue) - an Expect field with the
    /// 100-continue token, as HttpRequestHeaders.ExpectContinue sets it: the workers engine then passes the
    /// expectation to the library (Fill's expect), which writes the field and holds the body for the server's word.
    /// The field itself is never encoded: the writer owns it.</summary>
    internal bool ExpectRequested { get; private set; }

    /// <summary>
    /// Encodes a request: its method, its URI's path and query as the target, the origin's authority, its headers
    /// and its content's headers as fields (Host and Content-Length left to the writer, which takes them from the
    /// authority and the body's length). (C5) For a proxy that reads the request the library writes the whole URI into the
    /// request-line, from that authority; only where the program set a Host header of its own is the URI written here.
    /// </summary>
    /// <param name="request">The request; its <see cref="HttpRequestMessage.RequestUri"/> absolute.</param>
    /// <param name="origin">Where it goes.</param>
    /// <param name="bodyLength">The octets of the content's body, already read whole (the engine holds them); null
    /// for a request without content.</param>
    /// <param name="codings">(C5) The content codings to ask for where the request says nothing of them itself, as an Accept-Encoding's value (<see cref="HttpAsmClientOptions.AskedCodings"/>);
    /// null: the head has the request's own fields alone. Written here and not into the request: the message is the program's, and sent again it would seem to name codings itself, whose answers
    /// come back undecoded.</param>
    /// <param name="hop">(C5) What answers a challenge, or null for nothing to add: its credentials go in the place of the fields of those names that the request has.
    /// Whoever passes one calls <see cref="Wipe"/> once the library has the head.</param>
    /// <param name="cookies">(C5) The handler's cookies: those for the request's URI go with it, in one Cookie field - joined to
    /// the request's own where it has one, as .NET's handler joins them. Null for none.</param>
    /// <exception cref="HttpRequestException">A header name or value is not ASCII - .NET's own handler refuses the
    /// same.</exception>
    internal void Encode(HttpRequestMessage request, Origin origin, long? bodyLength, string? codings, RequestHop? hop, HttpAsmCookies? cookies)
    {
        // (C5) An empty store, which most programs have, costs this one look and no clock.
        if (cookies is not null && cookies.IsEmpty)
            cookies = null;
        _used = 0;
        FieldCount = 0;
        (_method, _methodLength) = Append(NameOf(request.Method));
        MethodId = MethodIdOf(request.Method);
        // (C1) The request's own Host header, when set (HttpRequestHeaders.Host: virtual hosting by address), is the Host
        // field, as .NET's handler sends it; else the origin's authority. (Until 2026-12-16 the header was dropped.)
        var asked = request.Headers.Host is { Length: > 0 } host ? host : null;
        _target = _used;
        _targetForm = Native.TargetOrigin;
        if (asked is not null && origin.Way is { IsTunnel: false })
        {
            // (C5) The proxy goes where the request-line says (RFC 9112 3.2.2), and that is the URI's host: the library alone would put the program's
            // Host there, and the request would go to a server that nobody named.
            _targetForm = Native.TargetAbsolute;
            Append("http://");
            Append(origin.Authority);
        }
        _path = _used;
        Append(request.RequestUri!.PathAndQuery);
        _targetLength = _used - _target;
        (_authority, _authorityLength) = Append(asked ?? origin.Authority);
        // Several values of one field go as one line, comma-separated (RFC 9110 5.3), but Cookie's, which RFC 6265
        // 5.4 joins with "; ".
        CloseRequested = false;
        ExpectRequested = false;
        // (C5) HEAD asks for none: its answer has nothing to decode, and a server that codes what it sends would name the coded content's length there, or none at all.
        if (MethodId == Native.MethodHead)
            codings = null;
        foreach (var header in request.Headers.NonValidated)
        {
            if (string.Equals(header.Key, "Host", StringComparison.OrdinalIgnoreCase))
                continue;
            // (C1) The writer owns Connection and Transfer-Encoding as it owns Host and Content-Length (it refuses a
            // caller's: HTTPASM_ERROR_FRAMING_FIELD). Connection's "close" - HttpRequestHeaders.ConnectionClose - becomes
            // the writer's own close (HTTPASM_REQUEST_CLOSE, see CloseRequested); its other tokens name hop-by-hop
            // fields this client does not send, or an upgrade it does not make yet. Transfer-Encoding - chunked, from
            // TransferEncodingChunked - goes: the writer frames a body by its length where it is told one, and in chunks where it is not (C5: as where the program asks for them, WorkersEngine.AsksForChunks). Until
            // 2026-12-16 both were passed on, and the writer refused every such request.
            if (string.Equals(header.Key, "Connection", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var value in header.Value)
                    foreach (var token in value.Split(','))
                        if (token.Trim().Equals("close", StringComparison.OrdinalIgnoreCase))
                            CloseRequested = true;
                continue;
            }
            if (string.Equals(header.Key, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase) || SaysHowToKeep(header.Key))
                continue;
            // (C5) TE says what a client takes in a transfer besides chunked. Trailer fields it does, and gRPC sends "te: trailers" with every call; a transfer coding (TE: gzip) nobody here would undo, so a program's wish for one goes no
            // further than here (the library refuses it: HTTPASM_ERROR_FRAMING_FIELD). The option that belongs into Connection is the writer's, over HTTP/1.1 alone.
            if (string.Equals(header.Key, "TE", StringComparison.OrdinalIgnoreCase))
            {
                if (Names(header.Value, "trailers"))
                    AddField(header.Key, "trailers");
                continue;
            }
            if (hop is not null && hop.Replaces(header.Key))
                continue;
            // (C1) Expect: 100-continue (HttpRequestHeaders.ExpectContinue) is the writer's too (its own flag writes it,
            // and it refuses a caller's: rule 24). (C2: the owner's pick of 2026-12-18, "The rest of C2") Its
            // 100-continue token is kept as ExpectRequested: the workers engine sends the head first and the body after
            // the server's 100 or a window, as .NET's handler; the blocking engine sends no expectation, its bodies
            // going with their heads (RFC 9110 10.1.1 never obliges a client to send one). Any other expectation is
            // dropped, as until C2 every Expect field was.
            if (string.Equals(header.Key, "Expect", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var value in header.Value)
                    foreach (var token in value.Split(','))
                        if (token.Trim().Equals("100-continue", StringComparison.OrdinalIgnoreCase))
                            ExpectRequested = true;
                continue;
            }
            if (string.Equals(header.Key, "Cookie", StringComparison.OrdinalIgnoreCase))
            {
                // (C5) One field for both: RFC 6265 5.4 allows a client no second one, and a server may read the first alone.
                AddField(header.Key, header.Value, SeparatorOf(header.Key), cookies, request.RequestUri);
                cookies = null;
                continue;
            }
            // (C5) A program that names codings gets what it asks for. One that wants a part of a content gets no coded one, for a part of that decodes to nothing.
            if (codings is not null)
            {
                if (string.Equals(header.Key, DecompressionHandler.AcceptEncodingName, StringComparison.OrdinalIgnoreCase))
                    codings = null;
                else if (string.Equals(header.Key, DecompressionHandler.RangeName, StringComparison.OrdinalIgnoreCase))
                    codings = DecompressionHandler.Identity;
            }
            AddField(header.Key, header.Value, SeparatorOf(header.Key));
        }
        if (codings is not null)
            AddField(DecompressionHandler.AcceptEncodingName, codings);
        if (cookies is not null)
            AddCookies(cookies, request.RequestUri);
        if (request.Content is { } content)
        {
            foreach (var header in content.Headers.NonValidated)
            {
                // The writer frames the body itself, from the octets it is given.
                if (string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase) || SaysHowToKeep(header.Key))
                    continue;
                AddField(header.Key, header.Value, ", ");
            }
        }
        BodyLength = bodyLength;
        // (C5) Last, so that what Wipe has to wipe is the buffer's end.
        _secrets = _used;
        if (hop is not null)
        {
            AddSecret("Authorization"u8, hop.Authorization);
            AddSecret("Proxy-Authorization"u8, hop.ProxyAuthorization);
        }
    }

    /// <summary>
    /// (C5) Whether a field is one in which HTTP/1.0's clients asked a server, or a proxy, to keep their connection. A program may set them still, and here they are left out: how long a connection is kept is this client's own matter
    /// (<see cref="HttpAsmClientOptions.IdleTimeout"/>), what either says holds between the two ends of one connection and never for the request (RFC 9110 7.6.1), and HTTP/2 and HTTP/3 take a request that has one for a malformed one
    /// (RFC 9113 8.2.2, RFC 9114 4.2).
    /// </summary>
    /// <remarks>The library refuses a request with either (HTTPASM_ERROR_FRAMING_FIELD), which a program's author reads once and mends. Behind HttpClient such a field often comes from a setting or another library, and .NET's handler sends it: until 2026-12-25 every
    /// request with one failed here. Upgrade, the third that the library refuses, still fails its request: whoever asks for another protocol has to hear that there is none.</remarks>
    /// <param name="name">The field's name.</param>
    /// <returns>True for the two.</returns>
    private static bool SaysHowToKeep(string name) =>
        string.Equals(name, "Keep-Alive", StringComparison.OrdinalIgnoreCase) || string.Equals(name, "Proxy-Connection", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// (C5) Whether a field that is a comma-separated list has a word among its members, their case aside. A member with parameters behind the word ("trailers;q=1") is another one: no list that is asked here gives its words any.
    /// </summary>
    /// <param name="values">The field's values, each a list or a part of one.</param>
    /// <param name="word">The word.</param>
    /// <returns>True where one of them is the word.</returns>
    private static bool Names(HeaderStringValues values, string word)
    {
        foreach (var value in values)
            foreach (var member in value.Split(','))
                if (member.AsSpan().Trim().Equals(word, StringComparison.OrdinalIgnoreCase))
                    return true;
        return false;
    }

    /// <summary>(C5) Appends a hop's credentials as a field, written here and nowhere before.</summary>
    /// <param name="name">The field's name.</param>
    /// <param name="value">What it says; null, or one that has no value after all: no such field.</param>
    private void AddSecret(ReadOnlySpan<byte> name, AuthorizationValue? value)
    {
        if (value is null)
            return;
        Reserve(name.Length);
        var length = value.Write(Text.AsSpan(_used + name.Length), out var most);
        if (length == 0)
        {
            Reserve(name.Length + most);
            length = value.Write(Text.AsSpan(_used + name.Length), out _);
        }
        if (length <= 0)
            return;
        if (FieldCount == _fields.Length)
            Array.Resize(ref _fields, _fields.Length * 2);
        name.CopyTo(Text.AsSpan(_used));
        _fields[FieldCount++] = (_used, name.Length, _used + name.Length, length);
        _used += name.Length + length;
    }

    /// <summary>Makes room in <see cref="Text"/> behind what it holds.</summary>
    /// <param name="octets">How much will be written next.</param>
    private void Reserve(int octets)
    {
        if (_used + octets <= Text.Length)
            return;
        var text = GC.AllocateUninitializedArray<byte>(Math.Max(Text.Length * 2, _used + octets), pinned: true);
        var held = Text.AsSpan(0, _used);
        held.CopyTo(text);
        // (C5) One of two secrets may be in it already.
        CryptographicOperations.ZeroMemory(held);
        Text = text;
    }

    /// <summary>
    /// (C5) Wipes the credentials that <see cref="Encode"/> wrote, once the library has read the head: the buffer is its thread's and lives as long as that. Afterwards the head can be sent no more.
    /// </summary>
    internal void Wipe()
    {
        if (_secrets != _used)
            CryptographicOperations.ZeroMemory(Text.AsSpan(_secrets, _used - _secrets));
        _secrets = _used;
    }

    /// <summary>(C5) Whether the library's writer refuses the request that lies here: asked once one failed by a rule of HTTP, to tell a request that breaks one, of which nothing was sent, from an answer that does.</summary>
    /// <param name="close">As <see cref="Fill"/>'s.</param>
    /// <returns>True where it does.</returns>
    /// <remarks>It writes the head once more, into memory of its own: nothing for a request that goes well.</remarks>
    internal unsafe bool IsRefused(bool close)
    {
        var fields = new HttpAsmField[FieldCount];
        // (each line's colon, blank and end, and the writer's own lines, beside the octets that lie here)
        var head = new byte[_used + 4 * FieldCount + 512];
        HttpAsmRequest request;
        fixed (byte* text = Text)
        fixed (HttpAsmField* records = fields)
        fixed (byte* written = head)
        {
            Fill(&request, records, text, close);
            var length = Native.H1WriteRequest(written, (nuint)head.Length, &request);
            CryptographicOperations.ZeroMemory(head);                       // (credentials may be among the fields)
            return length < 0;
        }
    }

    /// <summary>
    /// Fills a native request and its field array from the encoded octets. text must be <see cref="Text"/> pinned;
    /// fields must hold <see cref="FieldCount"/> records.
    /// </summary>
    /// <param name="request">The native request, filled.</param>
    /// <param name="fields">The field records, filled.</param>
    /// <param name="text">The pinned address of <see cref="Text"/>.</param>
    /// <param name="close">True to ask the server to close the connection after its answer.</param>
    /// <param name="expect">(C2) True to expect 100 (Continue) (HTTPASM_REQUEST_EXPECT_CONTINUE): the library
    /// writes the field and holds a body for the server's word - the workers engine's, for
    /// <see cref="ExpectRequested"/>; the blocking engine never sets it.</param>
    internal unsafe void Fill(HttpAsmRequest* request, HttpAsmField* fields, byte* text, bool close, bool expect = false)
    {
        *request = default;
        request->Method = text + _method;
        request->MethodLength = (uint)_methodLength;
        request->Target = text + _target;
        request->TargetLength = (uint)_targetLength;
        request->Authority = text + _authority;
        request->AuthorityLength = (uint)_authorityLength;
        request->MethodId = MethodId;
        request->Version = 11;
        request->TargetForm = _targetForm;
        for (var i = 0; i < FieldCount; i++)
        {
            var f = _fields[i];
            fields[i] = new HttpAsmField
            {
                Name = text + f.Name, NameLength = (uint)f.NameLength,
                Value = text + f.Value, ValueLength = (uint)f.ValueLength,
            };
        }
        request->Fields = fields;
        request->FieldCount = (uint)FieldCount;
        // A body, even an empty one, is framed by its length, whatever the method. A request without content says so too where its method defines content (RFC 9110 8.6), which the writer knows of
        // POST, PUT and PATCH, and nobody of a method that the standard has not: "Content-Length: 0" then, as .NET's handler has it, for a server may want a length of a PROPFIND. (TRACE, which .NET's
        // sends with one too, goes without: it may have no content at all.)
        if (BodyLength is not null || MethodId == 0)
        {
            request->Flags |= Native.RequestContentLength;
            request->ContentLength = (ulong)(BodyLength ?? 0);
        }
        if (close)
            request->Flags |= Native.RequestClose;
        // (C2) Without content the library drops it (RFC 9110 10.1.1: no expectation without content).
        if (expect)
            request->Flags |= Native.RequestExpectContinue;
    }

    /// <summary>One field: its name and its values joined by <paramref name="separator"/>.</summary>
    /// <param name="name">The field's name.</param>
    /// <param name="values">Its values, as the headers collection holds them.</param>
    /// <param name="separator">What joins several values.</param>
    /// <param name="cookies">(C5) The store whose cookies join the first of the values, where .NET's handler puts them; null for any other field.</param>
    /// <param name="uri">(C5) The request's URI, for the store.</param>
    private void AddField(string name, HeaderStringValues values, string separator, HttpAsmCookies? cookies = null, Uri? uri = null)
    {
        if (FieldCount == _fields.Length)
            Array.Resize(ref _fields, _fields.Length * 2);
        var (n, nl) = Append(name);
        var start = _used;
        var first = true;
        foreach (var value in values)
        {
            if (!first)
                Append(separator);
            Append(value);
            if (first && cookies is not null)
                AppendCookies(cookies, uri!, separator);
            first = false;
        }
        (start, var length) = Bare(start);
        _fields[FieldCount++] = (n, nl, start, length);
    }

    /// <summary>(C5) The value that <see cref="Text"/> ends with, without the blanks around it. They are no part of it (RFC 9110 5.5): whoever reads a field drops them, and the library refuses the whole request for one, where .NET's handler
    /// sends it. The program knows nothing of them: they come with a key that was read from a file, a list whose last value is empty, cookies with "; " behind each.</summary>
    /// <param name="start">Where the value begins.</param>
    /// <returns>Where it begins without them, and its octets then: none for one that is made of blanks.</returns>
    private (int Offset, int Length) Bare(int start)
    {
        var end = _used;
        while (start < end && Text[start] is (byte)' ' or (byte)'\t')
            start++;
        while (end > start && Text[end - 1] is (byte)' ' or (byte)'\t')
            end--;
        return (start, end - start);
    }

    /// <summary>(C5) The Cookie field of a request that has none of its own; no field where no cookie is for it.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="uri">The request's URI.</param>
    private void AddCookies(HttpAsmCookies cookies, Uri uri)
    {
        var start = _used;
        AppendCookies(cookies, uri, "");
        var length = _used - start;
        if (length == 0)
            return;
        if (FieldCount == _fields.Length)
            Array.Resize(ref _fields, _fields.Length * 2);
        // (The name behind its value: a field is where its two texts lie, in whatever order.)
        var (name, nameLength) = Append("Cookie");
        _fields[FieldCount++] = (name, nameLength, start, length);
    }

    /// <summary>(C5) The store's cookies for a request, written behind what <see cref="Text"/> holds by the library itself: their octets are a server's, and
    /// need not be ASCII. Nothing where no cookie is for it.</summary>
    /// <param name="cookies">The store.</param>
    /// <param name="uri">The request's URI, whose path and query <see cref="Text"/> holds already.</param>
    /// <param name="separator">What goes before them.</param>
    private void AppendCookies(HttpAsmCookies cookies, Uri uri, string separator)
    {
        var start = _used;
        Append(separator);
        while (true)
        {
            var length = cookies.Write(uri, Text.AsSpan(_path, _target + _targetLength - _path), Text.AsSpan(_used));
            if (length == 0)
            {
                _used = start;                              // the separator goes with them
                return;
            }
            if (length <= Text.Length - _used)
            {
                _used += length;
                return;
            }
            // Once more with the room it asked for - which may be too little by then: another thread may have added a cookie.
            Reserve(length);
        }
    }

    /// <summary>What stands between the values of one field, where a program gave it several: a space between a User-Agent's products (RFC 9110 10.1.5), "; " between cookies (RFC 6265 4.2.1), a comma
    /// between all others' - as .NET's handler writes them. (C5: until then a User-Agent set through .NET's typed property went out with commas in it, "a/1, (b), c/2", which is another User-Agent.)</summary>
    /// <param name="name">The field's name.</param>
    /// <returns>The separator.</returns>
    private static string SeparatorOf(string name) =>
        string.Equals(name, "Cookie", StringComparison.OrdinalIgnoreCase) ? "; "
        : string.Equals(name, "User-Agent", StringComparison.OrdinalIgnoreCase) ? " "
        : ", ";

    /// <summary>(C5) One field with one value.</summary>
    /// <param name="name">The field's name.</param>
    /// <param name="value">Its value.</param>
    private void AddField(string name, string value)
    {
        if (FieldCount == _fields.Length)
            Array.Resize(ref _fields, _fields.Length * 2);
        var (n, nl) = Append(name);
        var (v, vl) = Append(value);
        _fields[FieldCount++] = (n, nl, v, vl);
    }

    /// <summary>Appends a string's octets to <see cref="Text"/>, growing it as needed.</summary>
    /// <param name="s">ASCII text.</param>
    /// <returns>Where the octets start and how many.</returns>
    /// <exception cref="HttpRequestException">The text holds a character outside ASCII.</exception>
    private (int Offset, int Length) Append(string s)
    {
        if (!Ascii.IsValid(s))
            throw new HttpRequestException("Request headers must contain only ASCII characters.");
        Reserve(s.Length);
        var offset = _used;
        _used += Encoding.ASCII.GetBytes(s, 0, s.Length, Text, offset);
        return (offset, s.Length);
    }

    /// <summary>
    /// (C5) A method as it goes out: a known one in capital letters, however a program wrote it. Methods are case-sensitive (RFC 9110 9.1), and a server that is asked to "post" answers that it knows no such method; .NET's handler sends these
    /// ten in capitals, and any other as it is written.
    /// </summary>
    /// <param name="method">The request's method.</param>
    /// <returns>Its name: what whoever signs the request must sign, too (a Digest).</returns>
    internal static string NameOf(HttpMethod method) => MethodIdOf(method) switch
    {
        Native.MethodGet => "GET",
        Native.MethodHead => "HEAD",
        Native.MethodPost => "POST",
        Native.MethodPut => "PUT",
        Native.MethodDelete => "DELETE",
        Native.MethodConnect => "CONNECT",
        Native.MethodOptions => "OPTIONS",
        Native.MethodTrace => "TRACE",
        Native.MethodPatch => "PATCH",
        _ => method == HttpMethod.Query ? "QUERY" : method.Method,          // (the library has no number for QUERY)
    };

    /// <summary>The library's id for a method (httpasm.h's HTTPASM_METHOD_*), or 0 for one it does not number.</summary>
    /// <param name="method">The method.</param>
    /// <returns>Its id.</returns>
    internal static ushort MethodIdOf(HttpMethod method)
    {
        // HttpMethod's well-known instances compare by reference first; Equals also matches the same method built
        // from its name.
        if (method == HttpMethod.Get) return Native.MethodGet;
        if (method == HttpMethod.Head) return Native.MethodHead;
        if (method == HttpMethod.Post) return Native.MethodPost;
        if (method == HttpMethod.Put) return Native.MethodPut;
        if (method == HttpMethod.Delete) return Native.MethodDelete;
        if (method == HttpMethod.Connect) return Native.MethodConnect;
        if (method == HttpMethod.Options) return Native.MethodOptions;
        if (method == HttpMethod.Trace) return Native.MethodTrace;
        if (method == HttpMethod.Patch) return Native.MethodPatch;
        return 0;
    }
}

/// <summary>
/// A response body in an array rented from <see cref="ArrayPool{T}.Shared"/>, read once, as a network body is: the
/// array goes back to the pool when the stream read from the content is disposed - what
/// <see cref="HttpClient.GetByteArrayAsync(Uri)"/>, GetStringAsync and a GetStreamAsync caller's <c>using</c> do - or
/// when the content itself is disposed (an <see cref="HttpResponseMessage"/>'s disposal), whichever comes first. The
/// answers' arrays are reused instead of allocated, so a large body lands in pages already touched rather than the
/// large object heap's fresh ones (C1's buffer study, 2026-12-14: C0 counted 250-562 page faults a 1 MiB answer;
/// with the pooled body and the upstream's kept input, the workers engine's large answers cost less CPU than
/// SocketsHttpHandler's).
/// </summary>
/// <remarks>
/// <para>
/// Why the stream's disposal: .NET 10's HttpClient does not dispose the response in GetByteArrayAsync, GetStringAsync
/// or GetStreamAsync (checked on 10.0.3, 2026-12-14), so an array given back only at the content's disposal was never
/// given back on those paths and every answer allocated a new one (the study's first try measured exactly as many
/// octets allocated as a plain copy: 2,050 KiB a 1 MiB answer, against 1,026 with the stream giving it back).
/// </para>
/// <para>
/// Footgun: the octets live only until the first of those disposals. After it, every read - the stream's, the
/// content's ReadAsByteArrayAsync, a second stream - throws <see cref="ObjectDisposedException"/> rather than return
/// another response's octets from the reused array, as SocketsHttpHandler's network body cannot be read twice
/// either. A caller that disposes nothing only leaves the array to the collector, as a plain array would be.
/// (C5) So does one that disposes the body under a copy or a read of it on another thread: that one goes on in the
/// array, which the pool then never gets (<see cref="Release"/>).
/// </para>
/// </remarks>
internal sealed class PooledBodyContent : HttpContent
{
    /// <summary>The rented array, null once given back (<see cref="Release"/>).</summary>
    private byte[]? _array;

    /// <summary>The body's octets: the array's first this many (a rented array may be longer).</summary>
    private readonly int _length;

    /// <summary>A content over a rented array that now belongs to it.</summary>
    /// <param name="array">The array, from <see cref="ArrayPool{T}.Shared"/> (or empty for no body).</param>
    /// <param name="length">The body's octets at its start.</param>
    internal PooledBodyContent(byte[] array, int length)
    {
        _array = array;
        _length = length;
    }

    /// <summary>(C5) How many copies and reads began in the array and are not over; no longer counted once it is gone. While there is one, a disposal keeps the array from the pool (<see cref="Release"/>).</summary>
    private int _readers;

    /// <summary>The body's octets, or a refusal once given back.</summary>
    /// <returns>The array's body octets. (C5) Footgun: whoever reads them must know by itself that nobody disposes the content meanwhile, as the decoder does; a caller's copy or read asks <see cref="Enter"/>.</returns>
    /// <exception cref="ObjectDisposedException">The body's stream or the content was disposed, and its array given
    /// back.</exception>
    internal ReadOnlyMemory<byte> Body() =>
        Volatile.Read(ref _array) is { } array
            ? array.AsMemory(0, _length)
            : throw new ObjectDisposedException(nameof(PooledBodyContent), "The response's body was read and its stream disposed, or the response disposed: its pooled array was given back.");

    /// <summary>(C5) The body's octets for one copy or one read, which stay what they are until its <see cref="Leave"/>, whoever disposes the answer meanwhile.</summary>
    /// <returns>As <see cref="Body"/>.</returns>
    /// <exception cref="ObjectDisposedException">As <see cref="Body"/>: there is nothing to leave then.</exception>
    private ReadOnlyMemory<byte> Enter()
    {
        // Counted first and looked for then, where Release takes the array first and looks at the count then: of a read and a disposal in the same moment, one at the least sees the other.
        Interlocked.Increment(ref _readers);
        return Body();
    }

    /// <summary>(C5) A copy or a read is over, however it ended.</summary>
    private void Leave() => Interlocked.Decrement(ref _readers);

    /// <summary>Gives the array back to the pool, once: the first caller - the stream's disposal or the content's -
    /// takes it, every later one finds it gone.</summary>
    /// <remarks>(C5) Not where a copy or a read is under way in it - of a program that gives up an answer which it still writes to somebody slow, or whose stream another thread disposes: the pool would hand the array to the next answer, and what is
    /// left of the copy would be that one's octets, under a success. The collector gets it instead. (Until 2026-12-25 the pool did. .NET's handler copies out of a buffer that it gives to no pool at all.)</remarks>
    private void Release()
    {
        if (Interlocked.Exchange(ref _array, null) is { Length: > 0 } array && Volatile.Read(ref _readers) == 0)
            ArrayPool<byte>.Shared.Return(array);
    }

    /// <summary>Writes the body to a stream.</summary>
    /// <param name="stream">The target.</param>
    /// <param name="context">Unused.</param>
    /// <returns>When written.</returns>
    /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
    protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
        SerializeToStreamAsync(stream, context, CancellationToken.None);

    /// <summary>Writes the body to a stream.</summary>
    /// <param name="stream">The target.</param>
    /// <param name="context">Unused.</param>
    /// <param name="cancellationToken">Cancels the write.</param>
    /// <returns>When written.</returns>
    /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        var body = Enter();
        try
        {
            await stream.WriteAsync(body, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            Leave();
        }
    }

    /// <summary>Writes the body to a stream, synchronously.</summary>
    /// <param name="stream">The target.</param>
    /// <param name="context">Unused.</param>
    /// <param name="cancellationToken">Unused: the write does not wait on the network.</param>
    /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
    protected override void SerializeToStream(Stream stream, TransportContext? context, CancellationToken cancellationToken)
    {
        var body = Enter();
        try
        {
            stream.Write(body.Span);
        }
        finally
        {
            Leave();
        }
    }

    /// <summary>Not told, though it is known: whoever asks a content's headers for its length is answered from the answer's Content-Length field, or, once the content is buffered, from its buffer. A
    /// length told here would be kept among the headers as a Content-Length that the server never sent - beside "Transfer-Encoding: chunked", say.</summary>
    /// <param name="length">0.</param>
    /// <returns>False, as .NET's own handler answers for every content it makes.</returns>
    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }

    /// <summary>A read-only stream over the body, valid until the content is disposed.</summary>
    /// <returns>The stream.</returns>
    protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(new BodyStream(this));

    /// <summary>A read-only stream over the body, valid until the content is disposed.</summary>
    /// <param name="cancellationToken">Unused.</param>
    /// <returns>The stream.</returns>
    protected override Stream CreateContentReadStream(CancellationToken cancellationToken) => new BodyStream(this);

    /// <summary>Gives the array back to the pool unless the body's stream already did.</summary>
    /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
            Release();
        base.Dispose(disposing);
    }

    /// <summary>
    /// The body as a read-only, seekable stream that asks the content for the array at every read, so a read after
    /// the array went back throws instead of reading a reused array. CopyTo writes the rest in one call. Disposing it
    /// gives the array back: the body has been read once.
    /// </summary>
    /// <param name="content">The content read.</param>
    private sealed class BodyStream(PooledBodyContent content) : Stream
    {
        /// <summary>Gives the content's array back to the pool: the caller is done with the body (GetByteArrayAsync
        /// disposes the stream once it copied the body out, and never the response).</summary>
        /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
        protected override void Dispose(bool disposing)
        {
            _disposed = true;
            if (disposing)
                content.Release();
            base.Dispose(disposing);
        }

        /// <summary>The next octet's offset in the body.</summary>
        private long _position;

        /// <summary>(C5) The stream was disposed.</summary>
        private volatile bool _disposed;

        /// <summary>True until the stream is disposed.</summary>
        public override bool CanRead => !_disposed;

        /// <summary>True until the stream is disposed: the body is in memory, so any position is cheap.</summary>
        public override bool CanSeek => !_disposed;

        /// <summary>Always false: a response's body is not written.</summary>
        public override bool CanWrite => false;

        /// <summary>The body's octets.</summary>
        public override long Length => content._length;

        /// <summary>The next octet's offset; past the end, reads return 0.</summary>
        /// <exception cref="ArgumentOutOfRangeException">Set below 0.</exception>
        public override long Position
        {
            get => _position;
            set => _position = value >= 0 ? value : throw new ArgumentOutOfRangeException(nameof(value));
        }

        /// <summary>Copies up to buffer's room from the position on.</summary>
        /// <param name="buffer">Where the octets go.</param>
        /// <returns>The octets copied; 0 at the end.</returns>
        /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
        public override int Read(Span<byte> buffer)
        {
            var body = content.Enter().Span;
            try
            {
                if (_position >= body.Length)
                    return 0;
                var n = Math.Min(buffer.Length, body.Length - (int)_position);
                body.Slice((int)_position, n).CopyTo(buffer);
                _position += n;
                return n;
            }
            finally
            {
                content.Leave();
            }
        }

        /// <summary>Copies up to count octets from the position on.</summary>
        /// <param name="buffer">Where the octets go.</param>
        /// <param name="offset">Where in it.</param>
        /// <param name="count">The room there.</param>
        /// <returns>The octets copied; 0 at the end.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="buffer"/> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="offset"/> and <paramref name="count"/> lie outside it.</exception>
        /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateBufferArguments(buffer, offset, count);
            return Read(buffer.AsSpan(offset, count));
        }

        /// <summary>Copies up to buffer's room from the position on, at once: nothing waits.</summary>
        /// <param name="buffer">Where the octets go.</param>
        /// <param name="cancellationToken">A token already cancelled ends the read before it starts.</param>
        /// <returns>The octets copied; 0 at the end.</returns>
        /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
        /// <exception cref="OperationCanceledException">The token was cancelled (in the returned task).</exception>
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            cancellationToken.IsCancellationRequested ? ValueTask.FromCanceled<int>(cancellationToken) : new(Read(buffer.Span));

        /// <summary>Copies up to count octets from the position on, at once.</summary>
        /// <param name="buffer">Where the octets go.</param>
        /// <param name="offset">Where in it.</param>
        /// <param name="count">The room there.</param>
        /// <param name="cancellationToken">A token already cancelled ends the read before it starts.</param>
        /// <returns>The octets copied; 0 at the end.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="buffer"/> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="offset"/> and <paramref name="count"/> lie outside it.</exception>
        /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
        /// <exception cref="OperationCanceledException">The token was cancelled (in the returned task).</exception>
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            ValidateBufferArguments(buffer, offset, count);
            return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
        }

        /// <summary>Writes everything from the position on in one call - the whole body, for GetByteArrayAsync.</summary>
        /// <param name="destination">The target.</param>
        /// <param name="bufferSize">Checked and not used: the octets are in memory already.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>When written.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="destination"/> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="bufferSize"/> is not positive.</exception>
        /// <exception cref="NotSupportedException"><paramref name="destination"/> cannot be written.</exception>
        /// <exception cref="ObjectDisposedException">The content was disposed, or <paramref name="destination"/> was.</exception>
        public override Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
        {
            ValidateCopyToArguments(destination, bufferSize);               // (at once, as every stream does it: not in the task)
            return CopyRestAsync(destination, cancellationToken);
        }

        /// <summary><see cref="CopyToAsync(Stream, int, CancellationToken)"/>, its arguments checked.</summary>
        /// <param name="destination">The target.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>When written.</returns>
        /// <exception cref="ObjectDisposedException">The content was disposed.</exception>
        private async Task CopyRestAsync(Stream destination, CancellationToken cancellationToken)
        {
            var rest = content.Enter()[(int)Math.Min(_position, content._length)..];
            try
            {
                _position = content._length;
                await destination.WriteAsync(rest, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                content.Leave();
            }
        }

        /// <summary>Writes everything from the position on in one call.</summary>
        /// <param name="destination">The target.</param>
        /// <param name="bufferSize">Checked and not used.</param>
        /// <exception cref="ArgumentNullException"><paramref name="destination"/> is null.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="bufferSize"/> is not positive.</exception>
        /// <exception cref="NotSupportedException"><paramref name="destination"/> cannot be written.</exception>
        /// <exception cref="ObjectDisposedException">The content was disposed, or <paramref name="destination"/> was.</exception>
        public override void CopyTo(Stream destination, int bufferSize)
        {
            ValidateCopyToArguments(destination, bufferSize);
            var rest = content.Enter()[(int)Math.Min(_position, content._length)..];
            try
            {
                _position = content._length;
                destination.Write(rest.Span);
            }
            finally
            {
                content.Leave();
            }
        }

        /// <summary>Moves the position.</summary>
        /// <param name="offset">The distance from origin.</param>
        /// <param name="origin">The body's start, the position, or the body's end.</param>
        /// <returns>The new position.</returns>
        /// <exception cref="ArgumentOutOfRangeException">The result is below 0, or origin is not a SeekOrigin.</exception>
        public override long Seek(long offset, SeekOrigin origin) => Position = origin switch
        {
            SeekOrigin.Begin => offset,
            SeekOrigin.Current => _position + offset,
            SeekOrigin.End => content._length + offset,
            _ => throw new ArgumentOutOfRangeException(nameof(origin)),
        };

        /// <summary>Nothing to do: nothing is written.</summary>
        public override void Flush()
        {
        }

        /// <summary>Refused: the body's length is the answer's.</summary>
        /// <param name="value">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void SetLength(long value) => throw new NotSupportedException("The body is read-only.");

        /// <summary>Refused: a response's body is not written.</summary>
        /// <param name="buffer">Unused.</param>
        /// <param name="offset">Unused.</param>
        /// <param name="count">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException("The body is read-only.");
    }
}

/// <summary>
/// A small body, read as often as a caller likes: <see cref="ByteArrayContent"/> but for one thing, that it does not tell its length (<see cref="PooledBodyContent"/> says why).
/// </summary>
/// <param name="array">The body, whose array this content owns.</param>
internal sealed class SmallBodyContent(byte[] array) : ByteArrayContent(array)
{
    /// <summary>Not told, though it is known: the headers would keep it as a Content-Length that the server never sent.</summary>
    /// <param name="length">0.</param>
    /// <returns>False.</returns>
    protected override bool TryComputeLength(out long length)
    {
        length = 0;
        return false;
    }
}

/// <summary>
/// (C5) An answer as <see cref="ResponseBuilder.Build"/> makes it: .NET's message, and beside it what the stages above the connection ask of every answer. The builder has each field's id in its hand; asked by name, the same
/// question costs a search among the headers.
/// </summary>
/// <param name="status">The answer's status.</param>
/// <remarks>It says how the head came, and is for the stages, which see an answer before its program does: what a program changes in the message later changes nothing here.</remarks>
internal sealed class AnswerMessage(HttpStatusCode status) : HttpResponseMessage(status)
{
    /// <summary>Whether the head has a Content-Encoding, whatever that says: the codings' stage has work with no other answer (<see cref="DecompressionHandler.IsCoded"/>).</summary>
    internal bool IsCoded { get; set; }

    /// <summary>The octets of a Location that is not all ASCII: a redirect gives a server the octets back that it sent, and the text made of them does not tell which they were ("é" came as one or as two). Null for any other, which
    /// the text tells (<see cref="ResponseBuilder.LocationOctets"/>).</summary>
    internal byte[]? Location { get; set; }
}

/// <summary>
/// Builds an <see cref="HttpResponseMessage"/> from a parsed head and a body copied out of native memory: the status,
/// the version, each field into the response's or its content's headers (as .NET sorts them), the body as the
/// content.
/// </summary>
internal static class ResponseBuilder
{
    /// <summary>
    /// Bodies this large and larger go into a pooled array (<see cref="PooledBodyContent"/>); smaller ones into a plain
    /// array of their own (<see cref="SmallBodyContent"/>, read as often as a caller likes). 85,000 octets is the
    /// collector's large object threshold: a plain array below it is a gen0 allocation, collected cheaply in place,
    /// while one above it takes fresh large-object pages and drives full collections - what pooling saves. C1's
    /// buffer study measured pooling every body against this: the same cost for 128-octet answers, within the
    /// rounds' spread, so the small ones keep the simpler content.
    /// </summary>
    internal const int PoolThreshold = 85_000;

    /// <summary>
    /// The body copied out of native memory as the response's content: into a pooled array when it is at least
    /// <see cref="PoolThreshold"/> octets, no new large array per answer; into a plain array below it.
    /// </summary>
    /// <param name="body">The body's octets, valid for this call.</param>
    /// <returns>The content, owning its array.</returns>
    internal static HttpContent Content(ReadOnlySpan<byte> body)
    {
        if (body.Length < PoolThreshold)
            return new SmallBodyContent(body.ToArray());
        var array = ArrayPool<byte>.Shared.Rent(body.Length);
        body.CopyTo(array);
        return new PooledBodyContent(array, body.Length);
    }

    /// <summary>What is known of a field that the library numbers, found out at the first answer that has it and kept for the process: its name is one string then, not one per response, and (C5) nobody looks among the content's
    /// fields for it again.</summary>
    /// <param name="Name">Its name. Where .NET knows the field, the very string that .NET's headers have for it: they compare the names they are given with their own, and a string with itself is no work.</param>
    /// <param name="IsDotNets">Whether .NET knows it: its headers show it under this name then, in whatever letters a server writes it.</param>
    /// <param name="OfContent">Whether it stands among the content's headers.</param>
    private sealed record KnownField(string Name, bool IsDotNets, bool OfContent);

    /// <summary>The known fields by the library's field id (httpasm_fields.h).</summary>
    private static readonly KnownField?[] s_fields = new KnownField?[1024];

    /// <summary>The fields .NET keeps on <see cref="HttpContent.Headers"/> rather than the response's own.</summary>
    private static readonly HashSet<string> s_contentHeaders = new(StringComparer.OrdinalIgnoreCase)
    {
        "Allow", "Content-Disposition", "Content-Encoding", "Content-Language", "Content-Length", "Content-Location",
        "Content-MD5", "Content-Range", "Content-Type", "Expires", "Last-Modified",
    };

    /// <summary>
    /// The response for a request from its head and body. head's field pointers are read here and never kept: the
    /// caller may reuse the buffer they point into as soon as this returns.
    /// </summary>
    /// <param name="request">The request answered (set as the response's <see cref="HttpResponseMessage.RequestMessage"/>).</param>
    /// <param name="head">The parsed head; its fields valid for this call.</param>
    /// <param name="content">The body as content, owned by the response from now on (its headers get the content
    /// fields).</param>
    /// <param name="cookies">(C5) Where the answer's Set-Cookie fields go, whatever its status, before anybody sees it; null keeps
    /// none.</param>
    /// <returns>The response.</returns>
    internal static unsafe HttpResponseMessage Build(HttpRequestMessage request, HttpAsmResponseHead* head, HttpContent content,
        HttpAsmCookies? cookies)
    {
        var response = new AnswerMessage((HttpStatusCode)head->Status)
        {
            RequestMessage = request,
            // The answer's own version, as .NET's handler sets it: (C3c) 20 from an HTTP/2 stream's head
            // (httpasm_h2_response), (C4d) 30 from an HTTP/3 one's, 10 or 11 from an HTTP/1.1 head - the protocol the
            // connection spoke, whatever the request asked for.
            Version = head->Version switch
            {
                10 => HttpVersion.Version10,
                20 => HttpVersion.Version20,
                30 => HttpVersion.Version30,
                _ => HttpVersion.Version11,
            },
        };
        // HTTP/1's status line has a reason phrase, the server's own words for the status ("404 Nothing here"), or none, which reads empty; without a word from here the property would make
        // them up from the status. HTTP/2 and 3 have none, and there it does, as with .NET's handler. (Our parser let no control character but a tab through, so the setter refuses nothing.)
        if (head->Version is 10 or 11)
        {
            var reason = new ReadOnlySpan<byte>(head->Reason, (int)head->ReasonLength);
            var usual = response.ReasonPhrase;                              // the status's, one string for the process
            response.ReasonPhrase = usual is not null && Ascii.Equals(reason, usual) ? usual : Encoding.Latin1.GetString(reason);
        }
        response.Content = content;
        bool setsCookies = false, coded = false;
        for (var i = 0; i < head->FieldCount; i++)
        {
            ref var field = ref head->Fields[i];
            var name = NameOf(ref field, out var ofContent);
            setsCookies |= field.Id == Native.FieldSetCookie;
            coded |= field.Id == Native.FieldContentEncoding;
            // Latin-1 keeps every octet a server may send as one character, as .NET's own handler reads values by
            // default; nothing here is interpreted.
            var value = field.Id == Native.FieldLocation
                ? LocationText(response, new ReadOnlySpan<byte>(field.Value, (int)field.ValueLength))
                : Encoding.Latin1.GetString(field.Value, (int)field.ValueLength);
            if (ofContent)
                content.Headers.TryAddWithoutValidation(name, value);
            else
                response.Headers.TryAddWithoutValidation(name, value);
        }
        response.IsCoded = coded;
        if (setsCookies)
            cookies?.Receive(request.RequestUri!, head->Fields, (int)head->FieldCount);
        return response;
    }

    /// <summary>(C5) A Location's text, read as .NET's handler reads this one field: many servers write their addresses in UTF-8,
    /// so octets that are UTF-8 are read as that, and only others as Latin-1.</summary>
    /// <param name="response">The answer, which keeps the octets that the text does not tell.</param>
    /// <param name="octets">The field's octets.</param>
    /// <returns>The text.</returns>
    private static string LocationText(AnswerMessage response, ReadOnlySpan<byte> octets)
    {
        if (Ascii.IsValid(octets))
            return Encoding.ASCII.GetString(octets);
        response.Location ??= octets.ToArray();             // (of several the first, which is the one that counts)
        return (Utf8.IsValid(octets) ? Encoding.UTF8 : Encoding.Latin1).GetString(octets);
    }

    /// <summary>(C5) The octets that an answer's Location came in.</summary>
    /// <param name="response">The answer, one that <see cref="Build"/> made.</param>
    /// <param name="location">Its first Location, the text.</param>
    /// <returns>The octets.</returns>
    internal static byte[] LocationOctets(HttpResponseMessage response, string location) =>
        !Ascii.IsValid(location) && response is AnswerMessage { Location: { } octets } ? octets : Encoding.Latin1.GetBytes(location);

    /// <summary>A field's name: decoded once per known field id, every time for a field the library does not
    /// number - and (C5) for one that .NET does not know either, where a server writes it in other letters than the first one did.</summary>
    /// <param name="field">The field.</param>
    /// <param name="ofContent">(C5) Whether it goes into the content's headers.</param>
    /// <returns>Its name.</returns>
    private static unsafe string NameOf(ref HttpAsmField field, out bool ofContent)
    {
        var octets = new ReadOnlySpan<byte>(field.Name, (int)field.NameLength);
        if (field.Id != 0 && field.Id < s_fields.Length)
        {
            var known = s_fields[field.Id] ??= Know(Encoding.ASCII.GetString(octets));
            ofContent = known.OfContent;
            if (known.IsDotNets || Ascii.Equals(octets, known.Name))
                return known.Name;
            return Encoding.ASCII.GetString(octets);
        }
        var name = Encoding.ASCII.GetString(octets);
        ofContent = s_contentHeaders.Contains(name);                        // (Content-MD5: the library has no number for it)
        return name;
    }

    /// <summary>(C5) Finds out what is known of a field. .NET tells no list of the fields it knows, so its headers are asked: they show such a one under their own name for it, whatever letters it was added in.</summary>
    /// <param name="name">The field's name, as an answer has it.</param>
    /// <returns>What is known.</returns>
    private static KnownField Know(string name)
    {
        var ofContent = s_contentHeaders.Contains(name);
        using var message = new HttpResponseMessage();
        HttpHeaders headers = ofContent ? message.Content.Headers : message.Headers;
        var asked = name.ToUpperInvariant();
        headers.TryAddWithoutValidation(asked, "");
        foreach (var header in headers.NonValidated)
            if (!ReferenceEquals(header.Key, asked))
                return new(header.Key, IsDotNets: true, ofContent);
        return new(name, IsDotNets: false, ofContent);
    }
}
