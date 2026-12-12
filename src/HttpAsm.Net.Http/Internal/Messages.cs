using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// Where a request goes, as the engines pool connections: an IPv4 address (network byte order, as the library's
/// clients take it), a port, and the authority written as Host. Two requests with equal origins may share a
/// connection.
/// </summary>
/// <param name="Address">The IPv4 address, network byte order.</param>
/// <param name="Port">The port, host byte order.</param>
/// <param name="Authority">The Host field's value: the URI's host, and its port when it is not 80.</param>
internal readonly record struct Origin(uint Address, ushort Port, string Authority);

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
    /// <summary>The method's, target's, authority's and every field's octets, back to back.</summary>
    internal byte[] Text = new byte[1024];

    /// <summary>Octets used in <see cref="Text"/>.</summary>
    private int _used;

    /// <summary>Each field's name and value as offsets and lengths into <see cref="Text"/>.</summary>
    private (int Name, int NameLength, int Value, int ValueLength)[] _fields = new (int, int, int, int)[16];

    /// <summary>How many fields <see cref="Encode"/> wrote.</summary>
    internal int FieldCount { get; private set; }

    private int _method, _methodLength, _target, _targetLength, _authority, _authorityLength;

    /// <summary>The request's HTTPASM_METHOD_* id (0 for a method the library does not number); the response parser
    /// needs it, since HEAD and CONNECT decide a response's framing.</summary>
    internal ushort MethodId { get; private set; }

    /// <summary>The request's body, read whole (C0 and C1 carry whole bodies); null for none.</summary>
    internal byte[]? Body { get; private set; }

    /// <summary>
    /// Encodes a request: its method, its URI's path and query as the target, the origin's authority, its headers
    /// and its content's headers as fields (Host and Content-Length left to the writer, which takes them from the
    /// authority and the body), and the body read whole.
    /// </summary>
    /// <param name="request">The request; its <see cref="HttpRequestMessage.RequestUri"/> absolute.</param>
    /// <param name="origin">Where it goes.</param>
    /// <param name="body">The content's octets, already read; null for none.</param>
    /// <exception cref="HttpRequestException">A header name or value is not ASCII - .NET's own handler refuses the
    /// same.</exception>
    internal void Encode(HttpRequestMessage request, in Origin origin, byte[]? body)
    {
        _used = 0;
        FieldCount = 0;
        var method = request.Method.Method;
        (_method, _methodLength) = Append(method);
        MethodId = MethodIdOf(request.Method);
        (_target, _targetLength) = Append(request.RequestUri!.PathAndQuery);
        (_authority, _authorityLength) = Append(origin.Authority);
        // Several values of one field go as one line, comma-separated (RFC 9110 5.3), but Cookie's, which RFC 6265
        // 5.4 joins with "; ".
        foreach (var header in request.Headers.NonValidated)
        {
            if (string.Equals(header.Key, "Host", StringComparison.OrdinalIgnoreCase))
                continue;
            AddField(header.Key, header.Value, string.Equals(header.Key, "Cookie", StringComparison.OrdinalIgnoreCase) ? "; " : ", ");
        }
        if (request.Content is { } content)
        {
            foreach (var header in content.Headers.NonValidated)
            {
                // The writer frames the body itself, from the octets it is given.
                if (string.Equals(header.Key, "Content-Length", StringComparison.OrdinalIgnoreCase))
                    continue;
                AddField(header.Key, header.Value, ", ");
            }
        }
        Body = body;
    }

    /// <summary>
    /// Fills a native request and its field array from the encoded octets. text must be <see cref="Text"/> pinned;
    /// fields must hold <see cref="FieldCount"/> records.
    /// </summary>
    /// <param name="request">The native request, filled.</param>
    /// <param name="fields">The field records, filled.</param>
    /// <param name="text">The pinned address of <see cref="Text"/>.</param>
    /// <param name="close">True to ask the server to close the connection after its answer.</param>
    internal unsafe void Fill(HttpAsmRequest* request, HttpAsmField* fields, byte* text, bool close)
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
        request->TargetForm = Native.TargetOrigin;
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
        // A body, even an empty one, is framed by its length; a request without content sends none (the writer then
        // writes Content-Length: 0 only for the methods that define a body, RFC 9110 8.6).
        if (Body is not null)
        {
            request->Flags |= Native.RequestContentLength;
            request->ContentLength = (ulong)Body.Length;
        }
        if (close)
            request->Flags |= Native.RequestClose;
    }

    /// <summary>One field: its name and its values joined by <paramref name="separator"/>.</summary>
    /// <param name="name">The field's name.</param>
    /// <param name="values">Its values, as the headers collection holds them.</param>
    /// <param name="separator">What joins several values.</param>
    private void AddField(string name, HeaderStringValues values, string separator)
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
            first = false;
        }
        _fields[FieldCount++] = (n, nl, start, _used - start);
    }

    /// <summary>Appends a string's octets to <see cref="Text"/>, growing it as needed.</summary>
    /// <param name="s">ASCII text.</param>
    /// <returns>Where the octets start and how many.</returns>
    /// <exception cref="HttpRequestException">The text holds a character outside ASCII.</exception>
    private (int Offset, int Length) Append(string s)
    {
        if (!Ascii.IsValid(s))
            throw new HttpRequestException("Request headers must contain only ASCII characters.");
        if (_used + s.Length > Text.Length)
            Array.Resize(ref Text, Math.Max(Text.Length * 2, _used + s.Length));
        var offset = _used;
        _used += Encoding.ASCII.GetBytes(s, 0, s.Length, Text, offset);
        return (offset, s.Length);
    }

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
/// Builds an <see cref="HttpResponseMessage"/> from a parsed head and a body copied out of native memory: the status,
/// the version, each field into the response's or its content's headers (as .NET sorts them), the body as the
/// content.
/// </summary>
internal static class ResponseBuilder
{
    /// <summary>Field names by the library's field id (httpasm_fields.h), decoded once each: a known field's name is
    /// one string for the process, not one per response.</summary>
    private static readonly string?[] s_names = new string?[1024];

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
    /// <param name="body">The body's octets, owned by the response from now on.</param>
    /// <returns>The response.</returns>
    internal static unsafe HttpResponseMessage Build(HttpRequestMessage request, HttpAsmResponseHead* head, byte[] body)
    {
        var response = new HttpResponseMessage((HttpStatusCode)head->Status)
        {
            RequestMessage = request,
            Version = head->Version == 10 ? HttpVersion.Version10 : HttpVersion.Version11,
        };
        var content = new ByteArrayContent(body);
        response.Content = content;
        for (var i = 0; i < head->FieldCount; i++)
        {
            ref var field = ref head->Fields[i];
            var name = NameOf(ref field);
            // Latin-1 keeps every octet a server may send as one character, as .NET's own handler reads values by
            // default; nothing here is interpreted.
            var value = Encoding.Latin1.GetString(field.Value, (int)field.ValueLength);
            if (s_contentHeaders.Contains(name))
                content.Headers.TryAddWithoutValidation(name, value);
            else
                response.Headers.TryAddWithoutValidation(name, value);
        }
        return response;
    }

    /// <summary>A field's name: decoded once per known field id, every time for a field the library does not
    /// number.</summary>
    /// <param name="field">The field.</param>
    /// <returns>Its name.</returns>
    private static unsafe string NameOf(ref HttpAsmField field)
    {
        if (field.Id != 0 && field.Id < s_names.Length)
            return s_names[field.Id] ??= Encoding.ASCII.GetString(field.Name, (int)field.NameLength);
        return Encoding.ASCII.GetString(field.Name, (int)field.NameLength);
    }
}
