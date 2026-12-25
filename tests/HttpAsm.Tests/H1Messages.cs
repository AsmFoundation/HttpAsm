using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Field records in native memory, for the writers: the names and values live in one native
/// block next to the records, so their pointers stay valid until <see cref="Dispose"/>.
/// </summary>
internal sealed unsafe class NativeFields : IDisposable
{
    /// <summary>The records followed by their text.</summary>
    private readonly byte* block;

    /// <summary>Lays out the fields, none flagged.</summary>
    /// <param name="fields">(name, value) pairs, as Latin-1 text.</param>
    public NativeFields(params (string Name, string Value)[] fields)
        : this(fields.Select(f => (f.Name, f.Value, (ushort)0)).ToArray())
    {
    }

    /// <summary>Lays out the fields with their HTTPASM_FIELD_FLAG_* (a test of what a writer does with a field's flags:
    /// NEVER_INDEXED, say, which HPACK and QPACK must carry into the wire's representation). Not a params overload: a
    /// call with no fields stays the unflagged one's, unambiguous.</summary>
    /// <param name="fields">(name, value, flags) triples, the text as Latin-1.</param>
    public NativeFields((string Name, string Value, ushort Flags)[] fields)
    {
        Count = (uint)fields.Length;
        int text = fields.Sum(f => f.Name.Length + f.Value.Length);
        block = (byte*)NativeMemory.AllocZeroed((nuint)(fields.Length * sizeof(HttpField) + text + 1));
        Pointer = (HttpField*)block;
        byte* cursor = block + fields.Length * sizeof(HttpField);
        for (int i = 0; i < fields.Length; i++)
        {
            Pointer[i].Name = cursor;
            Pointer[i].NameLength = (uint)Encoding.Latin1.GetBytes(fields[i].Name, new Span<byte>(cursor, fields[i].Name.Length));
            cursor += fields[i].Name.Length;
            Pointer[i].Value = cursor;
            Pointer[i].ValueLength = (uint)Encoding.Latin1.GetBytes(fields[i].Value, new Span<byte>(cursor, fields[i].Value.Length));
            cursor += fields[i].Value.Length;
            Pointer[i].Flags = fields[i].Flags;
        }
    }

    /// <summary>The records.</summary>
    public HttpField* Pointer { get; }

    /// <summary>How many.</summary>
    public uint Count { get; }

    /// <summary>Frees the block.</summary>
    public void Dispose() => NativeMemory.Free(block);
}

/// <summary>A response head as httpasm_h1_parse_response reported it.</summary>
/// <param name="Result">The head's length, 0 incomplete, or -status.</param>
/// <param name="Status">The status code.</param>
/// <param name="Reason">The reason-phrase.</param>
/// <param name="Version">10 or 11.</param>
/// <param name="Flags">HTTPASM_RESPONSE_HEAD_*.</param>
/// <param name="ContentLength">With the CONTENT_LENGTH flag.</param>
/// <param name="Error">Why it was refused.</param>
/// <param name="Fields">The field lines.</param>
/// <param name="IdleSeconds">How long the server keeps the connection idle, by Keep-Alive; 0: it does not say.</param>
internal sealed record ParsedResponse(
    long Result, int Status, string? Reason, int Version, uint Flags, ulong ContentLength, ParseError Error, IReadOnlyList<ParsedField> Fields, int IdleSeconds)
{
    /// <summary>The value of the first field with this name (case-insensitive), or null.</summary>
    /// <param name="name">The name.</param>
    /// <returns>The value, or null.</returns>
    public string? Field(string name) => Fields.FirstOrDefault(f => string.Equals(f.Name, name, StringComparison.OrdinalIgnoreCase))?.Value;
}

/// <summary>Calls the HTTP/1.1 writers, the response parser and the chunked codec.</summary>
internal static unsafe class H1Messages
{
    /// <summary>A fixed IMF-fixdate (RFC 9110 5.6.7's example).</summary>
    public const string Date = "Sun, 06 Nov 1994 08:49:37 GMT";

    /// <summary>Writes a response head.</summary>
    /// <param name="status">The status.</param>
    /// <param name="fields">The handler's fields.</param>
    /// <param name="length">The body's length, or null when unknown.</param>
    /// <param name="version">The request's version.</param>
    /// <param name="method">The request's method id.</param>
    /// <param name="close">Whether the connection closes after.</param>
    /// <param name="date">The Date value, or null.</param>
    /// <param name="capacity">The output's size.</param>
    /// <param name="altSvc">(M4 step 7d) The Alt-Svc value the writer is given (null: none).</param>
    /// <returns>The result, the head's text, and the flags the writer reported.</returns>
    public static (long Result, string Text, uint Flags) WriteResponse(
        int status, (string, string)[]? fields = null, long? length = null, int version = 11, int method = 1,
        bool close = false, string? date = Date, int capacity = 4096, string? altSvc = null)
    {
        byte[] output = new byte[capacity];
        fixed (byte* o = output)
        {
            long result = WriteResponseInto(o, capacity, status, out uint flags, fields, length, version, method, close, date, altSvc);
            string text = result > 0 ? Encoding.Latin1.GetString(o, (int)result) : "";
            return (result, text, flags);
        }
    }

    /// <summary>
    /// Writes a response head into memory the caller owns: a test that places the output at
    /// the end of a <see cref="GuardedBuffer"/> page proves the writer stays inside the capacity
    /// it was given (an octet past it faults).
    /// </summary>
    /// <param name="output">At least <paramref name="capacity"/> writable octets.</param>
    /// <param name="capacity">How many the writer may use.</param>
    /// <param name="status">The status.</param>
    /// <param name="flags">Receives the flags the writer reported.</param>
    /// <param name="fields">The handler's fields.</param>
    /// <param name="length">The body's length, or null when unknown.</param>
    /// <param name="version">The request's version.</param>
    /// <param name="method">The request's method id.</param>
    /// <param name="close">Whether the connection closes after.</param>
    /// <param name="date">The Date value, or null.</param>
    /// <param name="altSvc">(M4 step 7d) The Alt-Svc value the writer is given (null or empty: length 0, none).</param>
    /// <returns>httpasm_h1_write_response's result: the head's length, 0 when it did not fit,
    /// or -HTTPASM_ERROR_*.</returns>
    public static long WriteResponseInto(
        byte* output, int capacity, int status, out uint flags, (string, string)[]? fields = null, long? length = null,
        int version = 11, int method = 1, bool close = false, string? date = Date, string? altSvc = null)
    {
        using var native = new NativeFields(fields ?? []);
        byte[]? dateBytes = date is null ? null : Encoding.ASCII.GetBytes(date);
        byte[]? altSvcBytes = altSvc is null ? null : Encoding.Latin1.GetBytes(altSvc);
        fixed (byte* d = dateBytes)
        fixed (byte* a = altSvcBytes)
        {
            var response = new HttpResponse
            {
                Fields = native.Pointer,
                FieldCount = native.Count,
                Date = d,
                Status = (ushort)status,
                RequestVersion = (byte)version,
                RequestMethod = (byte)method,
                ContentLength = (ulong)(length ?? 0),
                Flags = (length.HasValue ? Abi.ResponseLength : 0) | (close ? Abi.ResponseClose : 0),
                AltSvc = a,
                AltSvcLength = (uint)(altSvcBytes?.Length ?? 0),
            };
            long result = Native.H1WriteResponse(output, (nuint)capacity, &response);
            flags = response.Flags;
            return result;
        }
    }

    /// <summary>Writes a request head.</summary>
    /// <param name="method">The method.</param>
    /// <param name="target">The request-target.</param>
    /// <param name="authority">Host's value.</param>
    /// <param name="fields">The caller's fields.</param>
    /// <param name="flags">HTTPASM_REQUEST_* framing flags.</param>
    /// <param name="length">content_length.</param>
    /// <param name="capacity">The output's size.</param>
    /// <returns>The result and the head's text.</returns>
    public static (long Result, string Text) WriteRequest(
        string method, string target, string authority, (string, string)[]? fields = null, uint flags = 0, ulong length = 0, int capacity = 4096)
    {
        byte[] output = new byte[capacity];
        fixed (byte* o = output)
        {
            long result = WriteRequestInto(o, capacity, method, target, authority, fields, flags, length);
            return (result, result > 0 ? Encoding.Latin1.GetString(o, (int)result) : "");
        }
    }

    /// <summary>
    /// Writes a request head into memory the caller owns (see <see cref="WriteResponseInto"/>
    /// for why).
    /// </summary>
    /// <param name="output">At least <paramref name="capacity"/> writable octets.</param>
    /// <param name="capacity">How many the writer may use.</param>
    /// <param name="method">The method.</param>
    /// <param name="target">The request-target.</param>
    /// <param name="authority">Host's value.</param>
    /// <param name="fields">The caller's fields.</param>
    /// <param name="flags">HTTPASM_REQUEST_* framing flags.</param>
    /// <param name="length">content_length.</param>
    /// <returns>httpasm_h1_write_request's result: the head's length, 0 when it did not fit, or
    /// -HTTPASM_ERROR_*.</returns>
    public static long WriteRequestInto(
        byte* output, int capacity, string method, string target, string authority, (string, string)[]? fields = null,
        uint flags = 0, ulong length = 0)
    {
        using var native = new NativeFields(fields ?? []);
        byte[] m = Encoding.Latin1.GetBytes(method), t = Encoding.Latin1.GetBytes(target), a = Encoding.Latin1.GetBytes(authority);
        fixed (byte* mp = m)
        fixed (byte* tp = t)
        fixed (byte* ap = a)
        {
            var request = new HttpRequest
            {
                Method = mp, MethodLength = (uint)m.Length, Target = tp, TargetLength = (uint)t.Length,
                Authority = ap, AuthorityLength = (uint)a.Length, Fields = native.Pointer, FieldCount = native.Count,
                Flags = flags, ContentLength = length,
            };
            return Native.H1WriteRequest(output, (nuint)capacity, &request);
        }
    }

    /// <summary>Parses a response head from the start of a buffer.</summary>
    /// <param name="text">The octets, as Latin-1 text.</param>
    /// <param name="method">The request's method id.</param>
    /// <param name="joined">Receives the buffer after parsing (obs-fold is joined in place).</param>
    /// <returns>What the parser reported.</returns>
    public static ParsedResponse ParseResponse(string text, int method, out string joined) =>
        ParseResponse(text, new H1Limits { MaxFields = 64 }, method, out joined);

    /// <summary>Parses a response head from the start of a buffer, under given limits.</summary>
    /// <param name="text">The octets, as Latin-1 text.</param>
    /// <param name="limits">The limits (MaxFields at most 64: the field array's size).</param>
    /// <param name="method">The request's method id (GET by default).</param>
    /// <returns>What the parser reported.</returns>
    public static ParsedResponse ParseResponse(string text, H1Limits limits, int method = 1) => ParseResponse(text, limits, method, out _);

    /// <summary>Parses a response head from the start of a buffer, under given limits.</summary>
    /// <param name="text">The octets, as Latin-1 text.</param>
    /// <param name="limits">The limits (MaxFields at most 64: the field array's size).</param>
    /// <param name="method">The request's method id.</param>
    /// <param name="joined">Receives the buffer after parsing (obs-fold is joined in place).</param>
    /// <returns>What the parser reported.</returns>
    private static ParsedResponse ParseResponse(string text, H1Limits limits, int method, out string joined)
    {
        nuint scanFrom = 0;
        return ParseResponse(text, limits, method, ref scanFrom, out joined);
    }

    /// <summary>
    /// Parses a response head with the search for its end resuming where <paramref name="scanFrom"/>
    /// says: 0 for a response's first call; any other value is what a caller carried over (or kept
    /// by mistake: one past the data is ignored, and the search starts over).
    /// </summary>
    /// <param name="text">The octets, as Latin-1 text.</param>
    /// <param name="scanFrom">The resume point handed in; receives the one the parser left (0 after a head or a refusal).</param>
    /// <param name="method">The request's method id (GET by default).</param>
    /// <returns>What the parser reported.</returns>
    public static ParsedResponse ParseResponseFrom(string text, ref nuint scanFrom, int method = 1) =>
        ParseResponse(text, new H1Limits { MaxFields = 64 }, method, ref scanFrom, out _);

    /// <summary>Parses a response head, the search for its end resuming at a given point.</summary>
    /// <param name="text">The octets, as Latin-1 text.</param>
    /// <param name="limits">The limits (MaxFields at most 64: the field array's size).</param>
    /// <param name="method">The request's method id.</param>
    /// <param name="scanFrom">The resume point handed in; receives the one the parser left.</param>
    /// <param name="joined">Receives the buffer after parsing (obs-fold is joined in place).</param>
    /// <returns>What the parser reported.</returns>
    private static ParsedResponse ParseResponse(string text, H1Limits limits, int method, ref nuint scanFrom, out string joined)
    {
        byte[] buffer = Encoding.Latin1.GetBytes(text);
        var fields = new HttpField[64];
        ResponseHead head;
        fixed (byte* p = buffer)
        fixed (HttpField* f = fields)
        fixed (nuint* s = &scanFrom)                // a ref may point into a movable object: pinned for the call
        {
            long result = Native.H1ParseResponse(p, (nuint)buffer.Length, s, &limits, (uint)method, &head, f);
            var parsed = new List<ParsedField>();
            for (int i = 0; i < head.FieldCount; i++)
            {
                parsed.Add(new ParsedField(
                    Encoding.Latin1.GetString(f[i].Name, (int)f[i].NameLength),
                    Encoding.Latin1.GetString(f[i].Value, (int)f[i].ValueLength), f[i].Id, f[i].Flags));
            }

            joined = Encoding.Latin1.GetString(buffer);
            string? reason = head.Reason == null ? null : Encoding.Latin1.GetString(head.Reason, (int)head.ReasonLength);
            return new ParsedResponse(result, head.Status, reason, head.Version, head.Flags, head.ContentLength, (ParseError)head.Error, parsed, head.IdleSeconds);
        }
    }

    /// <summary>Parses a response head from the start of a buffer.</summary>
    /// <param name="text">The octets, as Latin-1 text.</param>
    /// <param name="method">The request's method id (GET by default).</param>
    /// <returns>What the parser reported.</returns>
    public static ParsedResponse ParseResponse(string text, int method = 1) => ParseResponse(text, method, out _);

    /// <summary>Decodes a chunked body fed in pieces, the way a connection receives it.</summary>
    /// <param name="body">The body octets.</param>
    /// <param name="piece">How many octets arrive per read.</param>
    /// <param name="state">Receives the decoder's final state.</param>
    /// <param name="rest">Receives the octets after the last chunk's line: the trailer section and beyond.</param>
    /// <param name="flags">HTTPASM_CHUNKED_PADDED, or 0.</param>
    /// <returns>The data, or null when the decoder refused the framing.</returns>
    public static byte[]? DecodeChunked(byte[] body, int piece, out ChunkedState state, out byte[] rest, uint flags = 0)
    {
        state = new ChunkedState { Flags = flags };
        var buffer = new List<byte>();          // received and not yet consumed
        var data = new List<byte>();
        int offset = 0;
        rest = [];
        while (offset < body.Length || buffer.Count > 0)
        {
            int take = Math.Min(piece, body.Length - offset);
            buffer.AddRange(body.AsSpan(offset, take).ToArray());
            offset += take;
            byte[] work = buffer.ToArray();
            nuint produced;
            long consumed;
            fixed (byte* w = work)
            fixed (ChunkedState* s = &state)
            {
                consumed = Native.H1ChunkedDecode(s, w, (nuint)work.Length, &produced);
            }

            if (consumed < 0)
            {
                return null;
            }

            data.AddRange(work.AsSpan(0, (int)produced).ToArray());
            buffer = work.AsSpan((int)consumed).ToArray().ToList();
            if (state.State == Abi.ChunkedTrailers)
            {
                buffer.AddRange(body.AsSpan(offset).ToArray());
                rest = buffer.ToArray();
                return data.ToArray();
            }

            if (take == 0)
            {
                break;                      // no more input and the body has not ended
            }
        }

        return data.ToArray();
    }

    /// <summary>Parses a trailer section.</summary>
    /// <param name="text">The octets after the last chunk's line.</param>
    /// <param name="count">Receives how many trailer fields.</param>
    /// <param name="fields">Receives them.</param>
    /// <returns>The section's length, 0, or -status.</returns>
    public static long ParseTrailers(string text, out uint count, out List<ParsedField> fields) =>
        ParseTrailers(text, new H1Limits { MaxFields = 16 }, out count, out fields);

    /// <summary>Parses a trailer section under given limits.</summary>
    /// <param name="text">The octets after the last chunk's line.</param>
    /// <param name="limits">The limits: MaxHead bounds the section, MaxFields (at most 16, the
    /// record array's size) its fields.</param>
    /// <param name="count">Receives how many trailer fields.</param>
    /// <param name="fields">Receives them.</param>
    /// <returns>The section's length, 0, or -status.</returns>
    public static long ParseTrailers(string text, H1Limits limits, out uint count, out List<ParsedField> fields)
    {
        byte[] buffer = Encoding.Latin1.GetBytes(text);
        var records = new HttpField[16];
        nuint scanFrom = 0;
        uint n;
        long result;
        fields = [];
        fixed (byte* p = buffer)
        fixed (HttpField* f = records)
        {
            result = Native.H1ParseTrailers(p, (nuint)buffer.Length, &scanFrom, &limits, f, &n);
            for (int i = 0; i < n; i++)
            {
                fields.Add(new ParsedField(
                    Encoding.Latin1.GetString(f[i].Name, (int)f[i].NameLength),
                    Encoding.Latin1.GetString(f[i].Value, (int)f[i].ValueLength), f[i].Id, f[i].Flags));
            }
        }

        count = n;
        return result;
    }
}
