using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// libhttpasm.so's HTTP/3 calls (httpasm.h, "(M4 step 7b) HTTP/3's frames"): the stream reader and the frame writers.
/// Kept apart from Native.cs so the step's imports read as one block.
/// </summary>
internal static unsafe partial class Native
{
    /// <summary>int httpasm_h3_request(fields, count, request, flags): HTTP/3's rules for a decoded request head.</summary>
    /// <param name="fields">The decoded fields, pseudo-fields first; ids are set by the call.</param>
    /// <param name="count">How many.</param>
    /// <param name="request">Filled: method, target, authority, scheme, version 30, flags, regular fields.</param>
    /// <param name="flags">HTTPASM_H1_RAW_TARGETS, or 0.</param>
    /// <returns>0, or -HTTPASM_ERROR_* (httpasm_h2_request's codes; malformed: H3_MESSAGE_ERROR).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_request")]
    internal static partial int H3Request(HttpField* fields, uint count, HttpRequest* request, uint flags);

    /// <summary>(M4 step 9) int httpasm_h2_response(fields, count, head): HTTP/2's rules for a decoded response head
    /// (semantics/response.inc, version 20).</summary>
    /// <param name="fields">The decoded fields, the pseudo-field first; ids are set by the call.</param>
    /// <param name="count">How many.</param>
    /// <param name="head">Filled: status, version 20, flags, content_length, the regular fields.</param>
    /// <returns>0, or -HTTPASM_ERROR_* (malformed: a stream error PROTOCOL_ERROR).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h2_response")]
    internal static partial int H2Response(HttpField* fields, uint count, ResponseHead* head);

    /// <summary>(M4 step 9) int httpasm_h3_response(fields, count, head): HTTP/3's response view - the same rules,
    /// version 30.</summary>
    /// <param name="fields">The decoded fields, the pseudo-field first; ids are set by the call.</param>
    /// <param name="count">How many.</param>
    /// <param name="head">Filled: status, version 30, flags, content_length, the regular fields.</param>
    /// <returns>0, or -HTTPASM_ERROR_* (malformed: H3_MESSAGE_ERROR).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_response")]
    internal static partial int H3Response(HttpField* fields, uint count, ResponseHead* head);

    /// <summary>int httpasm_h3_trailers(fields, count): a request's trailer section.</summary>
    /// <param name="fields">The decoded trailer fields; ids and the TRAILER flag are set by the call.</param>
    /// <param name="count">How many.</param>
    /// <returns>0, or -HTTPASM_ERROR_H2_PSEUDO, -FIELD_NAME, -FIELD_VALUE.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_trailers")]
    internal static partial int H3Trailers(HttpField* fields, uint count);

    /// <summary>int httpasm_h3_reader_init(reader, kind).</summary>
    /// <param name="reader">HTTPASM_H3_READER_SIZE octets.</param>
    /// <param name="kind">HTTPASM_H3_READ_REQUEST or _UNI, with _FROM_SERVER when the peer is the server.</param>
    /// <returns>0, or -1 for any other kind (the reader untouched).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_reader_init")]
    internal static partial int H3ReaderInit(byte* reader, uint kind);

    /// <summary>int64_t httpasm_h3_read(reader, in, length, event).</summary>
    /// <param name="reader">The reader.</param>
    /// <param name="input">The stream's next octets.</param>
    /// <param name="length">How many.</param>
    /// <param name="ev">Receives what was found (NONE: every octet taken, give more).</param>
    /// <returns>The octets taken, or a connection error: the negated HTTP/3 error code.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_read")]
    internal static partial long H3Read(byte* reader, byte* input, nuint length, H3Event* ev);

    /// <summary>int httpasm_h3_reader_end(reader): the stream's clean end.</summary>
    /// <param name="reader">The reader.</param>
    /// <returns>0, or the negated HTTP/3 error code the end is (FRAME_ERROR, CLOSED_CRITICAL_STREAM, or the one
    /// reported already).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_reader_end")]
    internal static partial int H3ReaderEnd(byte* reader);

    /// <summary>size_t httpasm_h3_write_head(out, cap, type, length).</summary>
    /// <param name="output">Receives the head.</param>
    /// <param name="capacity">The room.</param>
    /// <param name="type">DATA, HEADERS, or a type RFC 9114 does not define.</param>
    /// <param name="length">The payload's octets.</param>
    /// <returns>The octets written, or 0 (refused; output's octets unspecified).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_write_head")]
    internal static partial nuint H3WriteHead(byte* output, nuint capacity, ulong type, ulong length);

    /// <summary>size_t httpasm_h3_write_value(out, cap, type, value).</summary>
    /// <param name="output">Receives the frame.</param>
    /// <param name="capacity">The room.</param>
    /// <param name="type">CANCEL_PUSH, GOAWAY or MAX_PUSH_ID.</param>
    /// <param name="value">Its one value.</param>
    /// <returns>The octets written, or 0 (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_write_value")]
    internal static partial nuint H3WriteValue(byte* output, nuint capacity, ulong type, ulong value);

    /// <summary>size_t httpasm_h3_write_promise(out, cap, push_id, section_length).</summary>
    /// <param name="output">Receives the head.</param>
    /// <param name="capacity">The room.</param>
    /// <param name="pushId">The push ID.</param>
    /// <param name="sectionLength">The field section's octets, sent after the head.</param>
    /// <returns>The octets written, or 0 (refused; output's octets unspecified).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_write_promise")]
    internal static partial nuint H3WritePromise(byte* output, nuint capacity, ulong pushId, ulong sectionLength);

    /// <summary>size_t httpasm_h3_write_settings(out, cap, settings, count).</summary>
    /// <param name="output">Receives the frame.</param>
    /// <param name="capacity">The room.</param>
    /// <param name="settings">The settings, in order.</param>
    /// <param name="count">How many.</param>
    /// <returns>The octets written, or 0 (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h3_write_settings")]
    internal static partial nuint H3WriteSettings(byte* output, nuint capacity, H3Setting* settings, uint count);
}

/// <summary>httpasm_h3_event (httpasm.h, M4 step 7b), 48 octets: what one httpasm_h3_read call found. The fields its
/// event does not name are 0.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct H3Event
{
    /// <summary>HTTPASM_H3_EVENT_*.</summary>
    public uint Event;

    /// <summary>0.</summary>
    public uint Reserved;

    /// <summary>The frame's type; STREAM: the stream's; a QPACK stream's PAYLOAD: the stream's.</summary>
    public ulong Type;

    /// <summary>FRAME: the payload's or the field section's length, or the frame's one value; SETTING: the value.</summary>
    public ulong Value;

    /// <summary>PUSH_PROMISE's or a push stream's push ID; SETTING: the identifier.</summary>
    public ulong Id;

    /// <summary>PAYLOAD: octets inside the input given.</summary>
    public byte* Data;

    /// <summary>PAYLOAD: how many (never 0).</summary>
    public nuint Size;
}

/// <summary>httpasm_h3_setting (httpasm.h, M4 step 7b), 16 octets: one setting for httpasm_h3_write_settings.</summary>
/// <param name="id">The identifier.</param>
/// <param name="value">Its value.</param>
[StructLayout(LayoutKind.Sequential)]
internal struct H3Setting(ulong id, ulong value)
{
    /// <summary>The identifier.</summary>
    public ulong Id = id;

    /// <summary>Its value.</summary>
    public ulong Value = value;
}
