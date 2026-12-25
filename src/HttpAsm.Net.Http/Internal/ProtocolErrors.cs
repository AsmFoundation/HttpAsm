using System.Net.Http;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C5) The error codes of HTTP/2 (RFC 9113 7) and HTTP/3 (RFC 9114 8.1), as a program meets them in <see cref="HttpProtocolException.ErrorCode"/>. gRPC's clients make a call's status of them (CANCEL, REFUSED_STREAM, ENHANCE_YOUR_CALM), and a
/// program may decide by them whether to ask again. .NET's handler tells the same number in the same place.
/// </summary>
internal static class ProtocolErrors
{
    /// <summary>The code that a failure tells.</summary>
    /// <param name="error">The library's negative code.</param>
    /// <param name="carried">The protocols that the request could go over: the numbers for "I did not process it" and "over HTTP/1.1, please" are others over HTTP/3.</param>
    /// <returns>The code; null for a failure that no code ended. One that has no room in the library's error (<see cref="Native.ErrorCodeOther"/>) is that number: no RFC has one so large.</returns>
    /// <remarks>What a server said four times by whatever means - a refusal, a GOAWAY that left the request out - is the refusal's code, for that is what it means: nothing of the request was done, and it may go again. (.NET's handler
    /// tells the last GOAWAY's, NO_ERROR as a rule.) An HTTP/2 connection that went silent has .NET's code for that, PROTOCOL_ERROR; over HTTP/3, where QUIC gives a silent connection up, it has none.</remarks>
    internal static long? CodeOf(int error, ProtocolKind carried) => -error switch
    {
        >= Native.ErrorStreamReset => -error & Native.ErrorCodeOther,
        Native.ErrorHttp11Required => carried is ProtocolKind.Http3 ? 0x110 : 0xd,
        Errors.Unprocessed => carried is ProtocolKind.Http3 ? 0x10b : 0x7,
        Errors.Silent when carried is ProtocolKind.Http2 or ProtocolKind.Either => 0x1,
        _ => null,
    };

    /// <summary>A code of the library's that has <see cref="Native.ErrorStreamReset"/> or one of its neighbours in it, in .NET's own words, for people and programs look for these in a log.</summary>
    /// <param name="error">The library's negative code.</param>
    /// <param name="carried">The protocols that the request could go over. Where it was one of two the number says which: HTTP/3's begin at 0x100.</param>
    /// <returns>The words, a full stop short of the end.</returns>
    internal static string Describe(int error, ProtocolKind carried)
    {
        var code = -error & Native.ErrorCodeOther;
        var isHttp2 = carried switch { ProtocolKind.Http2 or ProtocolKind.Either => true, ProtocolKind.Http3 => false, _ => code < 0x100 };
        var name = isHttp2 == code < 0x100 ? NameOf(code) : null;               // (a server may send the other protocol's number: it means nothing there)
        var version = isHttp2 ? "HTTP/2" : "HTTP/3";
        var what = (-error & ~Native.ErrorCodeOther) switch
        {
            Native.ErrorStreamReset => "reset the stream",
            Native.ErrorConnectionEnded => "closed the connection",
            _ => "sent invalid data on the connection",
        };
        return $"The {version} server {what}. {version} error code '{name ?? (code == Native.ErrorCodeOther ? "(unknown error, and too large to be told)" : "(unknown error)")}' (0x{code:x})";
    }

    /// <summary>An error code's name.</summary>
    /// <param name="code">The code.</param>
    /// <returns>The name; the two protocols have no number in common. Null for a number that neither has.</returns>
    private static string? NameOf(int code) => code switch
    {
        0x0 => "NO_ERROR",
        0x1 => "PROTOCOL_ERROR",
        0x2 => "INTERNAL_ERROR",
        0x3 => "FLOW_CONTROL_ERROR",
        0x4 => "SETTINGS_TIMEOUT",
        0x5 => "STREAM_CLOSED",
        0x6 => "FRAME_SIZE_ERROR",
        0x7 => "REFUSED_STREAM",
        0x8 => "CANCEL",
        0x9 => "COMPRESSION_ERROR",
        0xa => "CONNECT_ERROR",
        0xb => "ENHANCE_YOUR_CALM",
        0xc => "INADEQUATE_SECURITY",
        0xd => "HTTP_1_1_REQUIRED",
        0x100 => "H3_NO_ERROR",
        0x101 => "H3_GENERAL_PROTOCOL_ERROR",
        0x102 => "H3_INTERNAL_ERROR",
        0x103 => "H3_STREAM_CREATION_ERROR",
        0x104 => "H3_CLOSED_CRITICAL_STREAM",
        0x105 => "H3_FRAME_UNEXPECTED",
        0x106 => "H3_FRAME_ERROR",
        0x107 => "H3_EXCESSIVE_LOAD",
        0x108 => "H3_ID_ERROR",
        0x109 => "H3_SETTINGS_ERROR",
        0x10a => "H3_MISSING_SETTINGS",
        0x10b => "H3_REQUEST_REJECTED",
        0x10c => "H3_REQUEST_CANCELLED",
        0x10d => "H3_REQUEST_INCOMPLETE",
        0x10e => "H3_MESSAGE_ERROR",
        0x10f => "H3_CONNECT_ERROR",
        0x110 => "H3_VERSION_FALLBACK",
        0x200 => "QPACK_DECOMPRESSION_FAILED",
        0x201 => "QPACK_ENCODER_STREAM_ERROR",
        0x202 => "QPACK_DECODER_STREAM_ERROR",
        _ => null,
    };
}
