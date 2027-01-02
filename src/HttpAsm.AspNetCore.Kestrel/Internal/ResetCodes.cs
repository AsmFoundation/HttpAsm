using System.Globalization;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>The names of the codes that a stream is reset with, as the RFCs have them: for the words in which an app is told of its own reset, which are Kestrel's.</summary>
internal static class ResetCodes
{
    /// <summary>HTTP/2's, from 0 on (RFC 9113 7).</summary>
    private static readonly string[] s_http2 =
    [
        "NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT", "STREAM_CLOSED", "FRAME_SIZE_ERROR", "REFUSED_STREAM", "CANCEL",
        "COMPRESSION_ERROR", "CONNECT_ERROR", "ENHANCE_YOUR_CALM", "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED",
    ];

    /// <summary>HTTP/3's, from 0x100 on (RFC 9114 8.1).</summary>
    private static readonly string[] s_http3 =
    [
        "H3_NO_ERROR", "H3_GENERAL_PROTOCOL_ERROR", "H3_INTERNAL_ERROR", "H3_STREAM_CREATION_ERROR", "H3_CLOSED_CRITICAL_STREAM", "H3_FRAME_UNEXPECTED", "H3_FRAME_ERROR", "H3_EXCESSIVE_LOAD",
        "H3_ID_ERROR", "H3_SETTINGS_ERROR", "H3_MISSING_SETTINGS", "H3_REQUEST_REJECTED", "H3_REQUEST_CANCELLED", "H3_REQUEST_INCOMPLETE", "H3_MESSAGE_ERROR", "H3_CONNECT_ERROR", "H3_VERSION_FALLBACK",
    ];

    /// <summary>A code of HTTP/2's.</summary>
    /// <param name="code">The code.</param>
    /// <returns>Its name, or the number where it has none.</returns>
    internal static string OverHttp2(int code) => Name(s_http2, (uint)code, code);

    /// <summary>A code of HTTP/3's.</summary>
    /// <param name="code">The code.</param>
    /// <returns>Its name, or the number where it has none.</returns>
    internal static string OverHttp3(int code) => Name(s_http3, (uint)code - 0x100, code);

    /// <summary>Looks a code up.</summary>
    /// <param name="names">The names of its version.</param>
    /// <param name="at">Which of them.</param>
    /// <param name="code">The code.</param>
    /// <returns>The name, or the number.</returns>
    private static string Name(string[] names, uint at, int code) => at < (uint)names.Length ? names[at] : ((uint)code).ToString(CultureInfo.InvariantCulture);
}
