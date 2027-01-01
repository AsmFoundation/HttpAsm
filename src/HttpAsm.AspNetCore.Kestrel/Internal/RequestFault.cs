using Microsoft.AspNetCore.Http;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Why a request that the library let through gets to no app: the server answers it itself (<see cref="RequestFaults"/>), for an app would be told something that the client did not say, or that the app has ruled out.
/// </summary>
internal enum RequestFault
{
    /// <summary>Nothing is wrong with it: the app gets it.</summary>
    None,
    /// <summary>Its path has a zero in it ("%00"). What is behind one, a file system does not see.</summary>
    ZeroInPath,
    /// <summary>A header's value is no text: neither ASCII nor UTF-8, or not in the encoding that the app's RequestHeaderEncodingSelector named for it.</summary>
    Unreadable,
    /// <summary>It names two hosts: its target one (a whole URI's, or CONNECT's) and its Host line another. A proxy in front may have let it through for the one, and the app would go by the other.</summary>
    TwoHosts,
    /// <summary>Over HTTP/2 or HTTP/3, its :scheme is not its connection's.</summary>
    OtherScheme,
    /// <summary>It has content, and no request may have any here (a MaxRequestBodySize of 0, which is the library's word for its own default, so the library let it through).</summary>
    Content,
}

/// <summary>What the server does about a <see cref="RequestFault"/>: the status that the client gets, and the reason that the log has.</summary>
internal static class RequestFaults
{
    /// <summary>The status that says to the client whose fault it is: its own, in each case.</summary>
    /// <param name="fault">The fault; not <see cref="RequestFault.None"/>.</param>
    /// <returns>400, or 413 for content.</returns>
    internal static int Status(this RequestFault fault) => fault is RequestFault.Content ? StatusCodes.Status413PayloadTooLarge : StatusCodes.Status400BadRequest;

    /// <summary>The fault in words, for whoever looks for the request in the log, with the setting that lets such requests in where there is one.</summary>
    /// <param name="fault">The fault.</param>
    /// <returns>A part of a sentence: "the request was refused, for ...".</returns>
    internal static string Why(this RequestFault fault) => fault switch
    {
        RequestFault.ZeroInPath => "its path has a zero in it (%00)",
        RequestFault.Unreadable => "a header's value is neither ASCII nor UTF-8, or not in the encoding that RequestHeaderEncodingSelector has for it",
        RequestFault.TwoHosts => "its target names one host and its Host header another (KestrelServerOptions.AllowHostHeaderOverride has the target's count where that is a whole URI)",
        RequestFault.OtherScheme => "its :scheme is not its connection's (KestrelServerOptions.AllowAlternateSchemes lets any in, for a proxy in front that can be trusted)",
        RequestFault.Content => "it has a body, and MaxRequestBodySize is 0",
        _ => "nothing is wrong with it",
    };
}
