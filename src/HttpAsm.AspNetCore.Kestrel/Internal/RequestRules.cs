using System.Text;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// What Kestrel's options say of reading a request and of writing its answer's headers, as each request needs it: read once, when the server starts, and then the same for all of them.
/// </summary>
/// <remarks>The library knows none of these: it reads heads by the RFCs and by its limits, and this is what Kestrel asks beyond that, or leaves to the app.</remarks>
internal sealed class RequestRules
{
    /// <summary>Kestrel's options as they are where nobody has changed anything. Its two encoding selectors are the same objects in all of them, which is how one of the app's is told from them.</summary>
    private static readonly KestrelServerOptions s_kestrel = new();

    /// <summary>The rules that an app's options make.</summary>
    /// <param name="options">The options. A later change of them changes nothing here.</param>
    internal RequestRules(KestrelServerOptions options)
    {
        TakesAnyScheme = options.AllowAlternateSchemes;
        GoesByTarget = options.AllowHostHeaderOverride;
        KeepsStrings = !options.DisableStringReuse;
        RequestEncoding = ReferenceEquals(options.RequestHeaderEncodingSelector, s_kestrel.RequestHeaderEncodingSelector) ? null : options.RequestHeaderEncodingSelector;
        AnswerEncoding = ReferenceEquals(options.ResponseHeaderEncodingSelector, s_kestrel.ResponseHeaderEncodingSelector) ? null : options.ResponseHeaderEncodingSelector;
    }

    /// <summary>AllowAlternateSchemes: over HTTP/2 and HTTP/3 a request may say another scheme than its connection's, and the app is told that one. Otherwise such a request is refused. Footgun: a client can say
    /// "https" so where nothing was encrypted; it is for a proxy in front that ends the clients' TLS and can be trusted.</summary>
    internal bool TakesAnyScheme { get; }

    /// <summary>AllowHostHeaderOverride: where a target is a whole URI that names another host than the Host line, the app is told the target's, in small letters and without the scheme's own port. Otherwise such a request is refused.</summary>
    internal bool GoesByTarget { get; }

    /// <summary>Whether a host, a path and a query that come again are the same strings again; not so where DisableStringReuse is set.</summary>
    internal bool KeepsStrings { get; }

    /// <summary>The app's RequestHeaderEncodingSelector: by a header's name, the encoding of its values, or null for UTF-8. Null: the app has none, and every value is UTF-8.</summary>
    internal Func<string, Encoding?>? RequestEncoding { get; }

    /// <summary>The app's ResponseHeaderEncodingSelector: by a header's name, the encoding that its values are sent in, or null for ASCII. Null: the app has none, and every value is ASCII.</summary>
    internal Func<string, Encoding?>? AnswerEncoding { get; }
}
