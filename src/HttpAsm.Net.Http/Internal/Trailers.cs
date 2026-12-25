using System.Net.Http;
using System.Text;
using System.Text.Unicode;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C5) The fields that came behind an answer's body - behind HTTP/1.1's last chunk, in the HEADERS behind HTTP/2's and HTTP/3's DATA -, from the library's memory into <see cref="HttpResponseMessage.TrailingHeaders"/>. gRPC says
/// there, and nowhere else, whether a call succeeded (grpc-status): until 2026-12-25 the handler left them out, and every call over it was a failed one.
/// </summary>
/// <remarks>
/// Two threads have a part in it. The worker reads them inside the library's last call for the body (<see cref="Behind"/>), for no longer do they stand; the reader puts them into the message (<see cref="AddTo"/>), on its own thread and before
/// the read returns that brought the body's end, as .NET's handler does. So a message that a program looks at changes by nobody's doing but its own reads. The worker could not do it all: it must not even know the message, for it holds
/// the body to its end, and through that a response that its program forgot would never be collected (<see cref="BodyHold"/>).
/// </remarks>
internal static class Trailers
{
    /// <summary>
    /// The fields that .NET's handler takes from no HTTP/1.1 trailer (its KnownHeaders of the type NonTrailing): they say how a message is framed, routed, kept or authenticated, which behind it comes too late (RFC 9110 6.5.1).
    /// Over HTTP/2 and HTTP/3 it lets them in, and so does <see cref="AddTo"/>: the collection is one of its own, where nothing obeys them.
    /// </summary>
    private static readonly HashSet<string> s_never = new(StringComparer.OrdinalIgnoreCase)
    {
        "Age", "Authorization", "Cache-Control", "Content-Disposition", "Content-Encoding", "Content-Length", "Content-Location", "Content-Range", "Content-Type", "Date", "Expect", "Expires", "Host", "If-Match",
        "If-Modified-Since", "If-None-Match", "If-Range", "If-Unmodified-Since", "Location", "Max-Forwards", "Pragma", "Proxy-Authenticate", "Proxy-Authorization", "Range", "Retry-After", "Set-Cookie", "Set-Cookie2", "TE",
        "Trailer", "Transfer-Encoding", "Vary", "Warning", "WWW-Authenticate",
    };

    /// <summary>What came behind a streamed body, on the worker, inside the library's call that tells the body's end - and nowhere else: the stream is freed once that returned.</summary>
    /// <param name="stream">The stream.</param>
    /// <returns>The fields, copied; null where none came.</returns>
    internal static unsafe KeyValuePair<string, string>[]? Behind(nint stream)
    {
        uint count;
        var fields = Native.UpstreamTrailers(stream, &count);
        return fields is null ? null : Read(fields, count);
    }

    /// <summary>The fields behind an answer that came whole, into its message: they stand in the library's response beside its body.</summary>
    /// <param name="message">The message.</param>
    /// <param name="fields">The records, valid for this call.</param>
    /// <param name="count">How many; 0 is no error, but whoever asks first spares an answer without any the call.</param>
    internal static unsafe void Add(HttpResponseMessage message, HttpAsmField* fields, uint count) => AddTo(message, Read(fields, count));

    /// <summary>Copies fields out of the library's memory, their values read as .NET's handler reads them: every octet a character (Latin-1), but a Location that is UTF-8 as that.</summary>
    /// <param name="fields">The records.</param>
    /// <param name="count">How many.</param>
    /// <returns>Their names and values, in their order.</returns>
    private static unsafe KeyValuePair<string, string>[] Read(HttpAsmField* fields, uint count)
    {
        var copies = new KeyValuePair<string, string>[count];
        for (var i = 0; i < copies.Length; i++)
        {
            var value = new ReadOnlySpan<byte>(fields[i].Value, (int)fields[i].ValueLength);
            var encoding = fields[i].Id == Native.FieldLocation && Utf8.IsValid(value) ? Encoding.UTF8 : Encoding.Latin1;
            copies[i] = new(Encoding.ASCII.GetString(new ReadOnlySpan<byte>(fields[i].Name, (int)fields[i].NameLength)), encoding.GetString(value));
        }
        return copies;
    }

    /// <summary>Puts them into the message, unread as .NET's handler leaves them: what a program asks for is parsed then, and one that does not parse can still be seen as it came. Several of a name stay several, in their order.</summary>
    /// <param name="message">The message, its version set.</param>
    /// <param name="fields">The fields.</param>
    internal static void AddTo(HttpResponseMessage message, KeyValuePair<string, string>[] fields)
    {
        var refuses = message.Version.Major == 1;
        foreach (var (name, value) in fields)
        {
            if (!refuses || !s_never.Contains(name))
                message.TrailingHeaders.TryAddWithoutValidation(name, value);
        }
    }
}
