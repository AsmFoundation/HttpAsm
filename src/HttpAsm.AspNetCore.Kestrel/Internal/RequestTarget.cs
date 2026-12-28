using System.Text;
using System.Text.Unicode;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// The request-target as ASP.NET Core wants it: the path decoded (percent-escapes resolved, dot
/// segments removed) and the query kept raw, as Kestrel presents them.
/// </summary>
/// <remarks>
/// Kestrel's rules as this file follows them: an escape is decoded unless it decodes to '/' ("%2F"
/// stays, so a decoded path never gains a separator the client did not send); an invalid escape is
/// kept as written; the octets are read as UTF-8, and a path that is not valid UTF-8 is kept as
/// Latin-1 (one char per octet); "." and ".." segments are removed (RFC 3986 5.2.4). P1 checks every
/// rule against a running Kestrel with the same targets (a differential test) before relying on it.
/// </remarks>
internal static class RequestTarget
{
    /// <summary>HTTPASM_TARGET_*: the request-target's forms (RFC 9112 3.2).</summary>
    internal const byte Origin = 1, Absolute = 2, Authority = 3, Asterisk = 4;

    /// <summary>
    /// Splits a target into ASP.NET Core's Path and QueryString.
    /// </summary>
    /// <param name="target">The target's octets, as the client sent them.</param>
    /// <param name="form">Its form (HTTPASM_TARGET_*).</param>
    /// <param name="raw">The same octets as a string (Latin-1), which is the path as well where there is nothing to decode.</param>
    /// <param name="path">The decoded path ("/" at least for the origin and absolute forms; empty for
    /// the authority and asterisk forms, which have none).</param>
    /// <param name="query">The query with its '?', raw; empty when there is none.</param>
    public static void Split(ReadOnlySpan<byte> target, byte form, string raw, out string path, out string query)
    {
        if (form is Authority or Asterisk)
        {
            path = string.Empty;
            query = string.Empty;
            return;
        }
        if (form == Absolute)
        {
            // "scheme://authority/path?query": the path starts at the first '/' after "//".
            int start = target.IndexOf("//"u8);
            int slash = start < 0 ? -1 : target[(start + 2)..].IndexOfAny((byte)'/', (byte)'?');
            target = slash < 0 ? "/"u8 : target[(start + 2 + slash)..];
            if (target.Length > 0 && target[0] == (byte)'?')
            {
                path = "/";
                query = Encoding.Latin1.GetString(target);
                return;
            }
        }
        int mark = target.IndexOf((byte)'?');
        ReadOnlySpan<byte> rawPath = mark < 0 ? target : target[..mark];
        query = mark < 0 ? string.Empty : Encoding.Latin1.GetString(target[mark..]);
        path = rawPath.Length == raw.Length && IsPlain(rawPath) ? raw : DecodePath(rawPath);
    }

    /// <summary>Whether a path is what its octets say: no escape in it, and no segment that begins with a dot.</summary>
    /// <param name="path">The path's octets.</param>
    /// <returns>True when there is nothing to decode.</returns>
    private static bool IsPlain(ReadOnlySpan<byte> path) => path.IndexOf((byte)'%') < 0 && path.IndexOf("/."u8) < 0;

    /// <summary>
    /// Decodes a path: escapes resolved (but "%2F"), UTF-8 read, dot segments removed.
    /// </summary>
    /// <param name="raw">The path's octets.</param>
    /// <returns>The decoded path.</returns>
    public static string DecodePath(ReadOnlySpan<byte> raw)
    {
        if (raw.Length == 1 && raw[0] == (byte)'/')
            return "/";
        // The common case, nothing to decode and no dot segment: the octets as they are.
        if (IsPlain(raw))
            return Encoding.Latin1.GetString(raw);

        Span<byte> buffer = raw.Length <= 512 ? stackalloc byte[raw.Length] : new byte[raw.Length];
        int length = 0;
        for (int i = 0; i < raw.Length; i++)
        {
            byte b = raw[i];
            // An escape needs two hex digits after the '%'; anything else is kept as written.
            if (b == (byte)'%' && i + 2 < raw.Length && Hex(raw[i + 1]) >= 0 && Hex(raw[i + 2]) >= 0)
            {
                byte decoded = (byte)(Hex(raw[i + 1]) * 16 + Hex(raw[i + 2]));
                if (decoded != (byte)'/')
                {
                    buffer[length++] = decoded;
                    i += 2;
                    continue;
                }
            }
            buffer[length++] = b;
        }
        length = RemoveDotSegments(buffer[..length]);
        ReadOnlySpan<byte> decodedPath = buffer[..length];
        return Utf8.IsValid(decodedPath) ? Encoding.UTF8.GetString(decodedPath) : Encoding.Latin1.GetString(decodedPath);
    }

    /// <summary>A hexadecimal digit's value, or -1.</summary>
    /// <param name="c">The octet.</param>
    /// <returns>0-15, or -1 when it is not a hex digit.</returns>
    private static int Hex(byte c) => c switch
    {
        >= (byte)'0' and <= (byte)'9' => c - '0',
        >= (byte)'a' and <= (byte)'f' => c - 'a' + 10,
        >= (byte)'A' and <= (byte)'F' => c - 'A' + 10,
        _ => -1,
    };

    /// <summary>
    /// Removes "." and ".." segments in place (RFC 3986 5.2.4), for a path that starts with '/'.
    /// </summary>
    /// <param name="path">The path; rewritten in place.</param>
    /// <returns>Its new length (at least 1: "/" when everything was removed).</returns>
    private static int RemoveDotSegments(Span<byte> path)
    {
        if (path.Length == 0 || path[0] != (byte)'/')
            return path.Length;
        int write = 0;
        int read = 0;
        while (read < path.Length)
        {
            // A segment: '/' and the octets up to the next '/'.
            int next = path[(read + 1)..].IndexOf((byte)'/');
            int end = next < 0 ? path.Length : read + 1 + next;
            Span<byte> segment = path[(read + 1)..end];
            bool last = end == path.Length;
            if (segment.SequenceEqual("."u8))
            {
                // "/." drops; a final one leaves the trailing '/'.
                if (last)
                    path[write++] = (byte)'/';
            }
            else if (segment.SequenceEqual(".."u8))
            {
                // "/.." drops the previous segment.
                int back = write == 0 ? -1 : path[..write].LastIndexOf((byte)'/');
                write = back < 0 ? 0 : back;
                if (last)
                    path[write++] = (byte)'/';
            }
            else
            {
                path[read..end].CopyTo(path[write..]);
                write += end - read;
            }
            read = end;
        }
        if (write == 0)
            path[write++] = (byte)'/';
        return write;
    }
}
