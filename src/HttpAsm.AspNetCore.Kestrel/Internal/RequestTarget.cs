using System.Buffers;
using System.Text;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// The request-target as ASP.NET Core wants it: the path decoded (percent-escapes resolved, dot
/// segments removed) and the query kept raw, as Kestrel presents them.
/// </summary>
/// <remarks>
/// <para>The rules are Kestrel's, and AspNetCoreRequestsTests holds them to a running Kestrel with thousands of targets. An escape is decoded
/// unless it decodes to '/' ("%2F" stays, so a decoded path never gains a separator the client did not send). Escapes beyond ASCII are read as
/// UTF-8, a character at a time, and those that are none stay as they were written, with their percent signs, while the path around them is
/// read as ever. A path with a zero in it is refused: what is behind a zero, a file system does not see. "." and ".." segments are removed (RFC
/// 3986 5.2.4) behind the decoding, or "%2e%2e" would lead up where nobody looks for it.</para>
/// <para>(Until 2026-12-28 one escape that is no UTF-8 had the whole path read as Latin-1, "caf%C3%A9" beside it too, and "%00" reached the app
/// as a zero.)</para>
/// <para>The target's octets are visible ASCII but '#': any other target the library answered with 400. Among them may be characters that no URI holds,
/// for browsers send them, and a '%' that begins no escape: both stay what they are, as on Kestrel, and so does '\', which is no separator here. (Until
/// 2026-12-30 a target with one of them was answered with 400.)</para>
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
    /// <returns>False for a target that no app may get (<see cref="DecodePath"/>): its request is to be answered with 400.</returns>
    public static bool Split(ReadOnlySpan<byte> target, byte form, string raw, out string path, out string query)
    {
        if (form is Authority or Asterisk)
        {
            path = string.Empty;
            query = string.Empty;
            return true;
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
                return true;
            }
        }
        int mark = target.IndexOf((byte)'?');
        ReadOnlySpan<byte> rawPath = mark < 0 ? target : target[..mark];
        query = mark < 0 ? string.Empty : Encoding.Latin1.GetString(target[mark..]);
        if (rawPath.Length == raw.Length && IsPlain(rawPath))
        {
            path = raw;
            return true;
        }
        string? decoded = DecodePath(rawPath);
        path = decoded ?? "/";
        return decoded is not null;
    }

    /// <summary>Whether a path is what its octets say: no escape in it, and no segment that begins with a dot.</summary>
    /// <param name="path">The path's octets.</param>
    /// <returns>True when there is nothing to decode.</returns>
    private static bool IsPlain(ReadOnlySpan<byte> path) => path.IndexOf((byte)'%') < 0 && path.IndexOf("/."u8) < 0;

    /// <summary>
    /// Decodes a path: escapes resolved (but "%2F", and what is no UTF-8), dot segments removed.
    /// </summary>
    /// <param name="raw">The path's octets, all of them ASCII.</param>
    /// <returns>The decoded path; null for one with a zero in it ("%00").</returns>
    public static string? DecodePath(ReadOnlySpan<byte> raw)
    {
        if (raw.Length == 1 && raw[0] == (byte)'/')
            return "/";
        // The common case, nothing to decode and no dot segment: the octets as they are.
        if (IsPlain(raw))
            return Encoding.Latin1.GetString(raw);

        Span<byte> buffer = raw.Length <= 512 ? stackalloc byte[raw.Length] : new byte[raw.Length];
        int length = 0;
        for (int at = 0; at < raw.Length;)
        {
            int octet = Escaped(raw, at);
            if (octet == 0)
                return null;
            if (octet < 0x80)
            {
                // An octet as it stands, among them the '%' of "%2F", whose digits follow as what they are; or an escape of ASCII's.
                bool stays = octet is < 0 or (byte)'/';
                buffer[length++] = stays ? raw[at] : (byte)octet;
                at += stays ? 1 : 3;
                continue;
            }
            // Beyond ASCII a character is two to four escapes, one behind the other. They are gathered as far as they could be one, and
            // judged together. (There is room for them: an escape is three octets of the path.)
            int first = length;
            int next = at;
            do
            {
                buffer[length++] = (byte)octet;
                next += 3;
                octet = Escaped(raw, next);
            }
            while (length - first < 4 && octet is >= 0x80 and < 0xC0);
            bool isText = Rune.DecodeFromUtf8(buffer[first..length], out _, out int octets) == OperationStatus.Done;
            if (!isText)
                raw.Slice(at, 3 * octets).CopyTo(buffer[first..]);      // (as they were written; what was gathered behind them is looked at again)
            length = first + (isText ? octets : 3 * octets);
            at += 3 * octets;
        }
        length = RemoveDotSegments(buffer[..length]);
        return Encoding.UTF8.GetString(buffer[..length]);
    }

    /// <summary>What an escape stands for.</summary>
    /// <param name="path">The path's octets.</param>
    /// <param name="at">Where the escape would begin; the path's end or beyond it is none.</param>
    /// <returns>Its octet, or -1 where there is no '%' with two hexadecimal digits behind it.</returns>
    private static int Escaped(ReadOnlySpan<byte> path, int at)
    {
        if (at + 2 >= path.Length || path[at] != (byte)'%')
            return -1;
        int high = Hex(path[at + 1]), low = Hex(path[at + 2]);
        return high < 0 || low < 0 ? -1 : high * 16 + low;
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
