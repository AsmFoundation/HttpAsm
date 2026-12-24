using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) RFC 3986 5.2 as the RFC writes it - its pseudocode, its two buffers, its expression of appendix B -, with the
/// readings httpasm_uri_resolve gives to what no grammar allows (httpasm.h): the reference its answers are held to. Strings are
/// Latin-1: a character an octet. Slow and plain on purpose, and written apart from the assembly.
/// </summary>
internal static partial class UriModel
{
    /// <summary>Appendix B's expression, its scheme held to 3.1's grammar.</summary>
    /// <returns>The expression.</returns>
    [GeneratedRegex(@"\A(?:([A-Za-z][A-Za-z0-9+\-.]*):)?(?://([^/?#]*))?([^?#]*)(?:\?([^#]*))?(?:#(.*))?\z", RegexOptions.Singleline | RegexOptions.CultureInvariant)]
    private static partial Regex Parts();

    /// <summary>A reference's five components (3), each null where its delimiter is not there.</summary>
    /// <param name="Scheme">Without its ":".</param>
    /// <param name="Authority">Without its "//".</param>
    /// <param name="Path">Never null.</param>
    /// <param name="Query">Without its "?".</param>
    /// <param name="Fragment">Without its "#".</param>
    internal readonly record struct Components(string? Scheme, string? Authority, string Path, string? Query, string? Fragment);

    /// <summary>Whether a scheme is one of the two where a "\" is a "/" and "http:g" may be relative.</summary>
    /// <param name="scheme">The scheme, or null.</param>
    /// <returns>True for http and https.</returns>
    private static bool IsHttp(string? scheme) => scheme?.ToLowerInvariant() is "http" or "https";

    /// <summary>Splits a reference into its components.</summary>
    /// <param name="text">The reference.</param>
    /// <param name="http">Whether a reference without a scheme stands for an http or https URI (its base is one).</param>
    /// <returns>The components.</returns>
    internal static Components Split(string text, bool http)
    {
        text = text.Trim(' ', '\t');
        string? scheme = Parts().Match(text).Groups[1] is { Success: true } s ? s.Value : null;
        if (scheme is null ? http : IsHttp(scheme))
        {
            // A "\" before the query is a "/": before the expression looks for an authority.
            int end = text.IndexOfAny(['?', '#']);
            end = end < 0 ? text.Length : end;
            text = text[..end].Replace('\\', '/') + text[end..];
        }

        Match m = Parts().Match(text);
        return new Components(scheme, ValueOf(m.Groups[2]), m.Groups[3].Value, ValueOf(m.Groups[4]), ValueOf(m.Groups[5]));
    }

    /// <summary>A component's text, or null when its delimiter is not there - which an empty component is not (5.3).</summary>
    /// <param name="group">The expression's group for it.</param>
    /// <returns>The text or null.</returns>
    private static string? ValueOf(Group group) => group.Success ? group.Value : null;

    /// <summary>5.2.4, step by step, over its input and output buffers. A segment of "%2e"s is read as the dots it stands for first.</summary>
    /// <param name="path">The path.</param>
    /// <returns>It without its dot segments.</returns>
    internal static string RemoveDotSegments(string path)
    {
        string input = string.Join('/', path.Split('/').Select(s => Regex.Replace(s, "%2[eE]", ".") is "." or ".." ? Regex.Replace(s, "%2[eE]", ".") : s));
        string output = "";
        while (input.Length > 0)
        {
            if (input.StartsWith("../", StringComparison.Ordinal))              // A
            {
                input = input[3..];
            }
            else if (input.StartsWith("./", StringComparison.Ordinal))
            {
                input = input[2..];
            }
            else if (input.StartsWith("/./", StringComparison.Ordinal))         // B
            {
                input = input[2..];
            }
            else if (input == "/.")
            {
                input = "/";
            }
            else if (input.StartsWith("/../", StringComparison.Ordinal) || input == "/..")  // C
            {
                input = "/" + (input.Length > 4 ? input[4..] : "");
                output = output[..Math.Max(output.LastIndexOf('/'), 0)];
            }
            else if (input is "." or "..")                                      // D
            {
                input = "";
            }
            else                                                                // E
            {
                int next = input.IndexOf('/', 1);
                next = next < 0 ? input.Length : next;
                output += input[..next];
                input = input[next..];
            }
        }

        return output;
    }

    /// <summary>5.2.3.</summary>
    /// <param name="b">The base.</param>
    /// <param name="path">The reference's path.</param>
    /// <returns>The merged path.</returns>
    private static string Merge(Components b, string path) =>
        b.Authority is not null && b.Path.Length == 0 ? "/" + path : b.Path[..(b.Path.LastIndexOf('/') + 1)] + path;

    /// <summary>What no URI holds, percent-encoded octet by octet (2.1, 2.4); reserved characters, wherever they stand, as they are.</summary>
    /// <param name="part">The component.</param>
    /// <param name="fragment">Whether it is a fragment, where a "#" more is one of its own characters.</param>
    /// <returns>The component as it goes out.</returns>
    internal static string Encode(string part, bool fragment = false)
    {
        var b = new StringBuilder();
        for (int i = 0; i < part.Length; i++)
        {
            char c = part[i];
            bool stands = char.IsAsciiLetterOrDigit(c) || "-._~:/?[]@!$&'()*+,;=".Contains(c) || (c == '#' && fragment)
                || (c == '%' && i + 2 < part.Length && char.IsAsciiHexDigit(part[i + 1]) && char.IsAsciiHexDigit(part[i + 2]));
            _ = stands ? b.Append(c) : b.Append('%').Append(((int)c).ToString("X2", System.Globalization.CultureInfo.InvariantCulture));
        }

        return b.ToString();
    }

    /// <summary>5.2.2 and 5.3: a reference resolved against its base.</summary>
    /// <param name="baseUri">The base.</param>
    /// <param name="reference">The reference.</param>
    /// <returns>The target URI, or null when neither has a scheme.</returns>
    internal static string? Resolve(string baseUri, string reference)
    {
        Components b = Split(baseUri, http: false), r = Split(reference, IsHttp(b.Scheme));
        // "http:g" on an http base: the non-strict parser's reading, for these two schemes alone.
        if (IsHttp(r.Scheme) && string.Equals(r.Scheme, b.Scheme, StringComparison.OrdinalIgnoreCase) && r.Authority is null)
        {
            r = r with { Scheme = null };
        }

        if ((r.Scheme ?? b.Scheme) is not { } scheme)
        {
            return null;
        }

        string path;
        string? query = r.Query, authority = r.Authority;
        if (r.Scheme is not null || r.Authority is not null)
        {
            path = RemoveDotSegments(r.Path);
        }
        else
        {
            authority = b.Authority;
            path = r.Path.Length == 0 ? b.Path : RemoveDotSegments(r.Path[0] == '/' ? r.Path : Merge(b, r.Path));
            query ??= r.Path.Length == 0 ? b.Query : null;
        }

        if (authority is null && path.StartsWith("//", StringComparison.Ordinal))
        {
            path = "/." + path;             // (3.3: it would be read as an authority)
        }

        return scheme.ToLowerInvariant() + ":" + (authority is null ? "" : "//" + Encode(authority)) + Encode(path)
            + (query is null ? "" : "?" + Encode(query)) + (r.Fragment is null ? "" : "#" + Encode(r.Fragment, fragment: true));
    }
}
