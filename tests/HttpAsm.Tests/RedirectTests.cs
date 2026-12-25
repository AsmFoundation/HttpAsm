using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What follows a 3xx answer (semantics/redirect.asm; RFC 9110 15.4): httpasm_redirect_next and httpasm_redirect_keeps. Every
/// status with every method and every state of the content is held to the rules written out here; Locations and origins to
/// explicit values; and .NET's own handler is run against a server of ours, case by case, so that where the two part is checked and
/// not remembered. The texts and the room end at guard pages.
/// </summary>
public sealed class RedirectTests
{
    /// <summary>HTTPASM_METHOD_*'s names, by their numbers; 0 is any other method.</summary>
    private static readonly string[] Methods = ["PURGE", "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"];

    /// <summary>What a call said: the answer, and the structure's outgoing half with its offsets already followed.</summary>
    /// <param name="Answer">The answer; negative for a caller's mistake.</param>
    /// <param name="Next">The next URI (empty when none was made).</param>
    /// <param name="Authority">What Host says.</param>
    /// <param name="Host">The host in it.</param>
    /// <param name="Port">The port.</param>
    /// <param name="Target">The path and the query.</param>
    /// <param name="Method">HTTPASM_METHOD_*.</param>
    /// <param name="Flags">HTTPASM_NEXT_*.</param>
    private sealed record Said(int Answer, string Next, string Authority, string Host, int Port, string Target, int Method, NextFlags Flags);

    /// <summary>Asks what follows one answer, and checks what holds for every one that says: the parts are the URI's own, in order, and nothing
    /// is said of a next request where there is none.</summary>
    /// <param name="uri">The request's URI, Latin-1.</param>
    /// <param name="location">The Location, Latin-1; null for none.</param>
    /// <param name="status">The answer's status.</param>
    /// <param name="method">The request's HTTPASM_METHOD_*.</param>
    /// <param name="flags"><see cref="Redirect.Content"/> and <see cref="Redirect.ContentOnce"/>.</param>
    /// <param name="followed">The redirects followed before.</param>
    /// <param name="most">As many are followed, 0: 50.</param>
    /// <returns>What it said.</returns>
    private static unsafe Said Next(string uri, string? location, int status = 302, int method = 1, uint flags = 0, uint followed = 0, uint most = 0)
    {
        using GuardedBuffer uriPages = new(), locationPages = new(), room = new();
        int capacity = Native.UriRoom(uri.Length, location?.Length ?? 0);
        var redirect = new Redirect
        {
            Uri = uriPages.AtPageEnd(Encoding.Latin1.GetBytes(uri)),
            UriLength = (uint)uri.Length,
            Location = location is null ? null : locationPages.AtPageEnd(Encoding.Latin1.GetBytes(location)),
            LocationLength = (uint)(location?.Length ?? 0),
            Next = room.AtPageEnd(new byte[capacity]),
            NextCapacity = (uint)capacity,
            Status = (ushort)status,
            Method = (ushort)method,
            Flags = flags,
            Followed = followed,
            Most = most,
            NextLength = 0xA5A5A5A5,
            NextFlags = (NextFlags)0xA5A5A5A5,
            NextMethod = 0xA5A5,
            NextPort = 0xA5A5,
            Authority = 0xA5A5A5A5,
            AuthorityLength = 0xA5A5A5A5,
            HostLength = 0xA5A5A5A5,
            Target = 0xA5A5A5A5,
            TargetLength = 0xA5A5A5A5,
            Reserved = 0xA5A5A5A5,
        };
        int answer = Native.RedirectNext(&redirect);
        Assert.InRange(answer, -2, 7);
        Assert.Equal(0u, redirect.Reserved);
        Assert.True(redirect.NextLength <= capacity);
        string next = Encoding.Latin1.GetString(redirect.Next, (int)redirect.NextLength);
        var said = new Said(answer, next, next.Substring((int)redirect.Authority, (int)redirect.AuthorityLength), next.Substring((int)redirect.Authority, (int)redirect.HostLength),
            redirect.NextPort, next.Substring((int)redirect.Target, (int)redirect.TargetLength), redirect.NextMethod, redirect.NextFlags);
        if (said.Target.Length == 0)
        {
            Assert.True(answer is <= 0 or (int)RedirectAnswer.Malformed or (int)RedirectAnswer.Scheme or (int)RedirectAnswer.UserInfo, $"{answer}");
            Assert.Equal((0u, 0u, 0, 0, (NextFlags)0), (redirect.Authority, redirect.Target, said.Method, said.Port, said.Flags));
            return said;
        }

        string scheme = said.Flags.HasFlag(NextFlags.Secure) ? "https" : "http";
        int port = said.Port == (scheme == "https" ? 443 : 80) ? 0 : said.Port;
        Assert.Equal(said.Host + (port == 0 ? "" : $":{port}"), said.Authority);
        Assert.StartsWith($"{scheme}://{said.Authority}{said.Target}", next);
        Assert.StartsWith("/", said.Target);
        string rest = next[$"{scheme}://{said.Authority}{said.Target}".Length..];
        Assert.True(rest.Length == 0 || rest[0] == '#', next);
        return said;
    }

    /// <summary>The structure is the size the header gives it, in .NET's copy too.</summary>
    [Fact]
    public void SizesItsStructureAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(88u, Native.StructSize(Redirect.StructId));
        Assert.Equal((uint)Unsafe.SizeOf<Redirect>(), Native.StructSize(Redirect.StructId));
    }

    /// <summary>
    /// Every status, method and state of the content: six statuses are followed, with the method they leave - 307 and 308 the request's
    /// (15.4.8 forbids another), 301, 302 and 300 a GET for a POST, 303 a GET for all but GET and HEAD -, and the content goes
    /// again exactly when the method stayed; when it cannot, the answer is the caller's. A CONNECT is never sent on.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-15.4-4", "RFC9110-15.4-5", "RFC9110-15.4.2-3.1", "RFC9110-15.4.3-3.1", "RFC9110-15.4.8-1", "RFC9110-15.4.1-2#2", "RFC9110-15.4.2-2#2", "RFC9110-15.4.3-2#2", "RFC9110-15.4.8-2#2",
        "RFC9110-15.4.9-2#2")]
    public void ChoosesTheMethodAndTheContentByTheStatus()
    {
        Platform.RequireLinuxX64();
        for (int status = 0; status < 1000; status += status is > 296 and < 312 ? 1 : 3)
        {
            for (int method = 0; method < Methods.Length; method++)
            {
                foreach (uint content in new[] { 0u, Redirect.Content, Redirect.Content | Redirect.ContentOnce, Redirect.ContentOnce })
                {
                    Said said = Next("http://a/b?c", "/d", status, method, content);
                    if (status is not (300 or 301 or 302 or 303 or 307 or 308) || Methods[method] == "CONNECT")
                    {
                        Assert.Equal(new Said((int)RedirectAnswer.None, "", "", "", 0, "", 0, 0), said);
                        continue;
                    }

                    bool bare = status == 303 ? Methods[method] is not ("GET" or "HEAD") : status < 303 && Methods[method] == "POST";
                    bool again = !bare && (content & Redirect.Content) != 0;
                    RedirectAnswer answer = again && (content & Redirect.ContentOnce) != 0 ? RedirectAnswer.Spent : RedirectAnswer.Follow;
                    Assert.Equal(new Said((int)answer, "http://a/d", "a", "a", 80, "/d", bare ? 1 : method, (bare ? NextFlags.Bare : 0) | (again ? NextFlags.Resend : 0)), said);
                }
            }
        }
    }

    /// <summary>Locations, each with the request's URI: the answer, the next URI, Host's value and the flags of a GET's next request.</summary>
    public static TheoryData<string, string?, int, string, string, uint> Locations => new()
    {
        // the fragment (10.2.2): the request's, unless the Location has one, be it empty
        { "http://a.example:8080/b/c?d#e", "/x", 1, "http://a.example:8080/x#e", "a.example:8080", 0 },
        { "http://a.example:8080/b/c?d#e", "x?y", 1, "http://a.example:8080/b/x?y#e", "a.example:8080", 0 },
        { "http://a.example:8080/b/c?d#e", "x#y", 1, "http://a.example:8080/b/x#y", "a.example:8080", 0 },
        { "http://a.example:8080/b/c?d#e", "x#", 1, "http://a.example:8080/b/x#", "a.example:8080", 0 },
        { "http://a.example:8080/b/c?d#e", "#y", 1, "http://a.example:8080/b/c?d#y", "a.example:8080", 0 },
        { "http://a.example:8080/b/c?d#e", "http://z/", 1, "http://z/#e", "z", 2 },
        { "http://a.example:8080/b/c?d#", "/x", 1, "http://a.example:8080/x#", "a.example:8080", 0 },
        { "http://a.example:8080/b/c?d", "/x", 1, "http://a.example:8080/x", "a.example:8080", 0 },
        // http's normal form (4.2.3): scheme and host in lower case, no default port nor an empty one, no digit too many, "/" for no path
        { "HTTP://A.Example:8080", "X", 1, "http://a.example:8080/X", "a.example:8080", 0 },
        { "http://a/", "HTTP://B.Example:80/X", 1, "http://b.example/X", "b.example", 2 },
        { "http://a/", "http://b:/x?y#z", 1, "http://b/x?y#z", "b", 2 },
        { "http://a/", "http://b:00080/x?y#z", 1, "http://b/x?y#z", "b", 2 },
        { "http://a/", "http://b:0081/x?y#z", 1, "http://b:81/x?y#z", "b:81", 2 },
        { "http://a/", "http://b:000000000000065535", 1, "http://b:65535/", "b:65535", 2 },
        { "http://a/", "http://b:81", 1, "http://b:81/", "b:81", 2 },
        { "http://a/", "http://b:443/", 1, "http://b:443/", "b:443", 2 },
        { "http://a/", "https://b:443/", 1, "https://b/", "b", 3 },
        { "http://a/", "https://b:80/", 1, "https://b:80/", "b:80", 3 },
        { "http://a/", "http://b", 1, "http://b/", "b", 2 },
        { "http://a/", "http://b?q", 1, "http://b/?q", "b", 2 },
        { "http://a/", "http://b#f", 1, "http://b/#f", "b", 2 },
        { "http://a/", "http://b:80?q#f", 1, "http://b/?q#f", "b", 2 },
        { "http://a/", "http://b:?q#f", 1, "http://b/?q#f", "b", 2 },
        { "http://a/", "http://b:0080#f", 1, "http://b/#f", "b", 2 },
        { "http://a?q", "#f", 1, "http://a/?q#f", "a", 0 },
        // ... and so when the Location names no host, and the request's own is taken
        { "HTTP://U@A.Example:080/b", "c", 1, "http://a.example/c", "a.example", 0 },
        { "https://A:0443", "?q", 1, "https://a/?q", "a", 1 },
        { "http://A-1.Example:0081/b", "HTTP:c", 1, "http://a-1.example:81/c", "a-1.example:81", 0 },
        { "http://a_B:/x", "/y", 1, "http://a_b/y", "a_b", 0 },
        { "http://[::A]:0081/", "?q", 1, "http://[::a]:81/?q", "[::a]:81", 0 },
        { "http://%C3%bc.X:81/", "y", 1, "http://%C3%bc.x:81/y", "%C3%bc.x:81", 16 },
        // the same host named again is the same place, in whatever letters
        { "http://A.example/", "//a.Example:80/x", 1, "http://a.example/x", "a.example", 0 },
        { "http://a-b.example/", "http://a-c.example/x", 1, "http://a-c.example/x", "a-c.example", 2 },
        { "http://a/", "http://[2001:DB8::A]:80/x", 1, "http://[2001:db8::a]/x", "[2001:db8::a]", 2 },
        { "http://a/", "http://[::FFFF:1.2.3.4]:81", 1, "http://[::ffff:1.2.3.4]:81/", "[::ffff:1.2.3.4]:81", 2 },
        { "http://a/", "http://[V1.A:b]/", 1, "http://[v1.a:b]/", "[v1.a:b]", 2 },
        // a host that is no name yet: percent-encoded as the grammar has it, for IDNA to convert
        { "http://a/", "http://B\u00c3\u00bccher.Example/", 1, "http://b%C3%BCcher.example/", "b%C3%BCcher.example", 18 },
        { "http://a/", "http://%C3%bc:81/", 1, "http://%C3%bc:81/", "%C3%bc:81", 18 },
        { "http://a/", "http://%62%2D%2e%5f%7E%21c/", 1, "http://%62%2D%2e%5f%7E%21c/", "%62%2D%2e%5f%7E%21c", 18 },
        { "http://a/", "http://%65%6F%7a.x/", 1, "http://%65%6F%7a.x/", "%65%6F%7a.x", 18 },
        // ... but one that hides what no host may hold is none, as it is to the browsers: decoded it would be another place
        { "http://a/", "http://b c/", 2, "http://b%20c/", "", 0 },
        { "http://a/", "http://b%2Fc.example/", 2, "http://b%2Fc.example/", "", 0 },
        { "http://a/", "http://b%2f.c.example/", 2, "http://b%2f.c.example/", "", 0 },
        { "http://a/", "http://B%40c/", 2, "http://B%40c/", "", 0 },
        { "http://a/", "http://b%3A80/", 2, "http://b%3A80/", "", 0 },
        { "http://a/", "http://b%3Fc/", 2, "http://b%3Fc/", "", 0 },
        { "http://a/", "http://b%25c/", 2, "http://b%25c/", "", 0 },
        { "http://a/", "http://%5B::1%5D/", 2, "http://%5B::1%5D/", "", 0 },
        { "http://a/", "http://b%5B/", 2, "http://b%5B/", "", 0 },
        { "http://a/", "http://b%5D/", 2, "http://b%5D/", "", 0 },
        { "http://a/", "http://b%00/", 2, "http://b%00/", "", 0 },
        { "http://a/", "http://b%7F/", 2, "http://b%7F/", "", 0 },
        { "http://a/", "http://b%5C/", 2, "http://b%5C/", "", 0 },
        { "http://a/", "http://b%23c/", 2, "http://b%23c/", "", 0 },
        { "http://a/", "http://b<c>/", 2, "http://b%3Cc%3E/", "", 0 },
        { "http://a/", "http://b%zz/", 2, "http://b%25zz/", "", 0 },
        // another scheme, its URI told all the same
        { "http://a/", "ftp://b/x", 3, "ftp://b/x", "", 0 },
        { "http://a/", "mailto:x@y", 3, "mailto:x@y", "", 0 },
        { "http://a/", "javascript:alert(1)", 3, "javascript:alert(1)", "", 0 },
        { "http://a/", "httpx://b/", 3, "httpx://b/", "", 0 },
        { "http://a/", "http.://b/", 3, "http.://b/", "", 0 },
        { "http://a/", "httpss://b/", 3, "httpss://b/", "", 0 },
        { "http://a/", "htt://b/", 3, "htt://b/", "", 0 },
        { "http://a/", "wss://b/", 3, "wss://b/", "", 0 },
        { "http://a/", "h:", 3, "h:", "", 0 },
        // no place a client could reach: no host, none that is one, no such port
        { "http://a/", "http://", 2, "http://", "", 0 },
        { "http://a/", "///x", 2, "http:///x", "", 0 },
        { "http://a/", "https:///x", 2, "https:///x", "", 0 },
        { "http://a/", "https:x", 2, "https:x", "", 0 },
        { "http://a/", "http://:80/", 2, "http://:80/", "", 0 },
        { "http://a/", "http://b:0/", 2, "http://b:0/", "", 0 },
        { "http://a/", "http://b:65536/", 2, "http://b:65536/", "", 0 },
        { "http://a/", "http://b:4294967377/", 2, "http://b:4294967377/", "", 0 },
        { "http://a/", "http://b:99999999999999999999/", 2, "http://b:99999999999999999999/", "", 0 },
        { "http://a/", "http://b:8x/", 2, "http://b:8x/", "", 0 },
        { "http://a/", "http://b:-1/", 2, "http://b:-1/", "", 0 },
        { "http://a/", "http://[::1/", 2, "http://[::1/", "", 0 },
        { "http://a/", "http://[::1]x/", 2, "http://[::1]x/", "", 0 },
        { "http://a/", "http://[]/", 2, "http://[]/", "", 0 },
        { "http://a/", "http://[", 2, "http://[", "", 0 },
        { "http://a/", "http://[v", 2, "http://[v", "", 0 },
        { "http://a/", "http://[v1", 2, "http://[v1", "", 0 },
        { "http://a/", "http://[v1.", 2, "http://[v1.", "", 0 },
        { "http://a/", "http://[v1.a", 2, "http://[v1.a", "", 0 },
        { "http://a/", "http://[v.a]/", 2, "http://[v.a]/", "", 0 },
        { "http://a/", "http://[vg.a]/", 2, "http://[vg.a]/", "", 0 },
        { "http://a/", "http://[v1.]/", 2, "http://[v1.]/", "", 0 },
        { "http://a/", "http://b]/", 2, "http://b]/", "", 0 },
        // a userinfo is an error (4.2.4), in what a server sends; what the caller's own URI has is not taken along
        { "http://a/", "http://u:p@b/x", 4, "http://u:p@b/x", "", 0 },
        { "http://a/", "http://@b/x", 4, "http://@b/x", "", 0 },
        { "http://a/", "http://a.example@b/x", 4, "http://a.example@b/x", "", 0 },
        { "http://a/", "http://u@v@b/x", 4, "http://u@v@b/x", "", 0 },
        { "http://a/", "http://b/x@y?z@#@", 1, "http://b/x@y?z@#@", "b", 2 },
        { "http://u:p@a:81/b", "c", 1, "http://a:81/c", "a:81", 0 },
        { "http://u@v@a/b", "", 0, "", "", 0 },
        { "http://u@v@a/b", "?", 1, "http://a/b?", "a", 0 },
        // from https to http: told, not followed; the other way is followed, as another origin
        { "https://a/b", "http://a/b", 5, "http://a/b", "a", 2 },
        { "https://a/b", "http://a:443/b", 5, "http://a:443/b", "a:443", 2 },
        { "https://a/b", "https://a/b", 1, "https://a/b", "a", 1 },
        { "http://a/b", "https://a/b", 1, "https://a/b", "a", 3 },
        // no Location, and one that says nothing
        { "http://a/b", null, 0, "", "", 0 },
        { "http://a/b", " \t ", 0, "", "", 0 },
        // the readings of what no grammar allows are httpasm_uri_resolve's
        { "http://a/b/c", " d e\\f ", 1, "http://a/b/d%20e/f", "a", 0 },
        { "http://a/b/c", "\\\\d\\e", 1, "http://d/e", "d", 2 },
        { "http://a/b/c", "/\\d/e", 1, "http://d/e", "d", 2 },
        { "http://a/b/c", "http:d", 1, "http://a/b/d", "a", 0 },
    };

    /// <summary>
    /// Where a Location leads and what it is made of: resolved against the request's URI with its fragment inherited, in http's normal form,
    /// never with a userinfo, never without a host; another scheme, a downgrade and a place nobody could reach each told by name.
    /// </summary>
    /// <param name="uri">The request's URI, Latin-1.</param>
    /// <param name="location">The Location, or null.</param>
    /// <param name="answer">The <see cref="RedirectAnswer"/>.</param>
    /// <param name="next">The next URI.</param>
    /// <param name="authority">Host's value.</param>
    /// <param name="flags">HTTPASM_NEXT_*.</param>
    [Theory]
    [MemberData(nameof(Locations))]
    [Requirement("RFC9110-10.2.2-2", "RFC9110-10.2.2-5", "RFC9110-4.2.4-3", "RFC9110-4.2.4-4", "RFC9110-4.2.2-4#1", "RFC9110-4.2.2-4#2")]
    public void ReadsALocation(string uri, string? location, int answer, string next, string authority, uint flags)
    {
        Platform.RequireLinuxX64();
        Said said = Next(uri, location);
        Assert.Equal((answer, next, authority, (NextFlags)flags), (said.Answer, said.Next, said.Authority, said.Flags));
        Assert.Equal(authority.Length == 0 ? 0 : 1, said.Method);
    }

    /// <summary>What two spellings of one URL have in common, for <see cref="GoesWhereTheBrowsersGo"/>: the browsers leave a "%" that starts no escape as it is,
    /// and a "\" in a fragment; they encode the "'" of a query.</summary>
    /// <param name="url">The URL.</param>
    /// <returns>It with the three written one way.</returns>
    private static string Alike(string url) => url.Replace("%25", "%", StringComparison.Ordinal).Replace("%27", "'", StringComparison.Ordinal).Replace("%5C", "\\", StringComparison.Ordinal);

    /// <summary>
    /// The browsers' own cases (web-platform-tests' urltestdata.json, pinned by tests/tools.sh), each a Location for the page its base names: this goes where they go. Every
    /// difference is one of these, and the case is held to it: the host's own form is a later step's (IDNA, an IPv4 address in short or hexadecimal, IPv6's shortest), and
    /// what browsers mend is refused - a user before the host, a scheme or "//" with too few or too many slashes behind it - or, like port 0, blocked by them later.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-10.2.2-2", "RFC9110-4.2.4-4")]
    public void GoesWhereTheBrowsersGo()
    {
        Platform.RequireLinuxX64();
        using JsonDocument cases = JsonDocument.Parse(File.ReadAllText(Vectors.Path("wpt/urltestdata.json")));
        int same = 0, refused = 0, hosts = 0, mended = 0;
        foreach (JsonElement one in cases.RootElement.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.Object))
        {
            string input, page = "http://page.invalid/";
            try
            {
                input = one.GetProperty("input").GetString()!;
                page = one.GetProperty("base").GetString() ?? page;
            }
            catch (InvalidOperationException)
            {
                continue;                   // (a lone surrogate: no field holds one)
            }

            string? href = one.TryGetProperty("failure", out _) ? null : one.GetProperty("href").GetString()!;
            bool absolute = one.GetProperty("base").ValueKind == JsonValueKind.Null;
            // An http page; an input that says all of a URL where the case has no base; no control that no field holds, nor a tab (which the browsers drop).
            if (!page.StartsWith("http", StringComparison.Ordinal) || (absolute && !Regex.IsMatch(input, "\\A\\s*https?:[/\\\\]{2}", RegexOptions.IgnoreCase)) || input.Any(c => c is '\r' or '\n' or '\t' or '\0')
                || (href is not null && !href.StartsWith("http", StringComparison.Ordinal)))
            {
                continue;
            }

            Said said = Next(Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(page)), Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(input)));
            string what = $"{input} on {page}: {(RedirectAnswer)said.Answer} {said.Next}, and the browsers' {href ?? "failure"}";
            bool followed = (RedirectAnswer)said.Answer is RedirectAnswer.Follow or RedirectAnswer.Downgrade;
            if (!followed && href is null)
            {
                refused++;
            }
            else if (!followed)
            {
                Assert.True((RedirectAnswer)said.Answer switch
                {
                    RedirectAnswer.None => string.IsNullOrWhiteSpace(input),
                    RedirectAnswer.UserInfo => input.Contains('@'),
                    RedirectAnswer.Malformed => href!.Contains(":0/", StringComparison.Ordinal) || Regex.IsMatch(input, "\\A\\s*(?:https?:(?![/\\\\]{2})|(?:https?:)?[/\\\\]{3})") || input.Contains("{}", StringComparison.Ordinal),
                    _ => false,
                }, what);
                mended++;
            }
            else if (said.Flags.HasFlag(NextFlags.EncodedHost) || CookieModel.IsAddress(said.Host))
            {
                Assert.True(href is null || Alike(href[href.IndexOf('/', 8)..]) == Alike(said.Next[said.Next.IndexOf('/', 8)..]), what);
                hosts++;
            }
            else
            {
                // (the page's own user goes along there, and nowhere here)
                Assert.True(href is not null && Alike(Regex.Replace(href, "\\A(https?://)[^/@]*@", "$1")) == Alike(said.Next), what);
                same++;
            }
        }

        // (the same, refused by both, the same but for the host's form, refused here alone)
        Assert.Equal((158, 158, 109, 45), (same, refused, hosts, mended));
    }

    /// <summary>
    /// What no URI holds is percent-encoded in each of its parts, as .NET's Uri does it. The browsers leave some of it: a "|" in a path, more than that in a query and a fragment. Their cases that show it are a
    /// WebSocket's (which is why they are none of <see cref="GoesWhereTheBrowsersGo"/>'s), read by the same rules as a web page's, so each is asked here with https in the place of wss.
    /// </summary>
    /// <param name="part">How the one case of a part begins: with that part's first octet, a space.</param>
    /// <param name="left">What the browsers leave there, and this does not.</param>
    [Theory]
    [InlineData("wss://host/ ", "|")]
    [InlineData("wss://host/dir/? ", "\\^`{|}")]
    [InlineData("wss://host/dir/# ", "\\^{|}")]
    public void EncodesWhatTheBrowsersLeave(string part, string left)
    {
        Platform.RequireLinuxX64();
        using JsonDocument cases = JsonDocument.Parse(File.ReadAllText(Vectors.Path("wpt/urltestdata.json")));
        // (its raw text: some other case's lone surrogate is no string to .NET)
        JsonElement one = cases.RootElement.EnumerateArray().Single(e => e.ValueKind == JsonValueKind.Object && e.GetProperty("input").GetRawText().StartsWith($"\"{part}", StringComparison.Ordinal));
        string input = $"https{one.GetProperty("input").GetString()![3..]}", theirs = $"https{one.GetProperty("href").GetString()![3..]}", ours = Next("https://page.invalid/", input).Next;
        Assert.All(left, c => Assert.Contains(c, theirs));
        // (a "%" that starts no escape, and the "'" of a query, are Alike's)
        Assert.Equal(string.Concat(theirs.Select(c => left.Contains(c) ? Uri.HexEscape(c) : $"{c}")).Replace("%&", "%25&", StringComparison.Ordinal).Replace("%27", "'", StringComparison.Ordinal), ours);
        Assert.Equal(new Uri(input).AbsoluteUri, ours);
    }

    /// <summary>Which origins are one (4.3.1, 4.3.2): the same scheme, host - its letters' case aside - and port, a default one said or not.</summary>
    /// <param name="uri">The request's URI.</param>
    /// <param name="location">The Location.</param>
    /// <param name="same">Whether the two are one origin.</param>
    [Theory]
    [InlineData("http://a.example/", "http://A.EXAMPLE:80/x", true)]
    [InlineData("http://A.Example:80/", "http://a.example/x", true)]
    [InlineData("http://A.Example:/", "/x", true)]
    [InlineData("https://a.example:443/", "https://a.example/x", true)]
    [InlineData("http://a.example:81/", "http://a.example:0081/x", true)]
    [InlineData("http://u:p@a.example/", "http://a.example/x", true)]
    [InlineData("http://[::A]/", "http://[::a]/", true)]
    [InlineData("http://b%C3%BCcher.example/", "/x", true)]
    [InlineData("http://b%C3%bccher.example/", "http://B%c3%BCcher.example/x", true)]
    [InlineData("http://b%C3%BCcher.example/", "http://b%C3%BDcher.example/x", false)]
    [InlineData("http://a.example/", "http://a.example:81/", false)]
    [InlineData("http://a.example:81/", "http://a.example/", false)]
    [InlineData("http://a.example:443/", "https://a.example/", false)]
    [InlineData("http://a.example/", "http://b.example/", false)]
    [InlineData("http://a.example/", "http://a.examplf/", false)]
    [InlineData("http://a.example/", "http://a.example./", false)]
    [InlineData("http://a.example/", "http://www.a.example/", false)]
    [InlineData("http://www.a.example/", "http://a.example/", false)]
    [InlineData("http://a@b.example/", "http://a.example/", false)]
    public void TellsOriginsApart(string uri, string location, bool same)
    {
        Platform.RequireLinuxX64();
        Said said = Next(uri, location);
        Assert.Equal((int)RedirectAnswer.Follow, said.Answer);
        Assert.Equal(same, !said.Flags.HasFlag(NextFlags.Crosses));
    }

    /// <summary>What a caller got wrong is told apart from what a server sent: a request's URI that is none, or of another scheme (-1), and
    /// too little room (-2), asked for by the lengths. And an answer that is no redirect asks for neither.</summary>
    [Fact]
    public unsafe void TellsACallersMistakes()
    {
        Platform.RequireLinuxX64();
        foreach (string uri in new[]
        {
            "", "/a", "a/b", "http:", "http:a", "http://", "http:///a", "http://:80/", "http://a:0/", "http://a:65536/", "http://a b/", "http://a%20b/", "http://a%2Fb/", "http://[::1/", "http://u@/", "ftp://a/", "//a/b", "http://a`/",
        })
        {
            Assert.Equal(-1, Next(uri, "/x").Answer);
            Assert.Equal(0, Next(uri, "/x", status: 200).Answer);
            Assert.Equal(0, Next(uri, null).Answer);
        }

        byte[] asked = "http://a/"u8.ToArray(), location = "/x"u8.ToArray(), room = new byte[Native.UriRoom(9, 2)];
        fixed (byte* u = asked, l = location, n = room)
        {
            var redirect = new Redirect { Uri = u, UriLength = 9, Location = l, LocationLength = 2, Next = n, NextCapacity = (uint)room.Length - 1, Status = 301, Method = 1 };
            Assert.Equal(-2, Native.RedirectNext(&redirect));
            Assert.All(room, o => Assert.Equal(0, o));
            redirect.NextCapacity++;
            // ... and a call answers for its own URI: "http:" names no host, whatever the call right before it has left on the stack, where it had found one.
            int named = Native.RedirectNext(&redirect);
            redirect.UriLength = 5;
            int unnamed = Native.RedirectNext(&redirect);
            Assert.Equal(((int)RedirectAnswer.Follow, -1), (named, unnamed));
        }
    }

    /// <summary>A request is sent on so many times and no more (15.4: "a client SHOULD detect and intervene in cyclical redirections"): 50
    /// unless the caller says otherwise, as .NET's handler, with the place told that was not gone to.</summary>
    [Fact]
    [Requirement("RFC9110-15.4-7")]
    public void StopsAfterSoManyRedirects()
    {
        Platform.RequireLinuxX64();
        foreach ((uint most, uint limit) in new[] { (0u, 50u), (1u, 1u), (50u, 50u), (51u, 51u), (uint.MaxValue, uint.MaxValue) })
        {
            Assert.Equal((int)RedirectAnswer.Follow, Next("http://a/", "/", followed: limit - 1, most: most).Answer);
            Assert.Equal((int)RedirectAnswer.Follow, Next("http://a/", "/", followed: 0, most: most).Answer);
            Said over = Next("http://a/", "/x", followed: limit, most: most);
            Assert.Equal(((int)RedirectAnswer.Limit, "http://a/x"), (over.Answer, over.Next));
            Assert.Equal((int)RedirectAnswer.Limit, Next("http://a/", "/", followed: uint.MaxValue, most: most).Answer);
        }
    }

    /// <summary>The reasons not to go on have an order, so that each answer means one thing: what the Location is, before what the request may
    /// do, before how often it did.</summary>
    [Fact]
    public void TellsTheFirstReason()
    {
        Platform.RequireLinuxX64();
        const uint spent = Redirect.Content | Redirect.ContentOnce;
        Assert.Equal((int)RedirectAnswer.Scheme, Next("https://a/", "ftp://u@b/", 307, 3, spent, 9, 1).Answer);
        Assert.Equal((int)RedirectAnswer.UserInfo, Next("https://a/", "http://u@/", 307, 3, spent, 9, 1).Answer);
        Assert.Equal((int)RedirectAnswer.Malformed, Next("https://a/", "http://b:0/", 307, 3, spent, 9, 1).Answer);
        Assert.Equal((int)RedirectAnswer.Downgrade, Next("https://a/", "http://b/", 307, 3, spent, 9, 1).Answer);
        Assert.Equal((int)RedirectAnswer.Spent, Next("https://a/", "https://b/", 307, 3, spent, 9, 1).Answer);
        Assert.Equal((int)RedirectAnswer.Limit, Next("https://a/", "https://b/", 302, 3, spent, 9, 1).Answer);
        Assert.Equal((int)RedirectAnswer.Follow, Next("https://a/", "https://b/", 302, 3, spent, 0, 1).Answer);
    }

    /// <summary>The fields of 15.4's list and their neighbours, and what makes each stay behind: 1 always, 2 another origin, 3 a request that
    /// became a GET, 0 nothing.</summary>
    private static readonly (string Name, int When)[] Fields =
    [
        ("Authorization", 1), ("Proxy-Authorization", 1),
        ("Host", 2), ("Cookie", 2), ("Referer", 2), ("Origin", 2),
        ("Content-Type", 3), ("Content-Encoding", 3), ("Content-Language", 3), ("Content-Location", 3), ("Content-Length", 3), ("Content-Range", 3), ("Content-Digest", 3), ("Content-MD5", 3),
        ("Content-", 3), ("Digest", 3), ("Repr-Digest", 3), ("Last-Modified", 3), ("Transfer-Encoding", 3), ("Trailer", 3), ("Expect", 3),
        ("Accept", 0), ("Accept-Encoding", 0), ("User-Agent", 0), ("X-Api-Key", 0), ("If-None-Match", 0), ("If-Modified-Since", 0), ("Range", 0), ("TE", 0), ("Connection", 0), ("Upgrade", 0),
        ("Set-Cookie", 0), ("Cookies", 0), ("Contents", 0), ("Content", 0), ("Conten-Type", 0), ("Content_Type", 0), ("Digesu", 0), ("Eigest", 0), ("Digests", 0), ("Diges", 0),
        ("Repr-Diges", 0), ("Repr-Digest2", 0), ("Repr-Digess", 0), ("Rept-Digest", 0), ("Want-Digest", 0), ("", 0), ("a", 0),
        ("Content\rType", 0), ("Repr\rDigest", 0),          // (no name of a field, but nor are they these: the fuzzer's)
    ];

    /// <summary>
    /// Which fields of a request go with the next one, whatever their names' case: credentials never do, what belongs to an origin not to
    /// another, what describes content not without it, and every other field always (15.4's modifications). A Referer among them never tells
    /// another origin where the request came from, nor http what was asked over https: that is another origin too (10.1.3).
    /// </summary>
    [Fact]
    [Requirement("RFC9110-15.4-5", "RFC9110-10.1.3-9#1", "RFC9110-10.1.3-9#2")]
    public unsafe void SaysWhichFieldsGoAlong()
    {
        Platform.RequireLinuxX64();
        using var pages = new GuardedBuffer();
        foreach ((string name, int when) in Fields)
        {
            foreach (string written in new[] { name, name.ToUpperInvariant(), name.ToLowerInvariant() })
            {
                for (uint flags = 0; flags < 32; flags++)
                {
                    var redirect = new Redirect { NextFlags = (NextFlags)flags };
                    bool goes = when switch
                    {
                        1 => false,
                        2 => !redirect.NextFlags.HasFlag(NextFlags.Crosses),
                        3 => !redirect.NextFlags.HasFlag(NextFlags.Bare),
                        _ => true,
                    };
                    int keeps = Native.RedirectKeeps(&redirect, pages.AtPageEnd(Encoding.ASCII.GetBytes(written)), (nuint)written.Length);
                    Assert.True((goes ? 1 : 0) == keeps, $"{written} under {redirect.NextFlags}: {keeps}");
                }
            }
        }
    }

    // ---- .NET's handler, run beside ours ----------------------------------------------------------------------

    /// <summary>A server on loopback that answers a connection's requests with what a function says, and keeps each request's head: what a
    /// client really sent, which its own API does not tell.</summary>
    private sealed class HeadServer : IDisposable
    {
        /// <summary>The listener.</summary>
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);

        /// <summary>Starts it.</summary>
        /// <param name="answer">The answer to a request, by how many came before it, Latin-1.</param>
        public HeadServer(Func<int, string> answer)
        {
            listener.Start();
            _ = Task.Run(async () =>
            {
                try
                {
                    while (true)
                    {
                        _ = Serve(await listener.AcceptTcpClientAsync(), answer);
                    }
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException)
                {
                    // stopped
                }
            });
        }

        /// <summary>Its port.</summary>
        public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

        /// <summary>The heads so far, each with its line ends.</summary>
        public List<string> Heads { get; } = [];

        /// <summary>One connection: a request's head and its content, then the answer, until the client leaves.</summary>
        /// <param name="client">The connection.</param>
        /// <param name="answer">The answers.</param>
        /// <returns>When it ended.</returns>
        private async Task Serve(TcpClient client, Func<int, string> answer)
        {
            using (client)
            {
                NetworkStream stream = client.GetStream();
                var held = new StringBuilder();
                var buffer = new byte[4096];
                try
                {
                    while (true)
                    {
                        string text;
                        int end, length = 0;
                        while ((end = (text = held.ToString()).IndexOf("\r\n\r\n", StringComparison.Ordinal)) < 0 || held.Length < end + 4 + (length = ContentLength(text[..end])))
                        {
                            int read = await stream.ReadAsync(buffer);
                            if (read == 0)
                            {
                                return;
                            }

                            held.Append(Encoding.Latin1.GetString(buffer, 0, read));
                        }

                        int before;
                        lock (Heads)
                        {
                            before = Heads.Count;
                            Heads.Add(text[..end]);
                        }

                        held.Remove(0, end + 4 + length);
                        await stream.WriteAsync(Encoding.Latin1.GetBytes(answer(before)));
                    }
                }
                catch (IOException)
                {
                    // the client left
                }
            }
        }

        /// <summary>A head's Content-Length, 0 for none.</summary>
        /// <param name="head">The head.</param>
        /// <returns>The octets that follow it.</returns>
        private static int ContentLength(string head) => int.Parse(Field(head, "Content-Length") ?? "0", System.Globalization.CultureInfo.InvariantCulture);

        /// <summary>A field's value in a head.</summary>
        /// <param name="head">The head.</param>
        /// <param name="name">The field's name.</param>
        /// <returns>Its value, or null.</returns>
        public static string? Field(string head, string name) =>
            head.Split("\r\n").Skip(1).Where(l => l.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase)).Select(l => l[(name.Length + 1)..].Trim()).FirstOrDefault();

        /// <summary>Stops it.</summary>
        public void Dispose() => listener.Stop();
    }

    /// <summary>What .NET's handler did with one redirect.</summary>
    /// <param name="Second">The head of the request it made next; null: none.</param>
    /// <param name="Failure">The exception it let out, by its name; null: none.</param>
    private sealed record Did(string? Second, string? Failure);

    /// <summary>Sends one request with SocketsHttpHandler to a server that redirects it once.</summary>
    /// <param name="status">The first answer's status.</param>
    /// <param name="method">The request's method.</param>
    /// <param name="location">The Location, Latin-1, PORT for the server's port.</param>
    /// <param name="content">The request's content, or null.</param>
    /// <param name="fields">More fields for the request.</param>
    /// <returns>What it did, PORT for the server's port again.</returns>
    private static async Task<Did> SendWithDotNet(int status, string method, string location, HttpContent? content = null, params (string Name, string Value)[] fields)
    {
        int port = 0;
        using var server = new HeadServer(before => before == 0
            ? $"HTTP/1.1 {status} X\r\nLocation: {location.Replace("PORT", $"{port}", StringComparison.Ordinal)}\r\nContent-Length: 0\r\n\r\n" : "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        port = server.Port;
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false, UseCookies = false });
        using var request = new HttpRequestMessage(new HttpMethod(method), $"http://127.0.0.1:{port}/b/c?d#e") { Content = content };
        foreach ((string name, string value) in fields)
        {
            Assert.True(request.Headers.TryAddWithoutValidation(name, value) || content!.Headers.TryAddWithoutValidation(name, value), name);
        }

        string? failure = null;
        try
        {
            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        }
        catch (Exception e) when (e is HttpRequestException or UriFormatException)
        {
            failure = e.GetType().Name;
        }

        lock (server.Heads)
        {
            return new Did(server.Heads.Count > 1 ? server.Heads[1].Replace($"{port}", "PORT", StringComparison.Ordinal) : null, failure);
        }
    }

    /// <summary>
    /// .NET's handler and ours choose the same method and the same content for every status and method, and follow the same six statuses.
    /// </summary>
    /// <returns>When every case was compared.</returns>
    [Fact]
    public async Task ChoosesWhatDotNetsHandlerChooses()
    {
        Platform.RequireLinuxX64();
        foreach (int status in new[] { 300, 301, 302, 303, 304, 305, 306, 307, 308, 309, 399, 201 })
        {
            for (int method = 0; method < Methods.Length; method++)
            {
                if (Methods[method] is "CONNECT")
                {
                    continue;                       // (no request of a handler's)
                }

                foreach (bool body in new[] { false, true })
                {
                    Did did = await SendWithDotNet(status, Methods[method], "/next", body ? new ByteArrayContent("body!"u8.ToArray()) : null);
                    Assert.Null(did.Failure);
                    Said said = Next("http://127.0.0.1:81/b/c?d#e", "/next", status, method, body ? Redirect.Content : 0);
                    Assert.Equal(did.Second is null ? RedirectAnswer.None : RedirectAnswer.Follow, (RedirectAnswer)said.Answer);
                    if (did.Second is not null)
                    {
                        Assert.StartsWith($"{Methods[said.Method]} {said.Target} HTTP/1.1\r\n", did.Second);
                        Assert.Equal(said.Flags.HasFlag(NextFlags.Resend), HeadServer.Field(did.Second, "Content-Length") is "5");
                    }
                }
            }
        }
    }

    /// <summary>Locations, and what .NET 10's handler asks for next: its target, "-" when it hands the answer back, an exception's name when it
    /// throws; and ours, where that is something else. The request went to http://127.0.0.1:PORT/b/c?d#e.</summary>
    public static TheoryData<string, string, string?> LocationsInDotNet => new()
    {
        { "/a", "/a", null },
        { "g?h", "/b/g?h", null },
        { "../g", "/g", null },
        { "?y", "/b/c?y", null },
        { "", "-", null },
        { " /a ", "/a", null },
        { "/a b", "/a%20b", null },
        { "/a\\b", "/a/b", null },
        { "\\a", "/a", null },
        { "/\u00c3\u00a9", "/%C3%A9", null },
        { "/a<b>\"{}|^`", "/a%3Cb%3E%22%7B%7D%7C%5E%60", null },
        { "/a[b]?c[d]", "/a[b]?c[d]", null },
        { "/a?b\\c", "/a?b%5Cc", null },
        { "/%zz", "/%25zz", null },
        { "/%e9", "/%e9", null },
        { "/a/%2e%2e/b", "/b", null },
        { "/../../x", "/x", null },
        { "//127.0.0.1:PORT/x", "/x", null },
        { "//127.0.0.1:PORT", "/", null },
        { "HTTP://127.0.0.1:PORT/x", "/x", null },
        { "http://127.0.0.1:0PORT/x", "/x", null },
        { "http:x", "/b/x", null },
        { "http://", "-", null },
        { "http:///x", "-", null },
        { "http://127.0.0.1:99999/x", "-", null },
        { "http://[::1", "-", null },
        { "a:b", "-", null },
        // Latin-1 octets: .NET reads letters and writes their UTF-8; ours go back as the server wrote them, as from a browser
        { "/\u00e9", "/%C3%A9", "/%E9" },
        // an escape that need not be one: .NET decodes it
        { "/%41", "/A", "/%41" },
        // "\" at an authority's place: a browser's "//"
        { "/\\127.0.0.1:PORT/x", "//127.0.0.1:PORT/x", "/x" },
        { "\\\\127.0.0.1:PORT\\x", "-", "/x" },
        { "http:\\\\127.0.0.1:PORT\\x", "-", "/x" },
        // a user before the host (RFC 9110 4.2.4): .NET goes there without it
        { "http://u:p@127.0.0.1:PORT/x", "/x", "-" },
        // another scheme: .NET speaks HTTP to whatever host and port it names
        { "ws://127.0.0.1:PORT/x", "/x", "-" },
        // what .NET's Uri throws at
        { "///x", "UriFormatException", "-" },
        { "urn:a:b", "UriFormatException", "-" },
        { "javascript:alert(1)", "UriFormatException", "-" },
    };

    /// <summary>Each Location of the list, given to .NET's handler and to ours: where they differ the list says so, and nowhere else do they.</summary>
    /// <param name="location">The Location, Latin-1, PORT for the server's port.</param>
    /// <param name="theirs">.NET's next target, "-" or an exception's name.</param>
    /// <param name="ours">Ours, or null when it is theirs.</param>
    /// <returns>When both have answered.</returns>
    [Theory]
    [MemberData(nameof(LocationsInDotNet))]
    public async Task GoesWhereDotNetsHandlerGoes(string location, string theirs, string? ours)
    {
        Platform.RequireLinuxX64();
        Did did = await SendWithDotNet(302, "GET", location);
        Assert.Equal(theirs, did.Failure ?? did.Second?.Split(' ')[1] ?? "-");
        Said said = Next("http://127.0.0.1:8181/b/c?d#e", location.Replace("PORT", "8181", StringComparison.Ordinal));
        Assert.Equal(ours ?? theirs, said.Answer == (int)RedirectAnswer.Follow ? said.Target.Replace("8181", "PORT", StringComparison.Ordinal) : "-");
    }

    /// <summary>
    /// The fields .NET's handler sends again and ours: the same within an origin; to another one .NET's keeps what ours leaves behind - Host,
    /// Cookie, Referer and Origin -, which RFC 9110 15.4 lists among what is to go.
    /// </summary>
    /// <param name="crosses">Whether the redirect leads to another origin.</param>
    /// <param name="status">The status.</param>
    /// <returns>When every field was compared.</returns>
    [Theory]
    [InlineData(false, 302)]
    [InlineData(false, 307)]
    [InlineData(true, 302)]
    [InlineData(true, 307)]
    public async Task KeepsTheFieldsDotNetsHandlerKeeps(bool crosses, int status)
    {
        Platform.RequireLinuxX64();
        (string Name, string Value)[] fields =
        [
            ("Authorization", "Basic x"), ("Proxy-Authorization", "Basic y"), ("Cookie", "a=b"), ("Host", "named.example"), ("Referer", "http://r.example/"), ("Origin", "http://o.example"),
            ("If-None-Match", "\"e\""), ("Accept", "*/*"), ("X-Mine", "1"), ("Range", "bytes=0-1"), ("Via", "1.1 x"),
            ("Content-Type", "text/x-probe"), ("Content-Encoding", "x-enc"), ("Content-Language", "en"), ("Content-Location", "/where"), ("Last-Modified", "Sun, 06 Nov 1994 08:49:37 GMT"),
        ];
        string location = crosses ? "http://localhost:PORT/next" : "/next";
        Did did = await SendWithDotNet(status, "POST", location, new ByteArrayContent("body!"u8.ToArray()), fields);
        Assert.NotNull(did.Second);
        Said said = Next("http://127.0.0.1:81/b/c?d#e", location.Replace("PORT", "81", StringComparison.Ordinal), status, 3, Redirect.Content);
        Assert.Equal(crosses, said.Flags.HasFlag(NextFlags.Crosses));
        using var pages = new GuardedBuffer();
        foreach ((string name, string value) in fields)
        {
            bool ours = Keeps(pages, said.Flags, name), theirs = HeadServer.Field(did.Second, name) == value;
            bool left = crosses && name is "Cookie" or "Host" or "Referer" or "Origin";
            Assert.True(ours == (theirs && !left), $"{name}: .NET's {(theirs ? "keeps" : "drops")} it, ours {(ours ? "keeps" : "drops")} it");
        }
    }

    /// <summary>httpasm_redirect_keeps for one name.</summary>
    /// <param name="pages">Where the name ends at a guard page.</param>
    /// <param name="flags">The next request's flags.</param>
    /// <param name="name">The name.</param>
    /// <returns>Whether the field goes along.</returns>
    private static unsafe bool Keeps(GuardedBuffer pages, NextFlags flags, string name)
    {
        var redirect = new Redirect { NextFlags = flags };
        return Native.RedirectKeeps(&redirect, pages.AtPageEnd(Encoding.ASCII.GetBytes(name)), (nuint)name.Length) == 1;
    }
}
