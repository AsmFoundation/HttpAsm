using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// httpasm_h3_request and httpasm_h3_trailers (M4 step 7b; RFC 9114 4.2-4.4), HTTP/3's request rules, assembled from the
/// text HTTP/2's are (semantics/request.inc) into code of their own. A corpus that reaches every rule both ways - each
/// refusal, each octet class at each place of names, values and paths, every authority form - is answered by both
/// versions, and HTTP/3 must give HTTP/2's answer exactly - the result, the error and the request view, version aside -
/// apart from its own two rules, whose answers are derived from HTTP/2's (<see cref="Http3Expected"/>). So the one
/// source is one behavior, at whatever CPU tier the suite runs: a request one version takes and the other refuses could
/// be played against an HTTP/1.1 hop behind either. The rows each rule proves are named by the tests below.
/// </summary>
public sealed unsafe class H3RequestTests(ITestOutputHelper output)
{
    /// <summary>A request view as the tests compare them: the pointers turned into the text they point at (null as
    /// "(null)"), the regular fields as their index in the array, and every record's id after the call.</summary>
    /// <param name="Result">The function's result.</param>
    /// <param name="Error">request.error.</param>
    /// <param name="Method">The method.</param>
    /// <param name="Target">The target.</param>
    /// <param name="Authority">The authority.</param>
    /// <param name="Scheme">The scheme.</param>
    /// <param name="ContentLength">content_length.</param>
    /// <param name="Flags">HTTPASM_REQUEST_*.</param>
    /// <param name="MethodId">HTTPASM_METHOD_*.</param>
    /// <param name="Version">20 or 30.</param>
    /// <param name="TargetForm">HTTPASM_TARGET_*.</param>
    /// <param name="FieldsAt">The regular fields' first index, -1 when none was set.</param>
    /// <param name="FieldCount">How many.</param>
    /// <param name="Ids">Every record's id, in order.</param>
    private sealed record View(int Result, ushort Error, string Method, string Target, string Authority, string Scheme,
        ulong ContentLength, uint Flags, ushort MethodId, byte Version, byte TargetForm, long FieldsAt, uint FieldCount, string Ids);

    /// <summary>A GET for an https URI, every pseudo-field present: the corpus's base.</summary>
    private static readonly (string, string)[] Get = [(":method", "GET"), (":scheme", "https"), (":path", "/index.html?q=1"), (":authority", "example.com")];

    /// <summary>Calls one version's request function on the fields, laid out afresh.</summary>
    /// <param name="function">httpasm_h2_request or httpasm_h3_request.</param>
    /// <param name="fields">The fields, in order.</param>
    /// <returns>The view.</returns>
    private static View Call(delegate*<HttpField*, uint, HttpRequest*, uint, int> function, (string, string)[] fields)
    {
        using NativeFields native = new(fields);
        HttpRequest request = default;
        int result = function(native.Pointer, native.Count, &request, 0);
        string Text(byte* p, uint n) => p == null ? "(null)" : Encoding.Latin1.GetString(p, (int)n);
        string ids = string.Join(",", Enumerable.Range(0, (int)native.Count).Select(i => native.Pointer[i].Id));
        long at = request.Fields == null ? -1 : request.Fields - native.Pointer;
        return new View(result, request.Error, Text(request.Method, request.MethodLength), Text(request.Target, request.TargetLength),
            Text(request.Authority, request.AuthorityLength), Text(request.Scheme, request.SchemeLength), request.ContentLength,
            request.Flags, request.MethodId, request.Version, request.TargetForm, at, request.FieldCount, ids);
    }

    /// <summary>What HTTP/3 must answer, derived from HTTP/2's answer: HTTP/2's own, at version 30, but where HTTP/3's
    /// two rules of RFC 9114 4.3.1 decide - (1) the first Host empty is refused as HTTP/2 refuses a Host its grammar
    /// does not take, at the same field: HTTP/2 is given "@" there (no CTL: the value passes; never a uri-host: userinfo
    /// is refused), whose refusal (HOST_INVALID) comes from the same place; (2) a request HTTP/2 takes, with neither
    /// :authority nor Host and a scheme of http or https in any case, is missing its authority, the view otherwise as
    /// HTTP/2 filled it.</summary>
    /// <param name="fields">The fields.</param>
    /// <returns>The view HTTP/3 must give.</returns>
    private static View Http3Expected((string Name, string Value)[] fields)
    {
        (string, string)[] adjusted = [.. fields];
        int host = Array.FindIndex(fields, f => f.Name == "host");
        if (host >= 0 && fields[host].Value.Length == 0)
        {
            adjusted[host] = ("host", "@");
        }

        View http2 = Call(&Native.H2Request, adjusted) with { Version = 30 };
        if (http2.Result == 0 && http2.Authority == "(null)" && http2.Scheme.ToLowerInvariant() is "http" or "https")
        {
            return http2 with { Result = -(int)ParseError.H2Missing, Error = (ushort)ParseError.H2Missing };
        }

        return http2;
    }

    /// <summary>The fields with one replaced, inserted or removed - the corpus's mutations of a base request.</summary>
    /// <param name="fields">The base.</param>
    /// <param name="at">Where.</param>
    /// <param name="field">The new field, or null to remove the one there.</param>
    /// <param name="insert">Whether to insert rather than replace.</param>
    /// <returns>The new list.</returns>
    private static (string, string)[] With((string, string)[] fields, int at, (string, string)? field, bool insert = false)
    {
        List<(string, string)> list = [.. fields];
        if (field is null)
        {
            list.RemoveAt(at);
        }
        else if (insert)
        {
            list.Insert(at, field.Value);
        }
        else
        {
            list[at] = field.Value;
        }

        return [.. list];
    }

    /// <summary>The corpus: requests that reach every rule of the shared text both ways, each octet class at each place
    /// where a check differs by length (the 16-octet steps of v2's scans), every authority form AuthorityTests holds,
    /// and HTTP/3's own rules - several thousand field lists.</summary>
    /// <returns>The field lists.</returns>
    public static IEnumerable<(string, string)[]> Corpus()
    {
        yield return Get;
        yield return [];
        // Every pseudo-field missing, empty, twice, after a regular field.
        for (int i = 0; i < Get.Length; i++)
        {
            yield return With(Get, i, null);
            yield return With(Get, i, (Get[i].Item1, ""));
            yield return With(Get, i + 1, Get[i], insert: true);
            yield return [.. With(Get, i, null), ("accept", "*/*"), Get[i]];
        }

        // Pseudo-fields this side does not define, a response's, an extension's, one octet off each.
        foreach (string name in new[] { ":xethod", ":metho_", ":Method", ":xcheme", ":schemE", ":xuthority", ":unknown-x", ":authorit_",
            ":xath", ":pat_", ":paths", ":protocol", ":status", ":", ":a" })
        {
            yield return [.. Get, (name, "v")];
            yield return [(name, "v"), .. Get];
        }

        // Methods: tokens, not tokens, CONNECT's forms.
        foreach (string method in new[] { "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS", "TRACE", "M-SEARCH", "get", "G T", "G\x01T",
            "GET\t", "G@T", "" })
        {
            yield return With(Get, 0, (":method", method));
        }

        yield return [(":method", "OPTIONS"), (":scheme", "http"), (":path", "*"), (":authority", "h")];
        yield return [(":method", "OPTIONS"), (":scheme", "http"), (":path", "*")];
        yield return [(":method", "OPTIONS"), (":scheme", "http"), (":path", "*"), ("host", "h")];
        yield return [(":method", "GET"), (":scheme", "http"), (":path", "*"), (":authority", "h")];
        yield return [(":method", "OPTIONS"), (":scheme", "http"), (":path", "**"), (":authority", "h")];
        yield return [(":method", "OPTIONS"), (":scheme", "http"), (":path", "x"), (":authority", "h")];
        foreach (string authority in new[] { "h:443", "h", "h:", "h:0", "h:1", "h:65535", "h:65536", "[::1]:443", "[::1]", "u@h:443", "",
            "H:80", "1.2.3.4:8080" })
        {
            yield return [(":method", "CONNECT"), (":authority", authority)];
            yield return [(":method", "CONNECT"), (":authority", authority), ("host", authority)];
            yield return [(":method", "CONNECT"), (":authority", authority), (":scheme", "https")];
            yield return [(":method", "CONNECT"), (":authority", authority), (":path", "/")];
        }

        yield return [(":method", "CONNECT")];
        yield return [(":method", "CONNECT"), ("host", "h:443")];

        // Schemes: http and https in any case, others, not tokens - with and without an authority.
        foreach (string scheme in new[] { "http", "https", "HTTP", "Https", "hTtPs", "httpx", "htt", "ftp", "ws", "a+b-c.d", "h@", "h p", "" })
        {
            yield return With(Get, 1, (":scheme", scheme));
            yield return With(With(Get, 1, (":scheme", scheme)), 3, null);
            yield return [.. With(With(Get, 1, (":scheme", scheme)), 3, null), ("host", "h")];
        }

        // Authorities and Hosts: every form AuthorityTests holds, alone, together, alike or not.
        foreach (string authority in AuthorityTests.Authorities.Select(row => row.Data.Item1))
        {
            yield return With(Get, 3, (":authority", authority));
            yield return [.. With(Get, 3, null), ("host", authority)];
            yield return [.. Get, ("host", authority)];
        }

        foreach ((string authority, string host) in new[] { ("example.com", "example.com"), ("example.com", "EXAMPLE.com"),
            ("Example.COM", "example.com"), ("example.com", "example.org"), ("example.com", "example.co"), ("example.com", "example.com:443"),
            ("h:80", "h:80"), ("h:80", "h:8o"), ("a-b", "a_b"), ("a.b", "a,b"), ("h", ""), ("", "h"), ("u@h", "h"), ("h", "u@h") })
        {
            yield return [.. With(Get, 3, (":authority", authority)), ("host", host)];
        }

        yield return [.. With(Get, 3, null), ("host", "")];
        yield return [.. With(Get, 3, null), ("host", ""), ("host", "h")];
        yield return [.. With(Get, 3, null), ("host", "h"), ("host", "")];
        yield return [.. With(Get, 3, null), ("host", "h"), ("host", "h")];
        yield return [.. Get, ("host", ""), ("content-length", "x")];
        yield return [.. Get, ("content-length", "x"), ("host", "")];
        yield return [.. With(With(Get, 1, (":scheme", "http")), 3, null), ("host", ""), ("accept", "a")];

        // Paths: every percent-encoding place, octets a target may not hold, at lengths crossing v2's 16-octet steps.
        for (int length = 2; length <= 40; length++)
        {
            string clean = "/" + string.Concat(Enumerable.Range(1, length - 1).Select(i => (char)('a' + i % 26)));
            yield return With(Get, 2, (":path", clean));
            for (int at = 1; at < length; at += length < 20 ? 1 : 3)
            {
                foreach (string encoding in new[] { "%2F", "%zz", "%g1", "%A" })
                {
                    yield return With(Get, 2, (":path", (clean[..at] + encoding + clean[at..])[..length]));
                }

                foreach (char flaw in new[] { ' ', '"', '<', '\\', '^', '`', '{', '|', '}', '\x7f', '\x80', '\xff', '#' })
                {
                    yield return With(Get, 2, (":path", clean[..at] + flaw + clean[(at + 1)..]));
                }
            }
        }

        // Field names: every flaw at every place of names of 1 to 40 octets; an empty name.
        for (int length = 1; length <= 40; length++)
        {
            string clean = string.Concat(Enumerable.Range(0, length).Select(i => (char)('a' + i % 26)));
            yield return [.. Get, (clean, "v")];
            for (int at = 0; at < length; at += length < 20 ? 1 : 3)
            {
                foreach (char flaw in new[] { 'A', 'Z', '@', ' ', '\x7f', '\x80', ':', '\x00' })
                {
                    yield return [.. Get, (clean[..at] + flaw + clean[(at + 1)..], "v")];
                }
            }
        }

        yield return [.. Get, ("", "v")];
        yield return [.. Get, ("", "")];

        // Field values: CTLs and whitespace at each place, obs-text, empty - for a regular field and a pseudo-field.
        for (int length = 1; length <= 40; length++)
        {
            string clean = string.Concat(Enumerable.Range(0, length).Select(i => (char)('a' + i % 26)));
            yield return [.. Get, ("x-v", clean)];
            for (int at = 0; at < length; at += length < 20 ? 1 : 3)
            {
                foreach (char flaw in new[] { '\x00', '\x01', '\t', '\n', '\r', ' ', '\x1f', '\x7f', '\x80', '\xff' })
                {
                    string value = clean[..at] + flaw + clean[(at + 1)..];
                    yield return [.. Get, ("x-v", value)];
                    yield return With(Get, 3, (":authority", value));
                }
            }
        }

        yield return [.. Get, ("x-v", "")];
        // Connection-specific fields, TE's one value, Expect's.
        foreach (string name in new[] { "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" })
        {
            yield return [.. Get, (name, "x")];
            yield return [.. Get, (name, "")];
        }

        foreach (string te in new[] { "trailers", "TRAILERS", "Trailers", "trailer", "trailers,gzip", "gzip", "", "trailerz", "trailers " })
        {
            yield return [.. Get, ("te", te)];
        }

        foreach (string expect in new[] { "100-continue", "100-Continue", "100-CONTINUE", "100-continu", "100-continuex", "", "200-ok" })
        {
            yield return [.. Get, ("expect", expect)];
        }

        // Content-Length: 1*DIGIT to 2^63 - 1, repeated alike or not.
        foreach (string length in new[] { "0", "1", "42", "9223372036854775807", "09223372036854775807", "9223372036854775808",
            "9223372036854775810", "92233720368547758070", "99999999999999999999", "", "-1", "+1", "1 ", "0x10", "1,1", "\x31\x00" })
        {
            yield return [.. Get, ("content-length", length)];
        }

        yield return [.. Get, ("content-length", "5"), ("content-length", "5")];
        yield return [.. Get, ("content-length", "5"), ("content-length", "6")];
        yield return [.. Get, ("content-length", "5"), ("content-length", "05")];
        // A request with many regular fields, known and not: every id set.
        yield return [.. Get, ("accept", "*/*"), ("accept-encoding", "gzip"), ("cookie", "a=b"), ("cookie", "c=d"), ("user-agent", "t"),
            ("x-custom", "y"), ("if-none-match", "\"e\""), ("referer", "https://e/"), ("content-type", "text/plain")];
    }

    /// <summary>Every request of the corpus gets HTTP/3's answer derived from HTTP/2's: the same result and error and
    /// the same request view at version 30, apart from HTTP/3's own two rules. (M4 step 12a) Among them RFC 9114 10.3's
    /// two (a field name of any flaw, a value of a character it may not hold: malformed) and 4.1-11's (a Transfer-Encoding
    /// field, with the other connection-specific ones: malformed), and 4.3.1's empty :path (an https request's:
    /// refused).</summary>
    [Fact]
    [Requirement("RFC9114-10.3-1", "RFC9114-10.3-2", "RFC9114-4.1-11", "RFC9114-4.3.1-2.16.1#1")]
    [Requirement("RFC9114-4.2-2#2", "RFC9114-4.2-3#2", "RFC9114-4.2-4#2", "RFC9114-4.3-3#2", "RFC9114-4.3-3#4", "RFC9114-4.3-4#2",
        "RFC9114-4.3.1-3", "RFC9114-4.3.1-2.10.1", "RFC9114-4.3.1-2.16.1#2", "RFC9114-4.4-3", "RFC9114-4.1.2-4#2")]
    public void AnswersEveryRequestAsHttp2DoesButForItsOwnRules()
    {
        Platform.RequireLinuxX64();
        int cases = 0, refused = 0;
        foreach ((string, string)[] fields in Corpus())
        {
            View expected = Http3Expected(fields);
            View actual = Call(&Native.H3Request, fields);
            Assert.True(expected == actual, $"[{string.Join(", ", fields.Select(f => $"{f.Item1}: {Escape(f.Item2)}"))}]\n expected {expected}\n actual   {actual}");
            cases++;
            refused += actual.Result != 0 ? 1 : 0;
        }

        Assert.InRange(cases, 4000, 100000);
        Assert.InRange(refused, cases / 4, cases - 100);     // both ways, in strength
        output.WriteLine($"the corpus: {cases} requests, {refused} refused");
    }

    /// <summary>A trailer section gets HTTP/2's answer: no pseudo-field, names and values as in the header section,
    /// every record flagged TRAILER with its id - the same result and the same records.</summary>
    [Fact]
    [Requirement("RFC9114-4.3-3#3", "RFC9114-4.2-2#2")]
    public void ChecksTrailersAsHttp2Does()
    {
        Platform.RequireLinuxX64();
        int cases = 0;
        foreach ((string, string)[] request in Corpus())
        {
            (string, string)[] fields = [.. request.Where(f => f.Item1.Length == 0 || f.Item1[0] != ':')];
            (int, string) Trailers(delegate*<HttpField*, uint, int> function, (string, string)[] list)
            {
                using NativeFields native = new(list);
                int result = function(native.Pointer, native.Count);
                return (result, string.Join(",", Enumerable.Range(0, (int)native.Count).Select(i => $"{native.Pointer[i].Id}/{native.Pointer[i].Flags}")));
            }

            foreach ((string, string)[] list in new[] { fields, [.. fields, (":method", "GET")], [(":path", "/"), .. fields] })
            {
                Assert.Equal(Trailers(&Native.H2Trailers, list), Trailers(&Native.H3Trailers, list));
                cases++;
            }
        }

        Assert.Equal(-(int)ParseError.H2Pseudo, Trailers3([("x-t", "1"), (":status", "200")]));
        Assert.Equal(0, Trailers3([("x-t", "1"), ("grpc-status", "0")]));
        Assert.True(cases > 1000);
    }

    /// <summary>
    /// (M5's client, C5) A connection-specific field makes a message malformed wherever it stands in it, so in its trailer section too, in either version (an HTTP/1.1 hop would write it behind its last chunk and mean it); TE is one but as
    /// "trailers", in any case of its letters. Until 2026-12-25 only a head's were looked at.
    /// </summary>
    /// <param name="name">The field.</param>
    /// <param name="value">Its value.</param>
    /// <param name="refused">Whether the section is.</param>
    [Theory]
    [InlineData("connection", "close", true)]
    [InlineData("keep-alive", "timeout=5", true)]
    [InlineData("proxy-connection", "keep-alive", true)]
    [InlineData("transfer-encoding", "chunked", true)]
    [InlineData("upgrade", "h2c", true)]
    [InlineData("te", "gzip", true)]
    [InlineData("te", "", true)]
    [InlineData("te", "trailers", false)]
    [InlineData("te", "Trailers", false)]
    [InlineData("content-length", "5", false)]
    [InlineData("trailer", "x-t", false)]
    [Requirement("RFC9113-8.2.2-1#2", "RFC9113-8.2.2-2#2", "RFC9114-4.2-3#2", "RFC9114-4.2-4#2")]
    public void RefusesTrailersThatSpeakOfTheConnection(string name, string value, bool refused)
    {
        Platform.RequireLinuxX64();
        foreach (delegate*<HttpField*, uint, int> trailers in new delegate*<HttpField*, uint, int>[] { &Native.H2Trailers, &Native.H3Trailers })
        {
            foreach ((string, string)[] list in new (string, string)[][] { [(name, value)], [("x-t", "1"), (name, value), ("grpc-status", "0")] })
            {
                using NativeFields native = new(list);
                Assert.Equal(refused ? -(int)ParseError.H2ConnectionField : 0, trailers(native.Pointer, native.Count));
            }
        }
    }

    /// <summary>A request whose :scheme is http or https - in any case - names its authority, by :authority or Host, or
    /// is malformed in HTTP/3 (missing); another scheme may lack one, and HTTP/2's copy, which states no such rule for a
    /// server, takes them all.</summary>
    /// <param name="scheme">The scheme.</param>
    /// <param name="mandatory">Whether it has a mandatory authority.</param>
    [Theory]
    [InlineData("http", true)]
    [InlineData("https", true)]
    [InlineData("HTTPS", true)]
    [InlineData("hTTp", true)]
    [InlineData("httpx", false)]
    [InlineData("htt", false)]
    [InlineData("ftp", false)]
    [InlineData("hxxps", false)]
    [InlineData("https1", false)]
    [Requirement("RFC9114-4.3.1-4#1")]
    public void RequiresAnAuthorityWhereTheSchemeHasOne(string scheme, bool mandatory)
    {
        Platform.RequireLinuxX64();
        (string, string)[] none = [(":method", "GET"), (":scheme", scheme), (":path", "/")];
        Assert.Equal(mandatory ? -(int)ParseError.H2Missing : 0, Call(&Native.H3Request, none).Result);
        Assert.Equal(0, Call(&Native.H2Request, none).Result);
        Assert.Equal(0, Call(&Native.H3Request, [.. none, (":authority", "h")]).Result);
        View host = Call(&Native.H3Request, [.. none, ("host", "h:8")]);
        Assert.Equal((0, "h:8", (byte)30), (host.Result, host.Authority, host.Version));
        (string, string)[] options = [(":method", "OPTIONS"), (":scheme", scheme), (":path", "*")];
        Assert.Equal(mandatory ? -(int)ParseError.H2Missing : 0, Call(&Native.H3Request, options).Result);
    }

    /// <summary>An authority present is not empty: :authority empty is malformed in both versions, and a Host empty
    /// in HTTP/3 - with :authority or without - though HTTP/2 keeps HTTP/1.1's reading of an empty Host when it stands
    /// alone; and when both are present they name the same authority, a host's letters in either case.</summary>
    [Fact]
    [Requirement("RFC9114-4.3.1-4#2", "RFC9114-4.3.1-4#3")]
    public void RefusesAnEmptyAuthorityAndOneThatDisagrees()
    {
        Platform.RequireLinuxX64();
        (string, string)[] noAuthority = [(":method", "GET"), (":scheme", "ftp"), (":path", "/")];
        Assert.Equal(-(int)ParseError.HostInvalid, Call(&Native.H3Request, [.. noAuthority, ("host", "")]).Result);
        Assert.Equal(0, Call(&Native.H2Request, [.. noAuthority, ("host", "")]).Result);
        Assert.Equal(-(int)ParseError.HostInvalid, Call(&Native.H3Request, [.. Get, ("host", "")]).Result);
        Assert.Equal(-(int)ParseError.H2Authority, Call(&Native.H3Request, With(Get, 3, (":authority", ""))).Result);
        Assert.Equal(0, Call(&Native.H3Request, [.. Get, ("host", "EXAMPLE.Com")]).Result);
        Assert.Equal(-(int)ParseError.H2Authority, Call(&Native.H3Request, [.. Get, ("host", "example.org")]).Result);
        Assert.Equal(-(int)ParseError.H2Authority, Call(&Native.H3Request, [.. Get, ("host", "example.com:443")]).Result);
    }

    /// <summary>HTTP/3's request view is HTTP/2's at version 30: method, target and its form, authority, scheme, flags,
    /// content length, the regular fields after the pseudo-fields, each record's id.</summary>
    [Fact]
    [Requirement("RFC9114-4.3.1-3")]
    public void FillsTheRequestViewAtVersion30()
    {
        Platform.RequireLinuxX64();
        View view = Call(&Native.H3Request, [.. Get, ("content-length", "12"), ("te", "trailers"), ("expect", "100-continue"), ("x-a", "b")]);
        Assert.Equal(0, view.Result);
        Assert.Equal((byte)30, view.Version);
        Assert.Equal(("GET", "/index.html?q=1", "example.com", "https", 12ul), (view.Method, view.Target, view.Authority, view.Scheme, view.ContentLength));
        Assert.Equal((4L, 4u), (view.FieldsAt, view.FieldCount));
        Assert.Equal(Call(&Native.H2Request, [.. Get, ("content-length", "12"), ("te", "trailers"), ("expect", "100-continue"), ("x-a", "b")])
            with { Version = 30 }, view);
    }

    /// <summary>httpasm_h3_trailers' answer for a list.</summary>
    /// <param name="fields">The trailer fields.</param>
    /// <returns>Its result.</returns>
    private static int Trailers3((string, string)[] fields)
    {
        using NativeFields native = new(fields);
        return Native.H3Trailers(native.Pointer, native.Count);
    }

    /// <summary>A value with its control octets shown, for a failure's message.</summary>
    /// <param name="value">The value.</param>
    /// <returns>Printable text.</returns>
    private static string Escape(string value) => string.Concat(value.Select(c => c is < ' ' or >= '\x7f' ? $"\\x{(int)c:x2}" : c.ToString()));
}
