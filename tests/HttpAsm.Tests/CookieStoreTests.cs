using System.Runtime.CompilerServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The cookie store (src/HttpAsm/cookies.asm): RFC 6265's storage model (5.3) and its Cookie header (5.4), and what httpasm.h
/// adds to them. Each rule is held to explicit values and to <see cref="CookieModel.Store"/>, the RFC's steps over a list in C#, which is
/// given every call beside it; then random sequences of calls to both; then the 217 cases of the RFC's own author; then many threads at
/// once, whose every answer must be one state of the store.
/// </summary>
public sealed class CookieStoreTests
{
    /// <summary>-EINVAL: the caller's mistake.</summary>
    private const int Einval = -22;

    /// <summary>A store and the model of it, given the same calls, each answer compared.</summary>
    /// <param name="maxCookies">As many are kept; 0: the default.</param>
    /// <param name="maxPerDomain">As many of one domain; 0: the default.</param>
    /// <param name="maxOctets">Their size; 0: the default.</param>
    /// <param name="isSuffix">Which domains are public suffixes.</param>
    private sealed class Pair(int maxCookies = 0, int maxPerDomain = 0, int maxOctets = 0, Func<string, bool>? isSuffix = null) : IDisposable
    {
        /// <summary>The store.</summary>
        public CookieStore Store { get; } = new((uint)maxCookies, (uint)maxPerDomain, (uint)maxOctets, isSuffix);

        /// <summary>The model.</summary>
        public CookieModel.Store Model { get; } = new(maxCookies == 0 ? 3000 : maxCookies, maxPerDomain == 0 ? 180 : maxPerDomain, maxOctets == 0 ? 4096 : maxOctets, isSuffix);

        /// <summary>One Set-Cookie value.</summary>
        /// <param name="uri">The request's URI.</param>
        /// <param name="value">The value.</param>
        /// <param name="now">The time.</param>
        /// <returns>What became of it.</returns>
        public SetCookieAnswer Receive(string uri, string value, long now = 0)
        {
            SetCookieAnswer expected = Model.Receive(uri, value, now), answer = Store.Receive(uri, value, now);
            Assert.True(expected == answer, $"{uri} at {now}: \"{value}\" was {answer}, not {expected}");
            return answer;
        }

        /// <summary>A request's Cookie value.</summary>
        /// <param name="uri">The request's URI.</param>
        /// <param name="now">The time.</param>
        /// <returns>The value; empty: there is none.</returns>
        public string Write(string uri, long now = 0)
        {
            string expected = Model.Write(uri, now), written = Store.Write(uri, now);
            Assert.True(expected == written, $"{uri} at {now}: \"{written}\", not \"{expected}\"");
            return written;
        }

        /// <summary>A cookie of the program's own.</summary>
        /// <param name="cookie">The cookie.</param>
        /// <param name="now">The time.</param>
        /// <returns>What became of it.</returns>
        public SetCookieAnswer Set(KeptCookie cookie, long now = 0)
        {
            SetCookieAnswer expected = Model.Set(cookie, now), answer = Store.Set(cookie, now);
            Assert.True(expected == answer, $"{cookie} at {now} was {answer}, not {expected}");
            return answer;
        }

        /// <summary>A cookie taken out.</summary>
        /// <param name="name">Its name.</param>
        /// <param name="domain">Its domain.</param>
        /// <param name="path">Its path.</param>
        /// <returns>Whether there was one.</returns>
        public bool Remove(string name, string domain, string path = "")
        {
            bool expected = Model.Remove(name, domain, path);
            Assert.Equal(expected, Store.Remove(name, domain, path));
            return expected;
        }

        /// <summary>All of them, or the session's, taken out.</summary>
        /// <param name="flags">0 or 1.</param>
        /// <returns>How many went.</returns>
        public int Clear(uint flags = 0)
        {
            int expected = Model.Clear(flags);
            Assert.Equal(expected, Store.Clear(flags));
            return expected;
        }

        /// <summary>What is kept.</summary>
        /// <param name="uri">The request whose cookies are asked for; null: all.</param>
        /// <param name="now">The time.</param>
        /// <returns>The cookies.</returns>
        public List<KeptCookie> List(string? uri = null, long now = 0)
        {
            List<KeptCookie> expected = Model.List(uri, now), listed = Store.List(uri, now);
            Assert.Equal(expected, listed);
            Assert.Equal((uint)Model.Count, Store.Count);
            if (uri is null)
            {
                // The store's own count of its Secure ones: did it say none while there is one, http could put a cookie before that one; and did it never come down to none, each Set-Cookie over http would cost a search.
                Assert.Equal(expected.Count(c => (c.Flags & CookieFlags.Secure) != 0), SecureOnes(Store));
            }

            return listed;
        }

        /// <summary>The store goes.</summary>
        public void Dispose() => Store.Dispose();
    }

    /// <summary>The structures are the sizes the header gives them, in .NET's copies too.</summary>
    [Fact]
    public void SizesItsStructuresAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((40u, 80u, 32u), (Native.StructSize(CookieRequest.StructId), Native.StructSize(NativeCookie.StructId), Native.StructSize(CookiesOptions.StructId)));
        Assert.Equal((40, 80, 32), (Unsafe.SizeOf<CookieRequest>(), Unsafe.SizeOf<NativeCookie>(), Unsafe.SizeOf<CookiesOptions>()));
    }

    /// <summary>
    /// The RFC author's own suite, case by case as its server runs it: the cookies come with the answer for /cookie-parser at home.example.org, on
    /// a day of 2011, and the next request - for /cookie-parser-result, or where the case's Location says - carries exactly the Cookie value
    /// that is expected, none where none is.
    /// </summary>
    [Fact]
    [Requirement("RFC6265-1-p6", "RFC6265-5.2-p2", "RFC6265-5.2-p4", "RFC6265-5.2-p14", "RFC6265-5.3-p2", "RFC6265-5.4-p5", "RFC6265-5.4-p15")]
    public void PassesTheAuthorsSuite()
    {
        Platform.RequireLinuxX64();
        List<HttpState.Case> cases = HttpState.Cases();
        const long now = 1303776000000;                                     // 2011-04-26: the suite's dates lie on both sides of it
        var failures = new List<string>();
        foreach (HttpState.Case one in cases)
        {
            using var store = new CookieStore();
            foreach (string value in one.SetCookies)
            {
                store.Receive($"http://home.example.org/cookie-parser?{one.Name}", value, now);
            }

            string next = one.Location ?? $"/cookie-parser-result?{one.Name}";
            string written = store.Write(next.StartsWith('/') ? $"http://home.example.org{next}" : next.Replace(":8888", "", StringComparison.Ordinal), now + 1000);
            if (written != one.Cookie)
            {
                failures.Add($"{one.Name}: \"{written}\", not \"{one.Cookie}\"");
            }
        }

        Assert.True(failures.Count == 0, string.Join('\n', failures));
        Assert.Equal(217, cases.Count);
    }

    // ---- whose a cookie is ------------------------------------------------------------------------------------

    /// <summary>A Set-Cookie value's Domain, what becomes of it, and the hosts of <see cref="Hosts"/> that are sent the cookie then.</summary>
    public static TheoryData<string, string?, int, string> Domains => new()
    {
        // none: the host alone (5.3's step 6)
        { "www.a.example", null, 0, "www.a.example" },
        { "WWW.A.example", null, 0, "www.a.example" },
        { "a.example", null, 0, "a.example" },
        { "example", null, 0, "example" },
        { "10.0.0.1", null, 0, "10.0.0.1" },
        { "[::1]", null, 0, "[::1]" },
        // its own, or one above it: that one and everything below
        { "www.a.example", "www.a.example", 0, "www.a.example x.www.a.example" },
        { "www.a.example", "a.example", 0, "a.example www.a.example x.www.a.example b.a.example" },
        { "www.a.example", ".A.Example", 0, "a.example www.a.example x.www.a.example b.a.example" },
        { "x.www.a.example", "a.example", 0, "a.example www.a.example x.www.a.example b.a.example" },
        { "a.example.", "a.example.", 0, "a.example." },
        { "10.0.0.1", "10.0.0.1", 0, "10.0.0.1" },
        // one below it, beside it, or that only ends alike: none
        { "a.example", "www.a.example", 5, "" },
        { "b.a.example", "www.a.example", 5, "" },
        { "aa.example", "a.example", 5, "" },
        { "a.example", "a.example.", 5, "" },
        { "a.example.", "a.example", 5, "" },
        { "a.example", "a.example2", 5, "" },
        { "a.example", "..a.example", 5, "" },
        { "a.example", "a.example:80", 5, "" },
        // above an address there is nothing
        { "10.0.0.1", "0.0.1", 5, "" },
        { "10.0.0.1", "0.1", 5, "" },
        // one label is a public suffix, but for the host that it is, which keeps the cookie to itself (step 5)
        { "a.example", "example", 6, "" },
        { "a.example", ".example", 6, "" },
        { "a.example", "com", 6, "" },
        { "a.example.", "example.", 6, "" },
        { "10.0.0.1", "1", 6, "" },
        { "example", "example", 0, "example" },
        { "example", ".EXAMPLE", 0, "example" },
        { "example", "elpmaxe", 6, "" },
        { "[::1]", "[::1]", 0, "[::1]" },
        // and so is what the caller says is one (here b.a.example)
        { "b.a.example", "b.a.example", 0, "b.a.example" },
        { "x.b.a.example", "b.a.example", 6, "" },
        { "x.b.a.example", "a.example", 0, "a.example www.a.example x.www.a.example b.a.example" },
    };

    /// <summary>The hosts a cookie might be sent to.</summary>
    private static readonly string[] Hosts = ["example", "a.example", "www.a.example", "x.www.a.example", "b.a.example", "aa.example", "a.example.", "b.example", "10.0.0.1", "0.0.1", "x.10.0.0.1", "[::1]"];

    /// <summary>A cookie goes back to the host it came from, or to the domain it names and what lies below it, and to nobody else; it cannot
    /// name a domain that is not its own, nor one that everybody shares.</summary>
    /// <param name="host">The host it comes from.</param>
    /// <param name="domain">Its Domain, or null.</param>
    /// <param name="answer">The <see cref="SetCookieAnswer"/>.</param>
    /// <param name="sent">The hosts it is sent to then, of <see cref="Hosts"/>.</param>
    [Theory]
    [MemberData(nameof(Domains))]
    [Requirement("RFC6265-5.3-p2", "RFC6265-5.4-p5")]
    public void SendsACookieToItsDomainAlone(string host, string? domain, int answer, string sent)
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair(isSuffix: d => d == "b.a.example");
        Assert.Equal((SetCookieAnswer)answer, pair.Receive($"http://{host}/", "a=b" + (domain is null ? "" : $"; Domain={domain}")));
        Assert.Equal(sent, string.Join(' ', Hosts.Where(h => pair.Write($"http://{h}/") == "a=b")));
        List<KeptCookie> kept = pair.List();
        Assert.Equal(sent.Length == 0 ? 0 : 1, kept.Count);
        if (sent.Length > 0)
        {
            Assert.Equal(!sent.Contains(' ') && domain is null or "example" or ".EXAMPLE" or "[::1]" or "b.a.example", kept[0].Flags.HasFlag(CookieFlags.HostOnly));
        }
    }

    /// <summary>The caller's list is asked about names of several labels that cover the host, in lower case and without a "." before them - never about
    /// one label, an address, or a domain that is refused anyway.</summary>
    [Fact]
    [Requirement("RFC6265-5.3-p2")]
    public void AsksTheCallerAboutSuffixes()
    {
        Platform.RequireLinuxX64();
        var asked = new List<string>();
        using var store = new CookieStore(isSuffix: d =>
        {
            asked.Add(d);
            return d == "co.example";
        });
        Assert.Equal(SetCookieAnswer.PublicSuffix, store.Receive("http://a.co.example/", "a=b; Domain=.CO.Example"));
        Assert.Equal(SetCookieAnswer.Kept, store.Receive("http://co.example/", "a=b; Domain=co.example"));
        Assert.Equal(SetCookieAnswer.Kept, store.Receive("http://b.a.co.example/", "a=b; Domain=a.co.example"));
        Assert.Equal(["co.example", "co.example", "a.co.example"], asked);
        store.Receive("http://a.co.example/", "a=b");
        store.Receive("http://a.co.example/", "a=b; Domain=example");
        store.Receive("http://a.co.example/", "a=b; Domain=b.co.example");
        store.Receive("http://10.0.0.1/", "a=b; Domain=10.0.0.1");
        store.Receive("http://a.co.example/", "a; Domain=co.example");
        Assert.Equal(3, asked.Count);
    }

    /// <summary>
    /// A host may be an absolute name ("a.co.example."), and a domain above it is one then, too. The caller's list writes no such name, so it is asked without the trailing ".": asked about "co.example." it would say no, and any server under it that is
    /// reached by its absolute name - a redirect of its own is enough - would set a cookie for all the others.
    /// </summary>
    [Fact]
    [Requirement("RFC6265-5.3-p2")]
    public void AsksAboutAnAbsoluteSuffixWithoutItsDot()
    {
        Platform.RequireLinuxX64();
        var asked = new List<string>();
        using var pair = new Pair(isSuffix: d =>
        {
            asked.Add(d);
            return d == "co.example";
        });
        Assert.Equal(SetCookieAnswer.PublicSuffix, pair.Receive("http://a.co.example./", "a=b; Domain=co.example."));
        Assert.Equal("", pair.Write("http://b.co.example./"));
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://b.a.co.example./", "a=b; Domain=.A.CO.Example."));
        Assert.Equal(("a=b", ""), (pair.Write("http://c.a.co.example./"), pair.Write("http://c.a.co.example/")));
        // the host that is the suffix itself keeps its cookie, for itself alone
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://co.example./", "c=d; Domain=co.example."));
        Assert.Equal(("c=d", ""), (pair.Write("http://co.example./"), pair.Write("http://b.co.example./")));
        Assert.Equal(["a.co.example", "co.example"], asked.Distinct().Order(StringComparer.Ordinal));
    }

    /// <summary>
    /// Where a cookie is sent by its path (5.1.4, 5.4's step 1): the one it names, else the default-path of the request that brought it; the same path,
    /// one below it, and never one that only begins alike; a request's query is no part of its path.
    /// </summary>
    [Fact]
    [Requirement("RFC6265-5.1.4-p1", "RFC6265-5.4-p5")]
    public void SendsACookieBelowItsPathAlone()
    {
        Platform.RequireLinuxX64();
        string[] targets = ["", "/", "/x", "/x/", "/x/y", "/x/y/z", "/xy", "/x?y", "/?/x", "/X", "/x%2Fy", "*"];
        foreach ((string target, string? path, string kept, string sent) in new[]
        {
            ("/", null, "/", string.Join('|', targets)),
            ("", null, "/", string.Join('|', targets)),
            ("*", null, "/", string.Join('|', targets)),
            ("/x", null, "/", string.Join('|', targets)),
            ("/x/", null, "/x", "/x|/x/|/x/y|/x/y/z|/x?y"),
            ("/x/y?/z/", null, "/x", "/x|/x/|/x/y|/x/y/z|/x?y"),
            ("/x/y/", null, "/x/y", "/x/y|/x/y/z"),
            ("/x/", "/", "/", string.Join('|', targets)),
            ("/x/", "y", "/x", "/x|/x/|/x/y|/x/y/z|/x?y"),
            ("/", "/x", "/x", "/x|/x/|/x/y|/x/y/z|/x?y"),
            ("/", "/x/", "/x/", "/x/|/x/y|/x/y/z"),
            ("/", "/x/y/z", "/x/y/z", "/x/y/z"),
            ("/", "/x/y/z/", "/x/y/z/", ""),
            ("/", "/x?y", "/x?y", ""),
        })
        {
            using var pair = new Pair();
            Assert.Equal(SetCookieAnswer.Kept, pair.Receive($"http://a.example{target}", "a=b" + (path is null ? "" : $"; Path={path}")));
            Assert.Equal(kept, Assert.Single(pair.List()).Path);
            Assert.Equal(sent, string.Join('|', targets.Where(t => pair.Write($"http://a.example{t}") == "a=b")));
        }
    }

    /// <summary>A Secure cookie goes over https alone, and is taken from there alone; one that is not Secure goes both ways.</summary>
    [Fact]
    [Requirement("RFC6265-5.3-p3", "RFC6265-5.4-p5")]
    public void KeepsSecureCookiesToHttps()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair();
        Assert.Equal(SetCookieAnswer.Insecure, pair.Receive("http://a.example/", "a=1; Secure"));
        Assert.Empty(pair.List());
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("https://a.example/", "a=1; Secure"));
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("https://a.example/", "b=2"));
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://a.example/", "c=3"));
        Assert.Equal("a=1; b=2; c=3", pair.Write("https://a.example/"));
        Assert.Equal("b=2; c=3", pair.Write("http://a.example/"));
    }

    /// <summary>
    /// What came in the clear cannot stand in for a Secure cookie of its name (the draft's 5.7, step 16): not where both would be sent, whichever of the
    /// two domains covers the other, on the Secure one's path or below it - and it can everywhere else. An expired one takes nothing away either.
    /// </summary>
    [Fact]
    [Requirement("RFC6265-5.3-p3")]
    public void LetsNothingFromHttpShadowASecureCookie()
    {
        Platform.RequireLinuxX64();
        foreach ((string secure, string clear, SetCookieAnswer answer) in new[]
        {
            ("https://a.example/ n=1; Secure", "http://a.example/ n=2", SetCookieAnswer.Shadows),
            ("https://a.example/ n=1; Secure", "http://a.example/ n=2; Max-Age=0", SetCookieAnswer.Shadows),
            ("https://a.example/ n=1; Secure", "http://a.example/ n=2; Path=/x", SetCookieAnswer.Shadows),
            ("https://a.example/ n=1; Secure; Path=/x", "http://a.example/ n=2; Path=/x/y", SetCookieAnswer.Shadows),
            ("https://a.example/ n=1; Secure; Path=/x", "http://a.example/ n=2; Path=/x", SetCookieAnswer.Shadows),
            ("https://a.example/ n=1; Secure; Path=/x", "http://a.example/ n=2", SetCookieAnswer.Kept),
            ("https://a.example/ n=1; Secure; Path=/x", "http://a.example/ n=2; Path=/xy", SetCookieAnswer.Kept),
            ("https://a.example/ n=1; Secure; Domain=a.example", "http://www.a.example/ n=2", SetCookieAnswer.Shadows),
            ("https://www.a.example/ n=1; Secure", "http://a.example/ n=2; Domain=a.example", SetCookieAnswer.Shadows),
            ("https://www.a.example/ n=1; Secure", "http://b.a.example/ n=2", SetCookieAnswer.Kept),
            ("https://a.example/ n=1; Secure", "http://a.example/ N=2", SetCookieAnswer.Kept),
            ("https://a.example/ n=1; Secure", "http://a.example/ nn=2", SetCookieAnswer.Kept),
            ("https://a.example/ n=1; Secure", "https://a.example/ n=2", SetCookieAnswer.Kept),
            ("https://a.example/ n=1", "http://a.example/ n=2", SetCookieAnswer.Kept),
            ("https://10.0.0.1/ n=1; Secure", "http://10.0.0.1/ n=2", SetCookieAnswer.Shadows),
        })
        {
            using var pair = new Pair();
            Assert.Equal(SetCookieAnswer.Kept, pair.Receive("https://b.example/", "n=0"));
            Assert.Equal(SetCookieAnswer.Kept, pair.Receive(secure[..secure.IndexOf(' ')], secure[(secure.IndexOf(' ') + 1)..]));
            Assert.Equal(answer, pair.Receive(clear[..clear.IndexOf(' ')], clear[(clear.IndexOf(' ') + 1)..]));
            Assert.Equal(answer == SetCookieAnswer.Shadows, pair.List().Any(c => c.Value == "1") && !pair.List().Any(c => c.Value == "2"));
        }

        // once the Secure one is gone, its place is free: expired, or taken out
        using var later = new Pair();
        later.Receive("https://a.example/", "n=1; Secure; Max-Age=10", 0);
        Assert.Equal(SetCookieAnswer.Shadows, later.Receive("http://a.example/", "n=2", 9_999));
        Assert.Equal(SetCookieAnswer.Kept, later.Receive("http://a.example/", "n=2", 10_000));
        later.Receive("https://a.example/", "n=1; Secure", 10_000);
        Assert.Equal(SetCookieAnswer.Shadows, later.Receive("http://a.example/", "n=2", 10_000));
        Assert.True(later.Remove("n", "a.example"));
        Assert.Equal(SetCookieAnswer.Kept, later.Receive("http://a.example/", "n=2", 10_000));
        // it guards its name whatever else goes: as many of others as there are Secure ones, which must not be counted for it
        using var among = new Pair();
        among.Receive("https://a.example/", "n=1; Secure");
        among.Receive("https://a.example/", "m=1; Secure");
        foreach (string other in new[] { "x", "y" })
        {
            among.Receive("http://a.example/", $"{other}=1");
            Assert.True(among.Remove(other, "a.example"));
        }

        Assert.Equal(SetCookieAnswer.Shadows, among.Receive("http://a.example/", "n=2"));
        // and a cookie that is replaced by one without Secure guards nothing any more
        later.Receive("https://a.example/", "n=1; Secure", 10_000);
        later.Receive("https://a.example/", "n=1", 10_000);
        Assert.Equal(SetCookieAnswer.Kept, later.Receive("http://a.example/", "n=2", 10_000));
    }

    /// <summary>
    /// A name that begins with "__Secure-" or "__Host-", in any case, is kept only when it is what it promises (the draft's 4.1.3 and 5.7, steps 20 and 21):
    /// Secure, and for "__Host-" the host's own, with an explicit Path of "/".
    /// </summary>
    [Fact]
    [Requirement("RFC6265-5.3-p3")]
    public void HoldsPrefixesToTheirPromise()
    {
        Platform.RequireLinuxX64();
        foreach ((string value, bool kept) in new[]
        {
            ("__Secure-a=1; Secure", true), ("__Secure-a=1; Secure; Domain=a.example", true), ("__Secure-a=1; Secure; Path=/x", true), ("__secure-a=1; Secure", true), ("__Secure-=1; Secure", true),
            ("__Secure-a=1", false), ("__SECURE-a=1", false), ("__secure-=1", false), ("__sEcUrE-a=1; HttpOnly", false),
            ("__Host-a=1; Secure; Path=/", true), ("__host-a=1; Path=/; Secure", true), ("__HOST-=1; Secure; Path=/", true),
            ("__Host-a=1; Path=/", false), ("__Host-=1; Path=/", false), ("__host-=1; Secure", false), ("__Host-a=1; Secure", false), ("__Host-a=1; Secure; Path=/x", false), ("__Host-a=1; Secure; Path=x", false),
            ("__Host-a=1; Secure; Path=/; Domain=www.a.example", false), ("__Host-a=1; Secure; Path=/; Domain=a.example", false), ("__hOsT-a=1; Secure; Path=/; Domain=a.example", false),
            ("__Host-a=1; Secure; Path=/; Domain=", true),
            // names that only look alike promise nothing
            ("__Secure=1", true), ("__Secur-a=1", true), ("__Securf-a=1", true), ("_Secure-a=1", true), ("a__Secure-a=1", true), ("__Secure_a=1", true), ("__\u0053\u0045cure+=1", true),
            ("__Host=1", true), ("__Hos-a=1", true), ("__Hosu-a=1", true), ("_Host-a=1", true), ("__Host_a=1", true), ("__Hast-a=1", true), ("--Host-a=1", true), ("__", false), ("__S=1", true), ("a=1", true),
            ("__se\u0043ure\u002da=1", false), ("__\u0073ec5re-a=1", true),
        })
        {
            foreach (string path in new[] { "/", "/x/y" })
            {
                using var pair = new Pair();
                SetCookieAnswer answer = pair.Receive($"https://www.a.example{path}", value);
                Assert.True(kept ? answer == SetCookieAnswer.Kept : answer is SetCookieAnswer.Prefix or SetCookieAnswer.Malformed, $"{value}: {answer}");
                Assert.Equal(kept ? 1 : 0, pair.List().Count);
            }
        }
    }

    // ---- when it comes and goes -------------------------------------------------------------------------------

    /// <summary>A cookie of the same name, domain and path takes the old one's place - its value, its lifetime and its flags, but the old one's creation-time, and so
    /// its place in the order (5.3's step 11) -; one that differs in any of the three is another cookie.</summary>
    [Fact]
    [Requirement("RFC6265-5.3-p2", "RFC6265-5.4-p15")]
    public void ReplacesACookieInItsPlace()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair();
        pair.Receive("http://www.a.example/", "a=1", 1000);
        pair.Receive("http://www.a.example/", "b=1", 2000);
        pair.Receive("http://www.a.example/", "a=2; HttpOnly; SameSite=Lax; Max-Age=100", 3000);
        Assert.Equal("a=2; b=1", pair.Write("http://www.a.example/", 4000));
        Assert.Equal(new KeptCookie("a", "2", "www.a.example", "/", CookieFlags.Persistent | CookieFlags.HttpOnly | CookieFlags.HostOnly | CookieFlags.Lax, 103_000, 1000, 4000), pair.List(null, 4000)[0]);
        // longer and shorter ones, in blocks of other sizes
        foreach (int length in new[] { 0, 30, 31, 32, 33, 100, 1000, 4000, 1, 200 })
        {
            pair.Receive("http://www.a.example/", $"a={new string('v', length)}", 5000);
            Assert.Equal($"a={new string('v', length)}; b=1", pair.Write("http://www.a.example/", 5000));
            Assert.Equal(1000, pair.List(null, 5000)[0].Created);
        }

        // another path, another domain, another name
        pair.Receive("http://www.a.example/", "a=3; Path=/x", 6000);
        pair.Receive("http://www.a.example/", "a=4; Domain=a.example", 6000);
        pair.Receive("http://www.a.example/", "A=5", 6000);
        Assert.Equal($"a=3; a={new string('v', 200)}; b=1; a=4; A=5", pair.Write("http://www.a.example/x", 6000));
        // a Domain that is the host itself is the same domain, host-only or not (5.3 compares the domain alone)
        pair.Receive("http://www.a.example/", "a=6; Domain=www.a.example", 7000);
        Assert.Equal("a=6; b=1; a=4; A=5", pair.Write("http://www.a.example/", 7000));
        Assert.Equal("a=6; a=4", pair.Write("http://x.www.a.example/", 7000));
        Assert.Equal(5, pair.List(null, 7000).Count);
    }

    /// <summary>The order of 5.4's step 2: longer paths first, among equals the ones created earlier - whichever of the request's domains each is of.</summary>
    [Fact]
    [Requirement("RFC6265-5.4-p5", "RFC6265-5.4-p15")]
    public void SendsLongerPathsAndOlderCookiesFirst()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair();
        string[] domains = ["", "; Domain=c.b.a.example", "; Domain=b.a.example", "; Domain=a.example"], paths = ["/", "/x", "/x/", "/x/y", "/y"];
        var random = new Random(54);
        int number = 0;
        foreach ((string domain, string path) in domains.SelectMany(d => paths.SelectMany(p => Enumerable.Repeat((d, p), 3))).OrderBy(_ => random.Next()))
        {
            pair.Receive("http://c.b.a.example/", $"n{number++}=v; Path={path}{domain}", number / 3);
        }

        Assert.Equal(48, pair.Write("http://c.b.a.example/x/y", 100).Split("; ").Length);
        Assert.Equal(24, pair.Write("http://c.b.a.example/y", 100).Split("; ").Length);
        Assert.Equal(12, pair.Write("http://c.b.a.example/", 100).Split("; ").Length);
        Assert.Equal(6, pair.Write("http://b.a.example/", 100).Split("; ").Length);
        Assert.Equal(9, pair.Write("http://a.example/x/z", 100).Split("; ").Length);
        Assert.Equal(60, pair.List(null, 100).Count);
    }

    /// <summary>
    /// A cookie is over at its expiry-time, to the ms: gone from what is sent, and from the store, the first time anybody comes with a time past it, be it for
    /// another host (5.3: "MUST evict all expired cookies"); Max-Age counts from when it came, and weighs more than Expires.
    /// </summary>
    [Fact]
    [Requirement("RFC6265-5.2.1-p1", "RFC6265-5.2.2-p1", "RFC6265-5.3-p2", "RFC6265-5.3-p44")]
    public void ForgetsWhatIsOver()
    {
        Platform.RequireLinuxX64();
        const long start = 784111777000;                                    // 1994-11-06T08:49:37Z
        using var pair = new Pair();
        pair.Receive("http://a.example/", "a=1; Max-Age=10", start);
        pair.Receive("http://a.example/", "b=2; Expires=Sun, 06 Nov 1994 08:49:57 GMT", start);
        pair.Receive("http://a.example/", "c=3; Expires=Sun, 06 Nov 1994 08:49:39 GMT; Max-Age=30", start);
        pair.Receive("http://a.example/", "d=4", start);
        Assert.Equal("a=1; b=2; c=3; d=4", pair.Write("http://a.example/", start + 9_999));
        Assert.Equal("b=2; c=3; d=4", pair.Write("http://a.example/", start + 10_000));
        Assert.Equal("b=2; c=3; d=4", pair.Write("http://a.example/", start + 19_999));
        Assert.Equal("", pair.Write("http://b.example/", start + 20_000));
        Assert.Equal(2u, pair.Store.Count);
        Assert.Equal("", pair.Write("http://b.example/", start + 1_000_000_000));
        Assert.Equal(1u, pair.Store.Count);
        Assert.Equal("d=4", pair.Write("http://a.example/", NativeCookie.Never));
        // a cookie without a lifetime is never over, not even at the last ms there is
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://a.example/", "d=4", NativeCookie.Never));
        // over when it comes: it takes what it names away, and is not kept (how a server deletes a cookie, 3.1)
        Assert.Equal(SetCookieAnswer.Expired, pair.Receive("http://a.example/", "d=; Expires=Sun, 06 Nov 1994 08:49:37 GMT", start));
        Assert.Equal(SetCookieAnswer.Expired, pair.Receive("http://a.example/", "d=; Max-Age=0", start));
        Assert.Empty(pair.List(null, start));
        // the first to expire is always known, whatever goes and comes
        for (int i = 20; i > 0; i--)
        {
            pair.Receive("http://a.example/", $"n{i}=v; Max-Age={i}", start);
        }

        for (int i = 1; i <= 20; i++)
        {
            Assert.Equal(20 - i + 1, pair.Write("http://a.example/", start + (i * 1000) - 1).Split("; ").Length);
            Assert.Equal((uint)(20 - i + 1), pair.Store.Count);
        }
    }

    /// <summary>When the session is over, as the caller defines it, what has no lifetime of its own goes and the rest stays (5.3).</summary>
    [Fact]
    [Requirement("RFC6265-5.3-p52", "RFC6265-7.2-p1")]
    public void EndsASession()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair();
        pair.Receive("http://a.example/", "a=1");
        pair.Receive("http://b.example/", "b=1");
        pair.Receive("http://a.example/", "c=1; Max-Age=10");
        Assert.Equal(2, pair.Clear(1));
        Assert.Equal("c=1", pair.Write("http://a.example/"));
        Assert.Equal(0, pair.Clear(1));
        Assert.Equal(1, pair.Clear());
        Assert.Equal(0, pair.Clear());
        Assert.Equal(Einval, pair.Store.Clear(2));
        Assert.Equal(Einval, pair.Store.Clear(3));
        Assert.Empty(pair.List());
        // and an emptied store takes cookies again
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://a.example/", "a=2"));
        Assert.Equal("a=2", pair.Write("http://a.example/"));
    }

    // ---- limits -----------------------------------------------------------------------------------------------

    /// <summary>
    /// A domain keeps 180 cookies and the store 3,000, at least RFC 6265's 50 and 3,000 (6.1), each of 4,096 octets in name and value together, as many as
    /// the RFC asks for with the attributes; the next one pushes out the least recently used, of its domain first.
    /// </summary>
    [Fact]
    [Requirement("RFC6265-5.3-p45", "RFC6265-5.3-p46", "RFC6265-6.1-p1")]
    public void KeepsAsManyAsTheRfcAsksFor()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair();
        string large = new('v', 4096 - 4);
        for (int i = 0; i < 180; i++)
        {
            Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://a.example/", $"n{i:D3}={large}; Path=/{i}", i));
        }

        Assert.Equal(180u, pair.Store.Count);
        Assert.Equal($"n000={large}", pair.Write("http://a.example/0", 200));
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://a.example/", "one=more", 300));
        Assert.Equal(180u, pair.Store.Count);
        Assert.Equal("one=more", pair.Write("http://a.example/0", 300));                // all used in one second: the oldest went
        Assert.Equal($"n001={large}; one=more", pair.Write("http://a.example/1", 300));
        for (int i = 180; i < 3000; i++)
        {
            Assert.Equal(SetCookieAnswer.Kept, pair.Receive($"http://h{i}.example/", "a=b", 300 + i));
        }

        Assert.Equal(3000u, pair.Store.Count);
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://h.example/", "a=b", 4000));
        Assert.Equal(3000u, pair.Store.Count);
        Assert.Equal("one=more", pair.Write("http://a.example/1", 4000));               // the oldest of all
        Assert.Equal(3000, pair.List(null, 5000).Count);
        Assert.All(Enumerable.Range(180, 2820), i => Assert.Equal("a=b", pair.Write($"http://h{i}.example/", 5000)));
    }

    /// <summary>
    /// What goes when there is no room (5.3): first what has expired; then, of a domain that has too many, the cookie with the earliest last access - a request
    /// that sends it, or the answer that brought it -; then the same of all; the older of two used in the same second.
    /// </summary>
    [Fact]
    [Requirement("RFC6265-5.3-p47", "RFC6265-5.3-p51", "RFC6265-5.3-p45", "RFC6265-5.3-p46")]
    public void PushesOutTheLeastRecentlyUsed()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair(maxCookies: 5, maxPerDomain: 3);
        pair.Receive("http://a.example/", "a=1; Path=/a", 1000);
        pair.Receive("http://a.example/", "b=1; Path=/b", 2000);
        pair.Receive("http://a.example/", "c=1; Path=/c", 3000);
        pair.Write("http://a.example/a", 4000);
        // the domain's limit: b is the one used longest ago
        pair.Receive("http://a.example/", "d=1; Path=/d", 5000);
        Assert.Equal("acd", string.Concat(pair.List(null, 5000).Select(c => c.Name)));
        // the store's: other domains fill it; c goes next, whatever its domain
        pair.Receive("http://b.example/", "e=1", 6000);
        pair.Receive("http://c.example/", "f=1", 7000);
        Assert.Equal("acdef", string.Concat(pair.List(null, 7000).Select(c => c.Name)));
        pair.Receive("http://d.example/", "g=1", 8000);
        Assert.Equal("adefg", string.Concat(pair.List(null, 8000).Select(c => c.Name)));
        // what replaces another pushes nothing out
        pair.Receive("http://d.example/", "g=2", 8000);
        Assert.Equal("adefg", string.Concat(pair.List(null, 8000).Select(c => c.Name)));
        // an expired one goes before any that is not, though it was used last
        pair.Receive("http://d.example/", "g=3; Max-Age=1", 9000);
        pair.Write("http://d.example/", 9900);
        pair.Receive("http://e.example/", "h=1", 10_000);
        Assert.Equal("adefh", string.Concat(pair.List(null, 10_000).Select(c => c.Name)));
        // of two used in one second, the older one: "a" was made before "d", and both are asked for now
        pair.Write("http://a.example/a", 20_100);
        pair.Write("http://a.example/d", 20_000);
        foreach (string host in new[] { "b", "c", "e" })
        {
            pair.Write($"http://{host}.example/", 21_000);
        }

        pair.Receive("http://f.example/", "i=1", 22_000);
        Assert.Equal("defhi", string.Concat(pair.List(null, 22_000).Select(c => c.Name)));
        // of two that came in one ms, the one that came first, wherever its path puts it among those that are sent
        using var tie = new Pair(maxPerDomain: 2);
        tie.Receive("http://a.example/", "a=1; Path=/", 1000);
        tie.Receive("http://a.example/", "b=1; Path=/x", 1000);
        tie.Receive("http://a.example/", "c=1; Path=/x/y", 1000);
        Assert.Equal("c=1; b=1", tie.Write("http://a.example/x/y", 1000));
        // the last of a domain's cookies pushed out by the next of the same domain, whose list begins anew
        using var one = new Pair(maxCookies: 1);
        for (int i = 0; i < 10; i++)
        {
            one.Receive($"http://{(char)('a' + (i / 3))}.example/", $"n{i}=1", i);
            Assert.Equal($"n{i}", Assert.Single(one.List(null, i)).Name);
        }
    }

    /// <summary>What came in the clear pushes no Secure cookie out - anybody on the path could send enough of them -: it is not kept itself. From https it does.</summary>
    [Fact]
    [Requirement("RFC6265-5.3-p3", "RFC6265-5.3-p47")]
    public void LetsNothingFromHttpPushASecureCookieOut()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair(maxCookies: 4, maxPerDomain: 2);
        pair.Receive("https://a.example/", "s=1; Secure", 1000);
        pair.Receive("https://a.example/", "t=1", 2000);
        Assert.Equal(SetCookieAnswer.Full, pair.Receive("http://a.example/", "u=1", 3000));
        Assert.Equal("s=1; t=1", pair.Write("https://a.example/", 4000));
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://a.example/", "t=2", 5000));         // no room needed: it is there
        pair.Receive("https://b.example/", "v=1; Secure", 5000);
        pair.Receive("https://c.example/", "w=1; Secure", 6000);
        Assert.Equal(SetCookieAnswer.Full, pair.Receive("http://d.example/", "x=1", 7000));
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("https://d.example/", "x=1", 7000));
        Assert.Equal("t=2", pair.Write("https://a.example/", 7000));
        Assert.Equal(SetCookieAnswer.Kept, pair.Set(new KeptCookie("y", "1", "e.example", "/"), 8000));    // the program's own cookies count as https's
        Assert.Equal(4, pair.List(null, 8000).Count);
    }

    /// <summary>
    /// The limit of a domain counts the cookies that name it, not a site's: a server with many names under its own keeps as many for each, and enough of them push every other site's cookies out of a full store (httpasm.h's footgun; browsers
    /// count a site's, by their list of public suffixes).
    /// </summary>
    [Fact]
    public void CountsWhatNamesADomainAndNotASite()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair(maxCookies: 60, maxPerDomain: 10);
        for (int i = 0; i < 20; i++)
        {
            pair.Receive($"https://{i}.other.example/", "sid=1; Secure", 1000);
        }

        const string host = "a.b.c.d.e.evil.example";
        for (string domain = host; domain != "example"; domain = domain[(domain.IndexOf('.') + 1)..])
        {
            for (int i = 0; i < 15; i++)
            {
                Assert.Equal(SetCookieAnswer.Kept, pair.Receive($"https://{host}/", $"c{i}=1; Domain={domain}", 2000));
            }
        }

        List<KeptCookie> kept = pair.List(null, 3000);
        Assert.All(kept, cookie => Assert.EndsWith("evil.example", cookie.Domain, StringComparison.Ordinal));
        Assert.Equal(Enumerable.Repeat(10, 6), kept.GroupBy(cookie => cookie.Domain).Select(cookies => cookies.Count()));
    }

    /// <summary>What is longer than the store keeps is not kept at all, by its name and value together or by its path, its own or the default one; half of it
    /// would be another cookie.</summary>
    [Fact]
    [Requirement("RFC6265-5.3-p3", "RFC6265-6.1-p1")]
    public void RefusesWhatIsTooLong()
    {
        Platform.RequireLinuxX64();
        foreach (int most in new[] { 0, 1, 2, 100, 4096, 65536 })
        {
            int limit = most == 0 ? 4096 : most;
            using var pair = new Pair(maxOctets: most);
            foreach (int extra in new[] { 0, 1 })
            {
                SetCookieAnswer answer = extra == 0 ? SetCookieAnswer.Kept : SetCookieAnswer.TooLong;
                Assert.Equal(answer, pair.Receive("http://a.example/", $"a={new string('v', limit - 1 + extra)}"));
                Assert.Equal(answer, pair.Receive("http://a.example/", $"{new string('n', limit + extra)}="));
                Assert.Equal(answer, pair.Set(new KeptCookie(new string('m', limit + extra), "", "a.example", "/")));
                if (limit > 1)
                {
                    string path = "/" + new string('p', limit - 1 + extra);
                    Assert.Equal(answer, pair.Receive("http://a.example/", $"b=; Path={path}"));
                    Assert.Equal(answer, pair.Receive($"http://a.example{path}/x", "c="));
                    Assert.Equal(answer, pair.Set(new KeptCookie("d", "", "a.example", path)));
                    if (extra == 0)
                    {
                        Assert.Equal("b=; c=; d=", pair.Write($"http://a.example{path}")[..10]);
                    }
                }
            }

            Assert.Equal(limit > 1 ? 6 : 3, pair.List().Count);
        }
    }

    /// <summary>What cannot be asked: limits past what the store can hold, flags nobody defined, a host of no octet or of more than a name can have.</summary>
    [Fact]
    public unsafe void RefusesWhatCannotBe()
    {
        Platform.RequireLinuxX64();
        foreach (CookiesOptions wrong in new[] { new CookiesOptions { Flags = 1 }, new CookiesOptions { MaxOctets = 65537 }, new CookiesOptions { MaxOctets = uint.MaxValue } })
        {
            int error = 0;
            CookiesOptions options = wrong;
            Assert.Equal(0, Native.CookiesCreate(&options, &error));
            Assert.Equal(Einval, error);
            Assert.Equal(0, Native.CookiesCreate(&options, null));
        }

        Native.CookiesDestroy(0);
        int untouched = 0x5A5A;
        nint defaults = Native.CookiesCreate(null, &untouched);
        Assert.NotEqual(0, defaults);
        Assert.Equal(0x5A5A, untouched);
        Native.CookiesDestroy(defaults);

        using var store = new CookieStore();
        store.Receive("http://a.example/", "a=b");
        string longest = string.Concat(Enumerable.Repeat("a.", 127)) + "b", tooLong = "a" + longest;
        Assert.Equal(255, longest.Length);
        Assert.Equal((SetCookieAnswer)(Einval), store.Receive("http:///", "a=b"));
        Assert.Equal((SetCookieAnswer)(Einval), store.Receive($"http://{tooLong}/", "a=b"));
        Assert.Equal(SetCookieAnswer.Kept, store.Receive($"http://{longest}/", "a=b"));
        Assert.Equal("a=b", store.Write($"http://{longest}/"));
        Assert.Equal("", store.Write($"http://{tooLong}/"));
        Assert.Equal("", store.Write("http:///"));
        Assert.Empty(store.List($"http://{tooLong}/"));
        Assert.Equal(2, store.List("http:///").Count);                      // (no host: all of them)
        Assert.Equal(SetCookieAnswer.Domain, store.Receive($"http://{longest}/", $"a=b; Domain={tooLong}"));
        Assert.Equal(SetCookieAnswer.Domain, store.Receive($"http://{longest}/", $"a=b; Domain={new string('.', 300)}"));
        Assert.Equal(SetCookieAnswer.PublicSuffix, store.Receive($"http://{longest}/", $"a=b; Domain={new string('a', 255)}"));
        Assert.Equal(SetCookieAnswer.Domain, store.Receive($"http://{longest}/", $"a=b; Domain={new string('a', 256)}"));

        // no host is longer than a name can be, wherever it ends
        store.Clear();
        store.Receive("http://a.example/", "a=b; Domain=a.example");
        Assert.Equal("a=b", store.Write($"http://{new string('w', 245)}.a.example/"));
        Assert.Single(store.List($"http://{new string('w', 245)}.a.example/"));
        Assert.Equal("", store.Write($"http://{new string('w', 246)}.a.example/"));
        Assert.Empty(store.List($"http://{new string('w', 246)}.a.example/"));
    }

    /// <summary>A clock may run before 1970: a last access is kept to the second there too, towards 1970 as C has a division go, and lifetimes count on.</summary>
    [Fact]
    public void KeepsTimesBefore1970()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair();
        pair.Receive("http://a.example/", "a=1; Max-Age=2", -5_500);
        pair.Set(new KeptCookie("b", "2", "a.example", "/", CookieFlags.None, 0, -7_777, -1), -5_500);
        Assert.Equal([(-7_777, 0), (-5_500, -5_000)], pair.List(null, -5_500).Select(c => (c.Created, c.Accessed)));
        Assert.Equal("b=2; a=1", pair.Write("http://a.example/", -3_501));
        Assert.Equal([-3_000, -3_000], pair.List(null, -3_501).Select(c => c.Accessed));
        Assert.Equal("b=2", pair.Write("http://a.example/", -3_500));
        Assert.Equal("a=3", pair.Receive("http://a.example/", "a=3; Expires=Thu, 01 Jan 1970 00:00:00 GMT", -1) == SetCookieAnswer.Kept ? pair.Write("http://a.example/", -1)[^3..] : "");
        Assert.Equal("b=2", pair.Write("http://a.example/", 0));
    }

    /// <summary>Hosts and domains are one name whatever their letters' case, at every length and place: kept in lower case, and found by any other. No octet but a letter
    /// has another case.</summary>
    [Fact]
    [Requirement("RFC6265-5.3-p2")]
    public void KeepsNamesInLowerCase()
    {
        Platform.RequireLinuxX64();
        const string letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        for (int length = 1; length <= 80; length++)
        {
            using var pair = new Pair();
            string host = string.Concat(Enumerable.Range(length, length).Select(i => letters[i % 26])) + ".Example";
            pair.Receive($"http://{host}/", "a=1");
            pair.Receive($"http://{host}/", $"b=2; Domain={host}");
            Assert.All(pair.List(), c => Assert.Equal(CookieModel.Lower(host), c.Domain));
            Assert.Equal("a=1; b=2", pair.Write($"http://{host.ToLowerInvariant()}/"));
            Assert.Equal("a=1; b=2", pair.Write($"http://{host.ToUpperInvariant()}/"));
            Assert.Equal("b=2", pair.Write($"http://x.{host}/"));
        }

        for (int octet = 0x21; octet < 256; octet++)
        {
            if (octet is '/' or '*' or 0x7F)
            {
                continue;                   // (what ends a host in these tests' URIs)
            }

            using var pair = new Pair();
            string host = $"a{(char)octet}b.example";
            pair.Receive($"http://{host}/", "a=1");
            Assert.Equal(CookieModel.Lower(host), Assert.Single(pair.List()).Domain);
            Assert.Equal(octet is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') ? "a=1" : "", pair.Write($"http://a{(char)(octet ^ 0x20)}b.example/"));
        }
    }

    /// <summary>A host may lie below more domains than anybody has: 127 above it in 255 octets, or 254 of nothing but dots; each one's cookies are found.</summary>
    [Fact]
    [Requirement("RFC6265-5.4-p5")]
    public void FindsTheCookiesOfEveryDomainAboveAHost()
    {
        Platform.RequireLinuxX64();
        foreach (string host in new[] { string.Concat(Enumerable.Repeat("a.", 127)) + "b", new string('.', 255), "x" + new string('.', 254) })
        {
            using var pair = new Pair(maxPerDomain: 10);
            int above = 0;
            for (int at = 0; at < host.Length; at++)
            {
                string domain = host[at..];
                if ((at == 0 || host[at - 1] == '.') && domain[..^1].Contains('.'))
                {
                    // ("." before a Domain is dropped: one more there)
                    Assert.Equal(SetCookieAnswer.Kept, pair.Receive($"http://{host}/", $"n{at}={at}; Domain=.{domain}"));
                    above++;
                }
            }

            Assert.Equal(host[0] switch { 'a' => 127, '.' => 254, _ => 253 }, above);
            Assert.Equal(above, pair.Write($"http://{host}/").Split("; ").Length);
            Assert.Equal(above, pair.List($"http://{host}/").Count);
        }
    }

    // ---- the program's own hand -------------------------------------------------------------------------------

    /// <summary>
    /// A cookie of the program's own is kept as given - its domain in lower case without the "." before it, "/" for no path, a host's alone for one label - and is
    /// sent like any other; its times are its own where it says them, so that a store's list fills another store the same.
    /// </summary>
    [Fact]
    [Requirement("RFC6265-7.2-p1")]
    public void TakesTheProgramsCookies()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair();
        pair.Set(new KeptCookie("a", "1", ".A.Example", ""), 1500);
        pair.Set(new KeptCookie("b", "", "www.a.example", "/x", CookieFlags.HostOnly | CookieFlags.Secure | CookieFlags.HttpOnly | CookieFlags.Strict), 2500);
        pair.Set(new KeptCookie("c", "\"x, y\"", "example", "/"), 3500);
        pair.Set(new KeptCookie("d", "=", "a.example", "/", CookieFlags.Persistent, 9000), 4500);
        pair.Set(new KeptCookie("e", "5", "a.example", "/", 0, 77, 500, 1777), 5500);
        Assert.Equal(
            [
                new KeptCookie("e", "5", "a.example", "/", 0, NativeCookie.Never, 500, 1000),
                new KeptCookie("a", "1", "a.example", "/", 0, NativeCookie.Never, 1500, 1000),
                new KeptCookie("b", "", "www.a.example", "/x", CookieFlags.HostOnly | CookieFlags.Secure | CookieFlags.HttpOnly | CookieFlags.Strict, NativeCookie.Never, 2500, 2000),
                new KeptCookie("c", "\"x, y\"", "example", "/", CookieFlags.HostOnly, NativeCookie.Never, 3500, 3000),
                new KeptCookie("d", "=", "a.example", "/", CookieFlags.Persistent, 9000, 4500, 4000),
            ],
            pair.List(null, 6000));
        Assert.Equal("b=; e=5; a=1; d==", pair.Write("https://www.a.example/x", 6000));
        Assert.Equal("c=\"x, y\"", pair.Write("http://example/", 6000));
        Assert.Equal("", pair.Write("http://b.example/", 6000));
        // one store's list, given to another
        using var other = new Pair();
        List<KeptCookie> all = pair.List(null, 6000);
        foreach (KeptCookie cookie in all.AsEnumerable().Reverse())
        {
            Assert.Equal(SetCookieAnswer.Kept, other.Set(cookie, 7000));
        }

        Assert.Equal(all, other.List(null, 7000));
        // over already: it takes away what it names
        Assert.Equal(SetCookieAnswer.Expired, pair.Set(new KeptCookie("d", "x", "a.example", "/", CookieFlags.Persistent, 6000), 6000));
        Assert.Equal(4, pair.List(null, 6000).Count);
    }

    /// <summary>
    /// Whatever answers made a store keep, its list fills another store with, and names for remove. So for a path with a ";" in it, which no Path attribute can say but a request's own can have ("/app;v=1/login", a servlet container's
    /// "/app;jsessionid=1/"): the cookies of such a site that name no Path have it for theirs (5.1.4), sessions above all.
    /// </summary>
    /// <param name="target">The request's target.</param>
    [Theory]
    [InlineData("/app;v=1/login")]
    [InlineData("/app;jsessionid=1/")]
    [InlineData("/;/x")]
    [InlineData("/a;b;c/d=e,f/g?h;i/j")]
    [Requirement("RFC6265-5.1.4-p1")]
    public void KnowsAgainWhateverAnswersBrought(string target)
    {
        Platform.RequireLinuxX64();
        using Pair pair = new(), other = new();
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive($"https://a.example{target}", "sid=1"));
        KeptCookie kept = Assert.Single(pair.List());
        Assert.Equal(CookieModel.DefaultPath(target), kept.Path);
        Assert.Contains(';', kept.Path);
        Assert.Equal(SetCookieAnswer.Kept, other.Set(kept));
        Assert.Equal(pair.List(), other.List());
        Assert.Equal("sid=1", other.Write($"https://a.example{target}"));
        Assert.True(pair.Remove(kept.Name, kept.Domain, kept.Path));
        Assert.Equal("", pair.Write($"https://a.example{target}"));
    }

    /// <summary>A cookie that could not go out in a field and come back the same is none: every octet in every place, spaces at the ends, a ";" but in the path, a "=" in the name, a
    /// path that does not begin with "/", a domain of no name; and a flag nobody defined.</summary>
    [Fact]
    public void RefusesACookieThatCouldNotBeSent()
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore();
        var good = new KeptCookie("name", "value", "a.example", "/path");
        var invalid = (SetCookieAnswer)(Einval);
        for (int octet = 0; octet < 256; octet++)
        {
            char c = (char)octet;
            bool control = (octet < 0x20 && c != '\t') || octet == 0x7F, space = c is ' ' or '\t';
            for (int at = 0; at <= 4; at++)
            {
                bool end = at is 0 or 4;
                Assert.Equal(control || c is ';' or '=' || (space && end), store.Set(good with { Name = "name".Insert(at, $"{c}") }) == invalid);
                Assert.Equal(control || c == ';' || (space && end), store.Set(good with { Value = "valu".Insert(at, $"{c}") }) == invalid);
                Assert.Equal(control || (at == 0 && c != '/') || (space && end), store.Set(good with { Path = "/pat".Insert(at, $"{c}") }) == invalid);
                Assert.Equal(control || c is ';' or ' ' || (space && end), store.Set(good with { Domain = "a.ex".Insert(at, $"{c}") }) == invalid);
            }
        }

        store.Clear();
        foreach (KeptCookie wrong in new[]
        {
            good with { Name = "" }, good with { Domain = "" }, good with { Domain = "." }, good with { Domain = new string('a', 256) }, good with { Path = "x" },
            good with { Flags = (CookieFlags)0x40 }, good with { Flags = (CookieFlags)0x80000000 },
        })
        {
            Assert.Equal(invalid, store.Set(wrong));
            Assert.False(store.Remove(wrong.Name, wrong.Domain, wrong.Path) && wrong.Flags == 0);
        }

        Assert.Empty(store.List());
        Assert.Equal(SetCookieAnswer.Kept, store.Set(good with { Domain = "." + new string('a', 255) }));
        Assert.Equal(SetCookieAnswer.Kept, store.Set(good with { Value = "" }));
        Assert.Equal(SetCookieAnswer.Kept, store.Set(good with { Flags = (CookieFlags)0x3F, Expires = 1 }));
    }

    /// <summary>The structure's reserved field, for what may come: anything in it is refused.</summary>
    [Fact]
    public unsafe void KeepsTheReservedFieldFree()
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore();
        NativeCookie cookie = store.Give(new KeptCookie("a", "b", "c", "/"));
        cookie.Reserved = 1;
        Assert.Equal(Einval, Native.CookiesSet(store.Handle, &cookie, 0));
        cookie.Reserved = 0;
        Assert.Equal(0, Native.CookiesSet(store.Handle, &cookie, 0));
        // a path of no octets is none that begins with "/"
        cookie.PathLength = 0;
        Assert.Equal(Einval, Native.CookiesSet(store.Handle, &cookie, 0));
    }

    /// <summary>One cookie is taken out by its name, domain and path, the last of its domain or not, whatever its flags; what is not there is not found.</summary>
    [Fact]
    [Requirement("RFC6265-7.2-p1")]
    public void RemovesOneCookie()
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair();
        pair.Receive("https://a.example/", "a=1; Secure");
        pair.Receive("https://a.example/", "a=2; Path=/x");
        pair.Receive("https://a.example/", "b=3");
        pair.Receive("https://b.example/", "a=4; Secure; Max-Age=10");
        Assert.False(pair.Remove("a", "www.a.example"));
        Assert.False(pair.Remove("a", "example"));
        Assert.False(pair.Remove("A", "a.example"));
        Assert.False(pair.Remove("a", "a.example", "/x/"));
        Assert.False(pair.Remove("c", "a.example"));
        Assert.True(pair.Remove("a", ".A.example"));
        Assert.False(pair.Remove("a", "a.example"));
        Assert.Equal("a=2; b=3", pair.Write("https://a.example/x"));
        Assert.True(pair.Remove("a", "a.example", "/x"));
        Assert.True(pair.Remove("b", "a.example", "/"));
        Assert.True(pair.Remove("a", "b.example"));
        Assert.Empty(pair.List());
        Assert.Equal(SetCookieAnswer.Kept, pair.Receive("http://b.example/", "a=5"));               // (no Secure one is counted any more)
    }

    // ---- everything at once -----------------------------------------------------------------------------------

    /// <summary>
    /// Random sequences of every call, at a clock that mostly moves on: after each the store answers as the model does, and every few calls holds the same cookies
    /// with the same times in the same order. Small limits push out all the time; large ones let it grow.
    /// </summary>
    /// <param name="seed">The sequence.</param>
    /// <param name="maxCookies">In all.</param>
    /// <param name="maxPerDomain">Of a domain.</param>
    /// <param name="maxOctets">Of a cookie.</param>
    /// <param name="calls">How many calls.</param>
    [Theory]
    [InlineData(1, 6, 3, 64, 40_000)]
    [InlineData(2, 1, 1, 16, 10_000)]
    [InlineData(3, 40, 10, 4096, 40_000)]
    [InlineData(4, 40, 1000, 300, 40_000)]
    [InlineData(5, 0, 0, 0, 30_000)]
    [InlineData(6, 9, 4, 65536, 40_000)]
    [Requirement("RFC6265-5.3-p2", "RFC6265-5.3-p44", "RFC6265-5.3-p47", "RFC6265-5.3-p51", "RFC6265-5.3-p52", "RFC6265-5.4-p5", "RFC6265-5.4-p15")]
    public void AgreesWithTheModel(int seed, int maxCookies, int maxPerDomain, int maxOctets, int calls)
    {
        Platform.RequireLinuxX64();
        using var pair = new Pair(maxCookies, maxPerDomain, maxOctets, d => d is "b.a.example" or "a.a.a");
        var random = new Random(seed);
        string[] hosts = ["a.example", "www.a.example", "x.www.a.example", "b.a.example", "x.b.a.example", "A.Example", "example", "localhost", "10.0.0.1", "[::1]", "a.example.", "aa.example", "a.a.a.a.a"];
        string[] targets = ["/", "", "/x", "/x/", "/x/y", "/x/y/z", "/xy", "/x?y/z", "*", "/X"], paths = ["/", "/x", "/x/", "/x/y", "/y", "/X", "x", "", "/" + new string('p', 70), "/x/y/z/w"];
        string[] domains = ["a.example", ".a.example", "www.a.example", "b.a.example", "example", "com", "10.0.0.1", "0.0.1", "a.example.", "a.a.a", "a.a", "A.EXAMPLE", ""];
        string[] names = ["a", "b", "c", "A", "ab", "__Secure-a", "__host-b", "__Host-b", "__secure"];
        long now = 1_700_000_000_123;
        var answers = new Dictionary<SetCookieAnswer, int>();
        for (int call = 0; call < calls; call++)
        {
            now += random.Next(20) switch { 0 => random.Next(60_000), 1 => -random.Next(5_000), 2 => 0, _ => random.Next(1500) };
            string uri = $"{(random.Next(2) == 0 ? "http" : "https")}://{Pick(random, hosts)}{Pick(random, targets)}";
            // (a store meant to grow has names enough for it)
            string name = maxCookies == 0 && random.Next(4) != 0 ? $"n{random.Next(400)}" : Pick(random, names);
            switch (random.Next(100))
            {
                case < 55:
                    var value = new StringBuilder($"{name}={new string((char)('a' + random.Next(26)), random.Next(5) == 0 ? random.Next(200) : random.Next(9))}");
                    value.Append(random.Next(3) == 0 ? $"; Domain={Pick(random, domains)}" : "")
                        .Append(random.Next(3) == 0 ? $"; Path={Pick(random, paths)}" : "")
                        .Append(random.Next(3) == 0 ? $"; Max-Age={Pick(random, ["0", "-1", "1", "2", "5", "60", "3600", "x"])}" : "")
                        .Append(random.Next(6) == 0 ? $"; Expires={DateTimeOffset.FromUnixTimeMilliseconds(now + random.Next(-5_000, 60_000)):R}" : "")
                        .Append(random.Next(3) == 0 ? "; Secure" : "").Append(random.Next(8) == 0 ? "; HttpOnly" : "").Append(random.Next(8) == 0 ? "; SameSite=Lax" : "");
                    SetCookieAnswer answer = pair.Receive(uri, value.ToString(), now);
                    answers[answer] = answers.GetValueOrDefault(answer) + 1;
                    break;
                case < 82:
                    pair.Write(uri, now);
                    break;
                case < 88:
                    pair.Set(new KeptCookie(name, new string('s', random.Next(20)), Pick(random, domains[..^1]), Pick(random, ["/", "", "/x", "/x/y"]), (CookieFlags)random.Next(64), now + random.Next(-1000, 60_000),
                        random.Next(3) == 0 ? now - random.Next(1, 100_000) : 0, random.Next(3) == 0 ? now - random.Next(1, 100_000) : 0), now);
                    break;
                case < 94:
                    pair.Remove(name, Pick(random, domains[..^1]), Pick(random, ["/", "", "/x", "/x/y"]));
                    break;
                case 94 when random.Next(10) == 0:
                    pair.Clear((uint)random.Next(2));
                    break;
                case < 97:
                    pair.List(uri, now);
                    break;
                default:
                    pair.List(null, now);
                    break;
            }
        }

        pair.List(null, now);
        Assert.True(answers.GetValueOrDefault(SetCookieAnswer.Kept) > calls / 20, string.Join(", ", answers));
        Assert.True(answers.Count >= (maxCookies is 0 or 1 ? 7 : 8), string.Join(", ", answers));   // (nothing is too long or without room in the one, ...)
    }

    /// <summary>One of several texts.</summary>
    /// <param name="random">What chooses.</param>
    /// <param name="from">The texts.</param>
    /// <returns>One of them.</returns>
    private static string Pick(Random random, string[] from) => from[random.Next(from.Length)];

    /// <summary>
    /// Two hosts whose names the store's hash makes one number of are two hosts still: neither gets the other's cookies, takes their place or removes them. By chance two such names
    /// meet once in 2^32 of them; here they are computed, some millions of tries, from the store's own random key.
    /// </summary>
    /// <remarks>It reads the key where src/HttpAsm/cookies.asm keeps it, and then the hash of the domain it finds in its bucket (struct ck: the buckets at 16, the mask at 24, the key at 32;
    /// struct cd: the hash at 8), so that a change of either's layout, or of the hash, fails here instead of leaving nothing tested.</remarks>
    /// <param name="length">The second name's octets, without those that both begin with; the first has 16.</param>
    /// <param name="start">What both begin with: nothing, or eight octets, so that a look at a name's first eight alone would take the one for the other.</param>
    [Theory]
    [InlineData(16, "")]
    [InlineData(15, "")]
    [InlineData(16, "the-same")]
    public unsafe void KeepsTwoNamesOfOneHashApart(int length, string start)
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore();
        ulong seed = ((ulong*)store.Handle)[4], multiplier = ((ulong*)store.Handle)[5];
        ulong Step(ulong word, ulong state)
        {
            ulong high = Math.BigMul(word ^ state, multiplier, out ulong low);
            return high ^ low;
        }

        // The hash begins with the key and the name's length, and takes 8 octets a step: with one last word for the first name, the second name's follows from what the words before them came to, and is a name's
        // now and then.
        ulong Begin(int octets) => start.Length == 0 ? seed ^ (ulong)octets : Step(BitConverter.ToUInt64(Encoding.Latin1.GetBytes(start)), seed ^ (ulong)(start.Length + octets));
        var random = new Random(16 * length);
        ulong first = NameWord(random), second = NameWord(random), state = Step(first, Begin(16)), begin = Begin(length), other, rest;
        const ulong Last = 0xFFUL << 56;
        do
        {
            other = NameWord(random);
            ulong difference = state ^ Step(other, begin);
            second = length == 16 ? second : (second & ~Last) | (difference & Last);     // (15 octets: the 16th is the zero behind them)
            rest = second ^ difference;
        }
        while (!IsNameWord(rest, length - 8) || !IsNameWord(second, 8));

        string one = start + Name(first, second)[..16], two = start + Name(other, rest)[..length];
        Assert.Equal(SetCookieAnswer.Kept, store.Receive($"http://{one}/", "a=1"));
        ulong hash = Step(second, state);
        ulong* domain = ((ulong**)((ulong*)store.Handle)[2])[hash & ((uint*)store.Handle)[6]];
        Assert.True(domain != null && domain[1] == hash, "the store's hash, or where it lies, is another one than this test computes");
        Assert.Equal("", store.Write($"http://{two}/"));
        Assert.Equal(SetCookieAnswer.Kept, store.Receive($"http://{two}/", "a=2"));
        // (each of the two is met first in the bucket by one of these)
        Assert.Equal(("a=1", "a=2"), (store.Write($"http://{one}/"), store.Write($"http://{two}/")));
        Assert.Equal(SetCookieAnswer.Kept, store.Receive($"http://{one}/", "a=3"));
        Assert.Equal(SetCookieAnswer.Kept, store.Receive($"http://{two}/", "a=4"));
        Assert.Equal((2u, "a=3", "a=4"), (store.Count, store.Write($"http://{one}/"), store.Write($"http://{two}/")));
        Assert.True(store.Remove("a", two));
        Assert.Equal(("a=3", ""), (store.Write($"http://{one}/"), store.Write($"http://{two}/")));
        Assert.True(store.Remove("a", one));
        Assert.Equal(0u, store.Count);
    }

    /// <summary>Eight octets of a host's name, as a word of memory.</summary>
    /// <param name="random">What chooses them.</param>
    /// <returns>The word: letters, and digits from 0 to 5.</returns>
    private static ulong NameWord(Random random)
    {
        ulong word = 0, chosen = (ulong)random.NextInt64();
        for (int i = 0; i < 64; i += 8, chosen >>= 5)
        {
            word |= (ulong)"abcdefghijklmnopqrstuvwxyz012345"[(int)(chosen & 31)] << i;
        }

        return word;
    }

    /// <summary>Whether a word's first octets could be a name's, and no others are there.</summary>
    /// <param name="word">The word.</param>
    /// <param name="octets">How many of its octets the name has.</param>
    /// <returns>Letters and digits, then zeros.</returns>
    private static bool IsNameWord(ulong word, int octets)
    {
        for (int i = 0; i < 8; i++, word >>= 8)
        {
            if (i < octets ? !char.IsAsciiLetterLower((char)(byte)word) && !char.IsAsciiDigit((char)(byte)word) : (byte)word != 0)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>A name of two words.</summary>
    /// <param name="first">Its first eight octets.</param>
    /// <param name="second">The next.</param>
    /// <returns>Sixteen characters.</returns>
    private static string Name(ulong first, ulong second) => Encoding.Latin1.GetString([.. BitConverter.GetBytes(first), .. BitConverter.GetBytes(second)]);

    /// <summary>Three thousand domains in one store, met in any order, come and go: each is found among those that share its bucket.</summary>
    [Fact]
    public void FindsOneOfThousandsOfDomains()
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore();
        int[] order = [.. Enumerable.Range(0, 3000)];
        var random = new Random(3000);
        for (int round = 0; round < 3; round++)
        {
            random.Shuffle(order);
            foreach (int i in order)
            {
                Assert.Equal(SetCookieAnswer.Kept, store.Receive($"http://host-{i}.example/", $"round={round}; Domain=host-{i}.example"));
            }

            Assert.Equal(3000u, store.Count);
            random.Shuffle(order);
            foreach (int i in order)
            {
                Assert.Equal($"round={round}", store.Write($"http://www.host-{i}.example/"));
            }

            foreach (int i in order[..(round * 1000)])
            {
                Assert.True(store.Remove("round", $"host-{i}.example"));
                Assert.Equal("", store.Write($"http://host-{i}.example/"));
            }

            Assert.Equal(3000u - (uint)(round * 1000), store.Count);
        }
    }

    /// <summary>
    /// Who asks for a request's cookies waits for no writer, however long one has the store. The first call that names a time past an expiry does, for it sweeps; and once that is done nobody waits again. A store that
    /// forgot that it had swept would give the same answers, and have every request of every thread wait in turn, from its first expiry on.
    /// </summary>
    /// <returns>A task that ends with the test.</returns>
    [Fact]
    public async Task LetsNoRequestWaitForAWriter()
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore();
        Assert.Equal(SetCookieAnswer.Kept, store.Receive("http://a.example/", "a=1; Max-Age=10"));
        Assert.Equal(SetCookieAnswer.Kept, store.Receive("http://a.example/", "b=2; Max-Age=20"));
        Assert.Equal(("a=1; b=2", true), await AskMeanwhile(store, LockWord, 9_999, 10_000));
        Assert.Equal(("b=2", false), await AskMeanwhile(store, LockWord, 10_000, 100));     // (it has to wait: so what is held is the lock)
        Assert.Equal(("b=2", true), await AskMeanwhile(store, LockWord, 19_999, 10_000));
        Assert.Equal(("", false), await AskMeanwhile(store, LockWord, 20_000, 100));
        Assert.Equal(("", true), await AskMeanwhile(store, LockWord, NativeCookie.Never, 10_000));
    }

    /// <summary>
    /// However busy the writers are, a request gets its answer: a reader who has found a change under way each time it looked, 64 times, becomes one of the writers, and nothing changes under it any more. One that went on
    /// looking would come to its answer by luck alone.
    /// </summary>
    /// <returns>A task that ends with the test.</returns>
    [Fact]
    public async Task AnswersThoughTheStoreNeverStandsStill()
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore();
        Assert.Equal(SetCookieAnswer.Kept, store.Receive("http://a.example/", "a=1"));
        Assert.Equal(("a=1", true), await AskMeanwhile(store, VersionWord, 0, 10_000));
        Assert.Equal((SetCookieAnswer.Kept, "a=2"), (store.Receive("http://a.example/", "a=2"), store.Write("http://a.example/")));     // (it gave the lock back)
    }

    /// <summary>Where the store says whether a change is under way, as 32-bit words from its start (src/HttpAsm/cookies.asm, struct ck): its version, odd then.</summary>
    private const int VersionWord = 1;

    /// <summary>Where it says that a writer has it: the lock.</summary>
    private const int LockWord = 16;

    /// <summary>Where it counts its Secure cookies.</summary>
    private const int SecureWord = 17;

    /// <summary>What another thread is told of a request to http://a.example/ while a word of the store is 1.</summary>
    /// <param name="store">The store. No writer may be there.</param>
    /// <param name="word"><see cref="LockWord"/>: a writer has the store; <see cref="VersionWord"/>: whenever a reader looks, a change is under way.</param>
    /// <param name="now">The request's time, ms since 1970.</param>
    /// <param name="patience">For how long that lasts, ms: for a request that should not wait for its end, longer than any machine lets a thread stand.</param>
    /// <returns>The Cookie value, and whether it came before the word was put back.</returns>
    private static async Task<(string Sent, bool AtOnce)> AskMeanwhile(CookieStore store, int word, long now, int patience)
    {
        int before = Exchange(store, word, 1);
        Task<string> asks = Task.Factory.StartNew(() => store.Write("http://a.example/", now), TaskCreationOptions.LongRunning);
        bool atOnce = await Task.WhenAny(asks, Task.Delay(patience, TestContext.Current.CancellationToken)) == asks;
        Exchange(store, word, before);      // (before anything is judged: a thread that waits must not be left behind)
        return (await asks, atOnce);
    }

    /// <summary>Puts a value where the store keeps a word of its own.</summary>
    /// <param name="store">The store.</param>
    /// <param name="word">The word, one of the three above.</param>
    /// <param name="value">The value.</param>
    /// <returns>What was there.</returns>
    private static unsafe int Exchange(CookieStore store, int word, int value) => Interlocked.Exchange(ref ((int*)store.Handle)[word], value);

    /// <summary>How many of its cookies the store takes for Secure ones.</summary>
    /// <param name="store">The store.</param>
    /// <returns>Its own count.</returns>
    private static unsafe int SecureOnes(CookieStore store) => ((int*)store.Handle)[SecureWord];

    /// <summary>
    /// A value that takes the place of one of its size goes where that one lies: no block is taken for it, and no pointer changes that a reader follows. Most Set-Cookie fields are of that kind, and this is what makes
    /// them cheap; a longer value gets a block of its own.
    /// </summary>
    /// <remarks>It reads how much of the store's memory has not been given out yet (src/HttpAsm/cookies.asm, struct ck: chunk_left at 144).</remarks>
    [Fact]
    public unsafe void RenewsACookieWhereItLies()
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore();
        long* left = (long*)store.Handle + 18;
        string one = new('1', 100), two = new('2', 100), longer = new('3', 1000);
        Assert.Equal(SetCookieAnswer.Kept, store.Receive("http://a.example/", $"a={one}"));
        long before = *left;
        Assert.Equal(SetCookieAnswer.Kept, store.Receive("http://a.example/", $"a={two}"));
        Assert.Equal(($"a={two}", before), (store.Write("http://a.example/"), *left));
        Assert.Equal(SetCookieAnswer.Kept, store.Receive("http://a.example/", $"a={longer}"));
        Assert.Equal($"a={longer}", store.Write("http://a.example/"));
        Assert.True(*left < before, "a longer value took no block: what this test reads is not what is left of the memory");
    }

    /// <summary>
    /// Readers in six threads while three others change the store: every Cookie value is one state of it. One writer counts three cookies up in turn, so that a
    /// reader who saw two of its steps mixed would see a later one ahead of an earlier; one makes and removes cookies of many sizes, whose blocks are used again,
    /// so that whoever believed a length or an octet of a block that had gone would see a value that is not of one letter, or not of its length; and one has a domain
    /// come and go with its only cookie.
    /// </summary>
    [Fact]
    public async Task AnswersOneStateWhateverOthersDo()
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore();
        var crowd = new Crowd(store.Handle);
        Task[] threads = [.. new[] { crowd.Count, crowd.Churn, crowd.Blink, crowd.Read, crowd.Read, crowd.Read, crowd.ReadBlink, crowd.ReadBlink, crowd.List }.Select(a => Task.Factory.StartNew(a, TaskCreationOptions.LongRunning))];
        await Task.Delay(3000, TestContext.Current.CancellationToken);
        crowd.Over = true;
        await Task.WhenAll(threads);
        Assert.True(crowd.Failures.IsEmpty, $"{crowd.Failures.Count}: {string.Join('\n', crowd.Failures.Take(5))}");
        Assert.True(crowd.Answers > 1000 && crowd.Changes > 1000, $"{crowd.Answers} answers, {crowd.Changes} changes");
        // and what is left is a store like any other: what one thread sees is what it counts
        Assert.Equal((int)store.Count, store.List().Count);
        Assert.Equal((int)store.Count, store.Clear());
        Assert.Empty(store.List());
    }

    /// <summary>What the threads of <see cref="AnswersOneStateWhateverOthersDo"/> do with one store until it is over, each with memory of its own. They work on octets made beforehand:
    /// a reader must come back so fast that it meets a writer in the few dozen ns in which an answer could be of two states.</summary>
    /// <param name="store">The store.</param>
    private sealed unsafe class Crowd(nint store)
    {
        /// <summary>How many values there are: the count goes round.</summary>
        private const int Numbers = 1024;

        /// <summary>The path the readers ask for, and one cookie's own: long, so that a value written over another one moves it, and a reader who came too early would see
        /// it half moved - and not send the cookie.</summary>
        private static readonly string Deep = "/x/y/" + new string('z', 1000);

        /// <summary>What went wrong.</summary>
        public System.Collections.Concurrent.ConcurrentQueue<string> Failures { get; } = new();

        /// <summary>Set: every thread ends.</summary>
        public volatile bool Over;

        /// <summary>The answers read.</summary>
        public long Answers;

        /// <summary>The changes made, about: the writers count without waiting for each other.</summary>
        public long Changes;

        /// <summary>A value's letters, which its number tells: how many.</summary>
        /// <param name="number">The number.</param>
        /// <returns>Up to 2,999.</returns>
        private static int Letters(int number) => number * 379 % 3000;

        /// <summary>A Set-Cookie value.</summary>
        /// <param name="name">The cookie's name.</param>
        /// <param name="number">Its value's number.</param>
        /// <param name="attributes">What follows, with its ";".</param>
        /// <returns>"name=number-letters" and the attributes.</returns>
        private static byte[] SetCookie(string name, int number, string attributes) =>
            Encoding.ASCII.GetBytes($"{name}={number}-{new string((char)('a' + (number % 26)), Letters(number))}{attributes}");

        /// <summary>Whether a text is a value of ours, whole.</summary>
        /// <param name="text">"number-letters", it should be.</param>
        /// <param name="number">Its number.</param>
        /// <returns>Whether every octet is what the number says.</returns>
        private static bool IsValue(ReadOnlySpan<byte> text, out int number)
        {
            int dash = text.IndexOf((byte)'-');
            return System.Buffers.Text.Utf8Parser.TryParse(text, out number, out int read) && read == dash && text.Length - dash - 1 == Letters(number)
                && text[(dash + 1)..].IndexOfAnyExcept((byte)('a' + (number % 26))) < 0;
        }

        /// <summary>One Set-Cookie value.</summary>
        /// <param name="host">The host it comes from.</param>
        /// <param name="value">The value.</param>
        private void Receive(ReadOnlySpan<byte> host, byte[] value)
        {
            fixed (byte* h = host, v = value, t = "/x/y"u8)
            {
                var request = new CookieRequest { Host = h, HostLength = (uint)host.Length, Target = t, TargetLength = 4 };
                int answer = Native.CookiesReceive(store, &request, v, (nuint)value.Length);
                if (answer is not (0 or 1))
                {
                    Failures.Enqueue($"received: {answer}");
                }
            }

            Changes++;
        }

        /// <summary>Counts three cookies up in turn: at any moment p is as far as q or one further, and q as far as r or one further, but not both. Two values of three go into the
        /// block that is there, the others into another.</summary>
        public void Count()
        {
            byte[][] p = [.. Enumerable.Range(0, Numbers).Select(i => SetCookie("p", i, "; Path=/"))], q = [.. Enumerable.Range(0, Numbers).Select(i => SetCookie("q", i, "; Path=/; Domain=a.example"))],
                r = [.. Enumerable.Range(0, Numbers).Select(i => SetCookie("r", i, $"; Path={Deep}"))];
            for (int count = 0; !Over; count = (count + 1) % Numbers)
            {
                Receive("www.a.example"u8, p[count]);
                Receive("www.a.example"u8, q[count]);
                Receive("www.a.example"u8, r[count]);
            }
        }

        /// <summary>Makes and removes others of every size, of the same host and of thirty more.</summary>
        public void Churn()
        {
            var random = new Random(7);
            (byte[] Host, byte[] Value)[] all = [.. Enumerable.Range(0, 4096).Select(_ =>
            {
                int i = random.Next(60);
                return (Encoding.ASCII.GetBytes(i % 2 == 0 ? "www.a.example" : $"h{i}.a.example"),
                    SetCookie($"n{i}", random.Next(Numbers), $"; Path={(i % 3 == 0 ? "/x/y" : "/")}{(random.Next(2) == 0 ? "; Max-Age=0" : "")}"));
            })];
            while (!Over)
            {
                (byte[] host, byte[] value) = all[random.Next(all.Length)];
                Receive(host, value);
            }
        }

        /// <summary>One cookie, the only one of its domain, comes and goes: its domain's block is freed, and filled anew under the same name.</summary>
        public void Blink()
        {
            byte[][] values = [.. Enumerable.Range(0, 64).Select(i => SetCookie("b", i, "; Path=/; Domain=blink.example"))];
            byte[] over = SetCookie("b", 0, "; Path=/; Domain=blink.example; Max-Age=0");
            for (int count = 0; !Over; count = (count + 1) % values.Length)
            {
                Receive("www.blink.example"u8, values[count]);
                Receive("www.blink.example"u8, over);
            }
        }

        /// <summary>Asks for that one cookie: it is there, whole, or it is not.</summary>
        public void ReadBlink()
        {
            byte[] room = new byte[1 << 13];
            fixed (byte* h = "www.blink.example"u8, t = "/"u8, at = room)
            {
                var request = new CookieRequest { Host = h, HostLength = 17, Target = t, TargetLength = 1 };
                while (!Over)
                {
                    var answer = new ReadOnlySpan<byte>(at, (int)Native.CookiesWrite(store, &request, at, (nuint)room.Length));
                    if (answer.Length > 0 && (!answer.StartsWith("b="u8) || !IsValue(answer[2..], out _)))
                    {
                        Failures.Enqueue($"blinked: {Encoding.Latin1.GetString(answer)}");
                    }
                }
            }
        }

        /// <summary>Asks for one request's cookies, and holds every answer to what one state of the store can be.</summary>
        public void Read()
        {
            byte[] room = new byte[1 << 18];
            bool counting = false;
            byte[] target = Encoding.ASCII.GetBytes(Deep);
            fixed (byte* h = "www.a.example"u8, t = target, at = room)
            {
                var request = new CookieRequest { Host = h, HostLength = 13, Target = t, TargetLength = (uint)target.Length };
                while (!Over)
                {
                    var rest = new ReadOnlySpan<byte>(at, (int)Native.CookiesWrite(store, &request, at, (nuint)room.Length));
                    int p = -1, q = -1, r = -1;
                    while (rest.Length > 0)
                    {
                        int end = rest.IndexOf("; "u8);
                        ReadOnlySpan<byte> pair = end < 0 ? rest : rest[..end];
                        rest = end < 0 ? default : rest[(end + 2)..];
                        int equals = pair.IndexOf((byte)'=');
                        if (equals < 1 || !IsValue(pair[(equals + 1)..], out int number))
                        {
                            Failures.Enqueue($"torn: {Encoding.Latin1.GetString(pair)}");
                            continue;
                        }

                        (p, q, r) = pair[0] switch { (byte)'p' => (number, q, r), (byte)'q' => (p, number, r), (byte)'r' => (p, q, number), _ => (p, q, r) };
                    }

                    counting |= r >= 0;     // (from the first round on all three are always there)
                    int ahead = (p - q + Numbers) % Numbers, behind = (q - r + Numbers) % Numbers;
                    if (counting && (p < 0 || q < 0 || r < 0 || ahead + behind > 1))
                    {
                        Failures.Enqueue($"mixed: {p}, {q}, {r}");
                    }

                    Answers++;
                }
            }
        }

        /// <summary>Lists them all, now and then.</summary>
        public void List()
        {
            byte[] room = new byte[1 << 18];
            fixed (byte* at = room)
            {
                var all = new CookieRequest();
                while (!Over)
                {
                    uint count;
                    long size = Native.CookiesList(store, &all, at, (nuint)room.Length, &count);
                    for (uint i = 0; i < count && size <= room.Length; i++)
                    {
                        NativeCookie cookie = ((NativeCookie*)at)[i];
                        if (!IsValue(new ReadOnlySpan<byte>(cookie.Value, (int)cookie.ValueLength), out _))
                        {
                            Failures.Enqueue($"listed: {Encoding.Latin1.GetString(cookie.Value, (int)cookie.ValueLength)}");
                        }
                    }

                    Thread.Sleep(1);
                }
            }
        }
    }
}
