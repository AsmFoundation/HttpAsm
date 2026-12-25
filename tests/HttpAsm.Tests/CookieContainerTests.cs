using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) .NET's CookieContainer beside the cookie store (src/HttpAsm/cookies.asm), both given what SocketsHttpHandler gives the
/// container: each Set-Cookie value by itself. Where the container keeps to RFC 6265 it is an oracle that is not ours, over random
/// sequences; where it does not, each difference is a row here - checked against the container that runs, not remembered -, for
/// that is what a program meets that changes from one to the other.
/// </summary>
public sealed class CookieContainerTests
{
    /// <summary>A Set-Cookie value given to the container as .NET's handler gives it: one it refuses is dropped.</summary>
    /// <param name="container">The container.</param>
    /// <param name="uri">The request's URI.</param>
    /// <param name="value">The value.</param>
    private static void Receive(CookieContainer container, string uri, string value)
    {
        try
        {
            container.SetCookies(new Uri(uri), value);
        }
        catch (CookieException)
        {
            // (CookieHelper.ProcessReceivedCookies logs it, and goes on)
        }
    }

    /// <summary>What each makes of the same answers: the values as "URI value", " | " between two; the next request; the Cookie value of RFC 6265, and
    /// the container's.</summary>
    public static TheoryData<string, string, string, string, string> Departures => new()
    {
        // ---- the reading of a value (5.2)
        { "no \"=\": a cookie with an empty value", "http://a.example/ a", "http://a.example/", "", "a=" },
        { "a comma ends a cookie, where no quote is open", "http://a.example/ a=1, b=2", "http://a.example/", "a=1, b=2", "a=1; b=2" },
        { "... in an attribute as well", "http://a.example/ a=1; Max-Age=50,399", "http://a.example/", "a=1", "a=1; 399=" },
        { "a quoted string holds a \";\"", "http://a.example/ a=\"1;2\"", "http://a.example/", "a=\"1", "a=\"1;2\"" },
        { "... and ends a value", "http://a.example/ a=\"1\" 2", "http://a.example/", "a=\"1\" 2", "a=\"1\"" },
        { "... and takes the cookie with it where a \";\" comes and no second quote", "http://a.example/ a=\"1 ;", "http://a.example/", "a=\"1", "" },
        { "a name that begins with \"$\" is none", "http://a.example/ $a=1", "http://a.example/", "$a=1", "" },
        { "... or with a quote", "http://a.example/ \"a=1", "http://a.example/", "\"a=1", "" },
        { "the first attribute of a name counts, not the last", "http://a.example/ a=1; Path=/x; Path=/", "http://a.example/", "a=1", "" },
        { "Secure with a value is none", "https://a.example/ a=1; Secure=yes", "http://a.example/", "", "a=1" },
        { "RFC 2965's Version, sent back with what goes with it", "http://a.example/ a=1; Version=1; Path=/; Domain=a.example", "http://a.example/", "a=1", "$Version=1; a=1; $Path=/; $Domain=a.example" },
        { "... and its Port, which keeps the cookie to that port", "http://a.example/ a=1; Port=\"80\"", "http://a.example/", "a=1", "$Version=1; a=1; $Port=\"80\"" },
        { "... so that another port of the host does not get it", "http://a.example/ a=1; Port=\"80\"", "http://a.example:81/", "a=1", "" },
        { "a control character stays", "http://a.example/ a=1\u00012", "http://a.example/", "", "a=1\u00012" },
        // ---- lifetimes
        { "Expires and Max-Age: the first of the two counts, not Max-Age", "http://a.example/ a=1; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=100", "http://a.example/", "a=1", "" },
        { "a Max-Age that is no number takes the cookie with it", "http://a.example/ a=1; Max-Age=x", "http://a.example/", "a=1", "" },
        { "... and one past 2^31 - 1", "http://a.example/ a=1; Max-Age=2147483648", "http://a.example/", "a=1", "" },
        { "... and an Expires that is no date", "http://a.example/ a=1; Expires=soon", "http://a.example/", "a=1", "" },
        { "... or asctime's, which HTTP servers may send", "http://a.example/ a=1; Expires=Sun Jan  1 00:00:00 2090", "http://a.example/", "a=1", "" },
        { "a year of two digits past 49 is in the 1900s, not from 70 on", "http://a.example/ a=1; Expires=Thu, 01-Jan-60 00:00:00 GMT", "http://a.example/", "a=1", "" },
        // ---- domains and paths
        { "an empty Domain takes the cookie with it", "http://a.example/ a=1; Domain=", "http://a.example/", "a=1", "" },
        { "a quoted Domain is read without its quotes", "http://a.example/ a=1; Domain=\"a.example\"", "http://a.example/", "", "a=1" },
        { "a Path that does not begin with \"/\" is taken as it is, and never met", "http://a.example/x/y a=1; Path=z", "http://a.example/x/y", "a=1", "" },
        // ---- one cookie or two
        { "names are one whatever their case", "http://a.example/ a=1 | http://a.example/ A=2", "http://a.example/", "a=1; A=2", "A=2" },
        // ---- the order they are sent in (5.4): by domain first, the host's own before those above it
        { "longer paths come first within a domain alone", "http://www.a.example/ a=1; Path=/x/y; Domain=a.example | http://www.a.example/ b=2", "http://www.a.example/x/y", "a=1; b=2", "b=2; a=1" },
        { "older cookies too", "http://www.a.example/ a=1; Domain=a.example | http://www.a.example/ b=2", "http://www.a.example/", "a=1; b=2", "b=2; a=1" },
        // ---- what is added to RFC 6265 here, as in browsers
        { "http sets a Secure cookie", "http://a.example/ a=1; Secure", "https://a.example/", "", "a=1" },
        { "... and takes the place of one", "https://a.example/ a=1; Secure | http://a.example/ a=2", "https://a.example/", "a=1", "a=2" },
        { "the names' prefixes promise nothing", "http://a.example/ __Secure-a=1", "http://a.example/", "", "__Secure-a=1" },
        { "... neither of them", "https://www.a.example/ __Host-a=1; Secure; Path=/; Domain=a.example", "https://www.a.example/", "", "__Host-a=1" },
    };

    /// <summary>A program that changes from .NET's CookieContainer to this store meets these differences: on the left RFC 6265's answer (or the browsers', where the row
    /// says so), which is the store's; on the right the container's.</summary>
    /// <param name="what">What the container does.</param>
    /// <param name="received">The values.</param>
    /// <param name="next">The next request.</param>
    /// <param name="ours">The store's Cookie value.</param>
    /// <param name="theirs">The container's.</param>
    [Theory]
    [MemberData(nameof(Departures))]
    public void DiffersFromTheContainer(string what, string received, string next, string ours, string theirs)
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore();
        var container = new CookieContainer();
        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        foreach (string one in received.Split(" | "))
        {
            int space = one.IndexOf(' ');
            store.Receive(one[..space], one[(space + 1)..], now);
            Receive(container, one[..space], one[(space + 1)..]);
        }

        string asked = next.Replace(":81/", "/", StringComparison.Ordinal);     // (the store is told a host, never its port: RFC 6265 8.5)
        Assert.True(ours == store.Write(asked, now), $"{what}: ours is \"{store.Write(asked, now)}\"");
        Assert.True(theirs == container.GetCookieHeader(new Uri(next)), $"{what}: the container's is \"{container.GetCookieHeader(new Uri(next))}\"");
    }

    /// <summary>
    /// The cases that RFC 6265's author wrote, asked of the container: it answers 56 of the 217 otherwise than the RFC, the number that the pages tell; the store none
    /// (<see cref="CookieStoreTests.PassesTheAuthorsSuite"/>). A .NET that mends one, or breaks one, fails this test: the pages change with it then.
    /// </summary>
    [Fact]
    public void AnswersTheAuthorsCasesOtherwise()
    {
        Platform.RequireLinuxX64();
        List<HttpState.Case> cases = HttpState.Cases();
        var others = new List<string>();
        foreach (HttpState.Case one in cases)
        {
            var container = new CookieContainer();
            foreach (string value in one.SetCookies)
            {
                Receive(container, $"http://home.example.org:8888/cookie-parser?{one.Name}", StillToCome(value));
            }

            string next = one.Location ?? $"/cookie-parser-result?{one.Name}";
            if (container.GetCookieHeader(new Uri(next.StartsWith('/') ? $"http://home.example.org:8888{next}" : next)) != StillToCome(one.Cookie))
            {
                others.Add(one.Name);
            }
        }

        Assert.True((others.Count, cases.Count) == (56, 217), $"{others.Count} of {cases.Count}: {string.Join(' ', others)}");
    }

    /// <summary>A text of the suite's with the years moved on that were still to come when it was written, in 2011: the container reads the machine's clock, and no test can give it another. By 28 years, after which a date
    /// falls on the day of the week it fell on before; the suite's earliest, of 2019, stays to come until 2047.</summary>
    /// <param name="text">The text.</param>
    /// <returns>The same, 2012 to 2099 written as 2040 to 2127.</returns>
    private static string StillToCome(string text) =>
        Regex.Replace(text, "\\b20(?:1[2-9]|[2-9][0-9])\\b", year => (int.Parse(year.Value, CultureInfo.InvariantCulture) + 28).ToString(CultureInfo.InvariantCulture));

    /// <summary>The container keeps 300 cookies and 20 of a domain, where RFC 6265 asks for 3,000 and 50 (6.1): a store of ours with its limits keeps the same ones.</summary>
    [Fact]
    public void KeepsWhatTheContainerKeepsUnderItsLimits()
    {
        Platform.RequireLinuxX64();
        using var store = new CookieStore((uint)CookieContainer.DefaultCookieLimit, (uint)CookieContainer.DefaultPerDomainCookieLimit);
        var container = new CookieContainer();
        for (int i = 0; i < 30; i++)
        {
            store.Receive("http://a.example/", $"n{i}=v", i);
            Receive(container, "http://a.example/", $"n{i}=v");
        }

        Assert.Equal((300, 20), (CookieContainer.DefaultCookieLimit, CookieContainer.DefaultPerDomainCookieLimit));
        Assert.Equal(20u, store.Count);
        Assert.Equal(string.Join("; ", Enumerable.Range(10, 20).Select(i => $"n{i}=v")), store.Write("http://a.example/", 30));
        Assert.Equal(20, container.Count);
        Assert.Equal(store.Write("http://a.example/", 30), container.GetCookieHeader(new Uri("http://a.example/")));
    }

    /// <summary>
    /// Random sequences of what both read alike: tokens for names in lower case, plain values, each attribute once, domains and paths that a server may set and some that
    /// it may not, cookies taken back by Max-Age=0. After every one, every request gets the same cookies from both - in the container's order they are only the same set.
    /// </summary>
    [Fact]
    [Requirement("RFC6265-5.3-p2", "RFC6265-5.4-p5")]
    public void SendsWhatTheContainerSends()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6265);
        string[] hosts = ["a.example", "www.a.example", "x.www.a.example", "b.a.example", "aa.example", "10.0.0.1", "localhost"];
        string[] domains = ["a.example", ".a.example", "www.a.example", "b.a.example", "aa.example", "example", "0.0.1", "A.Example"], paths = ["/", "/x", "/x/", "/x/y", "/xy"], targets = ["/", "/x", "/x/", "/x/y", "/x/y/z", "/xy", "/x?y", "/X"];
        int sent = 0;
        for (int round = 0; round < 300; round++)
        {
            using var store = new CookieStore();
            var container = new CookieContainer(1000, 1000, 4096);
            var said = new StringBuilder();
            for (int i = 0; i < 25; i++)
            {
                string uri = $"{(random.Next(3) == 0 ? "https" : "http")}://{Pick(random, hosts)}{Pick(random, targets)}";
                string value = $"{(char)('a' + random.Next(3))}={random.Next(100)}{(random.Next(2) == 0 ? $"; Domain={Pick(random, domains)}" : "")}{(random.Next(2) == 0 ? $"; Path={Pick(random, paths)}" : "")}"
                    + $"{(random.Next(6) switch { 0 => "; Max-Age=0", 1 => "; Max-Age=1000", _ => "" })}{(uri.StartsWith("https", StringComparison.Ordinal) && random.Next(8) == 0 ? "; Secure" : "")}{(random.Next(8) == 0 ? "; HttpOnly" : "")}";
                SetCookieAnswer answer = store.Receive(uri, value, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
                if (answer == SetCookieAnswer.Shadows)
                {
                    continue;               // (the store's own rule: the container would take it)
                }

                Receive(container, uri, value);
                said.Append($"\n{uri} {value}: {answer}");
                string next = $"{(random.Next(2) == 0 ? "https" : "http")}://{Pick(random, hosts)}{Pick(random, targets)}";
                string ours = store.Write(next, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), theirs = container.GetCookieHeader(new Uri(next));
                Assert.True(Sorted(ours) == Sorted(theirs), $"{next}: \"{ours}\", and the container's \"{theirs}\", after{said}");
                sent += ours.Length == 0 ? 0 : 1;
            }
        }

        Assert.True(sent > 1000, $"{sent}");
    }

    /// <summary>One of several texts.</summary>
    /// <param name="random">What chooses.</param>
    /// <param name="from">The texts.</param>
    /// <returns>One of them.</returns>
    private static string Pick(Random random, string[] from) => from[random.Next(from.Length)];

    /// <summary>A Cookie value's cookies in an order of their own.</summary>
    /// <param name="cookie">The value.</param>
    /// <returns>The same ones, sorted.</returns>
    private static string Sorted(string cookie) => string.Join("; ", cookie.Split("; ").Order(StringComparer.Ordinal));
}
