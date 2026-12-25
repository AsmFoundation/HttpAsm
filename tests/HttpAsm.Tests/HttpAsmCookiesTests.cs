using System.Buffers;
using System.Globalization;
using System.Net;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) <see cref="HttpAsmCookies"/> as a program uses it, without any handler: reading, setting, removing, saving and loading cookies; what it says of a cookie it does not keep; its
/// limits; and that threads may do all of it at once. (The rules of RFC 6265 themselves are <see cref="CookieStoreTests"/>'.)
/// </summary>
public sealed class HttpAsmCookiesTests
{
    /// <summary>The run's token.</summary>
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>What a program does with a session's cookie: reads what a request would send, by name or all, sets its own, takes one away, logs out.</summary>
    [Fact]
    [Requirement("RFC6265-7.2-p1")]
    public void ReadsSetsAndRemoves()
    {
        Platform.RequireLinuxX64();
        var cookies = new HttpAsmCookies();
        Assert.Null(cookies["https://shop.example/", "sid"]);
        Assert.Equal((0, "", 0), (cookies.Count, cookies.GetCookieHeader("https://shop.example/"), cookies.GetCookies("https://shop.example/").Count));
        cookies.Clear();                                                                        // (nothing there yet, not even a store)
        cookies.ClearSession();
        Assert.False(cookies.Remove(new HttpAsmCookie("sid", "", "shop.example")));

        cookies.SetCookie("https://shop.example/account/login", "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax");
        cookies.SetCookie("https://shop.example/account/login", "seen=1");
        cookies.Add(new HttpAsmCookie("lang", "en", "example") { HostOnly = false });               // one label: that host's alone, whatever HostOnly says
        cookies.Add(new HttpAsmCookie("site", "all", "shop.example") { HostOnly = false, Expires = DateTimeOffset.UtcNow.AddDays(1) });

        Assert.Equal("abc", cookies["https://shop.example/", "sid"]);
        Assert.Equal("abc", cookies[new Uri("https://SHOP.example/any"), "sid"]);
        Assert.Null(cookies["http://shop.example/", "sid"]);                                    // (Secure)
        Assert.Null(cookies["https://www.shop.example/", "sid"]);                               // (that host's alone)
        Assert.Null(cookies["https://shop.example/", "SID"]);
        Assert.Null(cookies["https://shop.example/", "seen"]);                                  // (of /account)
        Assert.Equal("1", cookies["https://shop.example/account/", "seen"]);
        Assert.Equal("all", cookies["https://www.shop.example/", "site"]);
        Assert.Equal("seen=1; sid=abc; site=all", cookies.GetCookieHeader("https://shop.example/account/orders?q=1"));
        Assert.Equal(["seen", "sid", "site"], cookies.GetCookies("https://shop.example/account/orders").Select(cookie => cookie.Name));
        Assert.Equal(["sid", "seen", "lang", "site"], cookies.Select(cookie => cookie.Name));                    // (all of them, the oldest first)
        Assert.Equal(4, cookies.Count);

        HttpAsmCookie sid = cookies.First();
        Assert.Equal(("sid", "abc", "shop.example", "/", true, true, true, HttpAsmSameSite.Lax, null), (sid.Name, sid.Value, sid.Domain, sid.Path, sid.HostOnly, sid.Secure, sid.HttpOnly, sid.SameSite, sid.Expires));
        Assert.InRange(sid.Created!.Value, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow);
        Assert.InRange(sid.LastUsed!.Value, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow);

        cookies.Add(sid with { Value = "xyz" });                                                // in its own place
        Assert.Equal(("xyz", 4, "sid"), (cookies["https://shop.example/", "sid"], cookies.Count, cookies.First().Name));

        cookies.ClearSession();
        Assert.Equal(["site"], cookies.Select(cookie => cookie.Name));
        Assert.True(cookies.Remove(new HttpAsmCookie("site", "whatever", "SHOP.example")));
        Assert.False(cookies.Remove(new HttpAsmCookie("site", "whatever", "shop.example")));
        Assert.Empty(cookies);

        cookies.Add(sid);
        cookies.Add(sid with { Name = "stays", Expires = DateTimeOffset.UtcNow.AddDays(1) });
        cookies.Clear();                                                                        // (every one, not the session's alone)
        Assert.Equal((0, ""), (cookies.Count, cookies.GetCookieHeader("https://shop.example/")));
    }

    /// <summary>Logging out of one site, as the documentation says it is done.</summary>
    [Fact]
    public void LogsOutOfOneSite()
    {
        Platform.RequireLinuxX64();
        HttpAsmCookies cookies = [new("a", "1", "a.example"), new("b", "2", "a.example") { HostOnly = false }, new("c", "3", "b.example")];
        foreach (HttpAsmCookie cookie in cookies.GetCookies("https://a.example/"))
        {
            Assert.True(cookies.Remove(cookie));
        }

        Assert.Equal(["c"], cookies.Select(cookie => cookie.Name));
    }

    /// <summary>
    /// Expires: a cookie is gone from that moment on, whoever asks; one that is over when it is added takes the one with its name, domain and path away, without a word, so that a file saved
    /// long ago loads.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ExpiredCookiesGo()
    {
        Platform.RequireLinuxX64();
        var over = DateTimeOffset.UtcNow.AddSeconds(-1);
        HttpAsmCookies cookies = [new("a", "1", "a.example"), new("b", "2", "a.example") { Expires = over }, new("a", "3", "a.example") { Path = "/x", Expires = over }];
        Assert.Equal(["a=1"], cookies.Select(cookie => $"{cookie.Name}={cookie.Value}"));
        cookies.Add(new HttpAsmCookie("a", "", "a.example") { Expires = over });
        Assert.Empty(cookies);

        cookies.SetCookie("http://a.example/", "soon=1; Max-Age=1");
        cookies.SetCookie("http://a.example/", "stays=1");
        Assert.Equal(2, cookies.Count);
        for (int i = 0; cookies.Count == 2; i++)
        {
            Assert.True(i < 200, "it did not expire in 10 s");
            await Task.Delay(50, Token);
        }

        Assert.Equal("stays=1", cookies.GetCookieHeader("http://a.example/"));
        cookies.SetCookie("http://a.example/", "stays=; Expires=Sun, 06 Nov 1994 08:49:37 GMT");        // (how a server takes one back: no exception)
        Assert.Equal(0, cookies.Count);

        var soon = DateTimeOffset.UtcNow.AddMilliseconds(200);
        HttpAsmCookies others = [new("stays", "1", "a.example"), new("goes", "1", "a.example") { Expires = soon }];
        while (DateTimeOffset.UtcNow <= soon)
        {
            await Task.Delay(20, Token);
        }

        Assert.Equal(["stays"], others.Select(cookie => cookie.Name));                                  // (nobody asked for anything since: the walk itself looks at the clock)
    }

    /// <summary>
    /// A cookie of the program's that cannot be kept is an exception that names the property, the rule and what to do, never nothing at all - and never the value, which may be a session - and
    /// changes nothing.
    /// </summary>
    /// <param name="name">Its name.</param>
    /// <param name="value">Its value.</param>
    /// <param name="domain">Its domain.</param>
    /// <param name="path">Its path.</param>
    /// <param name="says">What the message says.</param>
    /// <remarks>What only its value kept out is still a name, a domain and a path, and takes the cookie away that has them. The last two domains are ones that .NET's Uri parses, but has no name for: IDNA makes a "/" of the
    /// first one's letter, and would need more than the 63 octets of a label for the second.</remarks>
    [Theory]
    [InlineData("", "v", "a.example", "/", "The cookie has no Name.")]
    [InlineData("a=b", "s3cret", "a.example", "/", "Name 'a=b' holds a \"=\"")]
    [InlineData("a;b", "s3cret", "a.example", "/", "Name holds U+003B at index 1")]
    [InlineData("a\r\nb", "s3cret", "a.example", "/", "Name holds U+000D at index 1")]
    [InlineData(" a", "s3cret", "a.example", "/", "Name begins or ends with white space")]
    [InlineData("a", "s3cret;", "a.example", "/", "Value holds U+003B at index 6")]
    [InlineData("a", "s3cret\0", "a.example", "/", "Value holds U+0000 at index 6")]
    [InlineData("a", "s3cret\u007F", "a.example", "/", "Value holds U+007F at index 6")]
    [InlineData("a", "s3cret\t", "a.example", "/", "Value begins or ends with white space")]
    [InlineData("a", "s3cret€", "a.example", "/", "Value holds U+20AC at index 6: a header field's character is one octet")]
    [InlineData("a", null, "a.example", "/", "Value is null: give \"\" for an empty one")]
    [InlineData(null, "s3cret", "a.example", "/", "Name is null")]
    [InlineData("a", "s3cret", "a.example", null, "Path is null")]
    [InlineData("a", "s3cret", "a.example", "", "is '': a path begins with \"/\"")]
    [InlineData("a", "s3cret", "a.example", "x", "The Path of cookie 'a' is 'x': a path begins with \"/\"")]
    [InlineData("a", "s3cret", "a.example", "/x\ny", "Path holds U+000A at index 2")]
    [InlineData("a", "s3cret", "", "/", "no Domain")]
    [InlineData("a", "s3cret", null, "/", "no Domain")]
    [InlineData("a", "s3cret", ".a.example", "/", "begins with a \".\": leave it out. What makes a cookie go to the hosts below its Domain too is HostOnly = false.")]
    [InlineData("a", "s3cret", "https://a.example/", "/", "is no host")]
    [InlineData("a", "s3cret", "a.example:8080", "/", "is no host")]
    [InlineData("a", "s3cret", "[::1]:8080", "/", "is no host")]
    [InlineData("a", "s3cret", "user@a.example", "/", "is no host")]
    [InlineData("a", "s3cret", "a.example/x", "/", "is no host")]
    [InlineData("a", "s3cret", "a.example\\x", "/", "is no host")]
    [InlineData("a", "s3cret", "a.example?x", "/", "is no host")]
    [InlineData("a", "s3cret", "a.example#x", "/", "is no host")]
    [InlineData("a", "s3cret", "a b", "/", "is no host")]
    [InlineData("a", "s3cret", "a.example\r\n", "/", "is no host")]
    [InlineData("a", "s3cret", "a..example", "/", "is no host")]
    [InlineData("a", "s3cret", "a\uFF0Fb.example", "/", "is no host")]
    [InlineData("a", "s3cret", "üüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüüü.example", "/", "is no host")]
    public void SaysWhyACookieCannotBeAdded(string? name, string? value, string? domain, string? path, string says)
    {
        Platform.RequireLinuxX64();
        HttpAsmCookies cookies = [new("a", "kept", "a.example")];
        var cookie = new HttpAsmCookie(name!, value!, domain!) { Path = path! };
        var refusal = Assert.Throws<CookieException>(() => cookies.Add(cookie));
        Assert.Contains(says, refusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cret", refusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain('\n', refusal.Message);
        Assert.Equal(["kept"], cookies.Select(kept => kept.Value));
        Assert.Equal((name, domain, path) == ("a", "a.example", "/"), cookies.Remove(cookie));
    }

    /// <summary>What a server's cookie is refused for, said to a program that asks (<see cref="HttpAsmCookies.SetCookie(string, string)"/>): each rule of the store, with what to do, and never the
    /// value.</summary>
    /// <param name="uri">The URI that was asked for.</param>
    /// <param name="setCookie">The Set-Cookie value.</param>
    /// <param name="says">What the message says.</param>
    [Theory]
    [InlineData("https://a.example/", "s3cret", "no name=value")]
    [InlineData("https://a.example/", "=s3cret", "no name=value")]
    [InlineData("https://a.example/", "", "no name=value")]
    [InlineData("https://a.example/", "a=s3cret\n", "a control character")]
    [InlineData("https://a.example/", "a=s3cret€", "holds U+20AC at index 8")]
    [InlineData("https://a.example/", "a=s3cret; Domain=b.example", "The Domain of cookie 'a' does not cover 'a.example'")]
    [InlineData("https://1.2.3.4/", "a=s3cret; Domain=3.4", "The Domain of cookie 'a' does not cover '1.2.3.4'")]
    [InlineData("https://a.example/", "a=s3cret; Domain=example", "is one that everybody can register names under: a single label; without a Domain it is for 'a.example' alone")]
    [InlineData("http://a.example/", "a=s3cret; Secure", "Cookie 'a' is Secure, and 'http' is not")]
    [InlineData("https://a.example/", "__Secure-a=s3cret", "Cookie '__Secure-a' is not what its name promises")]
    [InlineData("https://a.example/", "__Host-a=s3cret; Secure; Path=/x", "\"__Host-\" for a Secure one with Path=/ and no Domain")]
    [InlineData("http://a.example/", "sid=s3cret", "a Secure one of that name is kept")]
    public void SaysWhyAServersCookieIsNotKept(string uri, string setCookie, string says)
    {
        Platform.RequireLinuxX64();
        HttpAsmCookies cookies = [new("sid", "kept", "a.example") { Secure = true }];
        var refusal = Assert.Throws<CookieException>(() => cookies.SetCookie(uri, setCookie));
        Assert.Contains(says, refusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("s3cret", refusal.Message, StringComparison.Ordinal);
        Assert.Equal(["kept"], cookies.Select(kept => kept.Value));
    }

    /// <summary>The limits: what goes when one is reached, and what is longer than one; each says so where a program asked. Out of their range they are refused when the store is made.</summary>
    [Fact]
    [Requirement("RFC6265-6.1-p1")]
    public void KeepsItsLimits()
    {
        Platform.RequireLinuxX64();
        var defaults = new HttpAsmCookies();
        Assert.Equal((3000, 180, 4096, null), (defaults.Capacity, defaults.PerDomainCapacity, defaults.MaxCookieSize, defaults.IsPublicSuffix));
        foreach (Func<HttpAsmCookies> wrong in (Func<HttpAsmCookies>[])
                 [() => new() { Capacity = 0 }, () => new() { PerDomainCapacity = 0 }, () => new() { MaxCookieSize = 0 }, () => new() { MaxCookieSize = 65_537 }, () => new() { Capacity = -1 }])
        {
            Assert.Throws<ArgumentOutOfRangeException>(wrong);
        }

        DateTimeOffset start = DateTimeOffset.UtcNow.AddHours(-1);
        var few = new HttpAsmCookies { Capacity = 3, PerDomainCapacity = 2, MaxCookieSize = 10 };
        for (int i = 0; i < 4; i++)
        {
            few.Add(new HttpAsmCookie($"n{i}", "", i < 3 ? "a.example" : "b.example") { LastUsed = start.AddMinutes(i) });
        }

        Assert.Equal(["n1", "n2", "n3"], few.Select(cookie => cookie.Name));                    // (a.example had one too many)
        few.Add(new HttpAsmCookie("n4", "", "c.example"));
        Assert.Equal(["n2", "n3", "n4"], few.Select(cookie => cookie.Name));

        few.Add(new HttpAsmCookie("name", "123456", "d.example"));                                // ten octets
        Assert.Contains("may have 10 octets each. new HttpAsmCookies { MaxCookieSize = ... }",
            Assert.Throws<CookieException>(() => few.Add(new HttpAsmCookie("name", "1234567", "d.example"))).Message, StringComparison.Ordinal);
        Assert.Contains("Cookie 'n' is longer", Assert.Throws<CookieException>(() => few.Add(new HttpAsmCookie("n", "", "d.example") { Path = "/1234567890" })).Message, StringComparison.Ordinal);
        Assert.Contains("Cookie 'name' is longer", Assert.Throws<CookieException>(() => few.SetCookie("http://d.example/", "name=1234567; Path=/")).Message, StringComparison.Ordinal);
        few.Add(new HttpAsmCookie("n", "", new string('d', 255)));
        Assert.Contains("Domain is longer than any host name (255 octets)", Assert.Throws<CookieException>(() => few.Add(new HttpAsmCookie("n", "", new string('d', 256)))).Message, StringComparison.Ordinal);

        // From http nothing pushes a Secure cookie out, so a store full of them has no room.
        HttpAsmCookies secure = new() { Capacity = 1 };
        secure.Add(new HttpAsmCookie("a", "", "a.example") { Secure = true });
        Assert.Contains("raise PerDomainCapacity (180) or Capacity (1)", Assert.Throws<CookieException>(() => secure.SetCookie("http://b.example/", "b=1")).Message, StringComparison.Ordinal);
        secure.SetCookie("https://b.example/", "b=1");
        Assert.Equal(["b"], secure.Select(cookie => cookie.Name));

        // The largest that may be asked for, which the store does not take in advance.
        var largest = new HttpAsmCookies { Capacity = int.MaxValue, PerDomainCapacity = int.MaxValue, MaxCookieSize = 65_536 };
        largest.Add(new HttpAsmCookie("n", new string('v', 65_535), "a.example"));
        Assert.Equal(65_537, largest.GetCookieHeader("http://a.example/").Length);
        Assert.Equal(new string('v', 65_535), largest["http://a.example/", "n"]);
    }

    /// <summary>
    /// The room that cookies are copied through for a moment goes back to the pool empty: the pool's next user, any code of the process, finds no session in it. (The pool gives a thread the array that this one
    /// gave back last, unless a collection came between: so it is tried until the array was used.)
    /// </summary>
    [Fact]
    public void LeavesNoSecretInThePool()
    {
        Platform.RequireLinuxX64();
        var cookies = new HttpAsmCookies { new HttpAsmCookie("sid", "a secret", "a.example") };
        foreach ((int size, Func<object> ask) in ((int, Func<object>)[])[(1024, () => cookies.GetCookieHeader("http://a.example/")), (4096, () => cookies.GetCookies("http://a.example/"))])
        {
            byte[] room;
            int tries = 0;
            do
            {
                Assert.True(++tries < 100, "no array that this thread gave back was used");
                room = ArrayPool<byte>.Shared.Rent(size);
                room.AsSpan().Fill(0xA5);
                ArrayPool<byte>.Shared.Return(room);
                _ = ask();
            }
            while (room[^1] == 0xA5 && room[0] == 0xA5);                                    // (nobody wrote to it, nor cleared it)
            Assert.Equal(-1, room.AsSpan().IndexOf("secret"u8));
            Assert.Equal(0, room[^1]);
        }
    }

    /// <summary>
    /// The program's own word on public suffixes: asked about a Domain of two labels or more that covers the host, in lower case; "yes" refuses the cookie; the function may use the store itself;
    /// and where it throws, the program's own call throws that on, with nothing kept.
    /// </summary>
    /// <exception cref="InvalidDataException">Thrown by the function that the test gives the store, and caught by the test.</exception>
    [Fact]
    public void AsksTheProgramAboutPublicSuffixes()
    {
        Platform.RequireLinuxX64();
        var asked = new List<string>();
        HttpAsmCookies? itself = null;
        var cookies = new HttpAsmCookies
        {
            IsPublicSuffix = domain =>
            {
                asked.Add($"{domain} beside {itself!.Count}");
                return domain switch { "co.uk" => true, "bad.example" => throw new InvalidDataException("the list is broken"), _ => false };
            },
        };
        itself = cookies;
        cookies.SetCookie("https://www.a.co.uk/", "a=1; Domain=A.CO.uk");
        cookies.SetCookie("https://www.a.co.uk/", "b=1");
        var refusal = Assert.Throws<CookieException>(() => cookies.SetCookie("https://www.a.co.uk/", "c=1; Domain=co.uk"));
        Assert.Contains("(a single label, or IsPublicSuffix said so)", refusal.Message, StringComparison.Ordinal);
        Assert.Equal("the list is broken", Assert.Throws<InvalidDataException>(() => cookies.SetCookie("https://x.bad.example/", "d=1; Domain=bad.example")).Message);
        cookies.SetCookie("https://www.a.co.uk/", "e=1; Domain=a.co.uk");                        // (what one call threw is not the next one's)
        Assert.Throws<CookieException>(() => cookies.SetCookie("https://www.a.co.uk./", "c=1; Domain=co.uk."));     // (an absolute name, as no list writes it)
        cookies.Add(new HttpAsmCookie("f", "1", "co.uk") { HostOnly = false });                  // (the program's own cookies are its own word)
        Assert.Equal(["a.co.uk beside 0", "co.uk beside 2", "bad.example beside 2", "a.co.uk beside 2", "co.uk beside 3"], asked);
        Assert.Equal(["a", "b", "e", "f"], cookies.Select(cookie => cookie.Name));
    }

    /// <summary>Hosts in every form a program has them: an IDN in its own letters or as A-labels, an IPv6 address with or without brackets, an IPv4 one in its old short forms, in any case. What is told has the form that
    /// goes out: with another one it would be kept, and no request would ever carry it.</summary>
    /// <param name="domain">The Domain given.</param>
    /// <param name="uri">A URI there.</param>
    /// <param name="told">The Domain told.</param>
    [Theory]
    [InlineData("bücher.example", "http://bücher.example/", "xn--bcher-kva.example")]
    [InlineData("BÜCHER.example", "http://xn--bcher-kva.example/", "xn--bcher-kva.example")]
    [InlineData("xn--bcher-kva.example", "http://bücher.example/", "xn--bcher-kva.example")]
    [InlineData("Shop.Example", "http://sHOP.example/", "shop.example")]
    [InlineData("a_b.example", "http://a_b.example/", "a_b.example")]
    [InlineData("::1", "http://[::1]:8080/", "[::1]")]
    [InlineData("[2001:DB8::0:1]", "http://[2001:db8:0::1]/", "[2001:db8::1]")]
    [InlineData("127.0.0.1", "http://127.0.0.1:81/", "127.0.0.1")]
    [InlineData("localhost", "http://localhost:81/", "localhost")]
    [InlineData("127.1", "http://127.0.0.1/", "127.0.0.1")]
    [InlineData("0x7F000001", "http://127.0.0.1/", "127.0.0.1")]
    [InlineData("127.0.0.1", "http://2130706433/", "127.0.0.1")]
    [InlineData("a.example.", "http://a.example./", "a.example.")]
    [InlineData("Rack.7B", "http://rack.7b/", "rack.7b")]
    public void TakesAHostInAnyForm(string domain, string uri, string told)
    {
        Platform.RequireLinuxX64();
        HttpAsmCookies cookies = [new("a", "1", domain)];
        Assert.Equal("1", cookies[uri, "a"]);
        HttpAsmCookie kept = Assert.Single(cookies);
        Assert.Equal((told, true), (kept.Domain, kept.HostOnly));
        cookies.SetCookie(uri, "a=2; Path=/");
        Assert.Equal(["2"], cookies.Select(cookie => cookie.Value));                            // (the same cookie as the server's)
        Assert.True(cookies.Remove(new HttpAsmCookie("a", "", domain)));
    }

    /// <summary>
    /// A Domain is taken where .NET's Uri has it for a host, and then a request there carries the cookie; where Uri does not, no request can ever go there, and Add says so. Names at the edges of what it takes: labels
    /// of digits alone, longer than DNS has them, without a letter, that begin with a "-" or a "_" (the first two may, a later one may not).
    /// </summary>
    [Fact]
    public void TakesTheHostsThatARequestCanHave()
    {
        Platform.RequireLinuxX64();
        string label = new('d', 64);
        int taken = 0;
        string[] names =
        [
            "_a.example", "a._b.example", "a.b._c.example", "a.b.-c.example", "-", "1.-", "1._a", "1a.-b", "a.1", "1.a", "1.2.3", "1.2.3.4.5", "256.1", "0x", "a.0x7f", "08.1", label, $"a.{label}", $"1.{label}", "a.", "a..", "xn--", "xn--a.example",
        ];
        foreach (string name in names)
        {
            HttpAsmCookies cookies = new();
            var cookie = new HttpAsmCookie("n", "v", name);
            if (Uri.TryCreate($"http://{name}/", UriKind.Absolute, out Uri? uri))
            {
                cookies.Add(cookie);
                Assert.Equal((name, "n=v"), (name, cookies.GetCookieHeader(uri)));
                Assert.Equal((name, true), (name, cookies.Remove(cookie)));
                taken++;
            }
            else
            {
                Assert.Contains("is no host", Assert.Throws<CookieException>(() => cookies.Add(cookie)).Message, StringComparison.Ordinal);
                Assert.Equal((name, false), (name, cookies.Remove(cookie)));
            }
        }

        Assert.InRange(taken, 1, names.Length - 1);                                             // (both kinds were there)
    }

    /// <summary>A SameSite that is none of the enumeration's, a number that a program cast, has the two bits that the store keeps of it, and touches nothing else of its cookie.</summary>
    [Fact]
    public void KeepsASameSiteThatIsNoneFromTheRest()
    {
        Platform.RequireLinuxX64();
        HttpAsmCookies cookies = [new("a", "1", "a.example") { SameSite = (HttpAsmSameSite)0x7FFF_FFF1 }];
        HttpAsmCookie kept = Assert.Single(cookies);
        Assert.Equal((HttpAsmSameSite.Lax, true, false, false, null), (kept.SameSite, kept.HostOnly, kept.Secure, kept.HttpOnly, kept.Expires));
    }

    /// <summary>What is no URI of a request with cookies is refused where it is given; a WebSocket's is one; and nobody has cookies for a host longer than any.</summary>
    [Fact]
    public void JudgesAUri()
    {
        Platform.RequireLinuxX64();
        HttpAsmCookies cookies = [new("a", "1", "a.example"), new("s", "2", "a.example") { Secure = true }];
        Assert.Equal(("a=1", "a=1; s=2"), (cookies.GetCookieHeader("ws://a.example/"), cookies.GetCookieHeader("wss://a.example/")));
        foreach (string uri in (string[])["ftp://a.example/", "file:///a", "urn:a"])
        {
            Assert.Equal("uri", Assert.Throws<ArgumentException>(() => cookies.GetCookies(uri)).ParamName);
            Assert.Throws<ArgumentException>(() => cookies.GetCookieHeader(new Uri(uri)));
            Assert.Throws<ArgumentException>(() => cookies.SetCookie(uri, "a=1"));
            Assert.Throws<ArgumentException>(() => cookies[uri, "a"]);
        }

        string longer = $"http://{string.Join('.', Enumerable.Repeat(new string('a', 63), 5))}/";
        Assert.Equal((0, ""), (cookies.GetCookies(longer).Count, cookies.GetCookieHeader(longer)));
        Assert.Throws<ArgumentException>(() => cookies.GetCookies(new Uri("/relative", UriKind.Relative)));
        Assert.Throws<UriFormatException>(() => cookies.GetCookies("a.example"));
        Assert.Throws<ArgumentNullException>(() => cookies.GetCookies((string)null!));
        Assert.Throws<ArgumentNullException>(() => cookies.GetCookies((Uri)null!));
        Assert.Throws<ArgumentNullException>(() => cookies["http://a.example/", null!]);
        Assert.Throws<ArgumentNullException>(() => cookies.SetCookie("http://a.example/", null!));
        Assert.Throws<ArgumentNullException>(() => cookies.Add(null!));
        Assert.Throws<ArgumentNullException>(() => cookies.Remove(null!));
    }

    /// <summary>
    /// Saved with .NET's JSON and loaded again, a store tells the same cookies in the same order, sends each request the same ones, and lets the same go when it is full: over random cookies of every
    /// shape, some from servers. Not even a cookie that is its host's alone becomes one for the hosts below, which it does on the way through .NET's own type.
    /// </summary>
    /// <param name="seed">What the cookies are made from.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void BehavesTheSameOnceSavedAndLoaded(int seed)
    {
        Platform.RequireLinuxX64();
        var random = new Random(seed);
        string[] hosts = ["shop.example", "www.shop.example", "a.b.shop.example", "example", "other.test", "127.0.0.1", "[::1]", "xn--bcher-kva.example"];
        string[] paths = ["/", "/a", "/a/", "/a/b", "/A", "/a%20b", "/a/b/c.d"];
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        string Text(string octets, int most) => new([.. Enumerable.Range(0, random.Next(most + 1)).Select(_ => octets[random.Next(octets.Length)])]);
        HttpAsmCookie Any() => new("n" + Text("abcAB01!#$\"", 2), Text("abc019=,\"%\xE9\xFF", 20), hosts[random.Next(hosts.Length)])
        {
            Path = paths[random.Next(paths.Length)],
            HostOnly = random.Next(2) == 0,
            Secure = random.Next(3) == 0,
            HttpOnly = random.Next(2) == 0,
            SameSite = (HttpAsmSameSite)random.Next(4),
            Expires = random.Next(2) == 0 ? null : now.AddMinutes(random.Next(10, 1_000_000)),
            Created = now.AddMilliseconds(-random.Next(0, 5000)),                                 // (several in one millisecond, too)
            LastUsed = now.AddSeconds(-random.Next(0, 50)),
        };
        HttpAsmCookies Empty() => new() { Capacity = 300, PerDomainCapacity = 80 };

        HttpAsmCookies cookies = Empty();
        for (int i = 0; i < 600; i++)
        {
            cookies.Add(Any());
        }

        cookies.SetCookie("https://www.shop.example/a/b", "server=1; Domain=shop.example; SameSite=None; Secure; HttpOnly; Max-Age=100000");
        cookies.SetCookie("https://www.shop.example/a/b", "other=\"2\"");
        Assert.InRange(cookies.Count, 200, 300);

        string saved = JsonSerializer.Serialize(cookies);
        HttpAsmCookies loaded = Empty();
        foreach (HttpAsmCookie cookie in JsonSerializer.Deserialize<HttpAsmCookie[]>(saved)!)
        {
            loaded.Add(cookie);
        }

        void Same(string when)
        {
            Assert.Equal((when, cookies.Count), (when, loaded.Count));
            Assert.Equal(cookies, loaded);
            foreach (string scheme in (string[])["http", "https"])
            {
                foreach (string host in (string[])[.. hosts, "below.www.shop.example", "x.test", "x.localhost"])
                {
                    foreach (string path in (string[])[.. paths, "/a/b/c.d/e?q", "/ab"])
                    {
                        Assert.Equal(cookies.GetCookies($"{scheme}://{host}{path}"), loaded.GetCookies($"{scheme}://{host}{path}"));
                    }
                }
            }
        }

        Same("loaded");
        // And from then on: past the limits both let the same go.
        for (int i = 0; i < 300; i++)
        {
            HttpAsmCookie next = Any();
            cookies.Add(next);
            loaded.Add(next);
            if (random.Next(10) == 0)
            {
                HttpAsmCookie gone = cookies.ElementAt(random.Next(cookies.Count));
                Assert.Equal((true, true), (cookies.Remove(gone), loaded.Remove(gone)));
            }
        }

        Same("after 300 more");
        Assert.Contains(cookies, cookie => cookie.HostOnly && cookie.Domain == "shop.example");
    }

    /// <summary>The saved form: a JSON array with .NET's and RFC 6265's names, the three words of SameSite, times as ISO 8601; and the shortest way to load it.</summary>
    [Fact]
    public void SavesAsJson()
    {
        Platform.RequireLinuxX64();
        HttpAsmCookies cookies =
        [
            new("sid", "abc", "shop.example")
            {
                Secure = true, SameSite = HttpAsmSameSite.Strict, Created = DateTimeOffset.UnixEpoch.AddDays(1), LastUsed = DateTimeOffset.UnixEpoch.AddDays(2),
                Expires = new DateTimeOffset(9999, 1, 2, 3, 4, 5, TimeSpan.Zero),
            },
        ];
        string saved = JsonSerializer.Serialize(cookies);
        Assert.Equal("""[{"Name":"sid","Value":"abc","Domain":"shop.example","Path":"/","HostOnly":true,"Secure":true,"HttpOnly":false,"SameSite":"Strict","Expires":"9999-01-02T03:04:05+00:00","Created":"1970-01-02T00:00:00+00:00","LastUsed":"1970-01-03T00:00:00+00:00"}]""",
            saved);
        HttpAsmCookies loaded = [.. JsonSerializer.Deserialize<HttpAsmCookie[]>(saved)!];
        Assert.Equal(cookies, loaded);
        // A file from somebody else's hand, with the least there is to say.
        HttpAsmCookies least = [.. JsonSerializer.Deserialize<HttpAsmCookie[]>("""[{"Name":"a","Value":"1","Domain":"a.example"}]""")!];
        Assert.Equal("a=1", least.GetCookieHeader("http://a.example/x"));
    }

    /// <summary>
    /// The lines that the class gives a program hold for whatever a server sent: what is saved loads again, and taking away what a request would carry logs out. A site with parameters in its paths
    /// ("/app;v=1/login") gives a session that names no Path one with a ";" in it.
    /// </summary>
    [Fact]
    public void SavesAndRemovesWhateverAServerSent()
    {
        Platform.RequireLinuxX64();
        var cookies = new HttpAsmCookies();
        cookies.SetCookie("https://shop.example/app;v=1/login", "sid=1; Secure; HttpOnly");
        Assert.Equal("/app;v=1", Assert.Single(cookies).Path);
        HttpAsmCookies loaded = [.. JsonSerializer.Deserialize<HttpAsmCookie[]>(JsonSerializer.Serialize(cookies))!];
        Assert.Equal(cookies, loaded);
        Assert.Equal("sid=1", loaded.GetCookieHeader("https://shop.example/app;v=1/basket"));
        foreach (HttpAsmCookie cookie in cookies.GetCookies("https://shop.example/app;v=1/basket"))
        {
            Assert.True(cookies.Remove(cookie));
        }

        Assert.Equal("", cookies.GetCookieHeader("https://shop.example/app;v=1/basket"));
    }

    /// <summary>
    /// Why the store has a type of its own for a cookie, checked against .NET's as it runs: a session of one host's alone, saved and loaded as <see cref="Cookie"/>, goes to every host below that one, where one
    /// saved from here stays its host's; and what deletes a .NET cookie, its <see cref="Cookie.Expired"/>, does so because a container hands its own objects out, not copies.
    /// </summary>
    [Fact]
    public void DotNetsOwnTypeWouldLoseWhatCounts()
    {
        Platform.RequireLinuxX64();
        var host = new Uri("https://www.shop.example/");
        var below = new Uri("https://x.www.shop.example/");
        const string Session = "sid=abc; Path=/; Secure";

        var container = new CookieContainer();
        container.SetCookies(host, Session);
        Assert.Equal(("sid=abc", ""), (container.GetCookieHeader(host), container.GetCookieHeader(below)));
        var again = new CookieContainer();
        foreach (Cookie cookie in JsonSerializer.Deserialize<Cookie[]>(JsonSerializer.Serialize(container.GetAllCookies()))!)
        {
            again.Add(cookie);
        }

        Assert.Equal(("sid=abc", "sid=abc"), (again.GetCookieHeader(host), again.GetCookieHeader(below)));

        var cookies = new HttpAsmCookies();
        cookies.SetCookie(host, Session);
        HttpAsmCookies loaded = [.. JsonSerializer.Deserialize<HttpAsmCookie[]>(JsonSerializer.Serialize(cookies))!];
        Assert.Equal(("sid=abc", ""), (loaded.GetCookieHeader(host), loaded.GetCookieHeader(below)));

        foreach (Cookie cookie in container.GetAllCookies())
        {
            cookie.Expired = true;
        }

        Assert.Equal("", container.GetCookieHeader(host));
    }

    /// <summary>A cookie in a log: everything but its value.</summary>
    [Fact]
    public void TellsACookieWithoutItsValue()
    {
        var cookie = new HttpAsmCookie("sid", "s3cret", "shop.example");
        Assert.Equal("sid=(6 characters); Domain=shop.example; Path=/; HostOnly", cookie.ToString());
        cookie = cookie with { HostOnly = false, Secure = true, HttpOnly = true, SameSite = HttpAsmSameSite.None, Path = "/a", Expires = DateTimeOffset.UnixEpoch };
        Assert.Equal("sid=(6 characters); Domain=shop.example; Path=/a; Secure; HttpOnly; SameSite=None; Expires=Thu, 01 Jan 1970 00:00:00 GMT", $"{cookie}");
    }

    /// <summary>
    /// Enumerating is a snapshot: while other threads add, replace, remove and clear, each walk sees cookies as they were at one moment - no two with one name, domain and path, none half written,
    /// a writer's numbers never going back -, and LINQ, lists and JSON made from it are whole. The loop itself may change the store.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EnumeratesASnapshotWhileThreadsWrite()
    {
        Platform.RequireLinuxX64();
        var cookies = new HttpAsmCookies { PerDomainCapacity = 1000 };
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        long rounds = 0;
        Task[] writers = [.. Enumerable.Range(0, 3).Select(w => Task.Factory.StartNew(() =>
        {
            for (int n = 0; !stop.IsCancellationRequested; n++)
            {
                // A value that says itself whether it is whole: its number as often as its number says.
                cookies.Add(new HttpAsmCookie($"counts{w}", string.Join('.', Enumerable.Repeat(n.ToString(CultureInfo.InvariantCulture), (n % 50) + 1)), "a.example"));
                cookies.Add(new HttpAsmCookie($"comes{w}-{n % 100}", "x", $"h{n % 7}.a.example"));
                cookies.Remove(new HttpAsmCookie($"comes{w}-{(n + 50) % 100}", "", $"h{(n + 50) % 7}.a.example"));
                if (n % 300 == 299)
                {
                    cookies.ClearSession();
                }

                Interlocked.Increment(ref rounds);
            }
        }, stop.Token, TaskCreationOptions.LongRunning, TaskScheduler.Default))];
        try
        {
            int[] last = new int[3];
            for (int walk = 0; walk < 300 || Interlocked.Read(ref rounds) < 10_000; walk++)
            {
                List<HttpAsmCookie> seen = walk % 3 == 0 ? new List<HttpAsmCookie>(cookies) : walk % 3 == 1 ? [.. cookies] : JsonSerializer.Deserialize<List<HttpAsmCookie>>(JsonSerializer.Serialize(cookies))!;
                Assert.DoesNotContain(null, seen);
                Assert.Equal(seen.Count, seen.DistinctBy(cookie => (cookie.Name, cookie.Domain, cookie.Path)).Count());
                foreach (HttpAsmCookie cookie in seen.Where(cookie => cookie.Name.StartsWith("counts", StringComparison.Ordinal)))
                {
                    string[] parts = cookie.Value.Split('.');
                    int n = int.Parse(parts[0], CultureInfo.InvariantCulture), w = cookie.Name[^1] - '0';
                    Assert.True(parts.Length == (n % 50) + 1 && parts.All(part => part == parts[0]), "half a value");
                    Assert.True(n >= last[w], "an older value after a newer one");
                    last[w] = n;
                }
            }

            foreach (HttpAsmCookie cookie in cookies)
            {
                cookies.Remove(cookie);                                                         // (the walk goes on over what was there)
            }
        }
        finally
        {
            await stop.CancelAsync();
        }

        await Task.WhenAll(writers.Select(writer => writer.ContinueWith(_ => { }, TaskScheduler.Default)));
        Assert.All(writers, writer => Assert.False(writer.IsFaulted, writer.Exception?.ToString()));
    }

    /// <summary>Two threads' first cookies at once make one store, and neither's is lost.</summary>
    [Fact]
    public void KeepsBothOfTwoFirstCookies()
    {
        Platform.RequireLinuxX64();
        for (int round = 0; round < 200; round++)
        {
            var cookies = new HttpAsmCookies();
            using var together = new Barrier(4);
            Parallel.For(0, 4, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = Token }, i =>
            {
                together.SignalAndWait(1000, Token);
                cookies.Add(new HttpAsmCookie($"n{i}", "v", "a.example"));
            });
            Assert.Equal(["n0", "n1", "n2", "n3"], cookies.Select(cookie => cookie.Name).Order(StringComparer.Ordinal));
        }
    }

    /// <summary>
    /// A store that nobody holds goes with the collector, its question about public suffixes with it, though that holds the store itself: nobody had to dispose it. And while a program holds it, no
    /// collection takes it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesWithTheCollector()
    {
        Platform.RequireLinuxX64();
        var held = new HttpAsmCookies { IsPublicSuffix = _ => false };
        held.SetCookie("http://www.a.example/", "a=1; Domain=a.example");
        WeakReference forgotten = Forgotten();
        for (int i = 0; forgotten.IsAlive; i++)
        {
            Assert.True(i < 100, "a store that nobody holds is still there");
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(10, Token);
        }

        held.SetCookie("http://www.a.example/", "b=1; Domain=a.example");
        Assert.Equal("a=1; b=1", held.GetCookieHeader("http://a.example/"));
        GC.KeepAlive(held);
    }

    /// <summary>A store that asks a question which holds it, used and forgotten.</summary>
    /// <returns>Who knows whether it is still there.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference Forgotten()
    {
        HttpAsmCookies? cookies = null;
        cookies = new HttpAsmCookies { IsPublicSuffix = _ => cookies!.Count > 1000 };
        cookies.SetCookie("http://www.a.example/", "a=1; Domain=a.example");
        Assert.Equal(1, cookies.Count);
        return new WeakReference(cookies);
    }

    /// <summary>An answer's octets are a cookie's: what is not ASCII comes back as the octets it came in, each a character of the value a program reads.</summary>
    [Fact]
    public void KeepsOctets()
    {
        Platform.RequireLinuxX64();
        var cookies = new HttpAsmCookies();
        string octets = Encoding.Latin1.GetString(Encoding.UTF8.GetBytes("ü€"));
        cookies.SetCookie("http://a.example/", $"a={octets}; Path=/");
        Assert.Equal(octets, cookies["http://a.example/", "a"]);
        Assert.Equal($"a={octets}", cookies.GetCookieHeader("http://a.example/"));
        Assert.Equal("ü€", Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(cookies["http://a.example/", "a"]!)));
    }
}

/// <summary>
/// (M5's client, C5) The memory of cookie stores that nobody disposes, measured as the process's malloc'd memory (<see cref="Native.MallocInUse"/>); in the serial collection, as that is the whole process's.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpAsmCookiesMemoryTests
{
    /// <summary>
    /// A store's memory is the library's, which the collector does not see, and goes with the store when it collects that: stores made, filled and forgotten, some 1.3 MB each, leave nothing behind; nor do the lists
    /// made of one.
    /// </summary>
    /// <remarks>The smallest growth of five rounds is the stores' (<see cref="CookieStoreMemoryTests"/> says why).</remarks>
    [Fact]
    public void ForgottenStoresGiveTheirMemoryBack()
    {
        Platform.RequireLinuxX64();
        void Round()
        {
            for (int i = 0; i < 20; i++)
            {
                Fill();
            }

            for (int i = 0; i < 3; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }

        Round();
        long smallest = long.MaxValue;
        for (int round = 0; round < 5; round++)
        {
            long before = Native.MallocInUse();
            Round();
            smallest = Math.Min(smallest, Native.MallocInUse() - before);
        }

        Assert.True(smallest < 1_000_000, $"malloc's memory grew by {smallest} octets at least in each round of 20 stores forgotten");
    }

    /// <summary>One store of 300 cookies of 4 KB, listed, saved and forgotten. In a method of its own, so that no register of its caller holds it on.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void Fill()
    {
        var cookies = new HttpAsmCookies { Capacity = 1000, PerDomainCapacity = 1000, IsPublicSuffix = _ => false };
        string value = new('v', 4000);
        for (int i = 0; i < 300; i++)
        {
            cookies.SetCookie("http://www.a.example/", $"n{i}={value}; Domain=a.example");
        }

        Assert.Equal(300, cookies.Count());
        Assert.Equal(300 * 4000, cookies.GetCookies("http://a.example/").Sum(cookie => cookie.Value.Length));
    }
}
