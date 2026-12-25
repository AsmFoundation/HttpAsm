using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Cookies through <see cref="HttpAsmHandler"/>, over both engines and beside .NET's handler: which answers' cookies are kept and which requests they go with, how they join a Cookie field the
/// request has, a store switched off and one shared, and what a program can rely on about when they are there. (What becomes of each Set-Cookie value is <see cref="CookieStoreTests"/>', beside .NET's
/// container <see cref="CookieContainerTests"/>'; the store as a program uses it, <see cref="HttpAsmCookiesTests"/>'.)
/// </summary>
public sealed class HttpClientCookieTests
{
    /// <summary>The run's token.</summary>
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>An answer that sets cookies.</summary>
    /// <param name="values">Each Set-Cookie field's value.</param>
    /// <returns>The reply.</returns>
    private static UpstreamReply Sets(params string[] values) => UpstreamReply.Ok("ok", string.Join("\r\n", values.Select(value => $"Set-Cookie: {value}")));

    /// <summary>A program that sends GETs one after another, and tells nothing: what the server read is what counts.</summary>
    /// <param name="targets">Their targets.</param>
    /// <returns>The program.</returns>
    private static Func<HttpClient, Uri, Task<string>> Asks(params string[] targets) => async (client, origin) =>
    {
        foreach (string target in targets)
        {
            using HttpResponseMessage response = await client.GetAsync(new Uri(origin, target), Token);
        }

        return "";
    };

    /// <summary>The Cookie fields of each request, "-" where it had none, " | " between two of one request.</summary>
    /// <param name="run">The run.</param>
    /// <returns>A text for each request.</returns>
    private static IEnumerable<string> Cookies(SideBySideRun run) => run.Requests.Select(request => request.All("Cookie") is { Count: > 0 } cookies ? string.Join(" | ", cookies) : "-");

    // ------------------------------------------------------------------------------------------------- from an answer to the next request

    /// <summary>What an answer to "/first/a" sets, and which cookies the requests after it carry: the server's fields, then the targets, then what each is sent with.</summary>
    public static TheoryData<string[], string, string> Settings => new()
    {
        // (.NET's tests ask for each of these of its container; here it is the next requests that show it)
        { ["A=1"], "/first/b /first/ /first /other", "A=1 A=1 A=1 -" },                                              // no Path: the folder of the request (RFC 6265 5.1.4)
        { ["A=1; Path=/"], "/other /", "A=1 A=1" },
        { ["A=1; Path=/other"], "/first/a /other /other/b /others", "- A=1 A=1 -" },                                  // a path that is not the request's own is a server's to name
        { ["A=1; Path=/", "B=2; Path=/", "C=3; Path=/"], "/", "A=1;B=2;C=3" },
        { [".AspNetCore.Session=RAExEmXpoCbueP_QYM; path=/; samesite=lax; httponly"], "/", ".AspNetCore.Session=RAExEmXpoCbueP_QYM" },
        { ["A=1; Path=/", "A=2; Path=/"], "/", "A=2" },
        { ["A=1; Path=/", "A=; Path=/; Expires=Sun, 06 Nov 1994 08:49:37 GMT"], "/", "-" },                           // taken back
        { ["A=1; Path=/", "A=; Path=/; Max-Age=0"], "/", "-" },
        { ["A=1; Path=/; Max-Age=1000"], "/", "A=1" },
        { ["A=1; Path=/; Domain=127.0.0.1"], "/", "A=1" },
        { ["A=1; Path=/; Domain=other.example", "B=2; Path=/"], "/", "B=2" },                                         // not that server's to set
        { ["A==1=; Path=/"], "/", "A==1=" },
        { ["A=; Path=/"], "/", "A=" },
    };

    /// <summary>A cookie that an answer sets goes with the requests it is for from the next one on, and with no other, as with .NET's handler; the caller's messages are not changed by it.</summary>
    /// <param name="fields">The answer's Set-Cookie values.</param>
    /// <param name="targets">The targets asked for after it.</param>
    /// <param name="cookies">What each is sent with, "-" for no field at all; without the space behind a ";".</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Settings))]
    [Requirement("RFC6265-5.4-p4")]
    public async Task ACookieGoesWithTheRequestsItIsFor(string[] fields, string targets, string cookies)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(() =>
        {
            int count = 0;
            return _ => Interlocked.Increment(ref count) == 1 ? Sets(fields) : UpstreamReply.Ok("ok");
        }, async (client, origin) =>
        {
            var got = new StringBuilder();
            foreach (string target in (string[])["/first/a", .. targets.Split(' ')])
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, target));
                using HttpResponseMessage response = await client.SendAsync(request, Token);
                Assert.False(request.Headers.Contains("Cookie"), "a program's own message was changed");
                got.AppendLine(await SideBySide.DescribeAsync(response));                     // (Set-Cookie is the caller's to read all the same)
            }

            return got.ToString();
        });
        Assert.Equal(["-", .. cookies.Split(' ').Select(one => one.Replace(";", "; ", StringComparison.Ordinal))], Cookies(run));
        Assert.Equal(fields.Length, run.Program.Split("Set-Cookie: ").Length - 1);
    }

    /// <summary>
    /// Every final answer's cookies are kept, whatever its status, and no other's: neither those of a 1xx answer, which RFC 6265 lets a client pass over, nor those in a trailer. As .NET's handler does
    /// it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC6265-3-p3#2", "RFC6265-3-p3#3")]
    public async Task KeepsTheCookiesOfEveryFinalAnswer()
    {
        Platform.RequireLinuxX64();
        string[] answers =
        [
            .. ((int[])[200, 201, 206, 300, 303, 400, 401, 403, 404, 407, 418, 500, 503]).Select(status => $"HTTP/1.1 {status} Any\r\nSet-Cookie: s{status}=1; Path=/\r\nContent-Length: 2\r\n\r\nok"),
            "HTTP/1.1 204 No Content\r\nSet-Cookie: s204=1; Path=/\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nSet-Cookie: s304=1; Path=/\r\n\r\n",
            "HTTP/1.1 100 Continue\r\nSet-Cookie: early100=1; Path=/\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 103 Early Hints\r\nSet-Cookie: early103=1; Path=/\r\n\r\nHTTP/1.1 200 OK\r\nSet-Cookie: late=1; Path=/\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nSet-Cookie: trailer=1; Path=/\r\n\r\n",
        ];
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target == "/end" ? UpstreamReply.Ok("ok") : UpstreamReply.Raw(answers[int.Parse(request.Target.AsSpan(1), CultureInfo.InvariantCulture)]),
            Asks([.. Enumerable.Range(0, answers.Length).Select(i => $"/{i}"), "/end"]));
        Assert.Equal("s200=1; s201=1; s206=1; s300=1; s303=1; s400=1; s401=1; s403=1; s404=1; s407=1; s418=1; s500=1; s503=1; s204=1; s304=1; late=1", Cookies(run).Last());
    }

    /// <summary>A challenge's cookies go with its answer, and those of the answer's own response with the next request. (.NET's GetAsyncWithBasicAuth_ReceiveSetCookie_CookieSent.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AChallengesCookiesGoWithItsAnswer()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Header("Authorization") is null
                ? UpstreamReply.Raw("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"r\"\r\nSet-Cookie: asked=1; Path=/\r\nContent-Length: 0\r\n\r\n")
                : Sets("sid=2; Path=/"),
            Asks("/a", "/b"), settings => settings.Credentials = new NetworkCredential("u", "p"));
        Assert.Equal(["-", "asked=1", "asked=1; sid=2", "asked=1; sid=2"], Cookies(run));
    }

    /// <summary>
    /// The way through a login: a redirect's cookies are there for its next hop, whose own are there for the one after it, each by the path it is for; and what the program added itself goes to
    /// the hops it is for. (.NET's GetAsync_Redirect_CookiesArePreserved, GetAsyncWithRedirect_ReceiveSetCookie_CookieSent and GetAsyncWithRedirect_SetCookieContainer_CorrectCookiesSent.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ARedirectsCookiesGoWithTheNextHop()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target switch
        {
            "/login/user" => HttpClientRedirectTests.Moved(302, "/return", "Set-Cookie: LoggedIn=true; Path=/return\r\nSet-Cookie: a=1; Path=/\r\n"),
            "/return" => HttpClientRedirectTests.Moved(303, "/home", "Set-Cookie: a=2; Path=/\r\nSet-Cookie: LoggedIn=; Path=/return; Max-Age=0\r\n"),
            _ => UpstreamReply.Ok("ok"),
        }, Asks("/login/user", "/return/again"));
        Assert.Equal(["-", "LoggedIn=true; a=1", "a=2", "a=2"], Cookies(run));

        foreach (SideBySideHandler which in SideBySide.Every)
        {
            run = await SideBySide.RunAsync(which, () => request => request.Target == "/path1" ? HttpClientRedirectTests.Moved(302, "/path2") : UpstreamReply.Ok("ok"), Asks("/path1"), settings =>
            {
                settings.CookieContainer.Add(new Cookie("cookie1", "value1", "/path1", "127.0.0.1"));
                settings.CookieContainer.Add(new Cookie("cookie2", "value2", "/path2", "127.0.0.1"));
            }, ours => ours.Cookies = [new("cookie1", "value1", "127.0.0.1") { Path = "/path1" }, new("cookie2", "value2", "127.0.0.1") { Path = "/path2" }]);
            Assert.Equal([(which, "cookie1=value1"), (which, "cookie2=value2")], Cookies(run).Select(cookies => (which, cookies)));
        }
    }

    /// <summary>To another origin a redirect takes the store's cookies for that one, and none of the first's: the store decides at each hop anew, and ports mean nothing to it (RFC 6265 8.5).</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task AnotherOriginGetsItsOwnCookies(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Header("Host")!.StartsWith("localhost", StringComparison.Ordinal)
            ? HttpClientRedirectTests.Moved(302, $"http://127.0.0.1:{HttpClientRedirectTests.PortIn(request)}/end", "Set-Cookie: there=2; Path=/\r\n")
            : request.Target == "/end" ? UpstreamReply.Ok("ok") : HttpClientRedirectTests.Moved(302, $"http://localhost:{HttpClientRedirectTests.PortIn(request)}/on?at=:{HttpClientRedirectTests.PortIn(request)}", "Set-Cookie: here=1; Path=/\r\n"),
            async (client, origin) =>
            {
                for (int i = 0; i < 2; i++)
                {
                    using HttpResponseMessage response = await client.GetAsync(new Uri(origin, $"/from?at=:{origin.Port}"), Token);
                }

                return "";
            });
        Assert.Equal(["-", "-", "here=1", "here=1", "there=2", "here=1"], Cookies(run));
    }

    /// <summary>A cookie is there once the answer's head is: a program that reads a long answer as it comes sends its next request with what the head said, before the first octet of the content.</summary>
    /// <param name="which">Whose handler. (The blocking engine hands no answer out before it is whole.)</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    public async Task ACookieIsThereWithTheHead(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/long" ? UpstreamReply.Raw("HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/\r\nContent-Length: 1000\r\n\r\n") : UpstreamReply.Ok("ok"),
            async (client, origin) =>
            {
                using HttpResponseMessage response = await client.GetAsync(new Uri(origin, "/long"), HttpCompletionOption.ResponseHeadersRead, Token);
                return await client.GetStringAsync(new Uri(origin, "/next"), Token);
            });
        Assert.Equal(["-", "a=1"], Cookies(run));
    }

    // ------------------------------------------------------------------------------------------------- the Cookie field

    /// <summary>The program's own Cookie fields, for <see cref="JoinsTheProgramsOwnCookies"/>: the values, and what goes out with a store that has "s=1; t=2" for the request.</summary>
    public static TheoryData<string[], string> Own => new()
    {
        { [], "s=1; t=2" },
        { ["own=1"], "own=1; s=1; t=2" },
        { ["own=1", "other=2", "third=3"], "own=1; s=1; t=2; other=2; third=3" },                  // (.NET's order: the store's behind the first)
        { ["own=1; other=2"], "own=1; other=2; s=1; t=2" },
        { ["$Version=1; Skin=new"], "$Version=1; Skin=new; s=1; t=2" },
        { ["s=mine"], "s=mine; s=1; t=2" },                                                        // (one name twice: whoever sets one by hand has two)
    };

    /// <summary>
    /// A request has one Cookie field at most: what the program wrote into it and what the store has for the request, joined where .NET's handler joins them. Without anything in the store the program's
    /// field goes out as it is.
    /// </summary>
    /// <param name="own">The program's values.</param>
    /// <param name="expected">The field that goes out.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Own))]
    [Requirement("RFC6265-5.4-p2", "RFC6265-5.4-p4")]
    public async Task JoinsTheProgramsOwnCookies(string[] own, string expected)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target == "/set" ? Sets("s=1; Path=/x", "t=2; Path=/x") : UpstreamReply.Ok("ok"), async (client, origin) =>
        {
            foreach (string target in (string[])["/set", "/x", "/y"])
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, target));
                request.Headers.Add("Before", "1");
                if (own.Length > 0)
                {
                    request.Headers.Add("Cookie", own);
                }

                request.Headers.Add("After", "2");
                using HttpResponseMessage response = await client.SendAsync(request, Token);
            }

            return "";
        });
        string alone = own.Length > 0 ? string.Join("; ", own) : "-";
        Assert.Equal([alone, expected, alone], Cookies(run));
    }

    /// <summary>With content the cookies' field is one of the request's own, before those of its content, and the content arrives whole: from memory, from a stream that ends within the engine's first piece of
    /// 1 MiB, from one that goes on past it, and from a content whose first part goes out before the rest is written.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesWithContentToo()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/set" ? Sets("a=1; Path=/") : UpstreamReply.Ok("ok"), async (client, origin) =>
            {
                (await client.GetAsync(new Uri(origin, "/set"), Token)).Dispose();
                foreach (HttpContent content in (HttpContent[])[new StringContent("b=2"), new StreamContent(new MemoryStream(new byte[300_000])), new StreamContent(new MemoryStream(new byte[1_500_000])), new ByteArrayContent([]),
                    new HttpClientDisposeTests.InTwoParts(new byte[5], Task.CompletedTask, new byte[6], known: false)])
                {
                    (await client.PostAsync(new Uri(origin, "/post"), content, Token)).Dispose();
                }

                return "";
            });
            Assert.Equal(["-", "a=1", "a=1", "a=1", "a=1", "a=1"], Cookies(run));
            Assert.Equal([0, 3, 300_000, 1_500_000, 0, 11], run.Requests.Select(request => request.Body.Length));
        }
    }

    /// <summary>
    /// The URI says which cookies a request gets and whose an answer's are, never the request's own Host field, which names a virtual host behind that address: as in .NET's handler.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesByTheUriNotByTheHostField()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => request.Target == "/set" ? Sets("a=1; Path=/", "b=2; Path=/; Domain=shop.example") : UpstreamReply.Ok("ok"), async (client, origin) =>
        {
            foreach ((string target, string? host) in ((string, string?)[])[("/set", "shop.example"), ("/x", "shop.example"), ("/x", "other.example"), ("/x", null)])
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(origin, target));
                request.Headers.Host = host;
                using HttpResponseMessage response = await client.SendAsync(request, Token);
            }

            return "";
        });
        Assert.Equal(["-", "a=1", "a=1", "a=1"], Cookies(run));
    }

    /// <summary>
    /// A server gets its cookie's octets back as it sent them, though they are not ASCII (UTF-8, Latin-1, what is neither); .NET's handler keeps such a cookie and fails every later request with it, for its
    /// writer takes ASCII alone. The program's own fields are held to ASCII as before.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task GivesAServerItsOctetsBack(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        const string Octets = "\xC3\xBC\xE2\x82\xAC\xFC\xA0\xFF";
        SideBySideRun run = await SideBySide.RunAsync(which, () => request => request.Target == "/set" ? Sets($"a={Octets}; Path=/") : UpstreamReply.Ok("ok"), async (client, origin) =>
        {
            (await client.GetAsync(new Uri(origin, "/set"), Token)).Dispose();
            return await client.GetStringAsync(new Uri(origin, "/x"), Token);
        });
        Assert.Equal(which == SideBySideHandler.DotNet ? "HttpRequestException: Unknown" : "ok", run.Program);
        Assert.Equal(which == SideBySideHandler.DotNet ? ["-"] : (string[])["-", $"a={Octets}"], Cookies(run));
    }

    /// <summary>
    /// Many cookies and long ones: as many as a browser keeps, over 700 KB of them in one field, arrive whole and in order, however small the buffer was that the head was begun in; next to a request that
    /// has none.
    /// </summary>
    /// <param name="which">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task SendsManyAndLongCookies(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        var kept = new HttpAsmCookies();
        for (int i = 0; i < 180; i++)
        {
            kept.Add(new HttpAsmCookie($"n{i:D3}", new string((char)('a' + (i % 26)), 4092), "127.0.0.1") { Path = "/x" });
        }

        SideBySideRun run = await SideBySide.RunAsync(which, () => _ => UpstreamReply.Ok("ok"), Asks("/y", "/x", "/y", "/x"), ours: options => options.Cookies = kept);
        string all = kept.GetCookieHeader("http://127.0.0.1/x");
        Assert.Equal((180 * 4097) + (179 * 2), all.Length);
        Assert.True(Cookies(run).SequenceEqual(["-", all, "-", all]), $"other cookies: {string.Join(", ", Cookies(run).Select(cookies => cookies.Length))}");
    }

    /// <summary>
    /// The head's room is made as long as its cookies need, whatever was free of it: more than they are, exactly as much, less. (Each length around the 1,024 octets that a head's room begins with, with and
    /// without a cookie of the program's own.)
    /// </summary>
    [Fact]
    public unsafe void FindsRoomForCookiesOfEveryLength()
    {
        Platform.RequireLinuxX64();
        var origin = new Origin(IPAddress.Loopback, 80, "a.example");
        foreach (string? own in (string?[])[null, "own=1"])
        {
            for (int length = 960; length < 1040; length++)
            {
                string value = new('v', length);
                var cookies = new HttpAsmCookies { new HttpAsmCookie("n", value, "a.example") };
                using var request = new HttpRequestMessage(HttpMethod.Get, "http://a.example/");
                if (own is not null)
                {
                    request.Headers.Add("Cookie", own);
                }

                var scratch = new RequestScratch();
                scratch.Encode(request, origin, bodyLength: null, codings: null, hop: null, cookies);
                Assert.Equal(1, scratch.FieldCount);
                HttpAsmRequest native;
                HttpAsmField field;
                fixed (byte* text = scratch.Text)
                {
                    scratch.Fill(&native, &field, text, close: false);
                    Assert.Equal("Cookie", Encoding.ASCII.GetString(field.Name, (int)field.NameLength));
                    Assert.Equal($"{(own is null ? "" : own + "; ")}n={value}", Encoding.ASCII.GetString(field.Value, (int)field.ValueLength));
                }
            }
        }
    }

    /// <summary>
    /// Behind a proxy that reads the request the head holds the whole URI, where the program set a Host header of its own: the cookies go by the URI's path there too, and by its host, never by that header.
    /// </summary>
    /// <param name="host">The program's Host header; null for none.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(null)]
    [InlineData("other.example")]
    public async Task GoByThePathBehindAProxyToo(string? host)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using var proxy = new ScriptedProxy(ProxyCases.Reading((_, _) => "HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Path=/x\r\nContent-Length: 2\r\n\r\nok"));
            using HttpClient client = ProxyCases.Client(which, ProxyCases.At(proxy));
            foreach (string target in (string[])["/x/1", "/x/2?q", "/y", "/x"])
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, $"http://a.example{target}");
                request.Headers.Host = host;
                if (target == "/x")
                {
                    request.Headers.Add("Cookie", "own=1");
                }

                using HttpResponseMessage response = await client.SendAsync(request, Token);
            }

            Assert.Equal(["GET http://a.example/x/1 -", "GET http://a.example/x/2?q a=1", "GET http://a.example/y -", "GET http://a.example/x own=1; a=1"],
                proxy.Heads.Select(head => $"{head[..head.IndexOf(" HTTP/", StringComparison.Ordinal)]} {head.Split("\r\n").FirstOrDefault(line => line.StartsWith("Cookie: ", StringComparison.OrdinalIgnoreCase))?[8..] ?? "-"}"));
        }
    }

    // ------------------------------------------------------------------------------------------------- whose cookies

    /// <summary>
    /// Cookies switched off (<see cref="HttpAsmClientOptions.Cookies"/> null, .NET's UseCookies false): what an answer sets is not kept, and no request has a field but the program's own.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC6265-5.4-p3", "RFC6265-7.2-p2#1", "RFC6265-7.2-p2#2", "RFC6265-7.2-p2#3")]
    public async Task KeepsNoneWhenSwitchedOff()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => Sets("a=1; Path=/"), async (client, origin) =>
        {
            await Asks("/", "/")(client, origin);
            using var own = new HttpRequestMessage(HttpMethod.Get, origin);
            own.Headers.Add("Cookie", "own=1");
            using HttpResponseMessage response = await client.SendAsync(own, Token);
            return string.Join(", ", response.Headers.GetValues("Set-Cookie"));                 // (still the caller's to read)
        }, settings => settings.UseCookies = false);
        Assert.Equal(["-", "-", "own=1"], Cookies(run));
        Assert.Equal("a=1; Path=/", run.Program);
    }

    /// <summary>A plain handler keeps cookies, as .NET's does: its options make a store unasked, and a program reads it there.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsThemUnasked()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => Sets("sid=abc; Path=/"));
        var options = new HttpAsmClientOptions();
        using var client = new HttpClient(new HttpAsmHandler(options));
        (await client.GetAsync($"http://127.0.0.1:{upstream.Port}/", Token)).Dispose();
        Assert.Equal("abc", options.Cookies!["http://127.0.0.1/", "sid"]);
        using var plain = new HttpClient(new HttpAsmHandler());
        (await plain.GetAsync($"http://127.0.0.1:{upstream.Port}/", Token)).Dispose();
        (await plain.GetAsync($"http://127.0.0.1:{upstream.Port}/", Token)).Dispose();
        Assert.Equal([null, null, "sid=abc"], upstream.Requests.Select(request => request.Header("Cookie")));
    }

    /// <summary>One store for two handlers, over different engines: each sends what the other was given, and what the program adds or takes away between two requests counts from the next one on.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task HandlersShareAStore()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(request => request.Target == "/set" ? Sets("sid=abc; Path=/") : UpstreamReply.Ok("ok"));
        var shared = new HttpAsmCookies();
        using HttpClient workers = SideBySide.Client(SideBySideHandler.Workers, ours: options => options.Cookies = shared), blocking = SideBySide.Client(SideBySideHandler.Blocking, ours: options => options.Cookies = shared);
        string at = $"http://127.0.0.1:{upstream.Port}";
        await workers.GetStringAsync($"{at}/set", Token);
        await blocking.GetStringAsync($"{at}/1", Token);
        shared.Add(new HttpAsmCookie("mine", "1", "127.0.0.1"));
        await workers.GetStringAsync($"{at}/2", Token);
        shared.Clear();
        await blocking.GetStringAsync($"{at}/3", Token);
        await workers.GetStringAsync($"{at}/4", Token);
        Assert.Equal([null, "sid=abc", "sid=abc; mine=1", null, null], upstream.Requests.Select(request => request.Header("Cookie")));
    }

    /// <summary>
    /// Many requests at once, every answer setting cookies: each request carries whole cookies that some answer before it set, nothing is lost of what the last answers said, and a program may
    /// read and change the store meanwhile.
    /// </summary>
    /// <param name="which">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task ManyRequestsShareAStoreAtOnce(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        var kept = new HttpAsmCookies { PerDomainCapacity = 1000 };
        int torn = 0;
        // Each "lane" of requests counts its own cookie up: a request must carry the number its lane's last answer set.
        using var upstream = new ScriptedUpstream(request =>
        {
            string[] parts = request.Target.Split('/');
            (string lane, int n) = (parts[1], int.Parse(parts[2], CultureInfo.InvariantCulture));
            string? sent = request.Header("Cookie")?.Split("; ").FirstOrDefault(pair => pair.StartsWith($"{lane}=", StringComparison.Ordinal));
            if (sent != (n == 0 ? null : $"{lane}={string.Join('.', Enumerable.Repeat(n - 1, 1 + (n % 40)))}"))
            {
                Interlocked.Increment(ref torn);
            }

            return Sets($"{lane}={string.Join('.', Enumerable.Repeat(n, 1 + ((n + 1) % 40)))}; Path=/", $"other{n % 7}={lane}; Path=/");
        });
        using HttpClient client = SideBySide.Client(which, ours: options => (options.Cookies, options.Workers) = (kept, 2));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task reader = Task.Run(() =>
        {
            for (int i = 0; !stop.IsCancellationRequested; i++)
            {
                Assert.All(kept, cookie => Assert.Equal("127.0.0.1", cookie.Domain));
                kept.Add(new HttpAsmCookie("program", new string('p', i % 100), "127.0.0.1"));
                kept.Remove(new HttpAsmCookie("other3", "", "127.0.0.1"));
            }
        }, Token);
        const int Lanes = 16, Each = 60;
        await Task.WhenAll(Enumerable.Range(0, Lanes).Select(async lane =>
        {
            for (int n = 0; n < Each; n++)
            {
                (await client.GetAsync($"http://127.0.0.1:{upstream.Port}/lane{lane}/{n}", Token)).Dispose();
            }
        }));
        await stop.CancelAsync();
        await reader;
        Assert.Equal(0, torn);
        for (int lane = 0; lane < Lanes; lane++)
        {
            Assert.StartsWith($"{Each - 1}", kept["http://127.0.0.1/", $"lane{lane}"], StringComparison.Ordinal);
        }
    }

    /// <summary>The program's question about public suffixes, asked while a handler reads an answer: "yes" keeps the cookie out, and so does an exception, which breaks neither the request nor the connection.</summary>
    /// <param name="which">The engine.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidDataException">Thrown by the function that the test gives the store; no request may show it.</exception>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task AsksAboutPublicSuffixesWhileItReadsAnAnswer(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        // (*.localhost is this machine, RFC 6761 6.3, wherever the system's resolver says so.)
        Assert.SkipUnless(ResolvesBelowLocalhost(), "this machine's resolver has no names below localhost");
        var kept = new HttpAsmCookies { IsPublicSuffix = domain => domain == "a.localhost" || (domain == "b.localhost" ? throw new InvalidDataException("the list is broken") : false) };
        using var upstream = new ScriptedUpstream(request => Sets(
            $"wide=1; Path=/; Domain={request.Header("Host")!.Split(':')[0].Split('.', 2)[1]}", "own=1; Path=/"));
        using HttpClient client = SideBySide.Client(which, ours: options => options.Cookies = kept);
        foreach (string host in (string[])["x.a.localhost", "x.b.localhost", "x.c.localhost"])
        {
            Assert.Equal("ok", await client.GetStringAsync($"http://{host}:{upstream.Port}/", Token));
        }

        Assert.Equal(["own x.a.localhost", "own x.b.localhost", "wide c.localhost", "own x.c.localhost"], kept.Select(cookie => $"{cookie.Name} {cookie.Domain}"));
        Assert.All(upstream.Requests, request => Assert.Equal(1, request.Index));
    }

    /// <summary>Whether names below localhost resolve here.</summary>
    /// <returns>True where they do.</returns>
    private static bool ResolvesBelowLocalhost()
    {
        try
        {
            return Dns.GetHostAddresses("x.a.localhost").Length > 0;
        }
        catch (System.Net.Sockets.SocketException)
        {
            return false;
        }
    }

    /// <summary>
    /// A field name with white space before its colon, which a server may not send (RFC 9112 5.1) and .NET's handler reads all the same: ours refuses the answer, as its parser refuses every such one, and
    /// keeps nothing of it. (.NET's GetAsync_ReceiveMultipleSetCookieHeaders_CookieAdded for HTTP/1.1.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ReadsNoFieldWithWhiteSpaceBeforeItsColon()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which,
                () => request => request.Target == "/set" ? UpstreamReply.Raw("HTTP/1.1 200 OK\r\nSet-Cookie: A=1; Path=/\r\nSet-Cookie   : B=2; Path=/\r\nSet-Cookie:    C=3; Path=/\r\nContent-Length: 0\r\n\r\n") : UpstreamReply.Ok("ok"),
                async (client, origin) =>
                {
                    string first = "";
                    try
                    {
                        (await client.GetAsync(new Uri(origin, "/set"), Token)).Dispose();
                    }
                    catch (HttpRequestException e)
                    {
                        first = SideBySide.Describe(e);
                    }

                    await Asks("/")(client, origin);
                    return first;
                });
            Assert.Equal((which, which == SideBySideHandler.DotNet ? "" : "HttpRequestException: InvalidResponse", which == SideBySideHandler.DotNet ? "A=1; B=2; C=3" : "-"), (which, run.Program, Cookies(run).Last()));
        }
    }
}

/// <summary>
/// (M5's client, C5) Cookies over https, HTTP/2 and HTTP/3: Secure ones go there alone, a request has one Cookie field whichever protocol carries it, and an answer's are kept from each.
/// </summary>
[Collection(nameof(OneWorkerCollection))]
public sealed class HttpClientCookieProtocolTests
{
    /// <summary>The run's token.</summary>
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>A client that trusts the test's root and has this store.</summary>
    /// <param name="root">The root.</param>
    /// <param name="kept">The store.</param>
    /// <param name="which">The engine.</param>
    /// <returns>The client.</returns>
    private static HttpClient Ours(X509Certificate2 root, HttpAsmCookies kept, SideBySideHandler which = SideBySideHandler.Workers) => SideBySide.Client(which, ours: options => options.Cookies = kept, root: root);

    /// <summary>Over each protocol: what an answer sets goes with the next request, joined to the program's own in one field, which arrives as the server's one value.</summary>
    /// <param name="version">The version, the only one allowed.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    [InlineData("3.0")]
    [Requirement("RFC6265-5.4-p2", "RFC6265-5.4-p4")]
    public async Task GoesOverEachProtocol(string version)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        var read = new ConcurrentQueue<string>();
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, exchange =>
        {
            read.Enqueue($"{exchange.Version}: {string.Join(" | ", exchange.Fields.Where(field => string.Equals(field.Name, "cookie", StringComparison.OrdinalIgnoreCase)).Select(field => field.Value))}");
            exchange.Respond(200, "ok", ("set-cookie", "a=1; Path=/; Secure; HttpOnly"), ("set-cookie", "b=\"2, and more\"; Path=/"), ("set-cookie", "c=3; Path=/other"));
        });
        var kept = new HttpAsmCookies();
        using HttpClient client = Ours(pki.Root, kept);
        foreach (string? own in (string?[])[null, null, "own=1"])
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{origin.Port}/x") { Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            if (own is not null)
            {
                request.Headers.Add("Cookie", own);
            }

            using HttpResponseMessage response = await client.SendAsync(request, Token);
            Assert.Equal(version, response.Version.ToString());
            Assert.Equal(3, response.Headers.GetValues("Set-Cookie").Count());
        }

        string v = $"{version[0]}{version[2]}";
        Assert.Equal([$"{v}: ", $"{v}: a=1; b=\"2, and more\"", $"{v}: own=1; a=1; b=\"2, and more\""], read);
        Assert.Equal(["a 1 True True", "b \"2, and more\" False False", "c 3 False False"], kept.Select(cookie => $"{cookie.Name} {cookie.Value} {cookie.Secure} {cookie.HttpOnly}"));
    }

    /// <summary>
    /// A Secure cookie goes over https alone, and http can neither set one nor take one's place; what https set without Secure goes to both. (The last two are browsers' rules: .NET's handler lets anybody
    /// on the way replace a session's cookie.)
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task SecureCookiesStayOnHttps(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        var read = new ConcurrentQueue<string?>();
        using var secure = new HttpClientHttp3Tests.Http3Origin(pki, exchange =>
        {
            read.Enqueue(exchange.Field("cookie"));
            _ = exchange.Target == "/set" ? exchange.Respond(200, "ok", ("set-cookie", "s=1; Path=/; Secure"), ("set-cookie", "n=2; Path=/")) : exchange.Respond(200, "ok");
        }, http3: false, protocols: ["http/1.1"]);
        using var clear = new ScriptedUpstream(request =>
        {
            read.Enqueue(request.Header("Cookie"));
            return UpstreamReply.Ok("ok", "Set-Cookie: s=stolen; Path=/\r\nSet-Cookie: t=3; Path=/; Secure");
        });
        using HttpClient client = SideBySide.Client(which, root: pki.Root);
        foreach (string uri in (string[])[$"https://localhost:{secure.Port}/set", $"http://localhost:{clear.Port}/", $"https://localhost:{secure.Port}/"])
        {
            Assert.Equal("ok", await client.GetStringAsync(uri, Token));
        }

        Assert.Equal([null, "n=2", which == SideBySideHandler.DotNet ? "s=stolen; n=2; t=3" : "s=1; n=2"], read);
    }
}
