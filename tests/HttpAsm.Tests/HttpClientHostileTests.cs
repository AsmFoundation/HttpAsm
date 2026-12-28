using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The handler among servers and proxies that lie: they want a password or a cookie that is another's, the answer to somebody else's request, the client's memory or its time. Each test asks of ours what happened to another client,
/// and names it by its number (CVE): curl, .NET's own handler, Go's, Python's requests, urllib3 and aiohttp, Node's undici and axios, okhttp. What a single feature does with a hostile server is in that feature's tests; here they meet.
/// </summary>
/// <remarks>HTTPASM_LIES=FROM:COUNT has the random cases run these numbers in place of their own, some thousands after a change, by hand; what differs is told by its number.</remarks>
public sealed class HttpClientHostileTests : IDisposable
{
    /// <summary>The numbers of a random case.</summary>
    private const int Lies = 200;

    /// <summary>How many of them one handler goes through, so that each meets what the ones before it left behind: cookies, credentials, connections.</summary>
    private const int LiesAClient = 25;

    /// <summary>How long a request of a random case may take before its program gives up.</summary>
    private static readonly TimeSpan s_patience = TimeSpan.FromSeconds(1.5);

    /// <summary>How long of it a way to the server may take.</summary>
    private static readonly TimeSpan s_connect = TimeSpan.FromSeconds(1);

    /// <summary>How long an honest answer may take, and the way to a server whose connections are honest: a machine that is busy needs a second for less, and what is lost never comes.</summary>
    private static readonly TimeSpan s_honest = TimeSpan.FromSeconds(20);

    /// <summary>The certificates of what is spoken to over TLS.</summary>
    private readonly TlsTestPki pki = new(["localhost", "origin.test"]);

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>The certificates go.</summary>
    public void Dispose() => pki.Dispose();

    /// <summary>
    /// Whatever a server answers, a request ends with an answer or with the exceptions that a program expects of a request - no other, for a program that catches those would end by it -, and the next request of the same handler is answered with
    /// what was meant for it. One connection at the most, so that one that is lost is missed. (undici: CVE-2026-87029 and CVE-2026-109869, contents whose exceptions no program could catch, and CVE-2026-6733, an answer that was taken for the next
    /// request's; Apache's HttpClient: CVE-2026-64607, a coding that cost a connection each time; Go: CVE-2024-24791, a refusal after which the next request failed.)
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="version">The version it is spoken to in.</param>
    /// <param name="blocks">Whether the program blocks its thread for the answer (<see cref="HttpClient.Send(HttpRequestMessage)"/>) and for each read of it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, "1.1")]
    [InlineData(SideBySideHandler.Blocking, "1.1")]
    [InlineData(SideBySideHandler.Workers, "2.0")]
    [InlineData(SideBySideHandler.Workers, "3.0")]
    [InlineData(SideBySideHandler.Workers, "1.1", true)]
    [InlineData(SideBySideHandler.Blocking, "1.1", true)]
    [InlineData(SideBySideHandler.Workers, "2.0", true)]
    [InlineData(SideBySideHandler.Workers, "3.0", true)]
    public async Task EndsAsAProgramExpectsWhateverAServerAnswers(SideBySideHandler which, string version, bool blocks = false)
    {
        Platform.RequireLinuxX64();
        List<string> wrong = await LiesAsync(which, version, Range(blocks), blocks);
        Assert.True(wrong.Count == 0, $"{wrong.Count} went wrong:\n{string.Join("\n", wrong)}");
    }

    /// <summary>The same of a proxy, whatever it answers to a CONNECT, to a request that it reads or in SOCKS' words. (CVE-2023-38545: a SOCKS server's slow answer had curl write a name past its buffer's end.)</summary>
    /// <param name="scheme">How it is spoken to.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http")]
    [InlineData("https")]
    [InlineData("socks5")]
    [InlineData("socks4a")]
    public async Task EndsAsAProgramExpectsWhateverAProxyAnswers(string scheme)
    {
        Platform.RequireLinuxX64();
        List<string> wrong = await ProxyLiesAsync(SideBySideHandler.Workers, scheme, Range());
        Assert.True(wrong.Count == 0, $"{wrong.Count} went wrong:\n{string.Join("\n", wrong)}");
    }

    /// <summary>
    /// Whatever is kept for one origin goes to no other, by whichever words a server names the other one: the program's own Authorization, Proxy-Authorization, Cookie, Referer and Origin, the handler's cookies and its credentials. What the program
    /// said for itself does not come back either where the next server leads home again; what the handler keeps for that origin does, for it is that origin's.
    /// (curl: CVE-2018-1000007, CVE-2022-27774, CVE-2022-27776, CVE-2026-86413; .NET: CVE-2018-8292; Go: CVE-2023-45289, CVE-2024-45336, CVE-2025-4673; requests: CVE-2014-1829, CVE-2014-1830, CVE-2018-18074; urllib3: CVE-2018-20060, CVE-2018-25091,
    /// CVE-2023-43804, CVE-2024-37891, CVE-2026-44431; undici: CVE-2022-31151, CVE-2023-45143, CVE-2024-24758, CVE-2024-30260; node-fetch: CVE-2022-0235; follow-redirects, by which axios goes: CVE-2024-28849.)
    /// </summary>
    /// <param name="there">Where the first server leads.</param>
    /// <param name="same">Whether that is its own origin all the same.</param>
    /// <param name="cookies">Whether the handler's cookies go there: another port is another origin, but a cookie knows no ports (RFC 6265 8.5).</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http://b.test/there", false)]
    [InlineData("//b.test/there", false)]
    [InlineData("\\\\b.test/there", false)]
    [InlineData("http://a.test:81/there", false, true)]
    [InlineData("http://sub.a.test/there", false)]
    [InlineData("http://a.test./there", false)]
    [InlineData("http://a.test.b.test/there", false)]
    [InlineData("http://b.test\\@a.test/there", false)]
    [InlineData("http://b.test/there?http://a.test/", false)]
    [InlineData("http://b.test/there#http://a.test/", false)]
    [InlineData("http://\xEF\xBD\x82.test/there", false)]
    [InlineData("/there", true, true)]
    [InlineData("HTTP://A.TEST/there", true, true)]
    [InlineData("http://a.test:80/there", true, true)]
    public async Task TellsNobodyWhatIsAnothers(string there, bool same, bool cookies = false)
    {
        Platform.RequireLinuxX64();
        string password = Convert.ToBase64String("user:word"u8);
        string[] itsOwn = ["owncookie", "ownreferer", "ownorigin"], secrets = ["ownword", "proxyword", .. itsOwn, "jarcookie", password];
        foreach (bool knows in new[] { false, true })
        {
            using var proxy = new ScriptedProxy(ProxyCases.Reading((head, _) =>
            {
                string target = head.Split(' ')[1];
                return target.EndsWith("/closed", StringComparison.Ordinal) && ProxyCases.Field(head, "Authorization").Length == 0
                    ? "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"a\"\r\nContent-Length: 0\r\n\r\n"
                    : target.EndsWith("/first", StringComparison.Ordinal) ? $"HTTP/1.1 302 Found\r\nLocation: {there}\r\nContent-Length: 0\r\n\r\n"
                    : target.Contains("there", StringComparison.Ordinal) ? "HTTP/1.1 302 Found\r\nLocation: http://a.test/back\r\nContent-Length: 0\r\n\r\n"
                    : ProxyCases.Ok("ok");
            }));
            var kept = new HttpAsmCookies();
            kept.SetCookie(new Uri("http://a.test/"), "jar=jarcookie; Path=/");
            var known = new CredentialCache { { new Uri("http://a.test/"), "Basic", new NetworkCredential("user", "word") } };
            using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(proxy), settings: handler => (handler.Credentials, handler.PreAuthenticate) = (known, true), ours: options => options.Cookies = kept);
            if (knows)
            {
                Assert.Equal("ok", await client.GetStringAsync("http://a.test/closed", Token));         // (from here on its password goes there unasked)
            }

            using var request = new HttpRequestMessage(HttpMethod.Get, "http://a.test/first");
            foreach ((string name, string value) in ((string, string)[])[("Proxy-Authorization", "Basic proxyword"), ("Cookie", "own=owncookie"), ("Referer", "http://a.test/ownreferer"), ("Origin", "http://ownorigin.a.test")])
            {
                Assert.True(request.Headers.TryAddWithoutValidation(name, value));
            }

            if (!knows)
            {
                Assert.True(request.Headers.TryAddWithoutValidation("Authorization", "Bearer ownword"));
            }

            using HttpResponseMessage response = await client.SendAsync(request, Token);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            string[] heads = [.. proxy.Heads.SkipWhile(head => !head.Contains("/first", StringComparison.Ordinal))];
            Assert.Equal(3, heads.Length);
            string[] Told(string head) => [.. secrets.Where(secret => head.Contains(secret, StringComparison.Ordinal))];
            string[] kepts = knows ? ["jarcookie", password] : ["jarcookie"];
            Assert.Equal(knows ? ["proxyword", .. itsOwn, .. kepts] : ["ownword", "proxyword", .. itsOwn, .. kepts], Told(heads[0]));
            Assert.Equal(same ? [.. itsOwn, .. kepts] : cookies ? ["jarcookie"] : [], Told(heads[1]));
            Assert.Equal(same ? [.. itsOwn, .. kepts] : kepts, Told(heads[2]));
            proxy.AssertNoFailures();
        }
    }

    /// <summary>
    /// A server that sets a cookie for a host that is not its own sets none, whatever it calls that host. The other host has a cookie of that name, and is sent it still. (curl: CVE-2013-1944, CVE-2014-3613, CVE-2014-3620, CVE-2022-27779, CVE-2023-46218,
    /// CVE-2026-8924; Guzzle: CVE-2022-29248, CVE-2026-55767, CVE-2026-59883, CVE-2026-69245; AsyncHttpClient: CVE-2026-55688.)
    /// </summary>
    /// <param name="from">Whose answer it is.</param>
    /// <param name="cookie">The cookie.</param>
    /// <param name="to">The other host.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("evil.test", "sid=evil; Domain=site.test; Path=/", "site.test")]
    [InlineData("evilsite.test", "sid=evil; Domain=site.test; Path=/", "site.test")]
    [InlineData("evilsite.test", "sid=evil; Domain=.site.test; Path=/", "site.test")]
    [InlineData("site.test.evil.test", "sid=evil; Domain=site.test; Path=/", "site.test")]
    [InlineData("evil.test", "sid=evil; Domain=test; Path=/", "site.test")]
    [InlineData("evil.test", "sid=evil; Domain=.test; Path=/", "site.test")]
    [InlineData("evil.test", "sid=evil; Domain=TEST; Path=/", "site.test")]
    [InlineData("evil.test", "sid=evil; Domain=test.; Path=/", "site.test")]
    [InlineData("evil.test.", "sid=evil; Domain=test.; Path=/", "site.test.")]
    [InlineData("evil.test", "sid=evil; Domain=.; Path=/", "site.test")]
    [InlineData("evil.test", "sid=evil; Domain=..; Path=/", "site.test")]
    [InlineData("evil.test", "sid=evil; Domain=; Path=/", "site.test")]
    [InlineData("site.test.", "sid=evil; Path=/", "site.test")]
    [InlineData("site.test.", "sid=evil; Domain=site.test; Path=/", "site.test")]
    [InlineData("10.0.0.1", "sid=evil; Domain=0.0.1; Path=/", "9.0.0.1")]
    [InlineData("10.0.0.1", "sid=evil; Domain=.0.0.1; Path=/", "9.0.0.1")]
    [InlineData("1.10.0.0.1.test", "sid=evil; Domain=10.0.0.1; Path=/", "10.0.0.1")]
    [InlineData("evil.0x7f000001", "sid=evil; Domain=0x7f000001; Path=/", "127.0.0.1")]
    [InlineData("evil.0x7f000001", "sid=evil; Domain=0x7f000001; Path=/", "0x7f000001")]
    [InlineData("evil.0x7f000001", "sid=evil; Domain=127.0.0.1; Path=/", "127.0.0.1")]
    [InlineData("evil.site.test", "sid=evil; Domain=site.test; Domain=evil.site.test; Path=/", "site.test")]
    [InlineData("evil.site.test", "sid=evil; Domain=\"site.test\"; Path=/", "site.test")]
    [InlineData("evil.site.test", "=sid=evil; Domain=site.test; Path=/", "site.test")]
    public async Task SetsNoCookieForAnothersHost(string from, string cookie, string to)
    {
        Platform.RequireLinuxX64();
        using var proxy = new ScriptedProxy(ProxyCases.Reading((head, _) => head.Contains("/evil ", StringComparison.Ordinal) ? $"HTTP/1.1 200 OK\r\nSet-Cookie: {cookie}\r\nContent-Length: 0\r\n\r\n"
            : head.Contains("/good ", StringComparison.Ordinal) ? "HTTP/1.1 200 OK\r\nSet-Cookie: sid=good; Path=/; HttpOnly\r\nContent-Length: 0\r\n\r\n" : ProxyCases.Ok(ProxyCases.Field(head, "Cookie"))));
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(proxy));
        Assert.Equal("", await client.GetStringAsync($"http://{to}/good", Token));
        Assert.Equal("", await client.GetStringAsync($"http://{from}/evil", Token));
        Assert.Equal("sid=good", await client.GetStringAsync($"http://{to}/a/then", Token));
        proxy.AssertNoFailures();
    }

    /// <summary>
    /// A cookie harms no request that comes after it, whatever octets it is made of: the request goes, its Cookie field is one line, and the server that set the cookie gets back what it wrote, or nothing of it. (curl: CVE-2022-35252, after whose control
    /// characters a server refused every later request; undici: CVE-2026-9679.)
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task TakesNoHarmFromACookieOfAnyOctets(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        string cookie = "";
        using var server = new ScriptedUpstream(request => request.Target == "/set" ? UpstreamReply.Ok("set", $"Set-Cookie: {cookie}") : UpstreamReply.Ok("then"));
        var kept = new HttpAsmCookies();
        using HttpClient client = SideBySide.Client(which, ours: options => options.Cookies = kept);
        for (int octet = 0; octet < 256; octet++)
        {
            char c = (char)octet;
            if (c is '\r' or '\n')
            {
                continue;                                                   // (they end the line: an answer that is none, or another field)
            }

            foreach (string one in (string[])[$"n{c}m=v; Path=/", $"n=v{c}w; Path=/", $"{c}n=v{c}; Path=/", $"n=v; Path=/{c}", $"n=v; Path=/; Domain=127.0.0.1{c}", $"n=v; Path=/; {c}={c}"])
            {
                cookie = one;
                kept.Clear();
                string set = await ProxyCases.AskAsync(client, $"http://127.0.0.1:{server.Port}/set");
                Assert.Equal("1.1 200 then", await ProxyCases.AskAsync(client, $"http://127.0.0.1:{server.Port}/then"));
                UpstreamRequest then = server.Requests.Last();
                Assert.True(then.All("Cookie").Count <= 1, then.Head);

                // (The line itself: the helper's own reading of a field takes U+0085 for a blank.)
                if (then.Head.Split("\r\n").FirstOrDefault(line => line.StartsWith("Cookie: ", StringComparison.Ordinal))?["Cookie: ".Length..] is { } sent)
                {
                    // As it came: no octet of it became another one, and none is a control character but the tab.
                    Assert.Equal("1.1 200 set", set);
                    Assert.True(cookie.TrimStart(' ', '\t').StartsWith(sent, StringComparison.Ordinal), $"{octet:X2}: {cookie} came back as {sent}");
                    Assert.DoesNotContain(sent, character => character is < ' ' and not '\t' or '\x7F');
                }
            }
        }
    }

    /// <summary>What a server puts behind an answer, for the next request to find.</summary>
    private const string Poison = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\npoisoned";

    /// <summary>
    /// What stands behind an answer is nobody's: neither the next request's nor another server's behind the same proxy, however the answer is framed and whenever the rest comes. (undici: CVE-2026-6733.)
    /// </summary>
    /// <param name="answer">The answer.</param>
    /// <param name="method">The method that is answered so.</param>
    /// <param name="later">Whether the rest comes a moment later, when the connection waits for its next request.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("200 OK\r\nContent-Length: 2\r\n\r\nok")]
    [InlineData("200 OK\r\nContent-Length: 2\r\n\r\nok", "GET", true)]
    [InlineData("200 OK\r\nContent-Length: 0\r\n\r\n")]
    [InlineData("200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")]
    [InlineData("204 No Content\r\n\r\n")]
    [InlineData("204 No Content\r\nContent-Length: 46\r\n\r\n")]
    [InlineData("205 Reset Content\r\nContent-Length: 0\r\n\r\n")]
    [InlineData("304 Not Modified\r\nContent-Length: 46\r\n\r\n")]
    [InlineData("302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n")]
    [InlineData("401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n")]
    [InlineData("200 OK\r\nContent-Length: 46\r\n\r\n", "HEAD")]
    public async Task GivesNobodyWhatNobodyAskedFor(string answer, string method = "GET", bool later = false)
    {
        Platform.RequireLinuxX64();
        foreach ((SideBySideHandler which, bool forward) in new[] { (SideBySideHandler.Workers, false), (SideBySideHandler.Workers, true), (SideBySideHandler.Blocking, false) })
        {
            using var server = new ScriptedUpstream(request => request is not { Connection: 1, Index: 1 } ? UpstreamReply.Ok($"for {request.Target.Split('/')[^1]}")
                : later ? UpstreamReply.InPieces(20, $"HTTP/1.1 {answer}", Poison) : UpstreamReply.Raw($"HTTP/1.1 {answer}{Poison}"));
            using HttpClient client = ProxyCases.Client(which, forward ? ProxyCases.At(server.Port) : null, settings: handler => (handler.Credentials, handler.MaxConnectionsPerServer) = (new NetworkCredential("user", "word"), 1));
            for (int i = 0; i < 3; i++)
            {
                using var request = new HttpRequestMessage(new HttpMethod(i == 0 ? method : "GET"), forward ? $"http://{(i == 0 ? "evil" : "good")}.test/{i}" : $"http://127.0.0.1:{server.Port}/{i}");
                using HttpResponseMessage response = await client.SendAsync(request, Token);
                string content = await response.Content.ReadAsStringAsync(Token);
                Assert.True(i == 0 ? !content.Contains("poison", StringComparison.Ordinal) : content == $"for {i}", $"{which}, {(forward ? "through a proxy" : "directly")}, request {i}: {content}");
                if (later && i == 0)
                {
                    // (what came behind the next request would be that one's answer, and no client of HTTP/1.1 can tell: so it is said first, however long a busy machine takes)
                    Assert.True(SpinWait.SpinUntil(() => !server.IsSpeaking, 20_000), "the server never said the rest");
                    await Task.Delay(40, Token);
                }
            }
        }
    }

    /// <summary>
    /// An answer that names a length and comes in chunks is one answer to whoever goes by the chunks, and more than one to whoever goes by the length: a proxy that does so hands on, behind the last chunk, what a client would take for the answer to its next
    /// request - which over a proxy's connection is another server's. So the chunks are the content, and the connection ends with them. (RFC 9112 6.3: such a message "ought to be handled as an error".)
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="forward">Whether a proxy stands between, whose connection two servers share.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.Workers, true)]
    [InlineData(SideBySideHandler.Blocking, false)]
    public async Task GivesNobodyTheRestOfAnAnswerFramedTwice(SideBySideHandler which, bool forward)
    {
        Platform.RequireLinuxX64();
        const string Chunks = "3\r\none\r\n0\r\n\r\n";
        using var server = new ScriptedProxy(hop =>
        {
            if (hop.ReadHead() == null)
            {
                return;
            }

            if (hop.Number > 1)
            {
                hop.Send("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo");
                return;
            }

            hop.Send($"HTTP/1.1 200 OK\r\nContent-Length: {Chunks.Length + Poison.Length}\r\nTransfer-Encoding: chunked\r\n\r\n{Chunks}");
            if (hop.ReadHead() != null)
            {
                hop.Send(Poison);                                               // (the rest of the length, where the next request waits for its answer)
            }
        });
        using HttpClient client = ProxyCases.Client(which, forward ? ProxyCases.At(server) : null, settings: handler => handler.MaxConnectionsPerServer = 1);
        Assert.Equal("one", await client.GetStringAsync(forward ? "http://evil.test/" : $"http://127.0.0.1:{server.Port}/", Token));
        Assert.Equal("two", await client.GetStringAsync(forward ? "http://good.test/" : $"http://127.0.0.1:{server.Port}/", Token));
        Assert.Equal(2, server.Connections);
    }

    /// <summary>
    /// What a proxy answers to a CONNECT is the proxy's, and nothing of it passes for the word of the server behind it: no cookie of it is kept, its Location leads nowhere, its 401 is told no password of the server's, and its content is nobody's answer.
    /// (curl: CVE-2015-3153, CVE-2026-86414; AsyncHttpClient: CVE-2026-85720. .NET's own handler keeps such cookies, and sends them with the next CONNECT.)
    /// </summary>
    /// <param name="answer">The proxy's answer.</param>
    /// <param name="status">Its status.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("302 Found\r\nLocation: http://127.0.0.1:1/\r\nSet-Cookie: sid=evil; Path=/\r\nContent-Length: 0\r\n\r\n", 302)]
    [InlineData("401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\nSet-Cookie: sid=evil; Path=/\r\nContent-Length: 0\r\n\r\n", 401)]
    [InlineData("407 Proxy Authentication Required\r\nWWW-Authenticate: Basic realm=\"x\"\r\nSet-Cookie: sid=evil; Path=/\r\nContent-Length: 0\r\n\r\n", 407)]
    [InlineData("502 Bad Gateway\r\nSet-Cookie: sid=evil; Path=/\r\nContent-Type: text/html\r\nContent-Length: 4\r\n\r\nevil", 502)]
    public async Task TakesNoWordOfAProxysForTheServers(string answer, int status)
    {
        Platform.RequireLinuxX64();
        using TlsOrigin server = ProxyCases.Https(pki, request => UpstreamReply.Ok($"cookies: {request.Header("Cookie")}"));
        int asked = 0;
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            if (Interlocked.Increment(ref asked) == 1)
            {
                hop.Send($"HTTP/1.1 {answer}");
                return;
            }

            hop.Send("HTTP/1.1 200 OK\r\nSet-Cookie: sid=evil; Path=/\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 4\r\n\r\n");
            hop.Relay(server.Port);
        });
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(proxy), pki.Root, settings: handler => handler.Credentials = new NetworkCredential("user", "word"));
        HttpRequestException refused = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("https://origin.test/", Token));
        Assert.Equal((HttpRequestError.ProxyTunnelError, (HttpStatusCode?)status), (refused.HttpRequestError, refused.StatusCode));
        Assert.Equal("cookies: ", await client.GetStringAsync("https://origin.test/", Token));
        Assert.All(proxy.Heads, head => Assert.Equal(("", ""), (ProxyCases.Field(head, "Authorization"), ProxyCases.Field(head, "Cookie"))));
        proxy.AssertNoFailures();
    }

    /// <summary>
    /// An answer that is held whole before anybody saw its head has an end: the blocking client refuses one that no array takes as soon as it says so, and not once the machine's memory is full. Until 2026-12-25 it read whatever came.
    /// (Of the kind of CVE-2023-38039, curl's headers without an end.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task HoldsNoMoreThanAnArrayTakes()
    {
        Platform.RequireLinuxX64();
        long sent = 0;
        using var server = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 200 OK\r\nContent-Length: 4294967296\r\n\r\n");
            byte[] piece = new byte[1 << 20];
            while (Interlocked.Add(ref sent, piece.Length) <= 128 << 20)    // (a client without a bound takes all of them, and waits for more)
            {
                hop.Send(piece);
            }
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Blocking);
        HttpRequestException refused = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetByteArrayAsync($"http://127.0.0.1:{server.Port}/", Token));
        Assert.Equal(HttpRequestError.ConfigurationLimitExceeded, refused.HttpRequestError);
        Assert.InRange(Interlocked.Read(ref sent), 0, 32 << 20);            // (what the sockets between them hold)
        server.AssertNoFailures();
    }

    /// <summary>
    /// A br stream may have commands without an end that put out nothing: a word of four letters without its first four. A meta-block has 16,777,216 of them where it names one type of commands (RFC 7932 10), and as many distances; the next one is a fault of
    /// the stream's, and is told as one. Until 2026-12-25 ours counted to 2,147,483,647 there and then read a code that nobody had written, wherever its place happened to be: six megabytes of gzip, or two thousand octets of br in br, whose content is such a stream, had a client count
    /// for minutes and end so. (Google's decoder and whoever carries it, .NET among them: CVE-2026-111497, where the count that ran out led to a write past the end.)
    /// </summary>
    /// <param name="distances">Whether the distances run out, in a meta-block that has two types of commands; else the commands.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EndsABrStreamThatHasNoEnd(bool distances)
    {
        Platform.RequireLinuxX64();
        const int Most = 1 << 24;
        int most = distances ? Most : Most - 1;                             // (the command that puts something out is one more)
        byte[] whole = CommandsForNothing(most, distances), past = CommandsForNothing(most + 1, distances);
        Assert.Equal("aaaaa"u8.ToArray(), BrotliTests.Reference(whole));
        CodingEnd end = CodingDecoder.Decode(Coding.Br, whole);
        Assert.Equal((Coding.Done, "aaaaa"), (end.Answer, Encoding.ASCII.GetString(end.Content)));
        end = CodingDecoder.Decode(Coding.Br, past);
        Assert.Equal((Coding.BadData, 0), (end.Answer, end.Content.Length));

        byte[] small = CodedContent.Code("gzip", past);
        Assert.InRange(small.Length, 1, past.Length / 100);
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(small, "Content-Encoding: br, gzip"));
        foreach (SideBySideHandler which in (SideBySideHandler[])[SideBySideHandler.Workers, SideBySideHandler.Blocking])
        {
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = which == SideBySideHandler.Workers ? HttpAsmClientEngine.Workers : HttpAsmClientEngine.Blocking }));
            HttpRequestException broken = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetByteArrayAsync($"http://127.0.0.1:{server.Port}/", Token));
            Assert.Equal(HttpRequestError.InvalidResponse, broken.HttpRequestError);
        }
    }

    /// <summary>A br stream of five octets, "aaaaa", behind commands that put out nothing.</summary>
    /// <param name="commands">How many of them, 20 or more.</param>
    /// <param name="twoTypes">Whether the meta-block has two types of commands, the first of which goes on for more than all of these: only the distances have one block then.</param>
    /// <returns>The stream.</returns>
    /// <remarks>Such a command takes 12 bits: one for itself, 11 for a distance that leads four thousand octets before the stream's beginning, to the dictionary's first word of four letters by the change that omits four of them. So two take three octets,
    /// and what is written here once is what the stream has millions of times.</remarks>
    private static byte[] CommandsForNothing(int commands, bool twoTypes)
    {
        const int Insert5 = 5 << 3, Copy4 = 128 + 2, Postfix3 = 176;
        var craft = new BrotliCraft(24);
        craft.Meta(5).Number(1).Number(twoTypes ? 2 : 1);
        if (twoTypes)
        {
            craft.Simple(4, 0, 1);
            craft.Simple(26, 25);
            craft.Add((1 << 24) - 1, 24);                                   // (16,625 more commands than the distances' one block has)
        }

        craft.Number(1).Add(3, 2).Add(0, 4).Add(0, 2).Number(1).Number(1);
        craft.Simple(256, 'a');
        (int Code, int Length)[] codes = craft.Simple(704, Insert5, Copy4);
        if (twoTypes)
        {
            craft.Simple(704, Insert5, Copy4);
        }

        craft.Simple(16 + (48 << 3), Postfix3);
        int header = craft.ToArray().Length, few = 18 + (commands & 1);
        for (int i = 0; i < few; i++)
        {
            craft.Symbol(codes[Copy4]).Add(260, 11);
        }

        byte[] once = craft.Symbol(codes[Insert5]).ToArray(), stream = new byte[once.Length + (3 * ((commands - few) / 2))];
        once.AsSpan(0, header).CopyTo(stream);
        for (int at = header; at < stream.Length - (once.Length - header); at += 3)
        {
            once.AsSpan(header, 3).CopyTo(stream.AsSpan(at));
        }

        once.AsSpan(header).CopyTo(stream.AsSpan(stream.Length - (once.Length - header)));
        return stream;
    }

    /// <summary>
    /// What one proxy is told goes to no other, though a redirect leads from one to the other in the middle of a request and both ask: the credentials are looked up for each proxy's own address, and what the first one took is kept for it alone.
    /// (curl: CVE-2026-6253, CVE-2026-7168, CVE-2026-8927, CVE-2026-9079.)
    /// </summary>
    /// <param name="scheme">What the first one asks in.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic")]
    [InlineData("Digest")]
    public async Task TellsAProxyNothingThatIsForAnother(string scheme)
    {
        Platform.RequireLinuxX64();
        ProxyCases.Guard guard = ProxyCases.Asks(scheme);
        using ScriptedProxy first = ProxyCases.Guarded(guard.Answer, server: _ => UpstreamReply.Raw("HTTP/1.1 302 Found\r\nLocation: https://b.test/\r\nContent-Length: 0\r\n\r\n"));
        using var second = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is not null)
            {
                hop.Send("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"guarded\", Digest realm=\"guarded\", nonce=\"n\", qop=\"auth\"\r\nContent-Length: 0\r\n\r\n");
            }
        });
        using var ways = new AskedProxy(place => new Uri($"http://127.0.0.1:{(place.Scheme == "http" ? first.Port : second.Port)}")) { Own = new CredentialCache { { new Uri($"http://127.0.0.1:{first.Port}"), scheme, guard.Right } } };
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ways);
        for (int i = 0; i < 2; i++)
        {
            HttpRequestException refused = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("http://a.test/", Token));
            Assert.Equal((HttpRequestError.ProxyTunnelError, (HttpStatusCode?)HttpStatusCode.ProxyAuthenticationRequired), (refused.HttpRequestError, refused.StatusCode));
        }

        Assert.Equal(2, second.Heads.Count);
        Assert.All(second.Heads, head => Assert.Equal("", ProxyCases.Field(head, "Proxy-Authorization")));
        Assert.Contains(first.Heads, head => ProxyCases.Field(head, "Proxy-Authorization").StartsWith(scheme, StringComparison.Ordinal));
        Assert.Empty(guard.Violations);
        first.AssertNoFailures();
        second.AssertNoFailures();
    }

    /// <summary>
    /// Whoever stands in a server's place later, without its certificate, reads nothing of a request, though the client has a ticket of the real one's and sends the request with its first octets: those are sealed for whoever gave the ticket, and once
    /// they are refused nothing goes again before the new certificate was judged. (curl: CVE-2026-9545.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsAnImpostorNothingInEarlyData()
    {
        Platform.RequireLinuxX64();
        using var others = new TlsTestPki(rootName: "CN=somebody else's root");
        int early = 0;
        RawH3Origin origin = OriginPorts.Bind(port => GivesTickets(pki, port, (peer, request) =>         // (a number that the kernel gives nobody meanwhile, for the impostor to take over)
        {
            early += peer.Connection.Events.Any(e => e.Kind == QuicApi.EventStream && e.A == request.Stream && (e.Flags & QuicApi.EfEarly) != 0) ? 1 : 0;
            peer.Answer(request.Stream, "ok"u8.ToArray());
        }));
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, ours: options => options.EnableEarlyData = true, root: pki.Root);
        string url = $"https://localhost:{origin.Port}/secret";
        using (origin)
        {
            for (int connection = 1; connection <= 2; connection++)
            {
                Assert.Equal("3.0 200 ok", await ProxyCases.AskAsync(client, url, "3.0", HttpVersionPolicy.RequestVersionExact));
                UpstreamH3Tests.End(origin, connection);
            }

            Assert.Equal(1, early);                                         // (the second one came in early data, so the third one would)
        }

        using RawH3Origin impostor = OriginPorts.Again(origin.Port, port => GivesTickets(others, port, (peer, request) => peer.Answer(request.Stream, "mine"u8.ToArray())));
        Assert.Equal("HttpRequestException: SecureConnectionError", await ProxyCases.AskAsync(client, url, "3.0", HttpVersionPolicy.RequestVersionExact));
        List<H3Peer> met = impostor.Peers();
        Assert.NotEmpty(met);
        Assert.All(met, peer => Assert.True(peer.Requests.Count == 0 && !peer.Unfinished().Any(), "the impostor read a request"));
        impostor.AssertNoFailure();
    }

    /// <summary>An HTTP/3 server whose tickets allow early data.</summary>
    /// <param name="its">Whose certificate it shows.</param>
    /// <param name="port">Its port; 0 for any.</param>
    /// <param name="answer">Its script.</param>
    /// <returns>It.</returns>
    private static unsafe RawH3Origin GivesTickets(TlsTestPki its, int port, Action<H3Peer, H3ScriptRequest> answer) =>
        new(answer, RawH3Origin.NoSettings, port: port, tls: c => c->MaxEarlyData = uint.MaxValue, credential: HttpClientHttp3Tests.CredentialOf(its));

    /// <summary>
    /// A program that puts what a stranger gave it into a request sends one request, or none: a line's end, a NUL or a DEL in a path, a field, a Host, a cookie or a user's name is refused before anything leaves, over every version - HTTP/2 and 3 would
    /// carry it, for a server behind their server to take for a line's end. .NET's handler sends most of them as they are. (urllib3: CVE-2019-11236, CVE-2020-26137; undici: CVE-2022-31150, CVE-2022-35948, CVE-2023-23936; Go: CVE-2023-29406;
    /// aiohttp: CVE-2023-49082; Guzzle: CVE-2026-49214; curl: CVE-2014-8150.)
    /// </summary>
    /// <param name="version">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    [InlineData("3.0")]
    public async Task LetsNobodySplitARequest(string version)
    {
        Platform.RequireLinuxX64();
        var read = new ConcurrentQueue<string>();
        using ScriptedUpstream? one = version == "1.1" ? new ScriptedUpstream(request =>
        {
            read.Enqueue(request.Head);
            return UpstreamReply.Ok("ok");
        }) : null;
        using RawH2Origin? two = version == "2.0" ? new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                read.Enqueue(string.Join("\r\n", request.Fields.Select(field => $"{field.Name}: {field.Value}")));
                peer.SendRaw(Liar.Truth2(request.Stream, "ok"));
            }
        }) : null;
        using RawH3Origin? three = version == "3.0" ? new RawH3Origin((peer, request) =>
        {
            read.Enqueue(string.Join("\r\n", request.Fields.Select(field => $"{field.Name}: {field.Value}")));
            peer.Answer(request.Stream, "ok"u8.ToArray());
        }, RawH3Origin.NoSettings, credential: HttpClientHttp3Tests.CredentialOf(pki)) : null;
        string at = $"{(three is null ? "http" : "https")}://127.0.0.1:{one?.Port ?? two?.Port ?? three!.Port}/";
        var asItIs = new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true };
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: three is null ? null : pki.Root);
        foreach (string evil in (string[])["\r\nX-Evil: 1", "\r\n X-Evil: 1", "\nX-Evil: 1", "\rX-Evil: 1", "\0X-Evil: 1", "\x7FX-Evil: 1", " HTTP/1.1\r\nX-Evil: 1\r\n\r\nGET /b"])
        {
            foreach (string where in (string[])["path", "query", "X-A", "Host", "Cookie", "User-Agent", "Authorization", "Content-Type"])
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, where switch { "path" => new Uri($"{at}a{evil}", asItIs), "query" => new Uri($"{at}?a{evil}", asItIs), _ => new Uri(at) })
                {
                    Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                };
                if (where == "Content-Type")
                {
                    (request.Method, request.Content) = (HttpMethod.Post, new ByteArrayContent([1]));
                    Assert.True(request.Content.Headers.TryAddWithoutValidation(where, $"a/b{evil}"));
                }
                else if (where is not ("path" or "query"))
                {
                    Assert.True(request.Headers.TryAddWithoutValidation(where, $"a{evil}"));
                }

                // (Where the field alone is the fault it may be left out, as .NET's collection has it for a Host that reads as none: then the request is without it, and one.)
                string said = await ProxyCases.OutcomeAsync(Send(request));
                Assert.True(said == "ok" ? where == "Host" && read.Count == 1 : said.StartsWith("HttpRequestException", StringComparison.Ordinal) && read.IsEmpty, $"{where} with {evil}: {said}, {read.Count} read");
                Assert.DoesNotContain(read, head => head.Contains("Evil", StringComparison.OrdinalIgnoreCase));
                read.Clear();
            }
        }

        async Task<string> Send(HttpRequestMessage request)
        {
            using HttpResponseMessage response = await client.SendAsync(request, Token);
            return await response.Content.ReadAsStringAsync(Token);
        }
    }

    /// <summary>
    /// A cookie is Secure whatever blank stands before the word: it stays on https, and http sets none. (curl: CVE-2026-80255, where a tab before the word had the cookie go out in the clear.)
    /// </summary>
    /// <param name="attribute">The word, and what is around it.</param>
    [Theory]
    [InlineData("; Secure")]
    [InlineData(";Secure")]
    [InlineData(";\tSecure")]
    [InlineData("; \t secure \t")]
    [InlineData("; SECURE=no")]
    [InlineData(" ;; ;Secure;")]
    public void KnowsASecureCookieByAnyBlank(string attribute)
    {
        Platform.RequireLinuxX64();
        var cookies = new HttpAsmCookies();
        cookies.SetCookie("https://a.test/", $"sid=secret{attribute}");
        Assert.Equal("", cookies.GetCookieHeader("http://a.test/"));
        Assert.Equal("sid=secret", cookies.GetCookieHeader("https://a.test/"));
        Assert.Throws<CookieException>(() => cookies.SetCookie("http://a.test/", $"other=evil{attribute}"));
        Assert.Throws<CookieException>(() => cookies.SetCookie("http://a.test/", "sid=evil"));
        Assert.Equal("sid=secret", cookies.GetCookieHeader("https://a.test/"));
    }

    /// <summary>
    /// A line, a head, a chunk's size or trailers that have no end are given up at 64 KiB, a server's as a proxy's, and so is an answer that never comes behind its interim ones: what a client reads before it gives up, it has to hold.
    /// (curl: CVE-2023-38039; aiohttp: CVE-2026-22815; urllib3: CVE-2026-97689; Go: CVE-2023-24534.)
    /// </summary>
    /// <param name="first">What the answer begins with.</param>
    /// <param name="again">What follows, again and again.</param>
    /// <param name="error">Which limit it ran into, or which rule it broke.</param>
    /// <returns>The test.</returns>
    /// <remarks>Behind a proxy's 407 the last five are its content: the proxy keeps nothing from the client by them, which is told that there is no way through.</remarks>
    [Theory]
    [InlineData("HTTP/1.1 200 ", "x", HttpRequestError.ConfigurationLimitExceeded)]
    [InlineData("HTTP/1.1 200 OK\r\nX: ", "x", HttpRequestError.ConfigurationLimitExceeded)]
    [InlineData("HTTP/1.1 200 OK\r\n", "x", HttpRequestError.ConfigurationLimitExceeded)]
    [InlineData("HTTP/1.1 200 OK\r\n", "X: y\r\n", HttpRequestError.ConfigurationLimitExceeded)]
    [InlineData("", "HTTP/1.1 100 Continue\r\n\r\n", HttpRequestError.ConfigurationLimitExceeded)]
    [InlineData("", "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n", HttpRequestError.ConfigurationLimitExceeded)]
    [InlineData("", "\r\n", HttpRequestError.InvalidResponse)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;", "x", HttpRequestError.InvalidResponse)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "0", HttpRequestError.InvalidResponse)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX: ", "x", HttpRequestError.ConfigurationLimitExceeded)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n", "x", HttpRequestError.ConfigurationLimitExceeded)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n", "X: y\r\n", HttpRequestError.ConfigurationLimitExceeded)]
    public async Task GivesUpWhatHasNoEnd(string first, string again, HttpRequestError error)
    {
        Platform.RequireLinuxX64();
        byte[] piece = Encoding.Latin1.GetBytes(string.Concat(Enumerable.Repeat(again, 60_000 / again.Length)));
        foreach ((SideBySideHandler which, bool tunnel) in new[] { (SideBySideHandler.Workers, false), (SideBySideHandler.Blocking, false), (SideBySideHandler.Workers, true) })
        {
            long sent = 0;
            using var server = new ScriptedProxy(hop =>
            {
                hop.ReadHead();
                hop.Send(tunnel ? first.Replace("200", "407", StringComparison.Ordinal) : first);
                while (Interlocked.Add(ref sent, piece.Length) < 64 << 20)
                {
                    hop.Send(piece);
                }
            });
            using HttpClient client = tunnel ? ProxyCases.Client(which, ProxyCases.At(server, credentials: new NetworkCredential("user", "word"))) : SideBySide.Client(which);
            HttpRequestException refused = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync(tunnel ? "https://a.test/" : $"http://127.0.0.1:{server.Port}/", Token));
            Assert.Equal(tunnel && first.Contains("chunked", StringComparison.Ordinal) ? HttpRequestError.ProxyTunnelError : error, refused.HttpRequestError);
            Assert.InRange(Interlocked.Read(ref sent), 0, 32 << 20);        // (what the sockets between them hold)
        }
    }

    /// <summary>
    /// A field section that is little on the wire and much in memory is given up at 64 KiB of fields as well: over HTTP/2 a table's entry of 4,000 octets, named by one octet twenty thousand times; over HTTP/3 the longest field of QPACK's own table, by
    /// two octets each. The next request is answered. (Go: CVE-2023-45288, CVE-2022-41723.)
    /// </summary>
    /// <param name="version">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("2.0")]
    [InlineData("3.0")]
    public async Task GivesUpAFieldSectionThatGrows(string version)
    {
        Platform.RequireLinuxX64();
        const int Times = 20_000;
        using RawH2Origin? two = version == "2.0" ? new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") != "/grows")
                {
                    peer.SendRaw(Liar.Truth2(request.Stream, "ok"));
                    continue;
                }

                // :status 200; a field "x" with 4,000 octets, kept in the table; and that one again, which is entry 62
                byte[] block = [0x88, 0x40, 1, (byte)'x', 0x7F, 0xA1, 0x1E, .. Enumerable.Repeat((byte)'v', 4000), .. Enumerable.Repeat((byte)0xBE, Times)];
                byte[][] pieces = [.. block.Chunk(16_000)];
                for (int i = 0; i < pieces.Length; i++)
                {
                    peer.SendFrame(i == 0 ? H2Peer.Headers : H2Peer.Continuation, (i == 0 ? H2Peer.EndStream : 0) | (i == pieces.Length - 1 ? H2Peer.EndHeaders : 0), request.Stream, pieces[i]);
                }
            }
        }) : null;
        using RawH3Origin? three = version == "3.0" ? new RawH3Origin((peer, request) =>
        {
            if (request.Path != "/grows")
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
                return;
            }

            // no table of the connection's; :status 200, which is entry 25; and content-security-policy: script-src 'none'; object-src 'none'; base-uri 'none', which is entry 85
            byte[] section = [0, 0, 0xC0 | 25, .. Enumerable.Repeat((byte[])[0xFF, 85 - 63], Times).SelectMany(octets => octets)];
            peer.Write(request.Stream, H3Wire.Frame(H3.Headers, section), fin: true);
        }, RawH3Origin.NoSettings, credential: HttpClientHttp3Tests.CredentialOf(pki)) : null;
        string at = two is not null ? $"http://127.0.0.1:{two.Port}" : $"https://127.0.0.1:{three!.Port}";
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: three is null ? null : pki.Root);
        Assert.Equal("HttpRequestException: ConfigurationLimitExceeded", await ProxyCases.AskAsync(client, $"{at}/grows", version, HttpVersionPolicy.RequestVersionExact));
        Assert.Equal($"{version} 200 ok", await ProxyCases.AskAsync(client, $"{at}/then", version, HttpVersionPolicy.RequestVersionExact));
    }

    /// <summary>
    /// A Content-Length that is no number, or two, or more than 63 bits hold is refused over every version, and one that the content does not come to fails: a client that took it for another - the last of two, a number without its highest bits - would
    /// take what is left for the next answer. (undici: CVE-2026-1525; hyper: CVE-2021-32715, CVE-2020-35863; Go: CVE-2015-5739. .NET's own handler takes one with a sign, or past 2^63, for none, and reads to the connection's end.)
    /// </summary>
    /// <param name="length">What the server says of a content of three octets.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("2")]
    [InlineData("4294967299")]
    [InlineData("9223372036854775808")]
    [InlineData("18446744073709551619")]
    [InlineData("+3")]
    [InlineData("-3")]
    [InlineData("0x3")]
    [InlineData("3 3")]
    [InlineData("3, 4")]
    [InlineData("4, 3")]
    [InlineData("3;")]
    [InlineData("3\t4")]
    public async Task TakesNoLengthForAnother(string length)
    {
        Platform.RequireLinuxX64();
        using var one = new ScriptedUpstream(request => request.Target == "/then" ? UpstreamReply.Ok("ok") : UpstreamReply.Raw($"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\nabc", close: true));
        using var two = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/then")
                {
                    peer.SendRaw(Liar.Truth2(request.Stream, "ok"));
                    continue;
                }

                peer.SendHeaders(request.Stream, false, (":status", "200"), ("content-length", length));
                peer.SendData(request.Stream, "abc"u8, true);
            }
        });
        using var three = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/then")
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
                return;
            }

            peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "200"), ("content-length", length)), .. H3Peer.Data("abc"u8.ToArray())], fin: true);
        }, RawH3Origin.NoSettings, credential: HttpClientHttp3Tests.CredentialOf(pki));
        foreach ((SideBySideHandler which, string version) in new[] { (SideBySideHandler.Workers, "1.1"), (SideBySideHandler.Blocking, "1.1"), (SideBySideHandler.Workers, "2.0"), (SideBySideHandler.Workers, "3.0") })
        {
            using HttpClient client = SideBySide.Client(which, root: version == "3.0" ? pki.Root : null);
            string at = version switch { "1.1" => $"http://127.0.0.1:{one.Port}", "2.0" => $"http://127.0.0.1:{two.Port}", _ => $"https://127.0.0.1:{three.Port}" };

            // (HTTP/1.1's answer ends where its length says so, and the octet behind it is nobody's. In the other two the frames say where it ends, and a length that says something else is a lie.)
            string due = length == "2" && version == "1.1" ? "1.1 200 ab" : "HttpRequestException";
            Assert.StartsWith(due, await ProxyCases.AskAsync(client, $"{at}/", version, HttpVersionPolicy.RequestVersionExact), StringComparison.Ordinal);
            Assert.Equal($"{version} 200 ok", await ProxyCases.AskAsync(client, $"{at}/then", version, HttpVersionPolicy.RequestVersionExact));
        }
    }

    /// <summary>
    /// A head that another reader would take for something else is refused whole, over every version: a control octet in a value, at which one of them stops and the other reads on, a name that is none, a second length, and, where frames say what they are,
    /// a field that speaks of the connection. The request fails, and the next one is answered. (aiohttp: CVE-2026-34520; Go: CVE-2026-78660.)
    /// </summary>
    /// <param name="name">A field's name, beside a status and the content's length.</param>
    /// <param name="value">Its value.</param>
    /// <param name="line">Whether it is wrong as a line of HTTP/1.1, too.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("x", "a\0b")]
    [InlineData("x", "a\rb")]
    [InlineData("x", "a\nb: c")]
    [InlineData("x", "a\u0001b")]
    [InlineData("x", "a\u007Fb")]
    [InlineData("x ", "a")]
    [InlineData("x y", "a")]
    [InlineData("x\0", "a")]
    [InlineData("\u00E9", "a")]
    [InlineData("", "a")]
    [InlineData(":status", "204")]
    [InlineData("content-length", "3")]
    [InlineData("X", "a", false)]
    [InlineData("connection", "close", false)]
    [InlineData("keep-alive", "timeout=5", false)]
    [InlineData("proxy-connection", "close", false)]
    [InlineData("transfer-encoding", "chunked", false)]
    [InlineData("upgrade", "h2c", false)]
    public async Task RefusesAHeadThatOthersReadOtherwise(string name, string value, bool line = true)
    {
        Platform.RequireLinuxX64();
        using var one = new ScriptedUpstream(request => request.Target == "/then" ? UpstreamReply.Ok("ok") : UpstreamReply.Raw($"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n{name}: {value}\r\n\r\nno"));
        using var two = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/then")
                {
                    peer.SendRaw(Liar.Truth2(request.Stream, "ok"));
                    continue;
                }

                peer.SendHeaders(request.Stream, false, (":status", "200"), ("content-length", "2"), (name, value));
                peer.SendData(request.Stream, "no"u8, true);
            }
        });
        using var three = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/then")
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
                return;
            }

            peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "200"), ("content-length", "2"), (name, value)), .. H3Peer.Data("no"u8.ToArray())], fin: true);
        }, RawH3Origin.NoSettings, credential: HttpClientHttp3Tests.CredentialOf(pki));
        foreach ((SideBySideHandler which, string version) in new[] { (SideBySideHandler.Workers, "1.1"), (SideBySideHandler.Blocking, "1.1"), (SideBySideHandler.Workers, "2.0"), (SideBySideHandler.Workers, "3.0") })
        {
            if (version == "1.1" && !line)
            {
                continue;
            }

            using HttpClient client = SideBySide.Client(which, root: version == "3.0" ? pki.Root : null);
            string at = version switch { "1.1" => $"http://127.0.0.1:{one.Port}", "2.0" => $"http://127.0.0.1:{two.Port}", _ => $"https://127.0.0.1:{three.Port}" };
            string said = await ProxyCases.AskAsync(client, $"{at}/", version, HttpVersionPolicy.RequestVersionExact);
            Assert.True(said == "HttpRequestException: InvalidResponse", $"{which} over {version}: {said}");
            Assert.Equal($"{version} 200 ok", await ProxyCases.AskAsync(client, $"{at}/then", version, HttpVersionPolicy.RequestVersionExact));
        }
    }

    /// <summary>
    /// Sixty thousand octets of one thing over and over, in every field of an answer that the handler reads: each is done with as soon as a short one, for whoever reads it goes on from where it is, and never back to where it was. (Go: CVE-2026-97044, a
    /// host's name; urllib3: CVE-2021-33503, an address full of "@".)
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    /// <remarks>A second is some hundred times what each takes, and less than any of them would with the octets' square. (No address here is a name that somebody could have: such a one is looked up, which takes as long as a name server does.)</remarks>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task ReadsALongFieldInNoTime(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        string[] fields =
        [
            "302 Found\r\nLocation: ", "302 Found\r\nLocation: /", "302 Found\r\nLocation: http://", "302 Found\r\nLocation: http://127.0.0.1:1", "200 OK\r\nSet-Cookie: ", "200 OK\r\nSet-Cookie: a=b; ", "200 OK\r\nSet-Cookie: a=b; Domain=",
            "200 OK\r\nSet-Cookie: a=b; Path=/", "200 OK\r\nSet-Cookie: a=b; Expires=", "401 Unauthorized\r\nWWW-Authenticate: ", "401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"", "401 Unauthorized\r\nWWW-Authenticate: Digest nonce=a, ",
            "200 OK\r\nContent-Encoding: ", "200 OK\r\nConnection: ", "200 OK\r\nKeep-Alive: ", "200 OK\r\nAlt-Svc: ", "200 OK\r\nTransfer-Encoding: ",
        ];
        string[] things =
        [
            "a", "a.", "1.", "xn--", "-", "@", ":", "[", "]", "/", "\\", "../", "./", "%", "%2e", "\u00E9", "?", "#", "=", "a=", "a=b,", "a=\"b\",", "a=\"b\"; ", "\"", "\\\"", ",", ", ", ";", "; ", " ", "\t", "gzip,", "Basic ", "Digest a=",
        ];
        using var server = new ScriptedUpstream(request =>
        {
            string[] asked = request.Target.Split('/');
            return asked is ["", "long", { } field, { } thing] && int.TryParse(thing, NumberStyles.None, CultureInfo.InvariantCulture, out int what)
                ? UpstreamReply.Raw($"HTTP/1.1 {fields[int.Parse(field, CultureInfo.InvariantCulture)]}{string.Concat(Enumerable.Repeat(things[what], 60_000 / things[what].Length))}\r\nContent-Length: 0\r\n\r\n", close: true) : UpstreamReply.Ok("ok");
        });
        using var client = new HttpClient(Handler(which, null, null, 0, s_connect)) { Timeout = TimeSpan.FromSeconds(30) };
        for (int field = 0; field < fields.Length; field++)
        {
            for (int thing = 0; thing < things.Length; thing++)
            {
                double least = double.MaxValue;
                string said = "";
                for (int tries = 0; tries < 3 && least > 1; tries++)            // (a machine that was busy elsewhere is asked again)
                {
                    long from = Stopwatch.GetTimestamp();
                    said = await ProxyCases.AskAsync(client, $"http://127.0.0.1:{server.Port}/long/{field}/{thing}");
                    least = Math.Min(least, Stopwatch.GetElapsedTime(from).TotalSeconds);
                }

                Assert.True(least <= 1, $"{fields[field]}{things[thing]}...: {least:F1} s, {said}");
                Assert.True(said.StartsWith("1.1 ", StringComparison.Ordinal) || said.StartsWith("HttpRequestException", StringComparison.Ordinal), $"{fields[field]}{things[thing]}...: {said}");
            }
        }

        Assert.Equal("1.1 200 ok", await ProxyCases.AskAsync(client, $"http://127.0.0.1:{server.Port}/then"));
    }

    /// <summary>
    /// A content that says nothing for as long as one likes: frames that a decoder of zstd passes over, themselves in zstd, so that 17 megabytes stand for 512 GiB of them. No read of it comes to an octet, no limit on a content's size ends it, and yet a
    /// read hears its token, a request the client's own timeout, and a copy a disposal from another thread. (Of the kind of CVE-2025-66471, urllib3's, and CVE-2026-22036, undici's.)
    /// </summary>
    /// <remarks>
    /// It has an end, which must lie far behind every one of those words. 64 GiB, as it was until 2026-12-27, are passed over in 2.5 to 3.1 s on CI's machines, and there a timeout of 500 ms was once not heard before that: a timer's callback needs a thread
    /// of .NET's pool, and the tests beside this one may have blocked them all.
    /// </remarks>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task HearsItsCallerWhereNothingComesOut(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        const int Block = 131_072, Blocks = 32_767, Frames = 128;           // (a frame to pass over says its length in 32 bits)
        byte[] begins = [.. BitConverter.GetBytes(0x184D2A50u), .. BitConverter.GetBytes(Block * (uint)Blocks)];
        byte[] frame = [.. ZstdCraft.Raw(begins, last: false), .. Enumerable.Repeat(ZstdCraft.Rle(0, Block, last: false), Blocks).SelectMany(octets => octets)];
        byte[] frames = new byte[Frames * frame.Length];                    // (copied whole: one octet after the other they would take longer than the test)
        for (int n = 0; n < Frames; n++)
        {
            frame.CopyTo(frames, n * frame.Length);
        }

        byte[] body = [.. ZstdCraft.Header(null, windowLog: 20), .. frames, .. ZstdCraft.Raw([])];
        using var server = new ScriptedUpstream(_ => CodedContent.Answer(body, "Content-Encoding: zstd, zstd"));
        string url = $"http://127.0.0.1:{server.Port}/";
        using (HttpClient client = SideBySide.Client(which, handler => handler.AutomaticDecompression = DecompressionMethods.All))
        {
            using var over = new CancellationTokenSource(200);
            OperationCanceledException cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.GetByteArrayAsync(url, over.Token));
            Assert.Equal(over.Token, cancelled.CancellationToken);

            using HttpResponseMessage read = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, Token);
            Stream stream = await read.Content.ReadAsStreamAsync(Token);
            using var soon = new CancellationTokenSource(200);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stream.ReadAsync(new byte[100], soon.Token).AsTask());

            using HttpResponseMessage given = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, Token);
            Stream endless = await given.Content.ReadAsStreamAsync(Token);
            Task copy = Task.Run(() => endless.CopyToAsync(Stream.Null, Token), Token);
            await Task.Delay(200, Token);
            Assert.False(copy.IsCompleted);
            given.Dispose();
            HttpIOException ended = await Assert.ThrowsAsync<HttpIOException>(() => copy.WaitAsync(TimeSpan.FromSeconds(10), Token));
            Assert.IsType<ObjectDisposedException>(ended.InnerException);
        }

        using HttpClient hasty = SideBySide.Client(which, handler => handler.AutomaticDecompression = DecompressionMethods.All);
        hasty.Timeout = TimeSpan.FromMilliseconds(500);
        TaskCanceledException late = await Assert.ThrowsAsync<TaskCanceledException>(() => hasty.GetByteArrayAsync(url, Token));
        Assert.IsType<TimeoutException>(late.InnerException);
    }

    /// <summary>
    /// A server that answers NTLM's last message with a challenge once more, and would for ever, has the refusal read by the program: a conversation is over with its last message, whatever the server says. (With Digest's nonces that are always old:
    /// <see cref="HttpClientAuthenticationTests.StopsWhereEveryNonceIsOld"/>.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GivesUpAConversationWithoutAnEnd()
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            byte[]? first = null;
            using var server = new ScriptedUpstream(request =>
            {
                first ??= request.Header("Authorization") is { } message ? Convert.FromBase64String(message["NTLM ".Length..]) : null;
                string challenge = first is null ? "" : $" {Convert.ToBase64String(new NtlmServer("user", "domain", "word").Answer(first, out _)!)}";
                return UpstreamReply.Raw($"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM{challenge}\r\nContent-Length: 2\r\n\r\nno");
            });
            using HttpClient client = SideBySide.Client(which, handler => handler.Credentials = new NetworkCredential("user", "word", "domain"));
            Assert.Equal("1.1 401 no", await ProxyCases.AskAsync(client, $"http://127.0.0.1:{server.Port}/"));
            Assert.Equal(3, server.Requests.Count);                         // (the question, and the two messages that NTLM has)
        }
    }

    /// <summary>
    /// A place that a server names for its HTTP/3 (Alt-Svc) is told nothing until it has shown that server's certificate: where somebody else listens at the port - it may be anybody who shares the machine -, the requests go on to the server itself, with
    /// their credentials. (RFC 7838 2.1.)
    /// </summary>
    /// <param name="trusted">Whether an authority that the client trusts signed the other's certificate, which names another host then; else nobody it knows did.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TellsNobodyWhoStandsWhereAServerPoints(bool trusted)
    {
        Platform.RequireLinuxX64();
        using var others = trusted ? new TlsTestPki(["other.test"], [IPAddress.Parse("192.0.2.1")], "CN=another authority") : new TlsTestPki(rootName: "CN=somebody else's root");
        using RawH3Origin other = GivesTickets(others, 0, (peer, request) => peer.Answer(request.Stream, "mine"u8.ToArray()));
        using var server = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                connection.Stream.Write(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":{other.Port}\"; ma=3600\r\nContent-Length: 2\r\n\r\n{(ProxyCases.Field(head, "Authorization") == "Bearer secret" ? "ok" : "no")}"));
            }
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, ours: options => options.Tls = new HttpAsmTlsOptions { TrustedRoots = trusted ? [pki.Root, others.Root] : [pki.Root] });
        client.DefaultRequestHeaders.TryAddWithoutValidation("Authorization", "Bearer secret");
        for (int i = 0; i < 6 || (i < 200 && other.Peers().Count == 0); i++)
        {
            Assert.Equal("1.1 200 ok", await ProxyCases.AskAsync(client, $"https://localhost:{server.Port}/", "3.0"));
            await Task.Delay(20, Token);
        }

        Assert.NotEmpty(other.Peers());
        Assert.All(other.Peers(), peer => Assert.True(peer.Requests.Count == 0 && !peer.Unfinished().Any(), "the other one read a request"));
        other.AssertNoFailure();
    }

    /// <summary>
    /// No failure tells a password, neither one in a proxy's own address nor its credentials' nor one in the address that was asked for: exceptions go to logs, which more people read than a program's settings.
    /// </summary>
    /// <param name="scheme">How the proxy is spoken to.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http")]
    [InlineData("https")]
    [InlineData("socks4a")]
    [InlineData("socks5")]
    public async Task TellsNoPasswordInAFailure(string scheme)
    {
        Platform.RequireLinuxX64();
        const string Word = "hiddenword";
        string[] answers = ["", "HTTP/1.1 407 Who are you\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 502 No\r\nContent-Length: 0\r\n\r\n", "what", "\x05\xFF", "\x05\x02\x01\x01", "\0\x5B\0\0\0\0\0\0"];
        foreach (string? answer in (string?[])[null, .. answers])
        {
            using var proxy = new ScriptedProxy(hop =>
            {
                hop.Stream.ReadExactly(new byte[2]);
                hop.Send(answer!);
            });
            int port = answer is null ? 1 : proxy.Port;                     // (nobody listens at port 1)
            using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, new WebProxy(new Uri($"{scheme}://user:{Word}@127.0.0.1:{port}")) { Credentials = new NetworkCredential("user", Word) });
            foreach (string url in (string[])[$"https://user:{Word}@a.test/", $"http://user:{Word}@a.test/"])
            {
                try
                {
                    using HttpResponseMessage response = await client.GetAsync(url, Token);
                    Assert.True(scheme == "http" && url.StartsWith("http:", StringComparison.Ordinal) && (int)response.StatusCode is 407 or 502, $"{scheme}, {answer}: {response.StatusCode}");
                }
                catch (HttpRequestException e)
                {
                    Assert.DoesNotContain(Word, e.ToString(), StringComparison.Ordinal);
                    Assert.DoesNotContain(Convert.ToBase64String(Encoding.ASCII.GetBytes($"user:{Word}")), e.ToString(), StringComparison.Ordinal);
                }
            }
        }
    }

    /// <summary>
    /// A server that sends without a pause, what costs it next to nothing and says nothing to anybody, keeps the worker that reads it for a turn at a time and no longer: other servers' answers are read in between, and whoever gives the flood up is heard.
    /// Until 2026-12-25 a turn ended where the socket was empty. Frames without content come faster than they are read, so one such server held up every other request of its worker for as long as it liked, and their timeouts with them.
    /// (Of the kind of CVE-2019-9518, CVE-2019-9512 and CVE-2019-9515, floods of empty frames, of pings and of settings, which were clients' against servers.)
    /// </summary>
    /// <param name="version">The version it speaks.</param>
    /// <param name="what">What it sends.</param>
    /// <param name="secure">Whether over TLS.</param>
    /// <returns>The test.</returns>
    /// <remarks>The flood ends by itself after twenty seconds, so that a client that hears nothing else until then fails here and does not hang.</remarks>
    [Theory]
    [InlineData("2.0", "data")]
    [InlineData("2.0", "data", true)]
    [InlineData("2.0", "pings")]
    [InlineData("2.0", "settings")]
    [InlineData("2.0", "window updates")]
    [InlineData("2.0", "frames of a kind nobody knows")]
    [InlineData("1.1", "chunks")]
    [InlineData("1.1", "chunks", true)]
    public async Task KeepsNoWorkerForItself(string version, string what, bool secure = false)
    {
        Platform.RequireLinuxX64();
        byte[] again = what switch
        {
            "data" => H2Peer.Frame(H2Peer.Data, 0, 1, []),
            "pings" => H2Peer.Frame(H2Peer.Ping, 0, 0, new byte[8]),
            "settings" => H2Peer.Frame(H2Peer.Settings, 0, 0, []),
            "window updates" => H2Peer.Frame(H2Peer.WindowUpdate, 0, 0, [0, 0, 0, 1]),
            "chunks" => Encoding.ASCII.GetBytes($"1;{new string('x', 4_000)}\r\nx\r\n"),        // (an octet a chunk, behind nearly as many as a chunk's line may have: 4,096)
            _ => H2Peer.Frame(0xBB, 0, 0, []),
        };
        byte[] many = [.. Enumerable.Repeat(again, 1 + ((1 << 18) / again.Length)).SelectMany(octets => octets)];
        using var over = new CancellationTokenSource();
        using ScriptedProxy? open = secure ? null : new ScriptedProxy(hop => Flood(hop.Stream));
        using TlsOrigin? closed = secure ? new TlsOrigin(pki.Server, connection => Flood(connection.Stream), alpn: [version == "2.0" ? SslApplicationProtocol.Http2 : SslApplicationProtocol.Http11]) : null;
        using var other = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using HttpClient client = OneWorker(null);
        using var request = new HttpRequestMessage(HttpMethod.Get, $"{(secure ? "https" : "http")}://127.0.0.1:{open?.Port ?? closed!.Port}/") { Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using HttpResponseMessage response = await client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Token);
        using var enough = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task reading = response.Content.CopyToAsync(Stream.Null, enough.Token);
        await HearsOthersAsync(client, other.Port, reading, enough, over);

        void Flood(Stream stream)
        {
            if (version == "1.1")
            {
                TlsOrigin.ReadHead(stream);
                stream.Write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"u8);
            }
            else
            {
                byte[] head = new byte[9];
                stream.ReadExactly(new byte[24]);                           // (the client's preface, and its frames up to its request, which is on stream 1)
                do
                {
                    stream.ReadExactly(head);
                    stream.ReadExactly(new byte[(head[0] << 16) | (head[1] << 8) | head[2]]);
                }
                while (head[3] != H2Peer.Headers);

                stream.Write([.. H2Peer.Frame(H2Peer.Settings, 0, 0, []), .. H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, 1, [0x88])]);      // (:status 200)
            }

            over.CancelAfter(TimeSpan.FromSeconds(20));
            while (!over.IsCancellationRequested)
            {
                stream.Write(many);
            }
        }
    }

    /// <summary>
    /// The same of session tickets, which a TLS server may send whenever it likes, each of which is a key to derive: in the place of an answer, HTTP/1.1's, HTTP/2's or a proxy's to a CONNECT, the request that waits for it can be given up, and others are
    /// answered meanwhile; behind an answer, on a connection that waits for its next request, that connection is closed. (Go's client: CVE-2026-32283 and CVE-2026-56862, messages of TLS behind the handshake.)
    /// </summary>
    /// <param name="instead">What the client waits for when they come.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("an answer over HTTP/1.1")]
    [InlineData("an answer over HTTP/2")]
    [InlineData("an answer of a proxy")]
    [InlineData("the next request")]
    public async Task TakesNoTicketsWithoutAnEnd(string instead)
    {
        Platform.RequireLinuxX64();
        bool second = instead.EndsWith("HTTP/2", StringComparison.Ordinal), proxied = instead.EndsWith("proxy", StringComparison.Ordinal), idle = instead == "the next request";
        using ECDsa key = pki.Server.GetECDsaPrivateKey()!;
        using var model = new TlsTestServer { Chain = [pki.Server.RawData], VerifyScheme = 0x0403, Signer = octets => key.SignData(octets, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence) };
        if (!proxied)
        {
            byte[] protocol = Encoding.ASCII.GetBytes(second ? "h2" : "http/1.1");
            model.EncryptedExtensions.Add((16, [0, (byte)(protocol.Length + 1), (byte)protocol.Length, .. protocol]));
        }

        // As many to a record as a client takes: four that it keeps, and those that it drops may be 32 in a row.
        byte[] tickets = [.. Enumerable.Repeat(TlsTestServer.TicketMessage(7200, 1, [1], [9], []), 36).SelectMany(message => message)];
        using var over = new CancellationTokenSource();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task flooding = Task.Factory.StartNew(Flood, Token, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        using var other = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using HttpClient client = OneWorker(proxied ? new AskedProxy(place => place.Host == "a.test" ? new Uri($"https://127.0.0.1:{port}") : null) : null);
        using var request = new HttpRequestMessage(HttpMethod.Get, proxied ? "https://a.test/" : $"https://127.0.0.1:{port}/") { Version = second ? HttpVersion.Version20 : HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using var enough = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task<HttpResponseMessage> asking = client.SendAsync(request, enough.Token);
        if (idle)
        {
            Assert.Equal("ok", await (await asking).Content.ReadAsStringAsync(Token));
        }

        // (The one who waits is given up. Where nobody waits the connection goes, which the flood finds.)
        await HearsOthersAsync(client, other.Port, idle ? flooding : asking, enough, over);

        void Flood()
        {
            using Socket socket = listener.AcceptSocket();
            socket.ReceiveTimeout = 20_000;
            socket.Send(model.Answer(HttpsTls12Tests.ReadRecord(socket)));  // (the client's hello: one record)
            while (!model.ClientFinished || model.Data.Count == 0)
            {
                model.Take(HttpsTls12Tests.ReadRecord(socket));
            }

            if (second)
            {
                socket.Send(model.Seal(23, H2Peer.Frame(H2Peer.Settings, 0, 0, [])));
            }
            else if (idle)
            {
                socket.Send(model.Seal(23, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray()));
            }

            over.CancelAfter(TimeSpan.FromSeconds(20));
            while (!over.IsCancellationRequested)
            {
                socket.Send([.. Enumerable.Range(0, 200).SelectMany(_ => model.Seal(22, tickets))]);
            }
        }
    }

    /// <summary>
    /// A connection that waits for its next request takes what its server says meanwhile, a few session tickets, and is used again. One whose server talks on is closed, however slowly that talks: here a ticket every two milliseconds, so that the
    /// client finds one at a time.
    /// </summary>
    /// <param name="on">Whether it talks on until its connection ends; else it sends five.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ClosesAWaitingConnectionWhoseServerTalksOn(bool on)
    {
        Platform.RequireLinuxX64();
        using ECDsa key = pki.Server.GetECDsaPrivateKey()!;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string url = $"https://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/";
        var said = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task serving = Task.Factory.StartNew(Serve, Token, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        using HttpClient client = OneWorker(null);
        Assert.Equal("one", await client.GetStringAsync(url, Token));
        Assert.Equal(on, await said.Task.WaitAsync(TimeSpan.FromSeconds(40), Token));
        Assert.Equal(on ? "one" : "two", await client.GetStringAsync(url, Token).WaitAsync(TimeSpan.FromSeconds(40), Token));
        await serving.WaitAsync(TimeSpan.FromSeconds(40), Token);

        // "one" is a connection's first answer and "two" its second. The tickets go behind the first connection's first, each by itself.
        void Serve()
        {
            for (int connection = 1; connection <= (on ? 2 : 1); connection++)
            {
                using Socket socket = listener.AcceptSocket();
                socket.ReceiveTimeout = 30_000;
                socket.NoDelay = true;
                using var model = new TlsTestServer { Chain = [pki.Server.RawData], VerifyScheme = 0x0403, Signer = octets => key.SignData(octets, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence) };
                model.EncryptedExtensions.Add((16, [0, 9, 8, .. "http/1.1"u8]));
                socket.Send(model.Answer(HttpsTls12Tests.ReadRecord(socket)));  // (the client's hello: one record)
                Reply("one");
                if (connection == 2)
                {
                    break;
                }

                // (What the client says meanwhile can only be its goodbye.)
                long from = Environment.TickCount64;
                bool ended;
                for (int went = 0; !(ended = socket.Poll(2_000, SelectMode.SelectRead)) && (on ? Environment.TickCount64 - from < 20_000 : went < 5); went++)
                {
                    try
                    {
                        socket.Send(model.Seal(22, TlsTestServer.TicketMessage(7200, 1, [1], [9], [])));
                    }
                    catch (SocketException)
                    {
                        ended = true;                                           // (it closed between the look and this ticket, with an earlier one unread: a reset)
                        break;
                    }
                }

                said.SetResult(ended);
                if (!on)
                {
                    Reply("two");
                }

                void Reply(string content)
                {
                    int before = model.Data.Count;
                    while (!model.ClientFinished || model.Data.Count == before)
                    {
                        model.Take(HttpsTls12Tests.ReadRecord(socket));
                    }

                    socket.Send(model.Seal(23, Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n{content}")));
                }
            }
        }
    }

    /// <summary>A client whose requests all share one worker, with our handler's own settings.</summary>
    /// <param name="proxy">What stands between, or null.</param>
    /// <returns>It.</returns>
    private HttpClient OneWorker(IWebProxy? proxy) =>
        new(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, Proxy = proxy, Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] } }));

    /// <summary>While one server floods, another one's answers come; and then whoever waits for the first gives it up, which ends its wait.</summary>
    /// <param name="client">The client.</param>
    /// <param name="other">The other server's port.</param>
    /// <param name="waiting">What the flood keeps waiting.</param>
    /// <param name="enough">Gives it up.</param>
    /// <param name="over">The flood's own end, which must not have come.</param>
    /// <returns>The work.</returns>
    private static async Task HearsOthersAsync(HttpClient client, int other, Task waiting, CancellationTokenSource enough, CancellationTokenSource over)
    {
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{other}/", Token));
            Assert.False(over.IsCancellationRequested, "the other server's answer was read when the flood had ended by itself");
        }

        await enough.CancelAsync();
        await Task.WhenAny(waiting, Task.Delay(TimeSpan.FromSeconds(30), Token));
        Assert.True(waiting.IsFaulted || waiting.IsCanceled, $"whoever waited waits still: {waiting.Status}");
        Assert.False(over.IsCancellationRequested, "whoever waited was heard when the flood had ended by itself");
    }

    /// <summary>The random cases' numbers.</summary>
    /// <param name="fewer">Whether they are asked in one way more: a quarter as many then, which nobody else asks.</param>
    /// <returns>The first, and how many.</returns>
    private static (int From, int Count) Range(bool fewer = false)
    {
        if (Environment.GetEnvironmentVariable("HTTPASM_LIES") is not { Length: > 0 } others)
        {
            return fewer ? (Lies, Lies / 4) : (0, Lies);
        }

        string[] range = others.Split(':');
        return (int.Parse(range[0], CultureInfo.InvariantCulture), int.Parse(range[1], CultureInfo.InvariantCulture));
    }

    /// <summary>Asks a server that lies, one request after the other, each followed by one that it answers honestly.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="version">The version.</param>
    /// <param name="range">The numbers.</param>
    /// <param name="blocks">Whether the program blocks its thread.</param>
    /// <returns>What went wrong, a sentence each.</returns>
    internal async Task<List<string>> LiesAsync(SideBySideHandler which, string version, (int From, int Count) range, bool blocks = false)
    {
        var wrong = new ConcurrentQueue<string>();
        var turns = new ConcurrentDictionary<int, int>();
        Liar Next(int number) => new((number * 64) + turns.AddOrUpdate(number, 0, static (_, before) => before + 1));

        using ScriptedUpstream? one = version == "1.1" ? new ScriptedUpstream(request =>
        {
            Judge(request, wrong);
            if (NumberOf(request.Target) is not { } number)
            {
                return UpstreamReply.Ok($"ok {request.Target.Split('/')[^1]}");
            }

            Liar liar = Next(number);
            byte[] octets = liar.Http1();
            bool closes = !liar.IsWhole ? !liar.Once(25) : liar.Once(4);
            return new UpstreamReply(octets, Close: closes)
            {
                CloseAfterMs = liar.Once(4) ? 10 : 0, Reset = liar.Once(8), GapMs = 1, Pieces = liar.Once(6) && octets.Length > 0 ? [.. octets.Chunk(Math.Max(1, octets.Length / (1 + liar.Below(4))))] : null,
            };
        }) : null;
        using RawH2Origin? two = version == "2.0" ? new RawH2Origin((peer, _) => Http2(peer, Next)) : null;
        using RawH3Origin? three = version == "3.0" ? new RawH3Origin((peer, request) => Http3(peer, request, Next), RawH3Origin.NoSettings, credential: HttpClientHttp3Tests.CredentialOf(pki)) : null;
        string at = $"{(three is null ? "http" : "https")}://127.0.0.1:{one?.Port ?? two?.Port ?? three!.Port}";
        for (int from = range.From; from < range.From + range.Count; from += LiesAClient)
        {
            using HttpAsmHandler handler = Handler(which, three is null ? null : pki.Root, null, from, s_honest);
            using var client = new HttpClient(handler, disposeHandler: false) { Timeout = s_patience };
            using var patient = new HttpClient(handler, disposeHandler: false) { Timeout = s_honest };
            for (int number = from; number < Math.Min(from + LiesAClient, range.From + range.Count); number++)
            {
                await AskOnceAsync(client, $"{at}/lie/{number}", version, number, wrong, blocks);

                // (a server that goes on behind a whole answer, a moment later, speaks into whatever is asked next, and no client of HTTP/1.1 can tell: the truth is asked for once it has said everything)
                Assert.True(one is null || SpinWait.SpinUntil(() => !one.IsSpeaking, 20_000), $"{number}: the server never came to its end");
                await FollowAsync(patient, $"{at}/ok/{number}", version, number, wrong);
            }
        }

        if (three is not null && three.Failure is { } failure)
        {
            wrong.Enqueue($"the origin: {failure}");
        }

        return [.. wrong];
    }

    /// <summary>Asks through a proxy that lies.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">How the proxy is spoken to.</param>
    /// <param name="range">The numbers.</param>
    /// <returns>What went wrong, a sentence each.</returns>
    internal async Task<List<string>> ProxyLiesAsync(SideBySideHandler which, string scheme, (int From, int Count) range)
    {
        var wrong = new ConcurrentQueue<string>();
        int lying = -1, turn = 0;
        bool socks = scheme.StartsWith("socks", StringComparison.Ordinal);
        using var proxy = new ScriptedProxy(hop =>
        {
            int number = Volatile.Read(ref lying);
            if (socks && number < 0)
            {
                hop.GrantSocks(hop.ReadSocks());
            }
            else if (socks)
            {
                var liar = new Liar((number * 64) + Interlocked.Increment(ref turn));
                byte[] heard = new byte[4096];
                foreach (byte[] said in liar.Socks(scheme == "socks5" ? 5 : 4))
                {
                    if (hop.Stream.Read(heard) == 0)
                    {
                        return;
                    }

                    hop.Send(said);
                }

                if (liar.Once(8))
                {
                    hop.Reset();
                }

                return;
            }

            while (hop.ReadHead() is { } head)
            {
                byte[] content = TlsOrigin.ReadBody(hop.Stream, head);
                UpstreamRequest request = ProxyCases.Request(head, hop.Number, 1, content);
                Judge(request, wrong);
                if (!head.Contains("lie", StringComparison.Ordinal))
                {
                    hop.Send(ProxyCases.Ok($"ok {request.Target.Split('/')[^1]}"));
                    continue;
                }

                var liar = new Liar((Volatile.Read(ref lying) * 64) + Interlocked.Increment(ref turn));
                hop.Send(liar.Http1(request.Method == "CONNECT" && !liar.Once(6) ? ["407", "407", "407", "200", "403", "502", "302", "401", "101", "204"] : null));
                if (!liar.IsWhole || liar.Once(3))
                {
                    if (liar.Once(8))
                    {
                        hop.Reset();
                    }

                    return;
                }
            }
        }, scheme == "https" ? pki.Server : null);
        for (int from = range.From; from < range.From + range.Count; from += LiesAClient)
        {
            using HttpAsmHandler handler = Handler(which, pki.Root, ProxyCases.At(proxy, scheme, new NetworkCredential("proxyuser", "proxyword")), from, s_connect);
            using var client = new HttpClient(handler, disposeHandler: false) { Timeout = s_patience };
            using var patient = new HttpClient(handler, disposeHandler: false) { Timeout = s_honest };
            for (int number = from; number < Math.Min(from + LiesAClient, range.From + range.Count); number++)
            {
                string its = !socks && number % 3 != 0 ? "https" : "http";
                Volatile.Write(ref lying, number);
                await AskOnceAsync(client, $"{its}://lie{number}.test/lie/{number}", "1.1", number, wrong);
                Volatile.Write(ref lying, -1);
                await FollowAsync(patient, $"http://ok.test/ok/{number}", "1.1", number, wrong);
            }
        }

        return [.. wrong];
    }

    /// <summary>A handler for the random cases, with its own defaults, by which everything that acts on an answer is on, and one connection is all it may have.</summary>
    /// <param name="which">Its engine.</param>
    /// <param name="root">The root it trusts, or null.</param>
    /// <param name="proxy">What stands between, or null.</param>
    /// <param name="number">The number that some of its settings go by.</param>
    /// <param name="connect">How long a way to the server may take.</param>
    /// <returns>It.</returns>
    private static HttpAsmHandler Handler(SideBySideHandler which, X509Certificate2? root, IWebProxy? proxy, int number, TimeSpan connect)
    {
        var options = new HttpAsmClientOptions
        {
            Engine = which == SideBySideHandler.Workers ? HttpAsmClientEngine.Workers : HttpAsmClientEngine.Blocking,
            Workers = 1,
            MaxConnectionsPerOrigin = 1,
            ConnectTimeout = connect,
            ResponseDrainTimeout = TimeSpan.FromMilliseconds(200),
            MaxRedirects = 3,
            Credentials = new NetworkCredential("user", "word"),
            PreAuthenticate = number % 2 == 0,
            Proxy = proxy,
        };
        if (root is not null)
        {
            options.Tls = new HttpAsmTlsOptions { TrustedRoots = [root] };
        }

        return new HttpAsmHandler(options);
    }

    /// <summary>One request whose answer is a lie, sent and read in one of the ways that programs have.</summary>
    /// <param name="client">The client.</param>
    /// <param name="url">Where the lie is.</param>
    /// <param name="version">The version.</param>
    /// <param name="number">Its number.</param>
    /// <param name="wrong">What went wrong.</param>
    /// <param name="blocks">Whether the program blocks a thread for the answer, and for each read.</param>
    /// <returns>The work.</returns>
    private static async Task AskOnceAsync(HttpClient client, string url, string version, int number, ConcurrentQueue<string> wrong, bool blocks = false)
    {
        var random = new Random(number);
        int way = random.Next(4);
        using var request = new HttpRequestMessage(random.Next(8) == 0 ? HttpMethod.Head : HttpMethod.Get, url) { Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        if (random.Next(4) == 0)
        {
            byte[] content = CodedContent.Text(random.Next(3) * 5000, number);
            (request.Method, request.Content) = (HttpMethod.Post, random.Next(2) == 0 ? new ByteArrayContent(content) : new StreamContent(new MemoryStream(content)));
        }

        var clock = Stopwatch.StartNew();
        using var enough = CancellationTokenSource.CreateLinkedTokenSource(Token);
        HttpCompletionOption until = way == 0 ? HttpCompletionOption.ResponseContentRead : HttpCompletionOption.ResponseHeadersRead;
        try
        {
            using HttpResponseMessage response = blocks ? await Task.Run(() => client.Send(request, until, Token), Token) : await client.SendAsync(request, until, Token);
            enough.CancelAfter(s_patience);                                 // (the client's own time is over with the head: a content that never ends is the program's to give up)
            if (blocks)
            {
                (int most, int reads) = way switch { 1 => (3000, int.MaxValue), 2 => (random.Next(1, 3000), random.Next(30)), _ => (1, 0) };
                await Task.Run(() => ReadBlocking(response, most, reads, enough.Token), Token).WaitAsync(TimeSpan.FromSeconds(20), Token);
            }
            else if (way == 1)
            {
                _ = await response.Content.ReadAsByteArrayAsync(enough.Token);
            }
            else if (way == 2)
            {
                using Stream stream = await response.Content.ReadAsStreamAsync(enough.Token);
                byte[] piece = new byte[random.Next(1, 3000)];
                for (int reads = random.Next(30); reads > 0 && await stream.ReadAsync(piece, enough.Token) > 0; reads--)
                {
                }
            }
        }
        catch (Exception e) when (e is HttpRequestException or HttpIOException)
        {
            // what a program expects
        }
        catch (TaskCanceledException e) when (e.InnerException is TimeoutException && clock.Elapsed > s_connect - TimeSpan.FromMilliseconds(100))
        {
            // it waited for more than ever came: for a way to the server, or for the answer
        }
        catch (OperationCanceledException e) when (enough.IsCancellationRequested && e.CancellationToken == enough.Token && !Token.IsCancellationRequested)
        {
            // it gave a content up
        }
        catch (ObjectDisposedException) when (blocks && enough.IsCancellationRequested && !Token.IsCancellationRequested)
        {
            // likewise: it disposed the answer, and read on
        }
        catch (Exception e)
        {
            wrong.Enqueue($"{number}, {clock.ElapsedMilliseconds} ms: {e}");
        }
    }

    /// <summary>Reads a content as a program does that blocks its thread. No token ends such a read: whoever has waited enough disposes the answer.</summary>
    /// <param name="response">The answer.</param>
    /// <param name="most">The most octets of a read.</param>
    /// <param name="reads">The most reads.</param>
    /// <param name="enough">When it has waited enough.</param>
    private static void ReadBlocking(HttpResponseMessage response, int most, int reads, CancellationToken enough)
    {
        using CancellationTokenRegistration ends = enough.Register(response.Dispose);
        using Stream stream = response.Content.ReadAsStream(CancellationToken.None);
        byte[] piece = new byte[most];
        for (; reads > 0 && stream.Read(piece) > 0; reads--)
        {
        }
    }

    /// <summary>The request behind a lie, which must be answered with what was meant for it.</summary>
    /// <param name="client">A client of the same handler, with time for a machine that is busy.</param>
    /// <param name="url">Its address, whose last part is the number.</param>
    /// <param name="version">The version.</param>
    /// <param name="number">The number.</param>
    /// <param name="wrong">What went wrong.</param>
    /// <returns>The work.</returns>
    private static async Task FollowAsync(HttpClient client, string url, string version, int number, ConcurrentQueue<string> wrong)
    {
        string said = await ProxyCases.OutcomeAsync(Read());
        if (said != $"ok {number}")
        {
            wrong.Enqueue($"{number}: the next request got: {said}");
        }

        async Task<string> Read()
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url) { Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            using HttpResponseMessage response = await client.SendAsync(request, Token);
            return Encoding.Latin1.GetString(await response.Content.ReadAsByteArrayAsync(Token));
        }
    }

    /// <summary>The number that a path asks a lie of.</summary>
    /// <param name="path">The path.</param>
    /// <returns>It; null for a path that is answered honestly.</returns>
    private static int? NumberOf(string path)
    {
        int at = path.IndexOf("/lie/", StringComparison.Ordinal);
        return at >= 0 && int.TryParse(path[(at + 5)..], NumberStyles.None, CultureInfo.InvariantCulture, out int number) ? number : null;
    }

    /// <summary>Judges a request that a client made of what servers had told it before: a cookie, a realm, a nonce, a Location. Nothing of them may end a line, or a value.</summary>
    /// <param name="request">The request.</param>
    /// <param name="wrong">Where what is wrong is told.</param>
    private static void Judge(UpstreamRequest request, ConcurrentQueue<string> wrong)
    {
        foreach (string line in request.Head.Split("\r\n"))
        {
            if (line.Any(c => c is < ' ' and not '\t' or '\x7F'))
            {
                wrong.Enqueue($"a line of a request holds a control character: {line}");
            }
        }

        foreach (string known in (string[])["Host", "Cookie", "Authorization", "Proxy-Authorization", "Content-Length", "Transfer-Encoding"])
        {
            if (request.All(known).Count > 1)
            {
                wrong.Enqueue($"a request has {known} twice: {request.Head}");
            }
        }
    }

    /// <summary>Serves a connection of HTTP/2: honest where it is asked for the truth.</summary>
    /// <param name="peer">The connection.</param>
    /// <param name="next">Makes the next lie of a number.</param>
    private static void Http2(H2Peer peer, Func<int, Liar> next)
    {
        peer.Handshake();
        int last = 0;
        while ((last == 0 ? peer.ReadRequest() : peer.TryReadRequest(200)) is { } request)
        {
            string path = request.Pseudo(":path");
            if (NumberOf(path) is not { } number)
            {
                peer.SendRaw(Liar.Truth2(request.Stream, $"ok {path.Split('/')[^1]}"));
                last = 0;
                continue;
            }

            last = request.Stream;
            Liar liar = next(number);
            byte[] said = liar.Http2(request.Stream);

            // What is missing of a frame comes as zeros, and more zeros are no frame: the client ends the connection, and asks for the truth over another one. Without them it would take the next answer for the rest of this one, as any client.
            peer.SendRaw(liar.IsFramed ? said : [.. said, .. new byte[16_384 + 18]]);
        }

        // Nobody asks for more, or somebody still waits for the end of what will never come: what was not begun may go to another connection.
        if (last != 0)
        {
            peer.SendGoAway(last, H2Peer.NoError);
        }
    }

    /// <summary>Answers a request of HTTP/3: honestly where it asks for the truth.</summary>
    /// <param name="peer">Its connection.</param>
    /// <param name="request">The request.</param>
    /// <param name="next">Makes the next lie of a number.</param>
    private static void Http3(H3Peer peer, H3ScriptRequest request, Func<int, Liar> next)
    {
        try
        {
            if (NumberOf(request.Path) is not { } number)
            {
                peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"ok {request.Path.Split('/')[^1]}"));
                return;
            }

            Liar liar = next(number);
            if (liar.Once(10) && peer.Control is { } control)
            {
                peer.Write(control, liar.Control3(), fin: liar.Once(6));
            }

            if (liar.Once(12))
            {
                peer.OpenUni([(byte)liar.Below(5), .. liar.Control3()], fin: liar.Once(3));
            }

            peer.Write(request.Stream, liar.Http3(), fin: !liar.Once(25));
        }
        catch (InvalidOperationException)
        {
            // The client is gone, or the connection takes no more of it: what it has is the answer.
        }
    }
}
