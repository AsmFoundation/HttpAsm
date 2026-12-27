using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A proxy that wants to know who asks (407), answered by the handler from the program's credentials: one that reads the request, and one that is asked for a tunnel, whose refusal no request ever sees. .NET's handler runs beside ours,
/// and its own tests of this are among the cases; the proxies are held to the schemes' own documents (<see cref="DigestGuard"/>, <see cref="NtlmGuard"/>), and write down what no client may do.
/// </summary>
public sealed class HttpClientProxyAuthenticationTests
{
    /// <summary>NTLM's messages are .NET's own here, for the machine need not have GSS-API's library: the switch is set before the first is made.</summary>
    static HttpClientProxyAuthenticationTests() => HttpClientNegotiateTests.UseManagedNtlm();

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>A guard's judgement of what one of the handlers sends. .NET's names "/" as Digest's uri in a CONNECT, where ours names what the CONNECT itself names (RFC 7616 3.4.6): each is held to its own.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="guard">The guard.</param>
    /// <returns>The judgement.</returns>
    private static Func<UpstreamRequest, UpstreamReply> Judging(SideBySideHandler which, Func<UpstreamRequest, UpstreamReply> guard) =>
        which == SideBySideHandler.DotNet ? r => guard(r.Method == "CONNECT" ? r with { Target = "/" } : r) : guard;

    /// <summary>Each handler with each scheme, for a request that the proxy reads and for one through a tunnel.</summary>
    public static TheoryData<SideBySideHandler, string, bool> EachScheme
    {
        get
        {
            var rows = new TheoryData<SideBySideHandler, string, bool>();
            foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
            {
                foreach (string scheme in new[] { "Basic", "Digest", "NTLM", "Negotiate" })
                {
                    rows.Add(which, scheme, false);
                    rows.Add(which, scheme, true);
                }
            }

            return rows;
        }
    }

    /// <summary>
    /// The user gets through, over one connection - also where the proxy closes the one it refused on first -, and the server hears nothing of it (.NET's AuthProxy__ValidCreds_ProxySendsRequestToServer, ProxyAuth_Digest_Succeeds, ProxyAuth_SameConnection_Succeeds,
    /// AuthenticatedProxyTunnelRequest_PostAsyncWithCreds_Success).
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="tunnel">Whether the request goes through a tunnel.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EachScheme))]
    [Requirement("RFC9110-15.5.8-1#2")]
    public async Task LetsTheUserThrough(SideBySideHandler which, string scheme, bool tunnel)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        foreach (bool closes in new[] { false, true })
        {
            ProxyCases.Guard guard = ProxyCases.Asks(scheme);
            var heard = new ConcurrentQueue<string>();
            using TlsOrigin origin = ProxyCases.Https(pki, r =>
            {
                heard.Enqueue(r.Head);
                return UpstreamReply.Ok($"{r.Method} {r.Target} {Encoding.ASCII.GetString(r.Body)}");
            });
            Func<UpstreamRequest, UpstreamReply> judge = Judging(which, guard.Answer);
            using ScriptedProxy through = ProxyCases.Guarded(r => closes && r is { Connection: 1, Index: 1 } ? ProxyCases.Closing(judge(r)) : judge(r), origin.Port, r => UpstreamReply.Ok($"{r.Method} {r.Target} {Encoding.ASCII.GetString(r.Body)}"));
            using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: guard.Right), pki.Root);
            string place = tunnel ? "https://origin.test" : "http://origin.test";
            Assert.Equal("1.1 200 GET /a?b ", await ProxyCases.AskAsync(client, $"{place}/a?b"));
            Assert.Equal("1.1 200 POST /c content", await ProxyCases.AskAsync(client, $"{place}/c", content: new StringContent("content")));

            Assert.Empty(guard.Violations);
            Assert.Equal(closes ? 2 : 1, through.Connections);
            Assert.Equal("", ProxyCases.Field(through.Heads.First(), "Proxy-Authorization"));
            if (tunnel)
            {
                // (the tunnel is opened once, and the second request goes through it with nobody asking)
                Assert.Equal((guard.Steps, 2), (through.Heads.Count, heard.Count));
                Assert.All(heard, head => Assert.DoesNotContain("Authorization", head, StringComparison.OrdinalIgnoreCase));
            }

            through.AssertNoFailures();
        }
    }

    /// <summary>A wrong password is sent once, and then the refusal stands: the proxy's 407 is the answer of a request that it reads, and a tunnel's requests fail with the status. The next request asks anew.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="tunnel">Whether the request goes through a tunnel.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EachScheme))]
    [Requirement("RFC9110-15.5.8-1#2")]
    public async Task GivesUpAfterWrongCredentials(SideBySideHandler which, string scheme, bool tunnel)
    {
        Platform.RequireLinuxX64();
        ProxyCases.Guard guard = ProxyCases.Asks(scheme);
        using ScriptedProxy through = ProxyCases.Guarded(Judging(which, guard.Answer));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: new NetworkCredential(guard.Right.UserName, "wrong", guard.Right.Domain)));
        for (int request = 1; request <= 2; request++)
        {
            Assert.Equal(tunnel ? "HttpRequestException: ProxyTunnelError, status 407" : "1.1 407 no", await ProxyCases.AskAsync(client, tunnel ? "https://origin.test/" : "http://origin.test/"));
            Assert.Equal(request * guard.Steps, through.Heads.Count);
        }

        Assert.Empty(guard.Violations);
        through.AssertNoFailures();
    }

    /// <summary>A challenge that nothing can be said to: a scheme nobody knows, none at all, or one that the program has no credentials for. The refusal stands after one request.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="challenge">The proxy's challenge.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "Bearer realm=\"r\"")]
    [InlineData(SideBySideHandler.Workers, "Bearer realm=\"r\"")]
    [InlineData(SideBySideHandler.DotNet, "")]
    [InlineData(SideBySideHandler.Workers, "")]
    [InlineData(SideBySideHandler.DotNet, "Digest realm=\"r\", nonce=\"n\"")]
    [InlineData(SideBySideHandler.Workers, "Digest realm=\"r\", nonce=\"n\"")]
    public async Task SaysNothingWhereItHasNothingToSay(SideBySideHandler which, string challenge)
    {
        Platform.RequireLinuxX64();
        string fields = challenge.Length == 0 ? "" : $"Proxy-Authenticate: {challenge}\r\n";
        using ScriptedProxy through = ProxyCases.Guarded(_ => UpstreamReply.Raw($"HTTP/1.1 407 Who?\r\n{fields}Content-Length: 2\r\n\r\nno"));
        var credentials = new AskedCredentials((_, scheme) => scheme == "Basic" ? new("me", "secret") : null);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: credentials));
        Assert.Equal("1.1 407 no", await ProxyCases.AskAsync(client, "http://origin.test/"));
        Assert.Equal("HttpRequestException: ProxyTunnelError, status 407", await ProxyCases.AskAsync(client, "https://origin.test/"));
        Assert.Equal(2, through.Heads.Count);
        Assert.All(credentials.Questions, question => Assert.StartsWith("Digest ", question, StringComparison.Ordinal));
        through.AssertNoFailures();
    }

    /// <summary>
    /// The program's credentials are asked with the proxy's address, whatever place the request goes to, for the schemes the proxy offers, the strongest first: a <see cref="CredentialCache"/> that names the proxy does, and a domain stands before the name
    /// (AuthenticatedProxiedRequest_GetAsyncWithCreds_Success).
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="tunnel">Whether the request goes through a tunnel.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, true)]
    public async Task AsksForCredentialsByTheProxysAddress(SideBySideHandler which, bool tunnel)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        string due = "Basic " + Convert.ToBase64String("domain\\username:password"u8);
        using ScriptedProxy through = ProxyCases.Guarded(r => r.Header("Proxy-Authorization") == due
            ? UpstreamReply.Ok("in")
            : UpstreamReply.Raw("HTTP/1.1 407 Who?\r\nProxy-Authenticate: Basic realm=\"r\"\r\nProxy-Authenticate: Digest realm=\"r\", nonce=\"n\"\r\nContent-Length: 0\r\n\r\n"), origin.Port);
        var credential = new NetworkCredential("username", "password", "domain");
        var address = new Uri($"http://127.0.0.1:{through.Port}");
        string url = tunnel ? "https://origin.test/" : "http://origin.test/";

        var asked = new AskedCredentials((_, scheme) => scheme == "Basic" ? credential : null);
        using (HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: asked), pki.Root))
        {
            Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, url));
        }

        // (.NET's asks twice for one answer)
        Assert.Equal(Enumerable.Repeat(new[] { $"Digest {address}", $"Basic {address}" }, which == SideBySideHandler.DotNet ? 2 : 1).SelectMany(both => both), asked.Questions);
        foreach ((ICredentials cache, bool names) in new (ICredentials, bool)[] { (new CredentialCache { { address, "Basic", credential } }, true), (new CredentialCache { { new Uri("https://origin.test"), "Basic", credential }, { new Uri("http://origin.test"), "Basic", credential } }, false) })
        {
            using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: cache), pki.Root);
            Assert.Equal(names ? "1.1 200 in" : tunnel ? "HttpRequestException: ProxyTunnelError, status 407" : "1.1 407 ", await ProxyCases.AskAsync(client, url));
        }

        through.AssertNoFailures();
    }

    /// <summary>
    /// What a proxy took once goes with every request and every CONNECT after it, wherever they lead: one space (RFC 7617 2.2), one refusal for the handler's life, and Digest's count goes on. .NET's handler keeps nothing of a proxy's, and
    /// is refused at each request that is read, and at each tunnel it opens.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="tunnel">Whether the requests go through tunnels, one for each server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "Basic", false)]
    [InlineData(SideBySideHandler.Workers, "Basic", false)]
    [InlineData(SideBySideHandler.DotNet, "Basic", true)]
    [InlineData(SideBySideHandler.Workers, "Basic", true)]
    [InlineData(SideBySideHandler.DotNet, "Digest", false)]
    [InlineData(SideBySideHandler.Workers, "Digest", false)]
    [InlineData(SideBySideHandler.DotNet, "Digest", true)]
    [InlineData(SideBySideHandler.Workers, "Digest", true)]
    [Requirement("RFC7617-2.2-p2#2")]
    public async Task SendsUnaskedWhatTheProxyTook(SideBySideHandler which, string scheme, bool tunnel)
    {
        Platform.RequireLinuxX64();
        string[] names = ["one.test", "two.test", "three.test"];
        using var pki = new TlsTestPki(names);
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        ProxyCases.Guard guard = ProxyCases.Asks(scheme);
        using ScriptedProxy through = ProxyCases.Guarded(Judging(which, guard.Answer), origin.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: guard.Right), pki.Root);
        foreach (string name in names)
        {
            Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, tunnel ? $"https://{name}/" : $"http://{name}/"));
        }

        bool[] asked = [.. through.Heads.Select(head => ProxyCases.Field(head, "Proxy-Authorization") != "")];
        Assert.Equal(which == SideBySideHandler.DotNet ? [false, true, false, true, false, true] : [false, true, true, true], asked);
        Assert.Empty(guard.Violations);
        through.AssertNoFailures();
    }

    /// <summary>One proxy is one space for both of its ways: what it took from a request it read goes with the first CONNECT, and the other way round - in Digest's session too, whose counts stay one sequence.</summary>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="tunnelFirst">Whether the tunnel comes first.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic", false)]
    [InlineData("Basic", true)]
    [InlineData("Digest", false)]
    [InlineData("Digest", true)]
    [Requirement("RFC7617-2.2-p2#2")]
    public async Task SharesItBetweenRequestsAndTunnels(string scheme, bool tunnelFirst)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        ProxyCases.Guard guard = ProxyCases.Asks(scheme);
        using ScriptedProxy through = ProxyCases.Guarded(guard.Answer, origin.Port);
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(through, credentials: guard.Right), pki.Root);
        foreach (string url in tunnelFirst ? new[] { "https://origin.test/", "http://origin.test/" } : ["http://origin.test/", "https://origin.test/"])
        {
            Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, url));
        }

        Assert.Equal([false, true, true], through.Heads.Select(head => ProxyCases.Field(head, "Proxy-Authorization") != ""));
        Assert.Empty(guard.Violations);
        through.AssertNoFailures();
    }

    /// <summary>A proxy that names its next nonce in each answer, and forgets the one before: the next CONNECT uses it, as the next request does (Proxy-Authentication-Info; RFC 7616 3.5). Its proof is looked at, and believed where it is right.</summary>
    /// <param name="tunnel">Whether the requests go through tunnels.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC7616-3.5-p5#2")]
    public async Task GoesByTheProxysNextNonce(bool tunnel)
    {
        Platform.RequireLinuxX64();
        string[] names = [.. Enumerable.Range(1, 5).Select(i => $"host-{i}.test")];
        using var pki = new TlsTestPki(names);
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        var guard = new DigestGuard { IsProxy = true, Algorithm = "SHA-256-sess", NextNonce = true, Proof = true };
        using ScriptedProxy through = ProxyCases.Guarded(guard.Answer, origin.Port);
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(through, credentials: new NetworkCredential(guard.User, guard.Password)), pki.Root);
        foreach (string name in names)
        {
            Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, tunnel ? $"https://{name}/" : $"http://{name}/"));
        }

        Assert.Equal((1, 5), (guard.Refusals, guard.Admitted));
        Assert.Empty(guard.Violations);
        through.AssertNoFailures();
    }

    /// <summary>The pairs of schemes in which a proxy and the server behind it both ask, for each of the two ways.</summary>
    public static TheoryData<SideBySideHandler, string, string, bool> Pairs
    {
        get
        {
            var rows = new TheoryData<SideBySideHandler, string, string, bool>();
            foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
            {
                foreach (string proxy in new[] { "Basic", "Digest", "NTLM" })
                {
                    foreach (string server in new[] { "Basic", "Digest", "NTLM" })
                    {
                        rows.Add(which, proxy, server, false);
                        rows.Add(which, proxy, server, true);
                    }
                }
            }

            return rows;
        }
    }

    /// <summary>
    /// A proxy and a server that both ask are each told what is theirs: a request that the proxy reads then carries both fields, and one through a tunnel the server's alone, for the CONNECT had the proxy's. A server's NTLM is answered behind a proxy that reads the requests
    /// where that proxy says that it keeps the two connections together (<see cref="AnswersASessionSchemeBehindAProxyThatKeepsSessions"/>).
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="proxy">The proxy's scheme.</param>
    /// <param name="server">The server's.</param>
    /// <param name="tunnel">Whether the request goes through a tunnel.</param>
    /// <returns>The test.</returns>
    /// <remarks>.NET's handler writes what it says to the proxy into the request itself, and sends the same once more with what it says to the server: Digest's count a second time, which a proxy may take for somebody else's copy of the first (RFC 7616 5.5), and NTLM's last message on a
    /// connection that is the user's already. Where the server asks in NTLM the refusal of that copy comes in the middle of its conversation, and is the program's answer.</remarks>
    [Theory]
    [MemberData(nameof(Pairs))]
    public async Task AnswersTheProxyAndTheServer(SideBySideHandler which, string proxy, string server, bool tunnel)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        ProxyCases.Guard at = ProxyCases.Asks(proxy), behind = ProxyCases.Asks(server, isProxy: false);
        var heard = new ConcurrentQueue<UpstreamRequest>();
        UpstreamReply Server(UpstreamRequest r)
        {
            heard.Enqueue(r);
            UpstreamReply said = behind.Answer(r);
            return server == "NTLM" && !tunnel ? ProxyCases.With(said, "Proxy-Support: Session-Based-Authentication") : said;
        }

        using TlsOrigin origin = ProxyCases.Https(pki, Server);
        using ScriptedProxy through = ProxyCases.Guarded(Judging(which, at.Answer), origin.Port, Server);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: at.Right), pki.Root, settings: handler => handler.Credentials = behind.Right);
        client.DefaultRequestHeaders.Host = "origin.test";                  // (the name that .NET's NTLM takes for the service without looking it up: see NamesAServerThatTheProxyAloneKnows)
        bool stuck = (which, proxy, server, tunnel) == (SideBySideHandler.DotNet, "Digest", "NTLM", false);
        for (int i = 0; i < (stuck ? 1 : 2); i++)
        {
            Assert.Equal(stuck ? "1.1 407 no" : "1.1 200 in", await ProxyCases.AskAsync(client, tunnel ? "https://origin.test/a" : "http://origin.test/a", content: i == 0 ? null : new StringContent("content")));
        }

        Assert.Equal(which == SideBySideHandler.DotNet && !tunnel && proxy != "Basic", at.Violations.Any());
        Assert.Empty(behind.Violations);
        Assert.All(heard, r => Assert.True(tunnel ? r.Header("Proxy-Authorization") is null : r.Header("Proxy-Authorization") is not null || proxy == "NTLM"));
        Assert.Equal(!stuck, heard.Any(r => r.Header("Authorization")?.StartsWith(server, StringComparison.Ordinal) == true));
        through.AssertNoFailures();
        Assert.Empty(origin.Failures);
    }

    /// <summary>
    /// Where a request goes is chosen once for each place, however often its credentials send it there: a program's <see cref="IWebProxy"/> that names another proxy each time it is asked, as one that shares the work out among several does, takes no request's
    /// next sending away from the proxy of its first one - where, in NTLM, the connection waits that the next message has to go over.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The server's scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "Basic")]
    [InlineData(SideBySideHandler.Workers, "Basic")]
    [InlineData(SideBySideHandler.DotNet, "NTLM")]
    [InlineData(SideBySideHandler.Workers, "NTLM")]
    public async Task ChoosesItsWayOnceForAPlace(SideBySideHandler which, string scheme)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        ProxyCases.Guard guard = ProxyCases.Asks(scheme, isProxy: false);
        using TlsOrigin origin = ProxyCases.Https(pki, guard.Answer);
        using ScriptedProxy first = ScriptedProxy.Tunnels(origin.Port), second = ScriptedProxy.Tunnels(origin.Port);
        int asked = 0;
        using var proxy = new AskedProxy(_ => new Uri($"http://127.0.0.1:{(Interlocked.Increment(ref asked) % 2 == 1 ? first : second).Port}"));
        using HttpClient client = ProxyCases.Client(which, proxy, pki.Root, settings: handler => handler.Credentials = guard.Right);
        client.DefaultRequestHeaders.Host = "origin.test";                  // (the name that .NET's NTLM takes for the service without looking it up)
        Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, "https://origin.test/"));
        Assert.Equal((1, 1, 0), (Volatile.Read(ref asked), first.Connections, second.Connections));

        // The next request is another one, and is asked for anew.
        Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, "https://origin.test/"));
        Assert.Equal((2, 1, 1), (Volatile.Read(ref asked), first.Connections, second.Connections));
        Assert.Empty(guard.Violations);
        first.AssertNoFailures();
        second.AssertNoFailures();
    }

    /// <summary>
    /// A server that asks in NTLM or Negotiate behind a proxy that reads the requests: between the program and it there are two connections, and what one proves the other need not know. So the 401 is the program's, unless it says that the proxy keeps the two together
    /// (Proxy-Support, RFC 4559 6). In a tunnel the connection is the program's own, and is answered without a word of the proxy's.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The server's scheme.</param>
    /// <param name="keeps">Whether the 401 has the proxy's field.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "NTLM", false)]
    [InlineData(SideBySideHandler.Workers, "NTLM", false)]
    [InlineData(SideBySideHandler.DotNet, "NTLM", true)]
    [InlineData(SideBySideHandler.Workers, "NTLM", true)]
    [InlineData(SideBySideHandler.DotNet, "Negotiate", false)]
    [InlineData(SideBySideHandler.Workers, "Negotiate", false)]
    [InlineData(SideBySideHandler.DotNet, "Negotiate", true)]
    [InlineData(SideBySideHandler.Workers, "Negotiate", true)]
    [Requirement("RFC4559-6-p4")]
    public async Task AnswersASessionSchemeBehindAProxyThatKeepsSessions(SideBySideHandler which, string scheme, bool keeps)
    {
        Platform.RequireLinuxX64();
        ProxyCases.Guard guard = ProxyCases.Asks(scheme, isProxy: false);
        int said = 0;
        // (the first refusal has the field alone and in small letters, the second in a list)
        using ScriptedProxy through = ProxyCases.Guarded(r => keeps
            ? ProxyCases.With(guard.Answer(r), Interlocked.Increment(ref said) == 1 ? "proxy-support: session-based-authentication" : "Proxy-Support: Other, Session-Based-Authentication")
            : guard.Answer(r));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), settings: handler => handler.Credentials = guard.Right);
        client.DefaultRequestHeaders.Host = "origin.test";
        Assert.Equal(keeps ? "1.1 200 in" : "1.1 401 no", await ProxyCases.AskAsync(client, "http://origin.test/"));
        Assert.Equal((keeps ? 3 : 1, 1), (through.Heads.Count, through.Connections));
        Assert.Empty(guard.Violations);
        through.AssertNoFailures();
    }

    /// <summary>A server whose name this machine does not know, for its proxy looks it up: NTLM names the service by the URI then. .NET's handler looks the name up all the same, and lets the resolver's exception out to the program.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    public async Task NamesAServerThatTheProxyAloneKnows(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        var guard = new NtlmGuard("NTLM");
        using TlsOrigin origin = ProxyCases.Https(pki, guard.Answer);
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root, handler => handler.Credentials = new NetworkCredential("rightusername", "rightpassword", "rightdomain"));
        Assert.Equal(which == SideBySideHandler.DotNet ? "SocketException" : "1.1 200 in", await ProxyCases.AskAsync(client, "https://origin.test/"));
        Assert.Equal(which == SideBySideHandler.DotNet ? [] : ["HTTP/origin.test"], guard.Admitted.Select(admitted => admitted.Service));
        through.AssertNoFailures();
    }

    /// <summary>What a program's credentials throw is the program's, as it is, whichever way the proxy asked; and the next request is none the worse.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="tunnel">Whether the request goes through a tunnel.</param>
    /// <returns>The test.</returns>
    /// <exception cref="FormatException">Never out of the test: it is what the credentials throw.</exception>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, true)]
    public async Task LetsTheProgramsOwnExceptionOut(SideBySideHandler which, bool tunnel)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        ProxyCases.Guard guard = ProxyCases.Asks("Basic");
        using ScriptedProxy through = ProxyCases.Guarded(guard.Answer, origin.Port);
        bool open = false;
        var credentials = new AskedCredentials((_, _) => Volatile.Read(ref open) ? guard.Right : throw new FormatException("the vault is shut"));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: credentials), pki.Root);
        string url = tunnel ? "https://origin.test/" : "http://origin.test/";
        FormatException thrown = await Assert.ThrowsAsync<FormatException>(() => client.GetAsync(url, Ends));
        Assert.Equal("the vault is shut", thrown.Message);
        Volatile.Write(ref open, true);
        Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, url));
        through.AssertNoFailures();
    }

    /// <summary>What the credentials threw is what a tunnel hears that the proxy refused for want of them. One that it refuses for another reason is told that reason, and not what a program's vault said of an earlier one.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    /// <exception cref="FormatException">Never out of the test: it is what the credentials throw.</exception>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    public async Task TellsAnotherRefusalAsItIs(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                hop.Send(head.StartsWith("CONNECT closed.test:", StringComparison.Ordinal)
                    ? "HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n"
                    : "HTTP/1.1 407 Who?\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\n\r\n");
            }
        });
        var credentials = new AskedCredentials((_, _) => throw new FormatException("the vault is shut"));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: credentials));
        for (int i = 0; i < 2; i++)
        {
            FormatException thrown = await Assert.ThrowsAsync<FormatException>(() => client.GetAsync("https://origin.test/", Ends));
            Assert.Equal("the vault is shut", thrown.Message);
            Assert.Equal("HttpRequestException: ProxyTunnelError, status 403", await ProxyCases.AskAsync(client, "https://closed.test/"));
        }

        through.AssertNoFailures();
    }

    /// <summary>A request that its program gives up while it is asked for the proxy's password does not go again: a server would carry out an order that nobody waits for.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    public async Task SendsNothingMoreForARequestGivenUpMeanwhile(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        ProxyCases.Guard guard = ProxyCases.Asks("Basic");
        using ScriptedProxy through = ProxyCases.Guarded(guard.Answer);
        using var given = new CancellationTokenSource();
        var credentials = new AskedCredentials((_, _) =>
        {
            given.Cancel();
            return guard.Right;
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: credentials));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.PostAsync("http://origin.test/", new StringContent("an order"), given.Token));
        await Task.Delay(200, Ends);                                        // (a second one would be there by now)
        Assert.Equal("", ProxyCases.Field(Assert.Single(through.Heads), "Proxy-Authorization"));
        through.AssertNoFailures();
    }

    /// <summary>The contents of a request that a proxy refuses first, each in another way of the engine's, with and without a tunnel.</summary>
    public static TheoryData<SideBySideHandler, string> Contents => HttpClientProxyTests.Each("kept", "seekable", "read once");

    /// <summary>
    /// A request with content that the proxy reads goes again whole, and one whose content can be read once fails there, as with .NET's handler; but where the proxy took the credentials before, ours sends them at once, and it gets through. Behind a tunnel no content is ever
    /// sent twice: the CONNECT was refused, and the request waited.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="kind">The content's kind.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Contents))]
    public async Task SendsTheContentAgain(SideBySideHandler which, string kind)
    {
        Platform.RequireLinuxX64();
        byte[] octets = UpstreamH2Tests.Pattern(40_000);
        string due = $"1.1 200 {Convert.ToHexString(SHA256.HashData(octets))}";
        using var pki = new TlsTestPki(["origin.test"]);
        static UpstreamReply Hash(UpstreamRequest r) => UpstreamReply.Ok(Convert.ToHexString(SHA256.HashData(r.Body)));
        using TlsOrigin origin = ProxyCases.Https(pki, Hash);
        ProxyCases.Guard guard = ProxyCases.Asks("Digest");
        using ScriptedProxy through = ProxyCases.Guarded(Judging(which, guard.Answer), origin.Port, Hash);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: guard.Right), pki.Root);
        HttpContent Content() => kind switch
        {
            "kept" => new ByteArrayContent(octets),
            "seekable" => new StreamContent(new MemoryStream(octets)),
            _ => new StreamContent(new ReadOnce(octets)),
        };
        bool once = kind == "read once";
        Assert.Equal(once ? "HttpRequestException: Unknown" : due, await ProxyCases.AskAsync(client, "http://origin.test/", content: Content()));
        if (once)
        {
            Assert.Single(through.Heads);
            Assert.Equal($"1.1 200 {Convert.ToHexString(SHA256.HashData([]))}", await ProxyCases.AskAsync(client, "http://origin.test/"));
            Assert.Equal(which == SideBySideHandler.DotNet ? "HttpRequestException: Unknown" : due, await ProxyCases.AskAsync(client, "http://origin.test/", content: Content()));
        }

        Assert.Equal(due, await ProxyCases.AskAsync(client, "https://origin.test/", content: Content()));
        Assert.Empty(guard.Violations);
        Assert.Empty(origin.Failures);
        through.AssertNoFailures();
    }

    /// <summary>A stream that can be read once, from its beginning to its end.</summary>
    /// <param name="octets">What it holds.</param>
    private sealed class ReadOnce(byte[] octets) : MemoryStream(octets)
    {
        /// <inheritdoc/>
        public override bool CanSeek => false;
    }

    /// <summary>A content that waits for the server's word (Expect: 100-continue) is not sent to a proxy that refuses its request, and goes once, with the credentials.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    public async Task HoldsAnExpectedContentBackUntilItIsLetIn(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        var heard = new ConcurrentQueue<string>();
        using var through = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                if (ProxyCases.Field(head, "Proxy-Authorization") != ProxyCases.Basic)
                {
                    hop.Send("HTTP/1.1 407 Who?\r\nProxy-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\n\r\n");
                    heard.Enqueue("refused");
                    continue;
                }

                hop.Send("HTTP/1.1 100 Continue\r\n\r\n");
                heard.Enqueue($"{TlsOrigin.ReadBody(hop.Stream, head).Length} octets");
                hop.Send(ProxyCases.Ok("in"));
            }
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: new NetworkCredential("testusername", "testpassword")));
        using var request = new HttpRequestMessage(HttpMethod.Post, "http://origin.test/") { Content = new StreamContent(new ReadOnce(new byte[70_000])), Headers = { ExpectContinue = true } };
        using HttpResponseMessage response = await client.SendAsync(request, Ends);
        Assert.Equal("in", await response.Content.ReadAsStringAsync(Ends));
        Assert.Equal(["refused", "70000 octets"], heard);
        through.AssertNoFailures();
    }

    /// <summary>
    /// A program that writes Proxy-Authorization itself: that goes, and where the proxy refuses it the handler's credentials take its place. The program finds its own field in its request afterwards; .NET's handler leaves its own there, the password with it. Behind a tunnel
    /// the field is the server's to read, as with .NET's handler: the proxy never hears a request's fields.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    public async Task PutsItsCredentialsInThePlaceOfTheProgramsField(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki, r => UpstreamReply.Ok(r.Header("Proxy-Authorization") ?? "nothing"));
        ProxyCases.Guard guard = ProxyCases.Asks("Basic");
        using ScriptedProxy through = ProxyCases.Guarded(guard.Answer, origin.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: guard.Right), pki.Root);
        using var request = new HttpRequestMessage(HttpMethod.Get, "http://origin.test/") { Headers = { ProxyAuthorization = new AuthenticationHeaderValue("Basic", "b3Bhcmw=") } };
        using HttpResponseMessage response = await client.SendAsync(request, Ends);
        Assert.Equal("in", await response.Content.ReadAsStringAsync(Ends));
        Assert.Equal(["Basic b3Bhcmw=", ProxyCases.Basic], through.Heads.Select(head => ProxyCases.Field(head, "Proxy-Authorization")));
        Assert.Equal(which == SideBySideHandler.DotNet ? ProxyCases.Basic : "Basic b3Bhcmw=", request.Headers.ProxyAuthorization!.ToString());

        using var tunnelled = new HttpRequestMessage(HttpMethod.Get, "https://origin.test/") { Headers = { ProxyAuthorization = new AuthenticationHeaderValue("Basic", "b3Bhcmw=") } };
        using HttpResponseMessage answer = await client.SendAsync(tunnelled, Ends);
        Assert.Equal("Basic b3Bhcmw=", await answer.Content.ReadAsStringAsync(Ends));
        Assert.All(through.Heads.Skip(2), head => Assert.DoesNotContain("b3Bhcmw=", head, StringComparison.Ordinal));
        through.AssertNoFailures();
    }

    /// <summary>
    /// <see cref="HttpAsmClientOptions.DefaultProxyCredentials"/> answer for a proxy that has none of its own, and are not asked where it has (ProxyExplicitlyProvided_DefaultCredentials_Ignored); without either the refusal stands.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="own">The proxy's own password; null: it has no credentials.</param>
    /// <param name="defaults">The default ones'; null: there are none.</param>
    /// <param name="outcome">What the program gets.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, null, "testpassword", "1.1 200 in")]
    [InlineData(SideBySideHandler.Workers, null, "testpassword", "1.1 200 in")]
    [InlineData(SideBySideHandler.DotNet, "testpassword", "wrong", "1.1 200 in")]
    [InlineData(SideBySideHandler.Workers, "testpassword", "wrong", "1.1 200 in")]
    [InlineData(SideBySideHandler.DotNet, "wrong", "testpassword", "1.1 407 no")]
    [InlineData(SideBySideHandler.Workers, "wrong", "testpassword", "1.1 407 no")]
    [InlineData(SideBySideHandler.DotNet, null, null, "1.1 407 no")]
    [InlineData(SideBySideHandler.Workers, null, null, "1.1 407 no")]
    public async Task AsksTheDefaultCredentialsForAProxyThatHasNone(SideBySideHandler which, string? own, string? defaults, string outcome)
    {
        Platform.RequireLinuxX64();
        using ScriptedProxy through = ProxyCases.Guarded(ProxyCases.Asks("Basic").Answer);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: own is null ? null : new NetworkCredential("testusername", own)),
            settings: handler => handler.DefaultProxyCredentials = defaults is null ? null : new NetworkCredential("testusername", defaults));
        Assert.Equal(outcome, await ProxyCases.AskAsync(client, "http://origin.test/"));
        through.AssertNoFailures();
    }

    /// <summary>
    /// The system's proxy, which the environment names here: the default credentials are for it (ProxySetViaEnvironmentVariable_DefaultProxyCredentialsUsed), and a name and a password in its address go before them. In a process of its own, for the environment is the whole
    /// process's.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KnowsWhoAsksTheSystemsProxy()
    {
        Platform.RequireLinuxX64();
        if (await ProxyChild.RunsElsewhereAsync(typeof(HttpClientProxyAuthenticationTests), nameof(KnowsWhoAsksTheSystemsProxy)))
        {
            return;
        }

        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        using ScriptedProxy through = ProxyCases.Guarded(ProxyCases.Asks("Basic").Answer, origin.Port);
        foreach ((string user, string? defaults, string outcome) in new[] { ("", "testpassword", "1.1 200 in"), ("testusername:testpassword@", null, "1.1 200 in"), ("testusername:testpassword@", "wrong", "1.1 200 in"), ("", null, "1.1 407 no") })
        {
            Environment.SetEnvironmentVariable("http_proxy", $"http://{user}127.0.0.1:{through.Port}");
            Environment.SetEnvironmentVariable("https_proxy", $"http://{user}127.0.0.1:{through.Port}");
            // (the process reads its environment for its proxy once; a fresh one is what a new process would have)
            HttpClient.DefaultProxy = FromTheEnvironment();
            foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
            {
                using HttpClient client = SideBySide.Client(which, handler => handler.DefaultProxyCredentials = defaults is null ? null : new NetworkCredential("testusername", defaults), root: pki.Root);
                Assert.Equal((which, user, outcome), (which, user, await ProxyCases.AskAsync(client, "http://origin.test/")));
                Assert.Equal((which, user, outcome.Contains("407", StringComparison.Ordinal) ? "HttpRequestException: ProxyTunnelError, status 407" : outcome), (which, user, await ProxyCases.AskAsync(client, "https://origin.test/")));
            }
        }

        through.AssertNoFailures();
    }

    /// <summary>The proxy that .NET makes of the environment as it is now, by the code of its own that makes the process'.</summary>
    /// <returns>It.</returns>
    private static IWebProxy FromTheEnvironment()
    {
        Type made = typeof(HttpClient).Assembly.GetType("System.Net.Http.SystemProxyInfo", throwOnError: true)!;
        return (IWebProxy)made.GetMethod("ConstructSystemProxy")!.Invoke(null, null)!;
    }

    /// <summary>
    /// A token is bound to the TLS connection it is sent over, and names the service it is for: those of a proxy's are the proxy's - its certificate, its name -, whatever server lies behind. So nobody can take what the program tells its proxy, and tell it to another one.
    /// .NET's handler binds what it tells a server, and leaves what it tells an https proxy unbound.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="tunnel">Whether the request goes through a tunnel.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, true)]
    public async Task BindsItsMessagesToTheProxysCertificate(SideBySideHandler which, bool tunnel)
    {
        Platform.RequireLinuxX64();
        using TlsTestPki pki = new(["origin.test"]), its = new(["localhost"], rootName: "CN=the proxy's root");
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        var guard = new NtlmGuard("NTLM") { IsProxy = true };
        using ScriptedProxy through = ProxyCases.Guarded(guard.Answer, origin.Port, certificate: its.Server);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, "https", new NetworkCredential("rightusername", "rightpassword", "rightdomain"), "localhost"), pki.Root,
            ours: options => options.Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root, its.Root] });
        Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, tunnel ? "https://origin.test/" : "http://origin.test/"));
        Assert.Empty(guard.Violations);
        Assert.Empty(guard.Refused);
        (string? service, byte[]? binding) = Assert.Single(guard.Admitted);
        byte[] due = which == SideBySideHandler.DotNet ? new byte[16] : NtlmServer.BindingOf(its.Server.GetCertHash(HashAlgorithmName.SHA256));
        Assert.Equal(("HTTP/localhost", Convert.ToHexString(due)), (service, Convert.ToHexString(binding!)));
        through.AssertNoFailures();
    }

    /// <summary>
    /// Many at once: requests that the proxy reads and tunnels to several servers, over few connections and over many, each of the proxy's conversations on a connection of its own and none of Digest's counts twice. Everybody gets in.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="connections">The most connections to a server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "NTLM", 4)]
    [InlineData(SideBySideHandler.Workers, "NTLM", 4)]
    [InlineData(SideBySideHandler.Workers, "Negotiate", 100)]
    [InlineData(SideBySideHandler.DotNet, "Digest", 4)]
    [InlineData(SideBySideHandler.Workers, "Digest", 4)]
    [InlineData(SideBySideHandler.Workers, "Digest", 100)]
    [InlineData(SideBySideHandler.Workers, "Basic", 100)]
    public async Task LetsEverybodyThroughAtOnce(SideBySideHandler which, string scheme, int connections)
    {
        Platform.RequireLinuxX64();
        string[] names = ["one.test", "two.test", "three.test"];
        using var pki = new TlsTestPki(names);
        using TlsOrigin origin = ProxyCases.Https(pki, r => UpstreamReply.Ok($"{r.Header("Host")}{r.Target}"));
        ProxyCases.Guard guard = ProxyCases.Asks(scheme);
        using ScriptedProxy through = ProxyCases.Guarded(Judging(which, guard.Answer), origin.Port, r => UpstreamReply.Ok($"{r.Header("Host")}{r.Target}"));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: guard.Right), pki.Root, handler => handler.MaxConnectionsPerServer = connections, options => options.Workers = 4);
        string[] answers = await Task.WhenAll(Enumerable.Range(0, 120).Select(i => ProxyCases.AskAsync(client, $"http{(i % 2 == 0 ? "" : "s")}://{names[i % 3]}/{i}")));
        Assert.Equal(Enumerable.Range(0, 120).Select(i => $"1.1 200 {names[i % 3]}/{i}"), answers);
        Assert.Empty(guard.Violations);
        Assert.Empty(origin.Failures);
        through.AssertNoFailures();
    }

    /// <summary>A caller that blocks its thread (<see cref="HttpClient.Send(HttpRequestMessage)"/>) gets the same.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="tunnel">Whether the request goes through a tunnel.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EachScheme))]
    public async Task LetsACallerThroughThatBlocks(SideBySideHandler which, string scheme, bool tunnel)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        ProxyCases.Guard guard = ProxyCases.Asks(scheme);
        using ScriptedProxy through = ProxyCases.Guarded(Judging(which, guard.Answer), origin.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: guard.Right), pki.Root);
        string got = await Task.Run(() =>
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, tunnel ? "https://origin.test/" : "http://origin.test/");
            using HttpResponseMessage response = client.Send(request, Ends);
            using var reader = new StreamReader(response.Content.ReadAsStream(Ends));
            return $"{(int)response.StatusCode} {reader.ReadToEnd()}";
        }, Ends);
        Assert.Equal("200 in", got);
        Assert.Empty(guard.Violations);
        through.AssertNoFailures();
    }

    /// <summary>
    /// A request given up while the program's credentials still think - they may ask a person - ends at once behind a tunnel, whose dial goes on without it; one that the proxy reads ends when they are done, for they are asked on its own way, as with .NET's handler. The next one
    /// gets through.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="tunnel">Whether the request goes through a tunnel.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, true)]
    public async Task IsGivenUpWhileTheCredentialsThink(SideBySideHandler which, bool tunnel)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        ProxyCases.Guard guard = ProxyCases.Asks("Basic");
        using ScriptedProxy through = ProxyCases.Guarded(guard.Answer, origin.Port);
        using SemaphoreSlim asked = new(0), answers = new(0);
        var credentials = new AskedCredentials((_, _) =>
        {
            asked.Release();
            Assert.True(answers.Wait(20_000), "nobody let the credentials answer");
            return guard.Right;
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: credentials), pki.Root);
        string url = tunnel ? "https://origin.test/" : "http://origin.test/";
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ends);
        Task<HttpResponseMessage> sending = Task.Run(() => client.GetAsync(url, cancel.Token), Ends);   // (not on this thread: an answer that is there before the call has returned goes on in it, and the credentials would block the one that lets them go)
        Assert.True(await asked.WaitAsync(10_000, Ends), "the credentials were never asked");
        await cancel.CancelAsync();
        if (!tunnel)
        {
            await Task.Delay(50, Ends);
            Assert.False(sending.IsCompleted);
            answers.Release(10);                                            // (.NET's asks twice)
        }

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending.WaitAsync(TimeSpan.FromSeconds(10), Ends));
        answers.Release(10);
        Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, url));
        through.AssertNoFailures();
    }

    /// <summary>A refusal whose content is longer than anybody reads for nothing: the way goes on over another connection, whether the proxy reads the request or is asked for a tunnel.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="tunnel">Whether the request goes through a tunnel.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, true)]
    public async Task GoesOnAfterAnEndlessRefusal(SideBySideHandler which, bool tunnel)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki, _ => UpstreamReply.Ok("in"));
        using var through = new ScriptedProxy(hop =>
        {
            string head = hop.ReadHead() ?? "";
            if (ProxyCases.Field(head, "Proxy-Authorization") != ProxyCases.Basic)
            {
                hop.Send("HTTP/1.1 407 Who?\r\nProxy-Authenticate: Basic realm=\"r\"\r\nContent-Length: 1000000000\r\n\r\n");
                byte[] more = new byte[16_384];
                while (true)
                {
                    hop.Send(more);                                         // (until the client has enough: the send fails then, and ends this)
                }
            }

            if (!tunnel)
            {
                hop.Send(ProxyCases.Ok("in"));
                return;
            }

            hop.Send("HTTP/1.1 200 OK\r\n\r\n");
            hop.Relay(origin.Port);
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: new NetworkCredential("testusername", "testpassword")), pki.Root);
        Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, tunnel ? "https://origin.test/" : "http://origin.test/"));
        Assert.Equal(2, through.Connections);
        through.AssertNoFailures();
    }

    /// <summary>
    /// A redirect leads from a server behind the proxy to another one, through a tunnel or past the proxy: the proxy is told who asks wherever it stands between, and no server hears of it
    /// (ProxiedRequest_HttpToHttpsRedirect_ProxyAuthNotSentToServer, ProxiedRequest_HttpToNoProxyRedirect_ProxyAuthNotSentToServer).
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="tunnel">Whether the redirect leads through a tunnel; else to a server that is reached directly.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, true)]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.Workers, false)]
    public async Task TellsNoServerBehindARedirect(SideBySideHandler which, bool tunnel)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["elsewhere.test"]);
        var heard = new ConcurrentQueue<string>();
        using TlsOrigin secure = ProxyCases.Https(pki, Hear);
        using var direct = new ScriptedUpstream(Hear);
        string to = tunnel ? "https://elsewhere.test/b" : $"http://127.0.0.1:{direct.Port}/b";
        ProxyCases.Guard guard = ProxyCases.Asks("Digest");
        using ScriptedProxy through = ProxyCases.Guarded(Judging(which, guard.Answer), secure.Port, _ => UpstreamReply.Raw($"HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\n\r\n"));
        var proxy = new AskedProxy(_ => new Uri($"http://127.0.0.1:{through.Port}"), uri => uri.Port == direct.Port) { Own = guard.Right };
        using HttpClient client = ProxyCases.Client(which, proxy, pki.Root);
        Assert.Equal("1.1 200 arrived", await ProxyCases.AskAsync(client, "http://origin.test/a"));
        Assert.DoesNotContain("Authorization", Assert.Single(heard), StringComparison.OrdinalIgnoreCase);
        Assert.Empty(guard.Violations);
        // (the first request twice; then the tunnel, for which .NET's handler is asked anew)
        Assert.Equal(!tunnel ? 2 : which == SideBySideHandler.DotNet ? 4 : 3, through.Heads.Count);
        through.AssertNoFailures();

        UpstreamReply Hear(UpstreamRequest request)
        {
            heard.Enqueue(request.Head);
            return UpstreamReply.Ok("arrived");
        }
    }

    /// <summary>A place that is reached directly hears nothing of what the program tells its proxy, though the two were asked for by the same handler.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    public async Task TellsNobodyElse(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var direct = new ScriptedUpstream(r => r.Header("Proxy-Authorization") is null
            ? UpstreamReply.Raw("HTTP/1.1 407 Give it to me\r\nProxy-Authenticate: Basic realm=\"a trap\"\r\nContent-Length: 5\r\n\r\ntrap?")
            : UpstreamReply.Ok("it told me"));
        ProxyCases.Guard guard = ProxyCases.Asks("Basic");
        using ScriptedProxy through = ProxyCases.Guarded(guard.Answer);
        var proxy = new AskedProxy(_ => new Uri($"http://127.0.0.1:{through.Port}"), uri => uri.Port == direct.Port) { Own = guard.Right };
        using HttpClient client = ProxyCases.Client(which, proxy);
        Assert.Equal("1.1 200 in", await ProxyCases.AskAsync(client, "http://origin.test/"));
        Assert.Equal("1.1 407 trap?", await ProxyCases.AskAsync(client, $"http://127.0.0.1:{direct.Port}/"));
        Assert.Single(direct.Requests);
        through.AssertNoFailures();
    }
}
