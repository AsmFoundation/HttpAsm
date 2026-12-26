using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A proxy's 407 to a CONNECT, answered by the handler (<see cref="ProxyAuthentication.AnswerTunnelAsync"/>, <see cref="ProxyAuthentication.TunnelOver"/>): the engine's part is played here, dial by dial, against the strict proxies that the requests'
/// tests have too. So each order of things can be had - an answer that comes too late, a dial that ends before anybody began on it -, which with real dials is a matter of luck; real tunnels are the proxies' tests.
/// </summary>
public sealed class HttpClientTunnelAuthenticationTests
{
    /// <summary>The proxy's address, by which its credentials are looked up.</summary>
    private static readonly Uri Proxy = new("http://proxy.example:3128");

    /// <summary>The numbers of questions: none comes twice in a process.</summary>
    private static long number;

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>The next question's number.</summary>
    /// <returns>It.</returns>
    private static ulong Next() => (ulong)Interlocked.Increment(ref number);

    /// <summary>One dial, as the engine makes it: it asks before each CONNECT, sends that one to the proxy, asks again after a refusal, and says at last how it ended.</summary>
    /// <param name="authentication">What answers.</param>
    /// <param name="proxy">The proxy's script.</param>
    /// <param name="connection">The dial's connection; a refusal that closes it moves the dial to the next number.</param>
    /// <param name="origin">Where the tunnel leads.</param>
    /// <param name="endPoint">The hash of the proxy's certificate, for one over TLS.</param>
    /// <returns>Whether the tunnel may be used, and each CONNECT's credentials.</returns>
    private static async Task<(bool Open, List<string?> Sent)> DialAsync(ProxyAuthentication authentication, Func<UpstreamRequest, UpstreamReply> proxy, int connection = 1, string origin = "www.example.org:443", byte[]? endPoint = null)
    {
        var sent = new List<string?>();
        ulong last = Next();
        byte[]? value = await authentication.AnswerTunnelAsync(new TunnelQuestion(origin, last, 0, 0, [], false, endPoint ?? []), Ends);
        for (int index = 1; ; index++)
        {
            string? text = value is null ? null : Encoding.Latin1.GetString(value);
            sent.Add(text);
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["Host"] = origin };
            if (text is not null)
            {
                headers["Proxy-Authorization"] = text;
            }

            UpstreamReply reply = proxy(new UpstreamRequest(connection, index, "CONNECT", origin, headers, [], $"CONNECT {origin} HTTP/1.1"));
            string[] lines = Encoding.Latin1.GetString(reply.Bytes!).Split("\r\n\r\n", 2)[0].Split("\r\n");
            byte[][] Field(string name) => [.. lines.Where(l => l.StartsWith(name + ": ", StringComparison.OrdinalIgnoreCase)).Select(l => Encoding.Latin1.GetBytes(l[(name.Length + 2)..]))];
            int status = int.Parse(lines[0].Split(' ')[1], CultureInfo.InvariantCulture);
            bool same = !reply.Close && !lines.Contains("Connection: close");
            if (status / 100 == 2)
            {
                return (authentication.TunnelOver(new TunnelEnd(last, status, Field("Proxy-Authenticate"), Field("Proxy-Authentication-Info"))), sent);
            }

            if (!same)
            {
                (connection, index) = (connection + 1000, 0);
            }

            ulong now = Next();
            value = await authentication.AnswerTunnelAsync(new TunnelQuestion(origin, now, last, status, Field("Proxy-Authenticate"), same, endPoint ?? []), Ends);
            last = now;
            if (value is null)
            {
                authentication.TunnelOver(new TunnelEnd(last, 0, [], []));
                return (false, sent);
            }
        }
    }

    /// <summary>The credentials that <see cref="DigestGuard"/> knows, for a proxy.</summary>
    /// <param name="credentials">Others, or null.</param>
    /// <returns>The proxy's side of the handler.</returns>
    private static ProxyAuthentication With(ICredentials? credentials = null) => new(Proxy, credentials ?? new NetworkCredential("testusername", "testpassword"));

    /// <summary>A proxy that wants Basic.</summary>
    /// <param name="password">The password it takes, asked for each time.</param>
    /// <returns>Its script.</returns>
    private static Func<UpstreamRequest, UpstreamReply> Basic(Func<string> password) => r =>
        r.Header("Proxy-Authorization") == "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes($"testusername:{password()}"))
            ? UpstreamReply.Raw("HTTP/1.1 200 Go on\r\n\r\n")
            : UpstreamReply.Raw("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\n\r\n");

    /// <summary>Basic: refused once, and sent with every CONNECT after that, wherever it leads.</summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC7617-2.2-p2#2", "RFC9110-15.5.8-1#2")]
    public async Task SendsBasicUnaskedOnceItWasTaken()
    {
        Platform.RequireLinuxX64();
        ProxyAuthentication authentication = With();
        string basic = "Basic " + Convert.ToBase64String("testusername:testpassword"u8);
        (bool open, List<string?> sent) = await DialAsync(authentication, Basic(() => "testpassword"));
        Assert.True(open);
        Assert.Equal([null, basic], sent);
        (open, sent) = await DialAsync(authentication, Basic(() => "testpassword"), 2, "other.example:8443");
        Assert.True(open);
        Assert.Equal([basic], sent);
    }

    /// <summary>Digest: the uri is the CONNECT's own target, a session is counted on over dials, whatever space the proxy names, and takes the proxy's next nonce.</summary>
    /// <param name="algorithm">The algorithm.</param>
    /// <param name="qop">The quality of protection offered.</param>
    /// <param name="next">Whether the proxy names its next nonce each time.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(null, "auth", false)]
    [InlineData("SHA-256-sess", "auth", true)]
    [InlineData("SHA-256", "auth-int", false)]
    [Requirement("RFC7616-3.8-p2", "RFC7616-3.3-p6")]
    public async Task KeepsADigestSessionOverDials(string? algorithm, string qop, bool next)
    {
        Platform.RequireLinuxX64();
        ProxyAuthentication authentication = With();
        var guard = new DigestGuard { IsProxy = true, Algorithm = algorithm, Qop = qop, NextNonce = next, More = ", domain=\"/nobody/reads/this\"" };
        for (int i = 0; i < 5; i++)
        {
            (bool open, List<string?> sent) = await DialAsync(authentication, guard.Answer, i, $"host-{i}.example:443");
            Assert.True(open);
            Assert.Equal(i == 0 ? 2 : 1, sent.Count);
        }

        Assert.Empty(guard.Violations);
        Assert.Equal((1, 5), (guard.Refusals, guard.Admitted));
    }

    /// <summary>An old nonce, and one the proxy forgot: the dial goes on with the new challenge. A wrong password is sent once; a proof that is wrong ends the session, not the tunnel.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesByTheSameRulesAsARequest()
    {
        Platform.RequireLinuxX64();
        ProxyAuthentication authentication = With();
        var old = new DigestGuard { IsProxy = true, Uses = 1 };
        Assert.Equal(2, (await DialAsync(authentication, old.Answer)).Sent.Count);
        Assert.Equal((true, 2), (await DialAsync(authentication, old.Answer)) is var (open, sent) ? (open, sent.Count) : default);
        old.Forget();
        Assert.Equal((true, 2), (await DialAsync(authentication, old.Answer)) is var (still, again) ? (still, again.Count) : default);

        var wrong = new DigestGuard { IsProxy = true, Password = "another one" };
        (open, sent) = await DialAsync(With(), wrong.Answer);
        Assert.False(open);
        Assert.Equal(2, sent.Count);
        (open, sent) = await DialAsync(With(new NetworkCredential("testusername", "wrong")), Basic(() => "testpassword"));
        Assert.False(open);
        Assert.Equal(2, sent.Count);

        authentication = With();
        var liar = new DigestGuard { IsProxy = true, Proof = false };
        foreach (int connects in new[] { 2, 2 })
        {
            (open, sent) = await DialAsync(authentication, liar.Answer);
            Assert.True(open);
            Assert.Equal(connects, sent.Count);
        }
    }

    /// <summary>What is said twice in one dial and what is not: an answer whose nonce had grown old meanwhile is given once more, in the new one, and not a third time, for a proxy that says so again would say it for good. Basic that went unasked and is refused is not said
    /// again, since nothing but the same would be: the proxy's password is another one now.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SaysTheSameNoMoreThanItHelps()
    {
        Platform.RequireLinuxX64();
        static Func<UpstreamRequest, UpstreamReply> GrowsOld(int times)
        {
            int nonce = 0;
            return r => r.Header("Proxy-Authorization") is not null && nonce > times
                ? UpstreamReply.Raw("HTTP/1.1 200 OK\r\n\r\n")
                : UpstreamReply.Raw($"HTTP/1.1 407 Who?\r\nProxy-Authenticate: Digest realm=\"r\", nonce=\"{++nonce}\", qop=\"auth\"{(nonce > 1 ? ", stale=true" : "")}\r\nContent-Length: 0\r\n\r\n");
        }

        foreach ((int times, bool lets) in new[] { (0, true), (1, true), (2, false), (9, false) })
        {
            (bool open, List<string?> sent) = await DialAsync(With(), GrowsOld(times));
            Assert.Equal((times, lets), (times, open));
            // each answer in the nonce of the refusal before it
            Assert.Equal([null, .. Enumerable.Range(1, Math.Min(times + 1, 2)).Select(nonce => $"nonce=\"{nonce}\"")], sent.Select(value => value is null ? null : value.Split(", ").Single(part => part.StartsWith("nonce=", StringComparison.Ordinal))));
        }

        string password = "one";
        ProxyAuthentication authentication = With(new NetworkCredential("testusername", password));
        Assert.Equal((true, 2), (await DialAsync(authentication, Basic(() => password))) is var (first, asked) ? (first, asked.Count) : default);
        password = "two";
        Assert.Equal((false, 1), (await DialAsync(authentication, Basic(() => password))) is var (second, unasked) ? (second, unasked.Count) : default);
    }

    /// <summary>A program whose password for the proxy changes: the old one is sent, refused, and the new one takes its place. Credentials taken out of a <see cref="CredentialCache"/> go no more.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task FollowsTheProgramsCredentials()
    {
        Platform.RequireLinuxX64();
        CredentialCache cache = new() { { Proxy, "Basic", new NetworkCredential("testusername", "one") } };
        ProxyAuthentication authentication = With(cache);
        string password = "one";
        Assert.Equal(2, (await DialAsync(authentication, Basic(() => password))).Sent.Count);
        Assert.Single((await DialAsync(authentication, Basic(() => password))).Sent);

        cache.Remove(Proxy, "Basic");
        (bool open, List<string?> sent) = await DialAsync(authentication, Basic(() => password));
        Assert.False(open);
        Assert.Equal([null], sent);

        password = "two";
        cache.Add(Proxy, "Basic", new NetworkCredential("testusername", password));
        Assert.Equal((true, 2), (await DialAsync(authentication, Basic(() => password))) is var (now, twice) ? (now, twice.Count) : default);
    }

    /// <summary>NTLM and Negotiate: three CONNECTs over one connection, bound to it where the proxy is spoken to over TLS. (Negotiate's last word is the proxy's; NTLM's client asks for none, Kerberos' is shown on the lab.)</summary>
    /// <param name="scheme">The scheme.</param>
    /// <param name="proof">What the proxy says last.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM", null)]
    [InlineData("Negotiate", true)]
    [InlineData("Negotiate", null)]
    public async Task ConversesOverOneConnection(string scheme, bool? proof)
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        ProxyAuthentication authentication = With(new NetworkCredential("rightusername", "rightpassword", "rightdomain"));
        var guard = new NtlmGuard(scheme) { IsProxy = true, Proof = proof };
        byte[] certificate = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
        for (int dial = 1; dial < 3; dial++)
        {
            // (each dial has a connection of its own, and proves itself there: nothing of it is good for the next one)
            (bool open, List<string?> sent) = await DialAsync(authentication, guard.Answer, dial, endPoint: certificate);
            Assert.True(open);
            Assert.Equal(3, sent.Count);
        }

        Assert.Empty(guard.Violations);
        Assert.Empty(guard.Refused);
        Assert.All(guard.Admitted, a => Assert.Equal(("HTTP/proxy.example", Convert.ToHexString(NtlmServer.BindingOf(certificate))), (a.Service, Convert.ToHexString(a.Binding!))));
    }

    /// <summary>A refusal that closes its connection: the first one may; a challenge may not, and the dial ends.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task NeedsTheConnectionThatTheChallengeCameBy()
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        ProxyAuthentication authentication = With(new NetworkCredential("rightusername", "rightpassword", "rightdomain"));
        var guard = new NtlmGuard("NTLM") { IsProxy = true };
        (bool open, List<string?> sent) = await DialAsync(authentication, r => r is { Connection: 1, Index: 1 } ? guard.Answer(r) with { Close = true } : guard.Answer(r));
        Assert.True(open);
        Assert.Equal(3, sent.Count);
        (open, sent) = await DialAsync(authentication, r => r.Index == 2 ? guard.Answer(r) with { Close = true } : guard.Answer(r), 2);
        Assert.False(open);
        Assert.Equal(2, sent.Count);
        Assert.Empty(guard.Violations);
    }

    /// <summary>Many dials at once, each with a conversation of its own, by one proxy's credentials; and one Digest session for all of them, whose counts none has twice.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsDialsApart()
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        ProxyAuthentication ntlm = With(new NetworkCredential("rightusername", "rightpassword", "rightdomain")), digest = With();
        var connections = new NtlmGuard("NTLM") { IsProxy = true };
        var counts = new DigestGuard { IsProxy = true, Proof = true };
        await DialAsync(digest, counts.Answer);
        await Task.WhenAll(Enumerable.Range(10, 200).Select(i => Task.Run(async () =>
        {
            (bool open, List<string?> sent) = await DialAsync(ntlm, connections.Answer, i);
            Assert.Equal((true, 3), (open, sent.Count));
            (open, sent) = await DialAsync(digest, counts.Answer, i, $"host-{i}.example:443");
            Assert.Equal((true, 1), (open, sent.Count));
        })));
        Assert.Empty(connections.Violations);
        Assert.Empty(counts.Violations);
    }

    /// <summary>Credentials of a program's that take their time: they answer once they are let, or throw.</summary>
    private sealed class Slow : ICredentials
    {
        /// <summary>Set once somebody asks.</summary>
        public ManualResetEventSlim Asked { get; } = new();

        /// <summary>Set to let it answer.</summary>
        public ManualResetEventSlim Answers { get; } = new();

        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType)
        {
            Asked.Set();
            Assert.True(Answers.Wait(TimeSpan.FromSeconds(30)));
            return new NetworkCredential("testusername", "testpassword");
        }
    }

    /// <summary>
    /// A dial that ends while its answer is worked out, or before anybody began on it, or that nobody answered: whichever comes last puts its things away, and nothing stays (<see cref="TunnelAuthentication.Dials"/>).
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsNothingOfADialThatIsOver()
    {
        Platform.RequireLinuxX64();
        var slow = new Slow();
        var kept = new PreAuthCredentialCache(slow, Proxy);
        var tunnels = new TunnelAuthentication(Proxy, slow, kept);
        byte[][] challenge = [Encoding.ASCII.GetBytes("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"")];
        TunnelQuestion First(ulong its) => new("a.example:443", its, 0, 0, [], false, []);
        TunnelQuestion After(ulong its, ulong refused) => new("a.example:443", its, refused, 407, challenge, true, []);

        // over in the middle of the work
        (ulong one, ulong two) = (Next(), Next());
        Assert.Null(await tunnels.AnswerAsync(First(one), Ends));
        Assert.Equal(1, tunnels.Dials);
        Task<byte[]?> late = Task.Run(() => tunnels.AnswerAsync(After(two, one), Ends).AsTask(), Ends);
        Assert.True(slow.Asked.Wait(TimeSpan.FromSeconds(30), Ends));
        Assert.True(tunnels.Over(new TunnelEnd(two, 0, [], [])));
        slow.Answers.Set();
        await late;
        Assert.Equal(0, tunnels.Dials);

        // over before anybody began
        (one, two) = (Next(), Next());
        await tunnels.AnswerAsync(First(one), Ends);
        Assert.True(tunnels.Over(new TunnelEnd(two, 0, [], [])));
        Assert.Null(await tunnels.AnswerAsync(After(two, one), Ends));
        Assert.Equal(0, tunnels.Dials);

        // over after its first question, and after a refusal that is no 407
        one = Next();
        await tunnels.AnswerAsync(First(one), Ends);
        Assert.True(tunnels.Over(new TunnelEnd(one, 200, [], [])));
        (one, two) = (Next(), Next());
        await tunnels.AnswerAsync(First(one), Ends);
        Assert.Null(await tunnels.AnswerAsync(After(two, one) with { Status = 403 }, Ends));
        Assert.True(tunnels.Over(new TunnelEnd(two, 0, [], [])));
        Assert.Equal(0, tunnels.Dials);
    }

    /// <summary>
    /// A proxy that refuses a tunnel for another reason than who asks - it cannot reach the origin (502), or will not (403) -, be it the first CONNECT or the one that says who: nothing is kept of the dial, here over the engine itself, for it is the engine that has to
    /// tell. A program may ask for such an origin again and again, for as long as it runs.
    /// </summary>
    /// <param name="status">What the proxy says.</param>
    /// <param name="scheme">What it asks for before that; "" for nothing.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(502, "")]
    [InlineData(502, "Digest realm=\"r\", nonce=\"n\", qop=\"auth\"")]
    [InlineData(403, "Basic realm=\"r\"")]
    public async Task KeepsNothingOfADialThatIsRefusedForGood(int status, string scheme)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                bool asks = scheme.Length > 0 && !head.Contains("\r\nProxy-Authorization: ", StringComparison.OrdinalIgnoreCase);
                hop.Send($"HTTP/1.1 {(asks ? $"407 Who?\r\nProxy-Authenticate: {scheme}" : $"{status} No")}\r\nContent-Length: 0\r\n\r\n");
            }
        });
        using var engine = new WorkersEngine(new HttpAsmClientOptions { Workers = 1 });
        var proxy = new ProxyServer(new Uri($"http://127.0.0.1:{through.Port}"), new NetworkCredential("testusername", "testpassword"));
        for (int i = 0; i < 5; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "http://origin.test/");
            HttpRequestException refused = await Assert.ThrowsAsync<HttpRequestException>(() =>
                engine.SendAsync(request, new Origin(IPAddress.Loopback, (ushort)through.Port, "origin.test", Way: new ProxyWay(proxy, "origin.test", 80)), null, Ends));
            Assert.Equal((HttpStatusCode)status, refused.StatusCode);
        }

        // (a dial's end is told behind its requests')
        await ProxyCases.UntilAsync(() => proxy.Authentication!.Dials == 0, "every dial let go of");
        Assert.Equal(scheme.Length > 0 ? 10 : 5, through.Heads.Count);
        through.AssertNoFailures();
    }

    /// <summary>
    /// The same of a proxy whose refusal breaks off inside its content, be it the first one or the one behind an answer: nobody is asked about half a refusal, and the dial's end lets go of what the last whole one left.
    /// </summary>
    /// <param name="answered">Whether the first refusal comes whole, and the one behind its answer breaks off.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task KeepsNothingOfADialWhoseRefusalBreaksOff(bool answered)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                bool whole = answered && !head.Contains("\r\nProxy-Authorization: ", StringComparison.OrdinalIgnoreCase);
                hop.Send($"HTTP/1.1 407 Who?\r\nProxy-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\nContent-Length: {(whole ? "0\r\n\r\n" : "100\r\n\r\nhalf")}");
                if (!whole)
                {
                    return;
                }
            }
        });
        using var engine = new WorkersEngine(new HttpAsmClientOptions { Workers = 1 });
        var proxy = new ProxyServer(new Uri($"http://127.0.0.1:{through.Port}"), new NetworkCredential("testusername", "testpassword"));
        for (int i = 0; i < 5; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "http://origin.test/");
            HttpRequestException refused = await Assert.ThrowsAsync<HttpRequestException>(() =>
                engine.SendAsync(request, new Origin(IPAddress.Loopback, (ushort)through.Port, "origin.test", Way: new ProxyWay(proxy, "origin.test", 80)), null, Ends));
            Assert.Equal(HttpRequestError.ProxyTunnelError, refused.HttpRequestError);
        }

        await ProxyCases.UntilAsync(() => proxy.Authentication!.Dials == 0, "every dial let go of");
        through.AssertNoFailures();
    }

    /// <summary>What a program's credentials throw comes out of the answer, and the dial that follows is none the worse.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LetsTheProgramsOwnExceptionOut()
    {
        Platform.RequireLinuxX64();
        ProxyAuthentication authentication = With(new Failing());
        await Assert.ThrowsAsync<FormatException>(() => DialAsync(authentication, Basic(() => "testpassword")));
        Assert.True((await DialAsync(authentication, _ => UpstreamReply.Raw("HTTP/1.1 200 Go on\r\n\r\n"))).Open);
    }

    /// <summary>A program's credentials that fail.</summary>
    private sealed class Failing : ICredentials
    {
        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType) => throw new FormatException("no vault here");
    }

    /// <summary>What dials and their ends leave behind when they cross each other at random: nothing.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsNothingWhateverComesFirst()
    {
        Platform.RequireLinuxX64();
        var credentials = new NetworkCredential("testusername", "testpassword");
        var tunnels = new TunnelAuthentication(Proxy, credentials, new PreAuthCredentialCache(credentials, Proxy));
        byte[][] challenge = [Encoding.ASCII.GetBytes("Digest realm=\"r\", nonce=\"n\", qop=\"auth\"")];
        for (int round = 0; round < 2_000; round++)
        {
            (ulong one, ulong two) = (Next(), Next());
            await tunnels.AnswerAsync(new TunnelQuestion("a.example:443", one, 0, 0, [], false, []), Ends);
            using var both = new Barrier(2);
            await Task.WhenAll(
                Task.Run(async () =>
                {
                    both.SignalAndWait(Ends);
                    await tunnels.AnswerAsync(new TunnelQuestion("a.example:443", two, one, 407, challenge, true, []), Ends);
                }, Ends),
                Task.Run(() =>
                {
                    both.SignalAndWait(Ends);
                    tunnels.Over(new TunnelEnd(two, 0, [], []));
                }, Ends));
            Assert.Equal(0, tunnels.Dials);
        }
    }
}
