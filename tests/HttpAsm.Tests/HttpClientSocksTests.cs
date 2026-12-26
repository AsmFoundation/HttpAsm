using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The handler behind SOCKS proxies, versions 4, 4a and 5: what the proxy is told - whose name it is, whether it looks it up itself, who asks -, and what a program hears when it refuses. Every case runs with .NET's handler
/// beside ours; .NET's own tests (SocksProxyTest) are here case by case. The proxy is a scripted one whose words are written from the protocols' own documents. HTTP/2 through SOCKS is <see cref="HttpClientProxyHttp2Tests"/>'.
/// </summary>
public sealed class HttpClientSocksTests
{
    /// <summary>The two handlers that go through proxies.</summary>
    public static TheoryData<SideBySideHandler> Both => HttpClientProxyTests.Both;

    /// <summary>A SOCKS proxy that opens every tunnel to one origin on 127.0.0.1, whatever it was asked for, and keeps what that was.</summary>
    /// <param name="origin">The origin's port.</param>
    /// <param name="heard">What was asked for, in order.</param>
    /// <param name="wantsUser">Ask a SOCKS 5 client for its user name and password.</param>
    /// <returns>It.</returns>
    private static ScriptedProxy Socks(int origin, ConcurrentQueue<ProxyHop.SocksHeard> heard, bool wantsUser = false) => new(hop =>
    {
        ProxyHop.SocksHeard asked = hop.ReadSocks(wantsUser);
        heard.Enqueue(asked);
        hop.GrantSocks(asked);
        hop.Relay(origin);
    });

    /// <summary>.NET's own matrix (TestLoopbackAsync): scheme, TLS, a user, the server's host; for both handlers.</summary>
    /// <returns>The rows.</returns>
    public static TheoryData<SideBySideHandler, string, bool, bool, string> Ways()
    {
        var rows = new TheoryData<SideBySideHandler, string, bool, bool, string>();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            foreach (string scheme in new[] { "socks4", "socks4a", "socks5" })
            {
                foreach (bool secure in new[] { false, true })
                {
                    foreach (bool user in new[] { false, true })
                    {
                        foreach (string host in scheme == "socks5" ? new[] { "localhost", "127.0.0.1", "[::1]" } : ["localhost", "127.0.0.1"])
                        {
                            rows.Add(which, scheme, secure, user, host);
                        }
                    }
                }
            }
        }

        return rows;
    }

    /// <summary>
    /// A server is reached through each version, in the clear and over TLS: the proxy hears its name where the version can say one, and its address where that is what the URL names, or, for SOCKS 4, what the name resolves to here; its port; and the
    /// user. A later request goes through the same tunnel; a synchronous one does as well. The program's User-Agent is the server's to hear: a CONNECT repeats it to its proxy, and SOCKS has no place for it.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="secure">Whether the server is an https one.</param>
    /// <param name="user">Whether the proxy has credentials, and SOCKS 5's asks for them.</param>
    /// <param name="host">The server's host.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task OpensATunnel(SideBySideHandler which, string scheme, bool secure, bool user, string host)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki(["localhost"], [IPAddress.Loopback, IPAddress.IPv6Loopback]);
        static UpstreamReply Told(UpstreamRequest request) => UpstreamReply.Ok($"{request.Method} {request.Target} {request.Header("Host")} {request.Header("User-Agent")}");
        using TlsOrigin over = ProxyCases.Https(pki, Told);
        using var clear = new ScriptedUpstream(Told);
        int port = secure ? over.Port : clear.Port;
        var heard = new ConcurrentQueue<ProxyHop.SocksHeard>();
        using ScriptedProxy through = Socks(port, heard, user && scheme == "socks5");
        using HttpClient client = ProxyCases.Trusting(which, ProxyCases.At(through, scheme, user ? new NetworkCredential("DOTNET", "424242") : null), pki.Root);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("tunneled/1");
        string url = $"{(secure ? "https" : "http")}://{host}:{port}/a";
        Assert.Equal($"GET /a {host}:{port} tunneled/1", await client.GetStringAsync(url, ct));
        using var second = new HttpRequestMessage(HttpMethod.Get, url);
        using HttpResponseMessage response = await Task.Run(() => client.Send(second, ct), ct);
        Assert.Equal($"GET /a {host}:{port} tunneled/1", await response.Content.ReadAsStringAsync(ct));

        ProxyHop.SocksHeard asked = Assert.Single(heard);
        bool named = scheme != "socks4" && host == "localhost";
        Assert.Equal((named ? "localhost" : host == "[::1]" ? "::1" : "127.0.0.1", named, port), (asked.Host, asked.Named, asked.Port));
        if (scheme == "socks5")
        {
            Assert.Equal(user ? [0, 2] : [0], asked.Methods);
            Assert.Equal(user ? ("DOTNET", "424242") : (null, null), (asked.User, asked.Password));
        }
        else
        {
            Assert.Equal(user ? "DOTNET" : "", asked.User);                     // (SOCKS 4 has no password)
        }

        Assert.Equal(1, through.Connections);
        through.AssertNoFailures();
    }

    /// <summary>A name that nobody here can look up reaches its server through SOCKS 4a and 5, for the proxy looks it up. So it does through curl's name for SOCKS 5, which says that and nothing else; .NET 10's handler knows no such scheme, .NET 11's does.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "socks4a")]
    [InlineData(SideBySideHandler.Workers, "socks4a")]
    [InlineData(SideBySideHandler.DotNet, "socks5")]
    [InlineData(SideBySideHandler.Workers, "socks5")]
    [InlineData(SideBySideHandler.Workers, "socks5h")]
    public async Task LeavesTheNameToTheProxy(SideBySideHandler which, string scheme)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(request => UpstreamReply.Ok(request.Header("Host")!));
        var heard = new ConcurrentQueue<ProxyHop.SocksHeard>();
        using ScriptedProxy through = Socks(origin.Port, heard);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, scheme));
        Assert.Equal("xn--bcher-kva.test", await client.GetStringAsync("http://b\u00fccher.test/", TestContext.Current.CancellationToken));
        ProxyHop.SocksHeard asked = Assert.Single(heard);
        Assert.Equal((scheme == "socks4a" ? 4 : 5, "xn--bcher-kva.test", true, 80), (asked.Version, asked.Host, asked.Named, asked.Port));
    }

    /// <summary>An IPv4 address in IPv6's form (::ffff:0:0/96) is one to SOCKS 4, which can be told no other address; SOCKS 5 is told what the URL says.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="told">The address that the proxy hears.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "socks4", "127.0.0.1")]
    [InlineData(SideBySideHandler.Workers, "socks4", "127.0.0.1")]
    [InlineData(SideBySideHandler.DotNet, "socks4a", "127.0.0.1")]
    [InlineData(SideBySideHandler.Workers, "socks4a", "127.0.0.1")]
    [InlineData(SideBySideHandler.DotNet, "socks5", "::ffff:127.0.0.1")]
    [InlineData(SideBySideHandler.Workers, "socks5", "::ffff:127.0.0.1")]
    public async Task TellsAMappedAddressAsTheVersionCan(SideBySideHandler which, string scheme, string told)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        var heard = new ConcurrentQueue<ProxyHop.SocksHeard>();
        using ScriptedProxy through = Socks(origin.Port, heard);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, scheme));
        Assert.Equal("ok", await client.GetStringAsync($"http://[::ffff:127.0.0.1]:{origin.Port}/", TestContext.Current.CancellationToken));
        ProxyHop.SocksHeard asked = Assert.Single(heard);
        Assert.Equal((told, false, origin.Port), (asked.Host, asked.Named, asked.Port));
        through.AssertNoFailures();
    }

    /// <summary>What can go wrong before a tunnel is asked for or while it is: .NET's own rows (TestExceptionalAsync), and the ones beside them.</summary>
    /// <returns>The rows: the handler, the scheme, the server's host, the user and the password ("" for no credentials), and whether the proxy is asked at all.</returns>
    public static TheoryData<SideBySideHandler, string, string, string, string, bool> Failures()
    {
        string tooLong = new('a', 256);
        var rows = new TheoryData<SideBySideHandler, string, string, string, string, bool>();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            foreach (string scheme in new[] { "socks4", "socks4a" })
            {
                rows.Add(which, scheme, "[::1]", "", "", false);                // no way to say an IPv6 address
                rows.Add(which, scheme, "localhost", "", "", true);             // (the proxy wants another user)
                rows.Add(which, scheme, "localhost", "bad_username", "bad_password", true);
                rows.Add(which, scheme, "localhost", tooLong, "foo", false);
            }

            rows.Add(which, "socks4", tooLong, "", "", false);                  // it does not resolve
            rows.Add(which, "socks4", "nobody.invalid", "", "", false);
            rows.Add(which, "socks4a", tooLong, "", "", false);                 // longer than the message can say
            rows.Add(which, "socks5", tooLong, "", "", false);
            rows.Add(which, "socks5", "localhost", "", "", true);               // no method that the proxy takes
            rows.Add(which, "socks5", "localhost", "bad_username", "bad_password", true);
            rows.Add(which, "socks5", "localhost", tooLong, "foo", false);
            rows.Add(which, "socks5", "localhost", "foo", tooLong, false);
        }

        return rows;
    }

    /// <summary>Every one of them is a <see cref="HttpRequestError.ProxyTunnelError"/>. What cannot be said to the proxy is not begun; .NET's handler connects first, and then finds out.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="host">The server's host.</param>
    /// <param name="user">The credentials' user name; "" for no credentials.</param>
    /// <param name="password">Their password.</param>
    /// <param name="asked">Whether the proxy is asked by ours.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Failures))]
    public async Task FailsWhereNoTunnelOpens(SideBySideHandler which, string scheme, string host, string user, string password, bool asked)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(hop =>
        {
            // A proxy that knows one user, DOTNET with the password 424242.
            int version = hop.Read(1)[0];
            if (version == 4)
            {
                hop.Read(7);
                hop.Send([0, 93, 0, 0, 0, 0, 0, 0]);
                hop.ReadToEnd();
                return;
            }

            byte[] methods = hop.Read(hop.Read(1)[0]);
            if (!methods.Contains((byte)2))
            {
                hop.Send([5, 0xFF]);
                hop.ReadToEnd();
                return;
            }

            hop.Send([5, 2]);
            hop.Read(1);
            hop.Read(hop.Read(1)[0]);
            hop.Read(hop.Read(1)[0]);
            hop.Send([1, 1]);
            hop.ReadToEnd();
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, scheme, user.Length == 0 ? null : new NetworkCredential(user, password)));
        Assert.Equal("HttpRequestException: ProxyTunnelError", await ProxyCases.AskAsync(client, $"http://{host}/"));
        if (which != SideBySideHandler.DotNet)
        {
            Assert.Equal(asked ? 1 : 0, through.Connections);
        }
    }

    /// <summary>What a proxy may answer a request for a tunnel with, by scheme, and what may come in place of it.</summary>
    /// <returns>The rows: the handler, the scheme and the answer's octets in hexadecimal, "-" for none: the connection closes.</returns>
    public static TheoryData<SideBySideHandler, string, string> Answers()
    {
        var rows = new TheoryData<SideBySideHandler, string, string>();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            foreach (string reply in new[] { "01", "02", "03", "04", "05", "06", "07", "08", "09", "FF" })
            {
                rows.Add(which, "socks5", $"05{reply}0001000000000000");
            }

            foreach (string result in new[] { "5B", "5C", "5D", "00" })
            {
                rows.Add(which, "socks4a", $"00{result}000000000000");
            }

            rows.Add(which, "socks5", "0400000100000000000000");                // another version's answer
            rows.Add(which, "socks5", "05000009");                              // an address of no kind there is, then the end
            rows.Add(which, "socks5", "0500000100");                            // the end in the middle
            rows.Add(which, "socks5", "485454502F312E3120");                    // "HTTP/1.1 "
            rows.Add(which, "socks5", "-");
            rows.Add(which, "socks4a", "005A");
            rows.Add(which, "socks4a", "-");
        }

        return rows;
    }

    /// <summary>A SOCKS server that refuses, answers what is no answer or goes away fails the request as a tunnel that did not open, whichever of these it was.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="answer">What it answers.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Answers))]
    public async Task TellsWhatASocksServerDid(SideBySideHandler which, string scheme, string answer)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(hop =>
        {
            hop.ReadSocks();
            if (answer != "-")
            {
                hop.Send(Convert.FromHexString(answer));
            }
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, scheme));
        Assert.Equal("HttpRequestException: ProxyTunnelError", await ProxyCases.AskAsync(client, "http://origin.test/"));
        through.AssertNoFailures();
    }

    /// <summary>
    /// The credentials are asked for the proxy's address and its scheme, by ours with every request, so that who a program is may change under a running handler: the next request goes as the new user, over a connection of its own, and none of the
    /// old one's is ever used for it. .NET's handler asks at each connection, and sends the new user's request over the old one's.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task KeepsUsersApart(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var origin = new ScriptedUpstream(request => UpstreamReply.Ok($"{request.Connection}"));
        var heard = new ConcurrentQueue<ProxyHop.SocksHeard>();
        using ScriptedProxy through = Socks(origin.Port, heard, wantsUser: true);
        string user = "one";
        var credentials = new AskedCredentials((_, _) => new NetworkCredential(user, "secret"));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, "socks5", credentials));
        var connections = new List<string>();
        foreach (string next in new[] { "one", "one", "two", "one" })
        {
            user = next;
            connections.Add(await client.GetStringAsync("http://origin.test/", ct));
        }

        bool ours = which != SideBySideHandler.DotNet;
        Assert.Equal(ours ? ["1", "1", "2", "1"] : ["1", "1", "1", "1"], connections);
        Assert.Equal(ours ? ["one", "two"] : ["one"], heard.Select(asked => asked.User));
        Assert.All(credentials.Questions, question => Assert.Equal($"socks5 socks5://127.0.0.1:{through.Port}/", question));
        Assert.Equal(ours ? 4 : 1, credentials.Questions.Count);
    }

    /// <summary>Whose credentials a proxy is told: its own, or where it has none the handler's for proxies (<see cref="Net.Http.HttpAsmClientOptions.DefaultProxyCredentials"/>), though a program set the proxy itself.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="own">Whether the proxy has credentials of its own.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, true)]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.Workers, false)]
    public async Task TakesTheProxysOwnCredentialsFirst(SideBySideHandler which, bool own)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        var heard = new ConcurrentQueue<ProxyHop.SocksHeard>();
        using ScriptedProxy through = Socks(origin.Port, heard, wantsUser: true);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, "socks5", own ? new NetworkCredential("its own", "one") : null),
            settings: handler => handler.DefaultProxyCredentials = new NetworkCredential("the default", "two"));
        Assert.Equal("ok", await client.GetStringAsync("http://origin.test/", TestContext.Current.CancellationToken));
        ProxyHop.SocksHeard asked = Assert.Single(heard);
        Assert.Equal(own ? ("its own", "one") : ("the default", "two"), (asked.User, asked.Password));
    }

    /// <summary>Credentials that cannot be told, or throw: the request fails as a tunnel that did not open, says why, and carries the program's own exception.</summary>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="user">The user name; null: the credentials throw.</param>
    /// <param name="password">The password.</param>
    /// <param name="why">What the message says.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">Never out of the test: it is what the program's credentials throw.</exception>
    [Theory]
    [InlineData("socks5", null, "", "threw when they were asked")]
    [InlineData("socks5", "", "secret", "have a password and no user name")]
    [InlineData("socks4", "a\0b", "", "with a NUL in it")]
    [InlineData("socks5", "too long", "", "more than 255 octets")]
    public async Task SaysWhyCredentialsCannotBeTold(string scheme, string? user, string password, string why)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(_ => { });
        string name = user == "too long" ? new string('\u00fc', 128) : user ?? "";              // (128 characters, 256 octets)
        var credentials = new AskedCredentials((_, _) => user is null ? throw new InvalidOperationException("the vault is closed") : new NetworkCredential(name, password));
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(through, scheme, credentials));
        var failed = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("http://127.0.0.1/", TestContext.Current.CancellationToken));
        Assert.Equal(HttpRequestError.ProxyTunnelError, failed.HttpRequestError);
        Assert.Contains(why, failed.Message, StringComparison.Ordinal);
        Assert.Equal(user is null ? "the vault is closed" : null, failed.InnerException?.Message);
        if (password.Length > 0)
        {
            Assert.DoesNotContain(password, failed.ToString(), StringComparison.Ordinal);
        }

        Assert.Equal(0, through.Connections);
    }

    /// <summary>Credentials with neither name nor password are none, as <see cref="CredentialCache.DefaultNetworkCredentials"/> are here: SOCKS 5 is offered no user, where .NET's handler offers one of no letters, against RFC 1929.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task TakesEmptyCredentialsForNone(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        var heard = new ConcurrentQueue<ProxyHop.SocksHeard>();
        using ScriptedProxy through = Socks(origin.Port, heard);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, "socks5", CredentialCache.DefaultNetworkCredentials));
        Assert.Equal("ok", await client.GetStringAsync("http://origin.test/", TestContext.Current.CancellationToken));
        Assert.Equal(which == SideBySideHandler.DotNet ? [0, 2] : [0], Assert.Single(heard).Methods);
    }

    /// <summary>A SOCKS address without a port means SOCKS' own, 1080, as other clients read it; .NET's handler fails with an exception about an argument that nobody gave.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task ReadsAMissingPortAsSocksOwn(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        // (an address of this machine's that nothing listens on, whatever serves SOCKS here)
        using HttpClient client = ProxyCases.Client(which, new AskedProxy(_ => new Uri("socks5://127.83.77.5")));
        var failed = await Assert.ThrowsAnyAsync<Exception>(() => client.GetStringAsync("http://origin.test/", TestContext.Current.CancellationToken));
        if (which == SideBySideHandler.DotNet)
        {
            Assert.IsType<ArgumentOutOfRangeException>(failed);
            return;
        }

        Assert.Equal(HttpRequestError.ConnectionError, Assert.IsType<HttpRequestException>(failed).HttpRequestError);
        Assert.Contains("socks5://127.83.77.5:1080", failed.Message, StringComparison.Ordinal);
    }

    /// <summary>
    /// The system's proxy may be a SOCKS one: all_proxy in the environment, with the user and the password that its address names - .NET reads them out of it -, or, where it names none, the handler's credentials for proxies. In a process of its
    /// own, for .NET reads the environment once.
    /// </summary>
    /// <param name="named">Whether the environment names a user.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FindsTheSystemsSocksProxy(bool named)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        if (await ProxyChild.RunsElsewhereAsync(typeof(HttpClientSocksTests), nameof(FindsTheSystemsSocksProxy), named ? "named" : "nameless", tests: 2))
        {
            return;
        }

        if (ProxyChild.Case != (named ? "named" : "nameless"))
        {
            return;                                                             // (the child runs both rows, and each is one process' business)
        }

        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        var heard = new ConcurrentQueue<ProxyHop.SocksHeard>();
        using ScriptedProxy through = Socks(origin.Port, heard, wantsUser: true);
        Environment.SetEnvironmentVariable("all_proxy", $"socks5://{(named ? "its%20own:s%40cret@" : "")}127.0.0.1:{through.Port}");
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using HttpClient client = SideBySide.Client(which, handler => handler.DefaultProxyCredentials = new NetworkCredential("the default", "two"));
            Assert.Equal("ok", await client.GetStringAsync("http://origin.test/", ct));
        }

        Assert.Equal(2, heard.Count);
        Assert.All(heard, asked => Assert.Equal(named ? ("its own", "s@cret") : ("the default", "two"), (asked.User, asked.Password)));
    }
}
