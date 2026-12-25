using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) An upstream whose members are proxies (tunnel.asm), from outside: every kind of proxy in front of every kind of origin,
/// what goes over the wire, what opens a tunnel and what refuses it, and what the request hears of each failure. The proxies are scripted
/// here (<see cref="ScriptedProxy"/>); what the request-lines and the SOCKS messages have to be, .NET's own handler says where it speaks the
/// same.
/// </summary>
public sealed class TunnelTests
{
    /// <summary>Linux's errno's, as a request hears them behind HTTPASM_ERROR_PROXY.</summary>
    private const int Econnrefused = 111, Etimedout = 110, Econnreset = 104, Enetunreach = 101, Eproto = 71;

    /// <summary>The structure's size as the library reports it, and the options' with it: a mirror that lags would have create refuse
    /// everything.</summary>
    [Fact]
    public void StructuresMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(104u, Native.StructSize(TunnelAbi.ProxyStruct));
        Assert.Equal((uint)Unsafe.SizeOf<UpstreamProxy>(), Native.StructSize(TunnelAbi.ProxyStruct));
        Assert.Equal((uint)Unsafe.SizeOf<UpstreamOptions>(), Native.StructSize(UpstreamAbi.OptionsStruct));
    }

    // ---- CONNECT ----------------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// CONNECT to each kind of origin, over a proxy in the clear and over one that speaks TLS - so an origin's TLS inside a proxy's, two layers on
    /// one socket -: three requests, one after the other, each answered, over one connection to the proxy and one CONNECT, which names the
    /// origin's host and port alone, in Host too, with the caller's fields and value. The authority of a request and the origin of its tunnel
    /// are two things: each goes where it is said.
    /// </summary>
    /// <param name="spoken">What the origin speaks.</param>
    /// <param name="secure">Whether the proxy speaks TLS.</param>
    [Theory]
    [InlineData(Spoken.Http1, false)]
    [InlineData(Spoken.Tls, false)]
    [InlineData(Spoken.Http2Tls, false)]
    [InlineData(Spoken.Http2, false)]
    [InlineData(Spoken.Http1, true)]
    [InlineData(Spoken.Tls, true)]
    [InlineData(Spoken.Http2Tls, true)]
    [InlineData(Spoken.Http2, true)]
    [Requirement("RFC9110-9.3.6-2", "RFC9112-3.2.3-3")]
    public void ReachesEveryKindOfOriginThroughATunnel(Spoken spoken, bool secure)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["proxy.test"]);
        using var origin = new EchoOrigin(spoken);
        using var proxy = ScriptedProxy.Tunnels(origin.Port, secure ? pki.Server : null);
        using var proxyTls = secure ? new HttpsClientConfig() : null;
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Host = "origin.test", Port = 8443, Authorization = "Basic dXNlcjpwYXNz", Fields = [("User-Agent", "tunnel/1")],
            Member = origin.Member, OriginTls = origin.Tls, OriginName = origin.Tls == null ? null : "origin.test", ProxyTls = proxyTls,
            ProxyName = secure ? "proxy.test" : null,
        }.Open();
        using (var engine = new H2Engine())
        {
            foreach (string target in new[] { "/a", "/b?c=d", "/e" })
            {
                H2Call call = engine.Send(upstream.Pointer, "GET", target);
                call.Wait();
                Assert.Equal((0, 200, origin.Echo("GET", target)), (call.Error, call.Status, call.BodyText));
            }
        }

        Assert.Equal("CONNECT origin.test:8443 HTTP/1.1\r\nHost: origin.test:8443\r\nUser-Agent: tunnel/1\r\nProxy-Authorization: Basic dXNlcjpwYXNz", Assert.Single(proxy.Heads));
        Assert.Equal((1, 1), (proxy.Connections, origin.Connections));
        if (secure)
        {
            Assert.Equal("proxy.test", Assert.Single(proxy.ServerNames));
        }

        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>The origin's name in every form: a name, an IPv4 address, an IPv6 one in its brackets; its port always, 443 and 80 too, for
    /// CONNECT has none that goes without saying. No value and no fields: the head is Host's line alone.</summary>
    /// <param name="host">The host.</param>
    /// <param name="port">The port.</param>
    [Theory]
    [InlineData("origin.test", 443)]
    [InlineData("192.0.2.1", 80)]
    [InlineData("[2001:db8::1]", 443)]
    [InlineData("a", 1)]
    [InlineData("h", 65535)]
    [InlineData("h", 9)]
    [InlineData("h", 10)]
    [InlineData("h", 10000)]
    [Requirement("RFC9110-9.3.6-2", "RFC9112-3.2.3-3")]
    public void NamesHostAndPortAlone(string host, int port)
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = ScriptedProxy.Tunnels(origin.Port);
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Host = host, Port = port }.Open();
        using var engine = new H2Engine();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal((0, 200), (call.Error, call.Status));
        Assert.Equal($"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}", Assert.Single(proxy.Heads));
    }

    /// <summary>.NET's handler asked for the same origin through the same kind of proxy: its CONNECT's request-line and Host are ours.</summary>
    /// <returns>The test's end.</returns>
    [Fact]
    [Requirement("RFC9112-3.2.3-3")]
    public async Task AsksForATunnelAsDotNetsHandlerDoes()
    {
        Platform.RequireLinuxX64();
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        });
        using (var handler = new SocketsHttpHandler { Proxy = new WebProxy($"http://127.0.0.1:{proxy.Port}"), UseProxy = true })
        using (var client = new HttpClient(handler))
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("https://origin.test/x", TestContext.Current.CancellationToken));
        }

        using var pki = new TlsTestPki();
        using var tls = new HttpsClientConfig();
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Host = "origin.test", Port = 443, Member = UpstreamAbi.MemberTls, OriginTls = tls }.Open();
        using var engine = new H2Engine();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/x");
        call.Wait();
        Assert.Equal(-(TunnelAbi.ErrorStatus + 403), call.Error);
        string[] heads = [.. proxy.Heads];
        Assert.Equal(2, heads.Length);
        Assert.Equal(heads[0].Split("\r\n")[..2], heads[1].Split("\r\n"));
    }

    /// <summary>
    /// Any 2xx opens the tunnel, whatever its framing fields say (RFC 9110 9.3.6), interim answers before it dropped; and what is behind its
    /// empty line is the tunnel's first octet, though a Content-Length would have it a body: an origin whose HTTP/2 preface comes in the same
    /// segment as the proxy's answer is heard.
    /// </summary>
    /// <param name="answer">The proxy's answer.</param>
    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\n\r\n")]
    [InlineData("HTTP/1.0 200 Connection established\r\n\r\n")]
    [InlineData("HTTP/1.1 204 No Content\r\n\r\n")]
    [InlineData("HTTP/1.1 299 \r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: x\r\nConnection: close\r\n\r\n")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n 6\r\n\r\n")]
    [InlineData("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\n\r\n")]
    [Requirement("RFC9110-9.3.6-12#2", "RFC9112-6.3-2.2")]
    public void TakesAnySuccessForATunnel(string answer)
    {
        Platform.RequireLinuxX64();
        foreach (bool behind in new[] { false, true })
        {
            using var proxy = new ScriptedProxy(hop =>
            {
                hop.ReadHead();
                byte[] settings = behind ? H2Peer.Frame(H2Peer.Settings, 0, 0, []) : [];
                hop.Send([.. Encoding.Latin1.GetBytes(answer), .. settings]);
                using var peer = new H2Peer(hop.Socket);
                peer.ReadPreface();
                if (!behind)
                {
                    peer.SendSettings();
                }

                H2Request request = peer.ReadRequest()!;
                peer.Respond(request.Stream, 200, "through"u8.ToArray());
                peer.ReadRequest();
            });
            using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = UpstreamAbi.MemberH2c }.Open();
            using (var engine = new H2Engine())
            {
                H2Call call = engine.Send(upstream.Pointer, "GET", "/");
                call.Wait();
                Assert.Equal((0, "through"), (call.Error, call.BodyText));
            }

            proxy.AssertNoFailures();
        }
    }

    /// <summary>
    /// Nothing for the origin goes to a proxy before it granted the tunnel: no hello, no preface, no request behind the CONNECT or a SOCKS server's message, for a
    /// proxy that refuses would read it as the next request of its own.
    /// </summary>
    /// <param name="kind">The proxy's kind.</param>
    /// <param name="spoken">What the origin speaks.</param>
    [Theory]
    [InlineData(TunnelAbi.Connect, Spoken.Http1)]
    [InlineData(TunnelAbi.Connect, Spoken.Tls)]
    [InlineData(TunnelAbi.Connect, Spoken.Http2)]
    [InlineData(TunnelAbi.Socks4AProxy, Spoken.Http1)]
    [InlineData(TunnelAbi.Socks5Proxy, Spoken.Tls)]
    [Requirement("RFC9931-8-2")]
    public void SaysNothingBeforeTheTunnelIsOpen(uint kind, Spoken spoken)
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(spoken);
        using var proxy = new ScriptedProxy(hop =>
        {
            ProxyHop.SocksHeard? heard = null;
            if (kind == TunnelAbi.Connect)
            {
                hop.ReadHead();
            }
            else
            {
                heard = hop.ReadSocks();
            }

            Assert.False(hop.Socket.Poll(200_000, SelectMode.SelectRead), "octets came before the tunnel was granted");
            if (heard == null)
            {
                hop.Send("HTTP/1.1 200 OK\r\n\r\n");
            }
            else
            {
                hop.GrantSocks(heard);
            }

            hop.Relay(origin.Port);
        });
        using var upstream = new TunnelUpstream { Kind = kind, Proxies = [proxy.Port], Member = origin.Member, OriginTls = origin.Tls }.Open();
        using (var engine = new H2Engine())
        {
            H2Call call = engine.Send(upstream.Pointer, "POST", "/x", "content"u8.ToArray());
            call.Wait();
            Assert.Equal((0, origin.Echo("POST", "/x", "content")), (call.Error, call.BodyText));
        }

        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// An origin behind a proxy that offers itself elsewhere - Alt-Svc's HTTP/3 on a UDP port, HTTP/2's ALTSVC frame beside it - is not gone to directly: every request
    /// stays on the way through the proxy, and the port hears nothing. (A member that could go there, one with HTTP/3, is refused behind a proxy.)
    /// </summary>
    [Fact]
    [Requirement("RFC7838-2.4-p4")]
    public void NeverGoesAroundTheProxy()
    {
        Platform.RequireLinuxX64();
        using var direct = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        direct.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        string offer = $"h3=\":{((IPEndPoint)direct.LocalEndPoint!).Port}\"; ma=3600";
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } r)
            {
                peer.SendFrame(0xA, 0, r.Stream, [0, 0, .. Encoding.Latin1.GetBytes(offer)]);    // RFC 7838 4's ALTSVC frame, for the stream's origin
                peer.SendHeaders(r.Stream, false, (":status", "200"), ("alt-svc", offer));
                peer.SendBody(r.Stream, "here"u8.ToArray(), true);
            }
        }, tls: _ => UpstreamH2TlsTests.Engine("h2"));
        using var proxy = ScriptedProxy.Tunnels(origin.Port);
        using var tls = new HttpsClientConfig(["h2"]);
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Host = "127.0.0.1", Port = origin.Port, Member = UpstreamAbi.MemberTls, OriginTls = tls }.Open();
        using (var engine = new H2Engine())
        {
            for (int i = 0; i < 5; i++)
            {
                H2Call call = engine.Send(upstream.Pointer, "GET", "/");
                call.Wait();
                Assert.Equal((0, "here"), (call.Error, call.BodyText));
            }
        }

        Assert.False(direct.Poll(200_000, SelectMode.SelectRead), "a datagram went around the proxy");
        Assert.Equal((1, 1), (proxy.Connections, origin.Connections));
        origin.AssertNoFailures();
    }

    /// <summary>The proxy's answer cut at every octet, and in as many pieces as it has: the tunnel opens, and nothing behind the head is lost. The
    /// interim head is the longer of the two: a search for the second's end that began where the first's was looked for last would miss it.</summary>
    [Fact]
    public void ReadsTheAnswerHoweverItIsCut()
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http2);
        byte[] answer = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 Fine\r\nVia: 1.1 p\r\n\r\n"u8.ToArray();
        int next = 0;
        using var proxy = new ScriptedProxy(hop =>
        {
            int cut = Interlocked.Increment(ref next);
            hop.ReadHead();
            hop.SendCut(answer, cut < answer.Length ? [cut] : [.. Enumerable.Range(1, answer.Length - 1)]);
            hop.Relay(origin.Port);
        });
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = UpstreamAbi.MemberH2c, Change = o => o with { LifetimeMs = 1 } }.Open();
        using var engine = new H2Engine();
        for (int round = 1; round <= answer.Length; round++)
        {
            H2Call call = engine.Send(upstream.Pointer, "GET", $"/{round}");
            call.Wait();
            Assert.Equal((0, origin.Echo("GET", $"/{round}")), (call.Error, call.BodyText));
            Assert.True(SpinWait.SpinUntil(() => proxy.Connections == round, TunnelAbi.Patience));
            Pause.AtLeast(3);                                                   // (the connection's lifetime passes: the next request dials)
        }

        Assert.Equal(answer.Length, proxy.Connections);
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    // ---- what refuses it --------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// Every way a CONNECT fails, told as what it is, each with HTTPASM_ERROR_PROXY in it, for nothing of the request went to the origin: a
    /// status, one that is none among them; an answer that is no HTTP; a switch of protocols nobody asked for; a head past the parser's
    /// limits; a close and a reset at each moment. A TLS origin's request hears the same as a clear one's, and each of several requests
    /// that wait for one HTTP/2 connection does.
    /// </summary>
    /// <param name="answer">What the proxy says; "" closes, "!" resets.</param>
    /// <param name="error">The code, less its sign.</param>
    [Theory]
    [InlineData("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"p\"\r\nContent-Length: 2\r\n\r\nno", TunnelAbi.ErrorStatus + 407)]
    [InlineData("HTTP/1.1 403 Forbidden\r\n\r\n", TunnelAbi.ErrorStatus + 403)]
    [InlineData("HTTP/1.1 502 Bad Gateway\r\nTransfer-Encoding: chunked\r\n\r\n", TunnelAbi.ErrorStatus + 502)]
    [InlineData("HTTP/1.1 302 Found\r\nLocation: http://portal.test/\r\n\r\n", TunnelAbi.ErrorStatus + 302)]
    [InlineData("HTTP/1.1 099 Odd\r\n\r\n", TunnelAbi.ErrorStatus + 99)]
    [InlineData("HTTP/1.1 101 Switching Protocols\r\n\r\n", TunnelAbi.Error + 0x3000 + (int)ParseError.Status)]
    [InlineData("SSH-2.0-OpenSSH_10.0\r\n\r\n", TunnelAbi.Error + 0x3000 + (int)ParseError.Version)]
    [InlineData("HTTP/1.1 200 OK\r\nBad Field: x\r\n\r\n", TunnelAbi.Error + 0x3000 + (int)ParseError.WhitespaceBeforeColon)]
    [InlineData("HTTP/1.1 407 No\r\nContent-Length: x\r\n\r\n", TunnelAbi.Error + 0x3000 + (int)ParseError.ContentLength)]
    [InlineData("", TunnelAbi.Error + Econnreset)]
    [InlineData("!", TunnelAbi.Error + Econnreset)]
    [InlineData("HTTP/1.1 200 O", TunnelAbi.Error + Econnreset)]
    public void TellsWhatRefusedATunnel(string answer, int error)
    {
        Platform.RequireLinuxX64();
        foreach (uint member in new[] { UpstreamAbi.MemberPlain, UpstreamAbi.MemberH2c, UpstreamAbi.MemberTls })
        {
            using var proxy = new ScriptedProxy(hop =>
            {
                hop.ReadHead();
                if (answer == "!")
                {
                    hop.Reset();
                    return;
                }

                hop.Send(answer);
            });
            using var tls = member == UpstreamAbi.MemberTls ? new HttpsClientConfig(["h2", "http/1.1"]) : null;
            using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = member, OriginTls = tls }.Open();
            using var engine = new H2Engine();
            H2Call[] calls;
            using (engine.Gather())
            {
                calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream.Pointer, "GET", $"/{i}"))];
            }

            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.True(-error == call.Error, $"member {member}: {call.Error}, not {-error}");
            }

            // Requests over streams wait for one dial and hear it together; HTTP/1.1's dial for themselves.
            Assert.Equal(member == UpstreamAbi.MemberPlain ? 3 : 1, proxy.Connections);
            proxy.AssertNoFailures();
        }
    }

    /// <summary>A head past 64 KiB is refused by the parser's own limit, as an origin's would be.</summary>
    [Fact]
    public void BoundsTheProxysAnswer()
    {
        Platform.RequireLinuxX64();
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 200 OK\r\nX: " + new string('x', 70_000) + "\r\n\r\n");
            hop.ReadToEnd();
        });
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port] }.Open();
        using var engine = new H2Engine();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal(-(TunnelAbi.Error + 0x3000 + (int)ParseError.HeadTooLarge), call.Error);
    }

    /// <summary>
    /// What a proxy may say before its answer: interim heads, 64 KiB of them for one CONNECT, as many octets as one head may have; the answer behind them
    /// opens the tunnel. One octet more, and the dial is over there and then, though the answer lies behind it: a proxy that says "102 Processing"
    /// for ever would else have a worker read for nothing until the dial's window ends (.NET's handler counts them so too, against its
    /// MaxResponseHeadersLength). In pieces that end anywhere, for the count goes over reads. Each CONNECT has a count of its own: a refusal behind
    /// as many, and the next CONNECT on the same connection may be answered so again.
    /// </summary>
    /// <param name="more">Octets beyond the 64 KiB.</param>
    /// <param name="error">What the request hears.</param>
    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, -(TunnelAbi.Error + 0x3000 + (int)ParseError.HeadTooLarge))]
    [Requirement("RFC9110-15.2-3#1")]
    public void BoundsTheInterimAnswers(int more, int error)
    {
        Platform.RequireLinuxX64();
        const string Interim = "HTTP/1.1 102 Processing\r\n\r\n";
        int whole = 65536 / Interim.Length - 2;
        string last = "HTTP/1.1 103 Early Hints\r\nX: \r\n\r\n";
        string heads = string.Concat(Enumerable.Repeat(Interim, whole));
        last = last.Insert(last.Length - 4, new string('x', 65536 - heads.Length - last.Length + more));    // (of the size that is missing)
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            Say("HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n");
            if (error == 0)
            {
                hop.ReadHead();
                Say("HTTP/1.1 200 OK\r\n\r\n");
                hop.Relay(origin.Port);
                return;
            }

            hop.ReadToEnd();

            void Say(string answer)
            {
                string all = heads + last + answer;
                for (int at = 0; at < all.Length; at += 7001)
                {
                    hop.Send(all[at..Math.Min(all.Length, at + 7001)]);
                }
            }
        });
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], OnTunnel = ask => TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "Basic x") == 0 ? 1 : 0 }.Open();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal((error, error == 0 ? 2 : 1), (call.Error, upstream.Asks.Count));
        Assert.Equal(1, proxy.Connections);
        proxy.AssertNoFailures();
        Assert.Empty(upstream.Failures);
    }

    /// <summary>A proxy that is not there, one at an address to which nothing can connect (224.0.0.1, a multicast one: connect refuses it at once, before any packet
    /// leaves), and one that says nothing: the connect's own errors, and the window's end, each the proxy's. The
    /// window is one for the whole way: the TCP connect took none of it here, and it ends all the same.</summary>
    /// <param name="kind">The proxy's kind.</param>
    [Theory]
    [InlineData(TunnelAbi.Connect)]
    [InlineData(TunnelAbi.Socks4Proxy)]
    [InlineData(TunnelAbi.Socks5Proxy)]
    public void TellsAProxyThatIsNotThere(uint kind)
    {
        Platform.RequireLinuxX64();
        using var silent = new ScriptedProxy(hop => hop.ReadToEnd());
        using var engine = new H2Engine();
        using var gone = new TunnelUpstream { Kind = kind, Host = "192.0.2.1", Proxies = [ScriptedUpstream.ClosedPort()] }.Open();
        H2Call refused = engine.Send(gone.Pointer, "GET", "/");
        refused.Wait();
        Assert.Equal(-(TunnelAbi.Error + Econnrefused), refused.Error);

        using var nowhere = new TunnelUpstream { Kind = kind, Host = "192.0.2.1", Address = IPAddress.Parse("224.0.0.1"), Proxies = [80] }.Open();
        H2Call atOnce = engine.Send(nowhere.Pointer, "GET", "/");
        atOnce.Wait();
        Assert.Equal(-(TunnelAbi.Error + Enetunreach), atOnce.Error);

        using var quiet = new TunnelUpstream { Kind = kind, Host = "192.0.2.1", Proxies = [silent.Port], Change = o => o with { ConnectTimeoutMs = 300 } }.Open();
        long from = Environment.TickCount64;
        H2Call late = engine.Send(quiet.Pointer, "GET", "/");
        late.Wait();
        Assert.Equal(-(TunnelAbi.Error + Etimedout), late.Error);
        Assert.InRange(Environment.TickCount64 - from, 250, TunnelAbi.Patience);
    }

    /// <summary>A proxy whose machine takes no connection (a listener whose accept queue, of one, is full: later SYNs are dropped): the window ends while the connect is still on
    /// its way, and that is the proxy's as well.</summary>
    [Fact]
    public void TellsAProxyThatTakesNoConnection()
    {
        Platform.RequireLinuxX64();
        using var full = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        full.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        full.Listen(0);
        using var filler = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        filler.Connect(full.LocalEndPoint!);
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream { Proxies = [((IPEndPoint)full.LocalEndPoint!).Port], Change = o => o with { ConnectTimeoutMs = 300 } }.Open();
        H2Call late = engine.Send(upstream.Pointer, "GET", "/");
        late.Wait();
        Assert.Equal(-(TunnelAbi.Error + Etimedout), late.Error);
    }

    /// <summary>A proxy whose TLS chooses another protocol that the caller's own configuration offered: HTTP/1.1 is all that is spoken with a proxy, so the dial ends there,
    /// and nothing was said to this one.</summary>
    /// <param name="chosen">What it chooses: a name as long as HTTP/1.1's, and a shorter one.</param>
    [Theory]
    [InlineData("http/1.0")]
    [InlineData("spdy/3")]
    public void SpeaksHttp11AloneWithAProxy(string chosen)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        var heard = new System.Collections.Concurrent.ConcurrentQueue<int>();
        using var proxy = new ScriptedProxy(hop => heard.Enqueue(hop.ReadToEnd()), pki.Server) { Alpn = [new SslApplicationProtocol(chosen)] };
        using var offered = new HttpsClientConfig([chosen, "http/1.1"]);
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], ProxyTls = offered }.Open();
        using var engine = new H2Engine();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal(-(TunnelAbi.Error + Eproto), call.Error);
        Assert.True(SpinWait.SpinUntil(() => !heard.IsEmpty, TunnelAbi.Patience), "the connection did not end");
        Assert.Equal([chosen], proxy.Protocols);
        Assert.Equal([0], heard);
        proxy.AssertNoFailures();
    }

    /// <summary>In the open tunnel a failure is the origin's, told as without a proxy: a TLS handshake that never ends, one that is cut short,
    /// and an HTTP/1.1 origin that speaks before it was asked - whose words are no answer.</summary>
    [Fact]
    public void TellsTheOriginsFailuresAsItsOwn()
    {
        Platform.RequireLinuxX64();
        using var engine = new H2Engine();
        using var tls = new HttpsClientConfig(["http/1.1"]);
        using var silent = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 200 OK\r\n\r\n");
            hop.ReadToEnd();
        });
        using var never = new TunnelUpstream { Proxies = [silent.Port], Member = UpstreamAbi.MemberTls, OriginTls = tls, Change = o => o with { ConnectTimeoutMs = 300 } }.Open();
        H2Call late = engine.Send(never.Pointer, "GET", "/");
        late.Wait();
        Assert.Equal(DialError.Of(-Etimedout), late.Error);

        using var cut = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 200 OK\r\n\r\n");
            hop.Read(10);
            hop.Socket.Shutdown(SocketShutdown.Send);
            hop.ReadToEnd();
        });
        using var ended = new TunnelUpstream { Proxies = [cut.Port], Member = UpstreamAbi.MemberTls, OriginTls = tls }.Open();
        H2Call reset = engine.Send(ended.Pointer, "GET", "/");
        reset.Wait();
        Assert.Equal(DialError.Of(-Econnreset), reset.Error);

        using var early = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlies");
            hop.ReadToEnd();
        });
        using var hasty = new TunnelUpstream { Proxies = [early.Port] }.Open();
        H2Call unasked = engine.Send(hasty.Pointer, "GET", "/");
        unasked.Wait();
        Assert.Equal(-Eproto, unasked.Error);
    }

    // ---- SOCKS ------------------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// Every version of SOCKS in front of every kind of origin, its name resolved by the server where the protocol can: three requests over one
    /// connection, the server asked once, for the origin it was told, with the user it was given.
    /// </summary>
    /// <param name="kind">The proxy's kind.</param>
    /// <param name="host">The origin.</param>
    /// <param name="user">The user, or null.</param>
    /// <param name="password">The password, or null.</param>
    /// <param name="spoken">What the origin speaks.</param>
    [Theory]
    [InlineData(TunnelAbi.Socks5Proxy, "origin.test", null, null, Spoken.Http1)]
    [InlineData(TunnelAbi.Socks5Proxy, "origin.test", "fred", "secret", Spoken.Tls)]
    [InlineData(TunnelAbi.Socks5Proxy, "192.0.2.7", "fred", null, Spoken.Http2Tls)]
    [InlineData(TunnelAbi.Socks5Proxy, "[2001:db8::7]", null, null, Spoken.Http2)]
    [InlineData(TunnelAbi.Socks4Proxy, "192.0.2.7", null, null, Spoken.Tls)]
    [InlineData(TunnelAbi.Socks4Proxy, "192.0.2.7", "fred", null, Spoken.Http2)]
    [InlineData(TunnelAbi.Socks4AProxy, "origin.test", "fred", null, Spoken.Http2Tls)]
    [InlineData(TunnelAbi.Socks4AProxy, "192.0.2.7", null, null, Spoken.Http1)]
    [Requirement("RFC1928-3-p14#2")]
    public void ReachesEveryKindOfOriginThroughSocks(uint kind, string host, string? user, string? password, Spoken spoken)
    {
        Platform.RequireLinuxX64();
        ProxyHop.SocksHeard? heard = null;
        using var origin = new EchoOrigin(spoken);
        using var proxy = new ScriptedProxy(hop =>
        {
            heard = hop.ReadSocks(user != null && kind == TunnelAbi.Socks5Proxy);
            hop.GrantSocks(heard);
            hop.Relay(origin.Port);
        });
        using var upstream = new TunnelUpstream
        {
            Kind = kind, Proxies = [proxy.Port], Host = host, Port = 8443, User = user, Password = password, Member = origin.Member, OriginTls = origin.Tls,
        }.Open();
        using (var engine = new H2Engine())
        {
            foreach (string target in new[] { "/a", "/b", "/c" })
            {
                H2Call call = engine.Send(upstream.Pointer, "GET", target);
                call.Wait();
                Assert.Equal((0, 200, origin.Echo("GET", target)), (call.Error, call.Status, call.BodyText));
            }
        }

        Assert.NotNull(heard);
        Assert.Equal((kind == TunnelAbi.Socks5Proxy ? 5 : 4, host.Trim('[', ']'), !IPAddress.TryParse(host, out _), 8443), (heard.Version, heard.Host, heard.Named, heard.Port));
        Assert.Equal(user ?? (kind == TunnelAbi.Socks5Proxy ? null : ""), heard.User);
        Assert.Equal(kind == TunnelAbi.Socks5Proxy && user != null ? password ?? "" : null, heard.Password);
        Assert.Equal((1, 1), (proxy.Connections, origin.Connections));
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>Each answer of a SOCKS server's cut in single octets, and the two answers of a server that waits for nothing given together: the
    /// tunnel opens, and its first octets, in the same segment as the last answer, are the origin's.</summary>
    /// <param name="kind">The proxy's kind.</param>
    [Theory]
    [InlineData(TunnelAbi.Socks5Proxy)]
    [InlineData(TunnelAbi.Socks4AProxy)]
    public void ReadsSocksAnswersHoweverTheyAreCut(uint kind)
    {
        Platform.RequireLinuxX64();
        foreach (bool together in new[] { false, true })
        {
            using var proxy = new ScriptedProxy(hop =>
            {
                byte[] settings = H2Peer.Frame(H2Peer.Settings, 0, 0, []);
                byte[][] answers = kind == TunnelAbi.Socks5Proxy
                    ? [[5, 0], [5, 0, 0, 3, 4, (byte)'h', (byte)'o', (byte)'s', (byte)'t', 1, 2, .. settings]] : [[0, 90, 1, 2, 3, 4, 5, 6, .. settings]];
                hop.Read(kind == TunnelAbi.Socks5Proxy ? 3 : 9 + 12);
                if (together)
                {
                    hop.Send([.. answers.SelectMany(a => a)]);
                    hop.Read(kind == TunnelAbi.Socks5Proxy ? 7 + 11 : 0);
                }
                else
                {
                    for (int i = 0; i < answers.Length; i++)
                    {
                        hop.SendCut(answers[i], [.. Enumerable.Range(1, answers[i].Length - 1)]);
                        hop.Read(i + 1 < answers.Length ? 7 + 11 : 0);
                    }
                }

                using var peer = new H2Peer(hop.Socket);
                peer.ReadPreface();
                H2Request request = peer.ReadRequest()!;
                peer.Respond(request.Stream, 200, "through"u8.ToArray());
                peer.ReadRequest();
            });
            using var upstream = new TunnelUpstream { Kind = kind, Proxies = [proxy.Port], Host = "origin.test", Port = 80, Member = UpstreamAbi.MemberH2c }.Open();
            using (var engine = new H2Engine())
            {
                H2Call call = engine.Send(upstream.Pointer, "GET", "/");
                call.Wait();
                Assert.True(call.Error == 0 && call.BodyText == "through", $"{call.Error} {call.BodyText}, together {together}");
            }

            proxy.AssertNoFailures();
        }
    }

    /// <summary>What a SOCKS server refuses, told by its own code - a method, a user, each reply, SOCKS 4's results, an answer that is none of
    /// SOCKS' -; and the connection is closed on it at once: with X'FF' chosen, "the client MUST close the connection".</summary>
    /// <param name="kind">The proxy's kind.</param>
    /// <param name="answers">What the server says, each part after the client's next message.</param>
    /// <param name="error">The code, less its sign.</param>
    [Theory]
    [InlineData(TunnelAbi.Socks5Proxy, "05ff", TunnelAbi.ErrorSocksMethod + 255)]
    [InlineData(TunnelAbi.Socks5Proxy, "0501", TunnelAbi.ErrorSocksMethod + 1)]
    [InlineData(TunnelAbi.Socks5Proxy, "0502 0101", TunnelAbi.ErrorSocksUser + 1)]
    [InlineData(TunnelAbi.Socks5Proxy, "0500 0501", TunnelAbi.ErrorSocks5 + 1)]
    [InlineData(TunnelAbi.Socks5Proxy, "0502 0100 0505000100000000", TunnelAbi.ErrorSocks5 + 5)]
    [InlineData(TunnelAbi.Socks5Proxy, "0500 0508000100000000", TunnelAbi.ErrorSocks5 + 8)]
    [InlineData(TunnelAbi.Socks5Proxy, "48", TunnelAbi.ErrorSocksAnswer)]
    [InlineData(TunnelAbi.Socks5Proxy, "0500 04", TunnelAbi.ErrorSocksAnswer)]
    [InlineData(TunnelAbi.Socks4Proxy, "005b000000000000", TunnelAbi.ErrorSocks4 + 91)]
    [InlineData(TunnelAbi.Socks4Proxy, "005d", TunnelAbi.ErrorSocks4 + 93)]
    [InlineData(TunnelAbi.Socks4Proxy, "0500", TunnelAbi.ErrorSocksAnswer)]
    [Requirement("RFC1928-3-p8")]
    public void TellsWhatASocksServerRefuses(uint kind, string answers, int error)
    {
        Platform.RequireLinuxX64();
        using var closed = new ManualResetEventSlim();
        using var proxy = new ScriptedProxy(hop =>
        {
            byte[] buffer = new byte[1024];
            foreach (string answer in answers.Split(' '))
            {
                Assert.NotEqual(0, hop.Stream.Read(buffer));                    // (each message is one write of the client's)
                hop.Send(Convert.FromHexString(answer));
            }

            Assert.Equal(0, hop.ReadToEnd());                                   // nothing more was said: it closed
            closed.Set();
        });
        using var upstream = new TunnelUpstream
        {
            Kind = kind, Proxies = [proxy.Port], Host = "192.0.2.1", User = "fred", Password = kind == TunnelAbi.Socks5Proxy ? "secret" : null, Member = UpstreamAbi.MemberH2c,
        }.Open();
        using var engine = new H2Engine();
        H2Call[] calls;
        using (engine.Gather())
        {
            calls = [engine.Send(upstream.Pointer, "GET", "/a"), engine.Send(upstream.Pointer, "GET", "/b")];
        }

        foreach (H2Call call in calls)
        {
            call.Wait();
            Assert.Equal(-error, call.Error);
        }

        Assert.True(closed.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken), "the connection stayed open");
        Assert.Equal(1, proxy.Connections);
        proxy.AssertNoFailures();
    }

    // ---- requests to a proxy that reads them ------------------------------------------------------------------------------------------

    /// <summary>
    /// A proxy that reads the requests: each names its whole URI, the authority its own, so requests to several origins go over one connection; Host is
    /// there as well, and the options' Proxy-Authorization, but where a request has one of its own. The framing, the body and the fields are
    /// what they are without a proxy. .NET's handler, asked the same, writes the same request-lines.
    /// </summary>
    /// <returns>The test's end.</returns>
    [Fact]
    [Requirement("RFC9112-3.2.2-1", "RFC9112-3.2.2-6")]
    public async Task GivesAProxyTheWholeUri()
    {
        Platform.RequireLinuxX64();
        using var proxy = new ScriptedUpstream(r => UpstreamReply.Ok($"{r.Method} {r.Target} {r.Header("Host")} {Encoding.Latin1.GetString(r.Body)}"));
        using var upstream = new TunnelUpstream { Kind = TunnelAbi.Forward, Host = null, Port = 0, Proxies = [proxy.Port], Authorization = "Basic dXNlcjpwYXNz" }.Open();
        (string Method, string Authority, string Target, string? Body)[] requests =
        [
            ("GET", "one.test", "/", null), ("GET", "two.test:8080", "/x?y=z", null), ("POST", "one.test", "/form", "a=b"), ("PUT", "[2001:db8::1]:81", "/", "body"), ("OPTIONS", "one.test", "*", null),
            ("GET", "three.test", "http://three.test/already", null),
        ];
        using (var engine = new H2Engine())
        {
            foreach ((string method, string authority, string target, string? body) in requests)
            {
                H2Call call = engine.Send(upstream.Pointer, method, target, body == null ? null : Encoding.Latin1.GetBytes(body), authority: authority);
                call.Wait();
                string uri = target == "*" ? $"http://{authority}" : target.StartsWith('/') ? $"http://{authority}{target}" : target;
                Assert.Equal((0, $"{method} {uri} {authority} {body}"), (call.Error, call.BodyText));
            }

            H2Call own = engine.Send(upstream.Pointer, "GET", "/own", fields: [("proxy-authorization", "Bearer mine"), ("Accept", "*/*")], authority: "one.test");
            own.Wait();
            Assert.Equal(0, own.Error);

            // An authority that names no host has no URI: the post itself is refused.
            Assert.Equal($"httpasm_upstream_post: {ErrorRule.Of(ParseError.Authority)}",
                Assert.Throws<InvalidOperationException>(() => engine.Send(upstream.Pointer, "GET", "/", authority: null)).Message);
        }

        Assert.Equal(1, proxy.Connections);
        UpstreamRequest[] seen = [.. proxy.Requests];
        Assert.All(seen[..^1], r => Assert.Equal("Basic dXNlcjpwYXNz", Assert.Single(r.All("Proxy-Authorization"))));
        Assert.Equal("Bearer mine", Assert.Single(seen[^1].All("Proxy-Authorization")));
        Assert.Equal("GET http://one.test/own HTTP/1.1\r\nHost: one.test\r\nproxy-authorization: Bearer mine\r\nAccept: */*", seen[^1].Head);
        Assert.Equal("POST http://one.test/form HTTP/1.1\r\nHost: one.test\r\nContent-Length: 3\r\nProxy-Authorization: Basic dXNlcjpwYXNz", seen[2].Head);

        // .NET's: the same request-lines, for the URIs it can be asked for.
        using var theirs = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using (var handler = new SocketsHttpHandler { Proxy = new WebProxy($"http://127.0.0.1:{theirs.Port}"), UseProxy = true })
        using (var client = new HttpClient(handler))
        {
            foreach ((string method, string authority, string target, string? body) in requests[..4])
            {
                using var message = new HttpRequestMessage(new HttpMethod(method), $"http://{authority}{target}") { Content = body == null ? null : new StringContent(body) };
                using HttpResponseMessage _ = await client.SendAsync(message, TestContext.Current.CancellationToken);
            }
        }

        Assert.Equal(theirs.Requests.Select(r => $"{r.Method} {r.Target} {r.Header("Host")}"), seen[..4].Select(r => $"{r.Method} {r.Target} {r.Header("Host")}"));
    }

    /// <summary>
    /// The line of credentials has room behind any head, one that fills its own to the last octet among them, and the content behind both: a
    /// request's block is as long as the three. What lies past a block is the allocator's, which looks at it when the block is freed, and ends
    /// the process over an octet that is not its own. So these are heads around the room that a head gets first (1,024 octets: upstream.asm's
    /// HA_UP_HEAD_ROOM) and around the one after it, each with sixteen lines, whose blocks end at every distance from what is the allocator's.
    /// Heap=checked: CI runs it again under glibc's checked allocator (tests/run-linux.sh's run_heap), which sees such an octet behind any block.
    /// </summary>
    [Fact]
    [Trait("Heap", "checked")]
    public void HasRoomForTheLineBehindAnyHead()
    {
        Platform.RequireLinuxX64();
        using var proxy = new ScriptedUpstream(r => UpstreamReply.Ok($"{r.Target} {r.Header("Proxy-Authorization")} {Encoding.Latin1.GetString(r.Body)}"));
        for (int more = 0; more < 16; more++)
        {
            string credentials = "Basic " + new string('k', 8 + more);
            using var upstream = new TunnelUpstream { Kind = TunnelAbi.Forward, Host = null, Port = 0, Proxies = [proxy.Port], Authorization = credentials }.Open();
            using var engine = new H2Engine();
            foreach (int octets in new[] { 1023, 1024, 1025, 2047, 2048, 2049 })
            {
                const string WithoutThePath = "POST http://one.test HTTP/1.1\r\nHost: one.test\r\nContent-Length: 1\r\n\r\n";
                string path = "/" + new string('p', octets - WithoutThePath.Length - 1);

                // (The content's one octet is even: the allocator's own lowest bit there says that this block is in use.)
                H2Call call = engine.Send(upstream.Pointer, "POST", path, [(byte)'B'], authority: "one.test");
                call.Wait();
                Assert.Equal((0, $"http://one.test{path} {credentials} B"), (call.Error, call.BodyText));
            }
        }
    }

    /// <summary>What such a proxy says for itself is an answer like any: a 407 comes with its fields to the request, on a connection that goes
    /// on, and with credentials the next is let through. Its failures to be there are a proxy's all the same.</summary>
    [Fact]
    public void HandsOutA407AsAnAnswer()
    {
        Platform.RequireLinuxX64();
        using var proxy = new ScriptedUpstream(r => r.Header("Proxy-Authorization") == "Basic ok" ? UpstreamReply.Ok("in")
            : UpstreamReply.Raw("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"p\"\r\nContent-Length: 3\r\n\r\nout"));
        using var upstream = new TunnelUpstream { Kind = TunnelAbi.Forward, Host = null, Port = 0, Proxies = [proxy.Port] }.Open();
        using var engine = new H2Engine();
        H2Call first = engine.Send(upstream.Pointer, "GET", "/", authority: "one.test");
        first.Wait();
        Assert.Equal((0, 407, "out", "Basic realm=\"p\""), (first.Error, first.Status, first.BodyText, first.Field("Proxy-Authenticate")));
        H2Call second = engine.Send(upstream.Pointer, "GET", "/", authority: "one.test", fields: [("Proxy-Authorization", "Basic ok")]);
        second.Wait();
        Assert.Equal((0, 200, "in"), (second.Error, second.Status, second.BodyText));
        Assert.Equal(1, proxy.Connections);

        using var gone = new TunnelUpstream { Kind = TunnelAbi.Forward, Host = null, Port = 0, Proxies = [ScriptedUpstream.ClosedPort()] }.Open();
        H2Call refused = engine.Send(gone.Pointer, "GET", "/", authority: "one.test");
        refused.Wait();
        Assert.Equal(-(TunnelAbi.Error + Econnrefused), refused.Error);
    }

    /// <summary>The same over the proxy's own TLS: requests as they are, to a proxy that is asked for under its own name, and kept as any TLS
    /// connection is.</summary>
    [Fact]
    [Requirement("RFC9112-3.2.2-1")]
    public void GivesAProxyTheWholeUriOverTls()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["proxy.test"]);
        using var tls = new HttpsClientConfig(["http/1.1"]);
        using var proxy = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                string body = head.Split("\r\n")[0];
                hop.Send($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}");
            }
        }, pki.Server) { Alpn = [new("http/1.1")] };
        using var upstream = new TunnelUpstream { Kind = TunnelAbi.Forward, Host = null, Port = 0, Proxies = [proxy.Port], ProxyTls = tls, ProxyName = "proxy.test" }.Open();
        using (var engine = new H2Engine())
        {
            foreach (string authority in new[] { "one.test", "two.test" })
            {
                H2Call call = engine.Send(upstream.Pointer, "GET", "/x", authority: authority);
                call.Wait();
                Assert.Equal((0, $"GET http://{authority}/x HTTP/1.1"), (call.Error, call.BodyText));
            }
        }

        Assert.Equal(1, proxy.Connections);
        Assert.Equal(("proxy.test", "http/1.1"), (Assert.Single(proxy.ServerNames), Assert.Single(proxy.Protocols)));
        proxy.AssertNoFailures();
    }
}
