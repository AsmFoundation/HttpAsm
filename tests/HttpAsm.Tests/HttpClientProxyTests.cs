using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The handler behind HTTP proxies: which proxy a request goes through, what the proxy reads, what goes through its tunnels, and what a program hears when the way fails. Every case runs with .NET's handler beside ours
/// and holds both to one text, so that what is said here of .NET's is checked, too; where ours departs from it on purpose, the two texts stand side by side. .NET's own tests of all this (HttpClientHandlerTest.Proxy) are among them.
/// The proxies are scripted ones on 127.0.0.1, whose TLS is OpenSSL's; the names are ones that nobody can look up, so a request that arrives was looked up by no one but its proxy. HTTP/2 through a tunnel is <see cref="HttpClientProxyHttp2Tests"/>',
/// SOCKS <see cref="HttpClientSocksTests"/>'.
/// </summary>
public sealed class HttpClientProxyTests
{
    /// <summary>The two handlers that go through proxies.</summary>
    public static TheoryData<SideBySideHandler> Both => [SideBySideHandler.DotNet, SideBySideHandler.Workers];

    /// <summary>Each of the two handlers with each of some cases.</summary>
    /// <param name="cases">The cases.</param>
    /// <returns>The rows of a theory.</returns>
    internal static TheoryData<SideBySideHandler, string> Each(params string[] cases)
    {
        var rows = new TheoryData<SideBySideHandler, string>();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            foreach (string one in cases)
            {
                rows.Add(which, one);
            }
        }

        return rows;
    }

    /// <summary>A program's own <see cref="IWebProxy"/> is asked for every request, first whether the place is reached directly, then for its proxy, and its credentials are read once; each request goes where that says.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task AsksTheProxyForEachPlace(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var origin = new ScriptedUpstream(request => UpstreamReply.Ok($"directly {request.Target}"));
        using var through = new ScriptedProxy(ProxyCases.Reading((head, _) => ProxyCases.Ok($"through {head.Split(' ')[1]}")));
        var proxy = new AskedProxy(uri => uri.AbsolutePath == "/none" ? null : new Uri($"http://127.0.0.1:{through.Port}"), uri => uri.AbsolutePath == "/bypassed");
        using HttpClient client = ProxyCases.Client(which, proxy);
        string at = $"http://127.0.0.1:{origin.Port}";

        Assert.Equal($"through {at}/a", await client.GetStringAsync($"{at}/a", ct));
        Assert.Equal("directly /none", await client.GetStringAsync($"{at}/none", ct));
        Assert.Equal("directly /bypassed", await client.GetStringAsync($"{at}/bypassed", ct));
        Assert.Equal($"through {at}/b", await client.GetStringAsync($"{at}/b", ct));

        // (.NET's looks at the credentials twice, both before the first request goes)
        string[] places = [.. proxy.Questions.SkipWhile(question => question == "Credentials")];
        Assert.Equal(which == SideBySideHandler.DotNet ? 2 : 1, proxy.Questions.Count - places.Length);
        Assert.Equal([$"IsBypassed({at}/a)", $"GetProxy({at}/a)", $"IsBypassed({at}/none)", $"GetProxy({at}/none)", $"IsBypassed({at}/bypassed)", $"IsBypassed({at}/b)", $"GetProxy({at}/b)"], places);
        Assert.Equal((1, 1), (through.Connections, origin.Connections));
        through.AssertNoFailures();
    }

    /// <summary>The ways a request has no proxy.</summary>
    public static TheoryData<SideBySideHandler, string> Directly => Each("it is bypassed", "GetProxy says null", "IsBypassed throws", "GetProxy throws", "there is none");

    /// <summary>A place without a proxy is reached directly - and so is one whose <see cref="IWebProxy"/> throws, which is .NET's rule and a footgun: a proxy meant to keep a program in does not then.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="how">How it comes that there is none.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">Never out of the test: it is what its proxy throws, and what the handler takes for "no proxy".</exception>
    [Theory]
    [MemberData(nameof(Directly))]
    public async Task GoesDirectlyWhereThereIsNoProxy(SideBySideHandler which, string how)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(request => UpstreamReply.Ok($"{request.Method} {request.Target}"));
        using var through = new ScriptedProxy(ProxyCases.Reading((_, _) => ProxyCases.Ok("the proxy's")));
        IWebProxy? proxy = how == "there is none" ? null : new AskedProxy(
            _ => how switch { "GetProxy says null" => null, "GetProxy throws" => throw new InvalidOperationException("no proxy today"), _ => new Uri($"http://127.0.0.1:{through.Port}") },
            _ => how switch { "it is bypassed" => true, "IsBypassed throws" => throw new InvalidOperationException("nothing is bypassed today"), _ => false });
        using HttpClient client = ProxyCases.Client(which, proxy);
        Assert.Equal("GET /a?b", await client.GetStringAsync($"http://127.0.0.1:{origin.Port}/a?b", TestContext.Current.CancellationToken));
        Assert.Equal((0, 1), (through.Connections, origin.Connections));
    }

    /// <summary>What no proxy is spoken to in, and an address that names no place: the request fails with .NET's exception, and goes nowhere, the origin included.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="proxy">What the <see cref="IWebProxy"/> says.</param>
    /// <param name="exception">The exception's type.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "ftp://127.0.0.1:21/", nameof(NotSupportedException))]
    [InlineData(SideBySideHandler.Workers, "ftp://127.0.0.1:21/", nameof(NotSupportedException))]
    [InlineData(SideBySideHandler.DotNet, "socks6://127.0.0.1:1080/", nameof(NotSupportedException))]
    [InlineData(SideBySideHandler.Workers, "socks6://127.0.0.1:1080/", nameof(NotSupportedException))]
    [InlineData(SideBySideHandler.DotNet, "/a/proxy", nameof(InvalidOperationException))]
    [InlineData(SideBySideHandler.Workers, "/a/proxy", nameof(InvalidOperationException))]
    public async Task RefusesAProxyItCannotSpeakTo(SideBySideHandler which, string proxy, string exception)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("directly"));
        using HttpClient client = ProxyCases.Client(which, new AskedProxy(_ => new Uri(proxy, proxy[0] == '/' ? UriKind.Relative : UriKind.Absolute)));
        Assert.Equal(exception, await ProxyCases.AskAsync(client, $"http://127.0.0.1:{origin.Port}/"));
        Assert.Equal(0, origin.Connections);
    }

    /// <summary>The proxy is the program's: a handler that goes disposes of it no more than of its credentials.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task LeavesTheProgramsProxyAlone(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(ProxyCases.Reading((_, _) => ProxyCases.Ok("hello")));
        using var proxy = new AskedProxy(_ => new Uri($"http://127.0.0.1:{through.Port}"));
        using (HttpClient client = ProxyCases.Client(which, proxy))
        {
            Assert.Equal("hello", await client.GetStringAsync("http://origin.test/", TestContext.Current.CancellationToken));
        }

        Assert.False(proxy.Disposed);
    }

    /// <summary>
    /// A proxy that reads the requests gets each one's whole URI in the request-line (RFC 9112 3.2.2), with the port only where it is not http's own, an IPv6 address in brackets, a name in its ASCII form, and nobody's password; its Host
    /// field says the same.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="url">The request's URL.</param>
    /// <param name="target">The request-target due.</param>
    /// <param name="host">The Host field due.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "http://origin.test/", "http://origin.test/", "origin.test")]
    [InlineData(SideBySideHandler.Workers, "http://origin.test/", "http://origin.test/", "origin.test")]
    [InlineData(SideBySideHandler.DotNet, "http://origin.test:80/a/b?c=d&e", "http://origin.test/a/b?c=d&e", "origin.test")]
    [InlineData(SideBySideHandler.Workers, "http://origin.test:80/a/b?c=d&e", "http://origin.test/a/b?c=d&e", "origin.test")]
    [InlineData(SideBySideHandler.DotNet, "http://ORIGIN.test:8080/%7Ea/./b#part", "http://origin.test:8080/~a/b", "origin.test:8080")]
    [InlineData(SideBySideHandler.Workers, "http://ORIGIN.test:8080/%7Ea/./b#part", "http://origin.test:8080/~a/b", "origin.test:8080")]
    [InlineData(SideBySideHandler.DotNet, "http://10.1.2.3:81/", "http://10.1.2.3:81/", "10.1.2.3:81")]
    [InlineData(SideBySideHandler.Workers, "http://10.1.2.3:81/", "http://10.1.2.3:81/", "10.1.2.3:81")]
    [InlineData(SideBySideHandler.DotNet, "http://[2001:db8::1]/x", "http://[2001:db8::1]/x", "[2001:db8::1]")]
    [InlineData(SideBySideHandler.Workers, "http://[2001:db8::1]/x", "http://[2001:db8::1]/x", "[2001:db8::1]")]
    [InlineData(SideBySideHandler.DotNet, "http://[2001:db8::1]:1234/x", "http://[2001:db8::1]:1234/x", "[2001:db8::1]:1234")]
    [InlineData(SideBySideHandler.Workers, "http://[2001:db8::1]:1234/x", "http://[2001:db8::1]:1234/x", "[2001:db8::1]:1234")]
    [InlineData(SideBySideHandler.DotNet, "http://b\u00fccher.test/", "http://xn--bcher-kva.test/", "xn--bcher-kva.test")]
    [InlineData(SideBySideHandler.Workers, "http://b\u00fccher.test/", "http://xn--bcher-kva.test/", "xn--bcher-kva.test")]
    [InlineData(SideBySideHandler.DotNet, "http://me:secret@origin.test/", "http://origin.test/", "origin.test")]
    [InlineData(SideBySideHandler.Workers, "http://me:secret@origin.test/", "http://origin.test/", "origin.test")]
    [Requirement("RFC9112-3.2.2-1", "RFC9112-3.2.2-6")]
    public async Task NamesTheWholeUriToAProxyThatReadsTheRequest(SideBySideHandler which, string url, string target, string host)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(ProxyCases.Reading((_, _) => ProxyCases.Ok("ok")));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through));
        Assert.Equal("ok", await client.GetStringAsync(url, TestContext.Current.CancellationToken));
        Assert.Equal($"GET {target} HTTP/1.1 | host: {host}", ProxyCases.Text(Assert.Single(through.Heads)));
    }

    /// <summary>A Host header of the program's own changes the Host field, not where the proxy goes: the request-line names the URI's host still.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task KeepsTheProgramsHostOutOfTheRequestLine(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var through = new ScriptedProxy(ProxyCases.Reading((_, content) => ProxyCases.Ok($"{content.Length}")));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through));
        foreach (HttpContent? content in new HttpContent?[] { null, new StringContent("four"), new StreamContent(new MemoryStream(new byte[5])) })
        {
            using var request = new HttpRequestMessage(content is null ? HttpMethod.Get : HttpMethod.Post, "http://origin.test:8080/a?b") { Content = content, Headers = { Host = "virtual.test" } };
            using HttpResponseMessage response = await client.SendAsync(request, ct);
            Assert.Equal(content switch { null => "0", StringContent => "4", _ => "5" }, await response.Content.ReadAsStringAsync(ct));
        }

        Assert.All(through.Heads, head => Assert.Equal(("http://origin.test:8080/a?b", "virtual.test"), (head.Split(' ')[1], ProxyCases.Field(head, "Host"))));
        Assert.Equal(3, through.Heads.Count);
    }

    /// <summary>Requests to any number of http origins share the connections to a proxy that reads them, and the limit on connections is one of them together.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task SharesTheProxysConnectionsAmongOrigins(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var held = new SemaphoreSlim(0);
        using var through = new ScriptedProxy(ProxyCases.Reading((head, _) =>
        {
            if (head.StartsWith("GET http://slow.test/", StringComparison.Ordinal))
            {
                Assert.True(held.Wait(10_000), "nobody let the slow answer go");
            }

            return ProxyCases.Ok(head.Split(' ')[1]);
        }));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), settings: handler => handler.MaxConnectionsPerServer = 1);
        Assert.Equal("http://one.test/", await client.GetStringAsync("http://one.test/", ct));
        Assert.Equal("http://two.test/", await client.GetStringAsync("http://two.test/", ct));

        Task<string> slow = client.GetStringAsync("http://slow.test/", ct);
        await ProxyCases.UntilAsync(() => through.Heads.Count == 3, "the slow request reached the proxy");
        Task<string> waits = client.GetStringAsync("http://three.test/", ct);
        await Task.Delay(100, ct);
        Assert.Equal((3, 1), (through.Heads.Count, through.Connections));               // (the one connection allowed is taken, though by another origin's request)
        held.Release();
        Assert.Equal("http://slow.test/", await slow);
        Assert.Equal("http://three.test/", await waits);
        Assert.Equal(1, through.Connections);
        through.AssertNoFailures();
    }

    /// <summary>The contents that a request may have, each sent another way by our engine: one lent whole, one that streams with a known length, one without, one larger than any window, and one that waits for the server's word.</summary>
    public static TheoryData<SideBySideHandler, string> Contents => Each("kept", "streamed", "of unknown length", "large", "expects 100");

    /// <summary>A content reaches its origin whole, through a proxy that reads the request and through a tunnel, and a large answer comes back whole.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="kind">The content's kind.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Contents))]
    public async Task CarriesContentsBothWays(SideBySideHandler which, string kind)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] octets = UpstreamH2Tests.Pattern(kind == "large" ? 3_000_000 : 10_000);
        string hash = Convert.ToHexString(SHA256.HashData(octets));
        using var pki = new TlsTestPki(["origin.test"]);
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                if (ProxyCases.Field(head, "Expect") != "")
                {
                    connection.Stream.Write("HTTP/1.1 100 Continue\r\n\r\n"u8);
                }

                TlsOrigin.Answer(connection.Stream, TlsOrigin.ReadBody(connection.Stream, head));
            }
        });
        using var through = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                if (head.StartsWith("CONNECT", StringComparison.Ordinal))
                {
                    hop.Send("HTTP/1.1 200 Connection established\r\n\r\n");
                    hop.Relay(origin.Port);
                    return;
                }

                if (ProxyCases.Field(head, "Expect") != "")
                {
                    hop.Send("HTTP/1.1 100 Continue\r\n\r\n");
                }

                byte[] content = TlsOrigin.ReadBody(hop.Stream, head);
                hop.Send([.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {content.Length}\r\n\r\n"), .. content]);
            }
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root);
        foreach (string url in new[] { "http://origin.test/", "https://origin.test/" })
        {
            for (int i = 0; i < 2; i++)
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, url)
                {
                    Content = kind switch { "streamed" => new StreamContent(new MemoryStream(octets)), "of unknown length" => new UnknownLengthContent(octets), _ => new ByteArrayContent(octets) },
                    Headers = { ExpectContinue = kind == "expects 100" },
                };
                using HttpResponseMessage response = await client.SendAsync(request, ct);
                Assert.Equal(hash, Convert.ToHexString(SHA256.HashData(await response.Content.ReadAsByteArrayAsync(ct))));
            }
        }

        Assert.Equal((2, 1), (through.Connections, origin.Connections));
        through.AssertNoFailures();
        Assert.Empty(origin.Failures);
    }

    /// <summary>A content that does not say how long it is, written in two pieces.</summary>
    /// <param name="octets">What it writes.</param>
    private sealed class UnknownLengthContent(byte[] octets) : HttpContent
    {
        /// <summary>Writes it.</summary>
        /// <param name="stream">Where to.</param>
        /// <param name="context">Unused.</param>
        /// <returns>When written.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(octets.AsMemory(0, octets.Length / 2));
            await stream.FlushAsync();
            await stream.WriteAsync(octets.AsMemory(octets.Length / 2));
        }

        /// <summary>It does not say.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>What a proxy that reads the request says for itself is the request's answer, whatever it is: a 407 too, where nobody has credentials for it.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task HandsOnWhatTheProxySaysForItself(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(ProxyCases.Reading((head, _) => head.Contains("refused.test", StringComparison.Ordinal)
            ? "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"who\"\r\nContent-Length: 5\r\n\r\nwho?\n"
            : "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 7\r\n\r\nnobody\n"));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through));
        using HttpResponseMessage refused = await client.GetAsync("http://refused.test/", TestContext.Current.CancellationToken);
        Assert.Equal((HttpStatusCode.ProxyAuthenticationRequired, "Basic realm=\"who\"", "who?\n"),
            (refused.StatusCode, refused.Headers.ProxyAuthenticate.ToString(), await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)));
        Assert.Equal("1.1 502 nobody\n", await ProxyCases.AskAsync(client, "http://gone.test/"));
        Assert.Equal((2, 1), (through.Heads.Count, through.Connections));
    }

    /// <summary>
    /// An https server is reached through a tunnel: one CONNECT with the server's name and port, always both, and nothing of the request in it; then the server's own TLS, whose name and certificate are the server's, in the same tunnel for every
    /// later request. An https proxy is spoken to over TLS itself, under its own name.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="proxy">The proxy's scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "http")]
    [InlineData(SideBySideHandler.Workers, "http")]
    [InlineData(SideBySideHandler.DotNet, "https")]
    [InlineData(SideBySideHandler.Workers, "https")]
    [Requirement("RFC9110-9.3.6-2", "RFC9112-3.2.3-3")]
    public async Task OpensATunnelToAnHttpsServer(SideBySideHandler which, string proxy)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki(["origin.test", "localhost"]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port, proxy == "https" ? pki.Server : null);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, proxy, host: "localhost"), pki.Root);
        client.DefaultRequestHeaders.Add("X-Secret", "nobody else's");
        Assert.Equal("GET /a?b origin.test ", await client.GetStringAsync("https://origin.test/a?b", ct));
        using HttpResponseMessage second = await client.PostAsync("https://origin.test/c", new StringContent("content"), ct);
        Assert.Equal("POST /c origin.test content", await second.Content.ReadAsStringAsync(ct));

        Assert.Equal("CONNECT origin.test:443 HTTP/1.1 | host: origin.test:443", ProxyCases.Text(Assert.Single(through.Heads)));
        Assert.Equal(["origin.test"], origin.ServerNames);
        Assert.Equal((1, 1), (through.Connections, origin.Connections));
        Assert.Equal(proxy == "https" ? ["localhost"] : [], through.ServerNames);
        origin.Dispose();
        through.AssertNoFailures();
    }

    /// <summary>An https proxy is asked in HTTP/1.1. Ours says so in its TLS handshake (RFC 7301), which a proxy that speaks HTTP/2 as well goes by; .NET's says nothing there.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task SaysWhatItAsksAProxyIn(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var through = new ScriptedProxy(ProxyCases.Reading((_, _) => ProxyCases.Ok("ok")), pki.Server) { Alpn = [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11] };
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, "https"), pki.Root);
        Assert.Equal("1.1 200 ok", await ProxyCases.AskAsync(client, "http://origin.test/"));
        Assert.Equal([which == SideBySideHandler.DotNet ? "" : "http/1.1"], through.Protocols);
    }

    /// <summary>What a tunnel's CONNECT names is the URI's host and port, an address as an address, whatever Host header the program sets: that one names the server, to the server itself - in its field, in its TLS handshake and in its
    /// certificate.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="url">The URL.</param>
    /// <param name="host">The program's Host header, or null.</param>
    /// <param name="target">CONNECT's target due.</param>
    /// <param name="name">The server name due in the TLS handshake with the server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "https://10.1.2.3/", null, "10.1.2.3:443", "")]
    [InlineData(SideBySideHandler.Workers, "https://10.1.2.3/", null, "10.1.2.3:443", "")]
    [InlineData(SideBySideHandler.DotNet, "https://10.1.2.3:8443/", "virtual.test", "10.1.2.3:8443", "virtual.test")]
    [InlineData(SideBySideHandler.Workers, "https://10.1.2.3:8443/", "virtual.test", "10.1.2.3:8443", "virtual.test")]
    [InlineData(SideBySideHandler.DotNet, "https://ORIGIN.test:444/", null, "origin.test:444", "origin.test")]
    [InlineData(SideBySideHandler.Workers, "https://ORIGIN.test:444/", null, "origin.test:444", "origin.test")]
    [InlineData(SideBySideHandler.DotNet, "https://[2001:db8::1]/", null, "[2001:db8::1]:443", "")]
    [InlineData(SideBySideHandler.Workers, "https://[2001:db8::1]/", null, "[2001:db8::1]:443", "")]
    [Requirement("RFC9110-9.3.6-2", "RFC9112-3.2.3-3")]
    public async Task NamesTheUrisHostInConnect(SideBySideHandler which, string url, string? host, string target, string name)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test", "virtual.test"], [IPAddress.Parse("10.1.2.3"), IPAddress.Parse("2001:db8::1")]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port);
        using HttpClient client = ProxyCases.Trusting(which, ProxyCases.At(through), pki.Root);
        using var request = new HttpRequestMessage(HttpMethod.Get, url) { Headers = { Host = host } };
        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        Assert.Equal($"GET / {host ?? (target.EndsWith(":443", StringComparison.Ordinal) ? target[..^4] : target)} ", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal($"CONNECT {target} HTTP/1.1 | host: {target}", ProxyCases.Text(Assert.Single(through.Heads)));
        Assert.Equal([name], origin.ServerNames);
    }

    /// <summary>
    /// The one thing of a request that its tunnel's proxy hears is its User-Agent, as the server hears it. Ours is the first request's to the server, for the library writes a CONNECT once for all its tunnels there; .NET's handler sends the last
    /// one it saw.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task TellsTheProxyTheProgramsUserAgent(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki(["origin.test"]);
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            // (one answer for each connection, so that every request opens a tunnel. It says so: .NET's handler goes by the answer alone, and could send the next request into a tunnel that is closing)
            if (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                TlsOrigin.Answer(connection.Stream, Encoding.Latin1.GetBytes(ProxyCases.Field(head, "User-Agent")), closes: true);
            }
        });
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root);
        foreach (string agent in new[] { "one/1.0 (a comment) more/2.0", "two" })
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "https://origin.test/") { Headers = { ConnectionClose = true } };
            request.Headers.TryAddWithoutValidation("User-Agent", agent);
            using HttpResponseMessage response = await client.SendAsync(request, ct);
            Assert.Equal(agent, await response.Content.ReadAsStringAsync(ct));
        }

        Assert.Equal(["one/1.0 (a comment) more/2.0", which == SideBySideHandler.DotNet ? "two" : "one/1.0 (a comment) more/2.0"], through.Heads.Select(head => ProxyCases.Field(head, "User-Agent")));
        Assert.All(through.Heads, head => Assert.Equal(3, head.Split("\r\n").Length));
    }

    /// <summary>The blanks around a User-Agent, which came with it out of a file perhaps, are no part of it (RFC 9110 5.5): the server reads it without them, and so does the proxy that a tunnel is asked of.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="agent">What the program set.</param>
    /// <param name="told">What both read.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "one ", "one")]
    [InlineData(SideBySideHandler.Workers, "one ", "one")]
    [InlineData(SideBySideHandler.DotNet, " one", "one")]
    [InlineData(SideBySideHandler.Workers, " one", "one")]
    [InlineData(SideBySideHandler.DotNet, "one\ttwo", "one\ttwo")]
    [InlineData(SideBySideHandler.Workers, "one\ttwo", "one\ttwo")]
    [InlineData(SideBySideHandler.Workers, "\t one/1.0 (a comment) \t ", "one/1.0 (a comment)")]
    [InlineData(SideBySideHandler.Workers, " \t ", "")]
    public async Task TellsAUserAgentWithoutTheBlanksAroundIt(SideBySideHandler which, string agent, string told)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki(["origin.test"]);
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            if (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                TlsOrigin.Answer(connection.Stream, Encoding.Latin1.GetBytes(ProxyCases.Field(head, "User-Agent")));
            }
        });
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://origin.test/");
        Assert.True(request.Headers.TryAddWithoutValidation("User-Agent", agent));
        using HttpResponseMessage response = await client.SendAsync(request, ct);
        Assert.Equal(told, await response.Content.ReadAsStringAsync(ct));
        Assert.Equal(told, ProxyCases.Field(Assert.Single(through.Heads), "User-Agent"));
    }

    /// <summary>A User-Agent that no field may have is its request's failure, and is told to no proxy. The next request to that server goes through: ours in a tunnel that was asked for without one, .NET's handler with its own.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="agent">The first request's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "caf\u00e9")]
    [InlineData(SideBySideHandler.Workers, "caf\u00e9")]
    [InlineData(SideBySideHandler.Workers, "a\u007fb")]
    public async Task TellsNoProxyAUserAgentThatNoFieldMayHave(SideBySideHandler which, string agent)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root);
        using (var refused = new HttpRequestMessage(HttpMethod.Get, "https://origin.test/"))
        {
            Assert.True(refused.Headers.TryAddWithoutValidation("User-Agent", agent));
            await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(refused, ct));
        }

        using var request = new HttpRequestMessage(HttpMethod.Get, "https://origin.test/a");
        request.Headers.TryAddWithoutValidation("User-Agent", "two");
        using HttpResponseMessage response = await client.SendAsync(request, ct);
        Assert.Equal("GET /a origin.test ", await response.Content.ReadAsStringAsync(ct));
        Assert.Equal(which == SideBySideHandler.DotNet, Assert.Single(through.Heads).Contains("User-Agent: two", StringComparison.Ordinal));
        Assert.Equal(which == SideBySideHandler.DotNet, through.Heads.Any(head => head.Contains("User-Agent", StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>The blanks around a User-Agent are no part of it (RFC 9110 5.5), for the proxy as for the server behind it: both are told it without them, and an empty one is told to nobody but the server.</summary>
    /// <param name="agent">As the program wrote it.</param>
    /// <param name="told">What the proxy reads; null: that the program has none.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("one ", "one")]
    [InlineData(" one", "one")]
    [InlineData("\t one two \t", "one two")]
    [InlineData(" ", null)]
    public async Task TellsTheProxyAUserAgentWithoutTheBlanksAroundIt(string agent, string? told)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki(["origin.test"]);
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            if (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                TlsOrigin.Answer(connection.Stream, Encoding.Latin1.GetBytes(Assert.Single(head.Split("\r\n"), line => line.StartsWith("User-Agent:", StringComparison.Ordinal))));
            }
        });
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port);
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(through), pki.Root);
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://origin.test/");
        Assert.True(request.Headers.TryAddWithoutValidation("User-Agent", agent));
        using HttpResponseMessage response = await client.SendAsync(request, ct);
        Assert.Equal($"User-Agent: {told}", await response.Content.ReadAsStringAsync(ct));
        Assert.Equal(told is null ? [] : [$"User-Agent: {told}"], Assert.Single(through.Heads).Split("\r\n").Where(line => line.StartsWith("User-Agent", StringComparison.OrdinalIgnoreCase)));
    }

    /// <summary>The limit on connections is each server's own where they are tunnels: two https servers are reached at once through one proxy with one connection allowed.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task CountsTunnelsForEachServer(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var both = new CountdownEvent(2);
        using var pki = new TlsTestPki(["one.test", "two.test"]);
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                both.Signal();
                Assert.True(both.Wait(10_000), "the other request waited for this one's connection");
                TlsOrigin.Answer(connection.Stream, Encoding.Latin1.GetBytes(ProxyCases.Field(head, "Host")));
            }
        });
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root, handler => handler.MaxConnectionsPerServer = 1);
        Assert.Equal(["one.test", "two.test"], await Task.WhenAll(client.GetStringAsync("https://one.test/", ct), client.GetStringAsync("https://two.test/", ct)));
        Assert.Equal(["CONNECT one.test:443 HTTP/1.1", "CONNECT two.test:443 HTTP/1.1"], through.Heads.Select(head => head.Split("\r\n")[0]).Order());
        Assert.Empty(origin.Failures);
    }

    /// <summary>A server that asks for a proxy's credentials from inside a tunnel is no proxy: its 407 is the program's to read, and no credentials go there.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task TellsAServersChallengeFromAProxys(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        var heads = new List<string>();
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is { } head)
            {
                heads.Add(head);
                connection.Stream.Write("HTTP/1.1 407 Give it to me\r\nProxy-Authenticate: Basic realm=\"a trap\"\r\nContent-Length: 0\r\n\r\n"u8);
            }
        });
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, credentials: new NetworkCredential("me", "secret")), pki.Root);
        Assert.Equal("1.1 407 ", await ProxyCases.AskAsync(client, "https://origin.test/"));
        Assert.DoesNotContain("Authorization", Assert.Single(heads), StringComparison.OrdinalIgnoreCase);
        Assert.Single(through.Heads);
    }

    /// <summary>The answers to a CONNECT that open nothing, by their status.</summary>
    public static TheoryData<SideBySideHandler, string> Refusals => Each("302", "403", "404", "407", "500", "502", "503");

    /// <summary>A proxy that refuses the tunnel fails the request, and its status is the exception's; nothing of its answer passes for the server's. The next request asks it again.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="status">The status.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Refusals))]
    public async Task FailsARequestWhoseTunnelIsRefused(SideBySideHandler which, string status)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        int asked = 0;
        using var through = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is not null)
            {
                if (Interlocked.Increment(ref asked) > 1)
                {
                    hop.Send("HTTP/1.1 200 Now\r\n\r\n");
                    hop.Relay(origin.Port);
                    return;
                }

                hop.Send($"HTTP/1.1 {status} No\r\nLocation: http://elsewhere.test/\r\nProxy-Authenticate: Basic realm=\"who\"\r\nContent-Length: 6\r\n\r\nnever\n");
            }
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root);
        Assert.Equal($"HttpRequestException: ProxyTunnelError, status {status}", await ProxyCases.AskAsync(client, "https://origin.test/"));
        Assert.Equal("1.1 200 GET / origin.test ", await ProxyCases.AskAsync(client, "https://origin.test/"));
        through.AssertNoFailures();
    }

    /// <summary>Any 2xx opens a tunnel (RFC 9110 9.3.6), and what fields it has mean nothing; .NET's handler takes a 200 alone.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="answer">The proxy's answer.</param>
    /// <param name="outcome">What becomes of the request.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "HTTP/1.1 201 Created\r\n\r\n", "HttpRequestException: ProxyTunnelError, status 201")]
    [InlineData(SideBySideHandler.Workers, "HTTP/1.1 201 Created\r\n\r\n", "1.1 200 GET / origin.test ")]
    [InlineData(SideBySideHandler.DotNet, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", "1.1 200 GET / origin.test ")]
    [InlineData(SideBySideHandler.Workers, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", "1.1 200 GET / origin.test ")]
    [InlineData(SideBySideHandler.DotNet, "HTTP/1.0 200 \r\n\r\n", "1.1 200 GET / origin.test ")]
    [InlineData(SideBySideHandler.Workers, "HTTP/1.0 200 \r\n\r\n", "1.1 200 GET / origin.test ")]
    [InlineData(SideBySideHandler.DotNet, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", "1.1 200 GET / origin.test ")]
    [InlineData(SideBySideHandler.Workers, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", "1.1 200 GET / origin.test ")]
    public async Task TakesAnAnswerThatOpensTheTunnel(SideBySideHandler which, string answer, string outcome)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        using var through = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send(answer);
            hop.Relay(origin.Port);
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root);
        Assert.Equal(outcome, await ProxyCases.AskAsync(client, "https://origin.test/"));
    }

    /// <summary>What a proxy may do instead of answering a CONNECT, and what a program hears of it.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="how">What it does.</param>
    /// <param name="outcome">The exception due.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "closes", "HttpRequestException: ResponseEnded")]
    [InlineData(SideBySideHandler.Workers, "closes", "HttpRequestException: ResponseEnded")]
    [InlineData(SideBySideHandler.DotNet, "closes in its head", "HttpRequestException: ResponseEnded")]
    [InlineData(SideBySideHandler.Workers, "closes in its head", "HttpRequestException: ResponseEnded")]
    [InlineData(SideBySideHandler.DotNet, "says what is no HTTP", "HttpRequestException: InvalidResponse")]
    [InlineData(SideBySideHandler.Workers, "says what is no HTTP", "HttpRequestException: InvalidResponse")]
    [InlineData(SideBySideHandler.DotNet, "resets", "HttpRequestException: Unknown")]
    [InlineData(SideBySideHandler.Workers, "resets", "HttpRequestException: ResponseEnded")]
    public async Task TellsWhatAProxyDidInsteadOfAnswering(SideBySideHandler which, string how, string outcome)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            switch (how)
            {
                case "closes in its head":
                    hop.Send("HTTP/1.1 200 Connection est");
                    break;
                case "says what is no HTTP":
                    hop.Send("HELLO, WHO ARE YOU?\r\n\r\n");
                    break;
                case "resets":
                    hop.Reset();
                    break;
            }
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through));
        Assert.Equal(outcome, await ProxyCases.AskAsync(client, "https://origin.test/"));
        if (how == "closes")
        {
            // (a new connection's close is the proxy's word on the request; .NET's asks again, sixteen times in all in version 10)
            Assert.True(which == SideBySideHandler.DotNet ? through.Heads.Count > 1 : through.Heads.Count == 1, $"{through.Heads.Count} CONNECTs");
        }
    }

    /// <summary>
    /// A proxy that means harm, or is broken, costs a request its answer and no more: a head past the limit, interim answers without an end, a refusal whose content has no end, octets of no TLS where the server's handshake is due, a silence - each
    /// ends the request, and in .NET's words. A hundred interim answers are none of these.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="how">What it says to a CONNECT.</param>
    /// <param name="outcome">What becomes of the request.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "a head of a megabyte", "HttpRequestException: ConfigurationLimitExceeded")]
    [InlineData(SideBySideHandler.Workers, "a head of a megabyte", "HttpRequestException: ConfigurationLimitExceeded")]
    [InlineData(SideBySideHandler.DotNet, "interim answers without an end", "HttpRequestException: ConfigurationLimitExceeded")]
    [InlineData(SideBySideHandler.Workers, "interim answers without an end", "HttpRequestException: ConfigurationLimitExceeded")]
    [InlineData(SideBySideHandler.DotNet, "a refusal without an end", "HttpRequestException: ProxyTunnelError, status 403")]
    [InlineData(SideBySideHandler.Workers, "a refusal without an end", "HttpRequestException: ProxyTunnelError, status 403")]
    [InlineData(SideBySideHandler.DotNet, "a server of no TLS", "HttpRequestException: SecureConnectionError")]
    [InlineData(SideBySideHandler.Workers, "a server of no TLS", "HttpRequestException: SecureConnectionError")]
    [InlineData(SideBySideHandler.DotNet, "a hundred interim answers", "1.1 200 GET / origin.test ")]
    [InlineData(SideBySideHandler.Workers, "a hundred interim answers", "1.1 200 GET / origin.test ")]
    [InlineData(SideBySideHandler.DotNet, "nothing", nameof(TaskCanceledException))]
    [InlineData(SideBySideHandler.Workers, "nothing", nameof(TaskCanceledException))]
    public async Task HoldsOutAgainstAHostileProxy(SideBySideHandler which, string how, string outcome)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        using var through = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            string thousand = new('x', 1000);
            switch (how)
            {
                case "a head of a megabyte":
                    hop.Send("HTTP/1.1 200 OK\r\n");
                    for (int i = 0; i < 1000; i++)
                    {
                        hop.Send($"X-Field: {thousand}\r\n");
                    }

                    break;
                case "interim answers without an end":
                    string hundred = string.Concat(Enumerable.Repeat("HTTP/1.1 102 Processing\r\n\r\n", 100));
                    for (int i = 0; i < 100_000; i++)
                    {
                        hop.Send(hundred);
                    }

                    break;
                case "a refusal without an end":
                    hop.Send("HTTP/1.1 403 No\r\n\r\n");
                    for (int i = 0; i < 100_000; i++)
                    {
                        hop.Send(thousand);
                    }

                    break;
                case "a server of no TLS":
                    hop.Send("HTTP/1.1 200 OK\r\n\r\nHELLO, I AM NO TLS SERVER");
                    hop.ReadToEnd();
                    break;
                case "a hundred interim answers":
                    for (int i = 0; i < 100; i++)
                    {
                        hop.Send("HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n");
                    }

                    hop.Send("HTTP/1.1 200 OK\r\n\r\n");
                    hop.Relay(origin.Port);
                    break;
                default:
                    hop.ReadToEnd();
                    break;
            }
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root, handler => handler.ConnectTimeout = how == "nothing" ? TimeSpan.FromMilliseconds(300) : TimeSpan.FromSeconds(20));
        long begun = Environment.TickCount64;
        Assert.Equal(outcome, await ProxyCases.AskAsync(client, "https://origin.test/"));
        Assert.InRange(Environment.TickCount64 - begun, how == "nothing" ? 250 : 0, 10_000);
        through.AssertNoFailures();
    }

    /// <summary>
    /// What is inside the exception of a request whose way failed, for a program that looks there: the socket's error, TLS's, the answer's, or a SOCKS server's as an <see cref="IOException"/>, as with .NET's handler. The two places where ours has
    /// one exception more or fewer stand beside each other.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="how">What the proxy does.</param>
    /// <param name="inside">What is inside.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "refuses", "")]
    [InlineData(SideBySideHandler.Workers, "refuses", "")]
    [InlineData(SideBySideHandler.DotNet, "closes", "HttpIOException(ResponseEnded)")]
    [InlineData(SideBySideHandler.Workers, "closes", "HttpIOException(ResponseEnded)")]
    [InlineData(SideBySideHandler.DotNet, "says what is no HTTP", "")]
    [InlineData(SideBySideHandler.Workers, "says what is no HTTP", "HttpIOException(InvalidResponse)")]
    [InlineData(SideBySideHandler.DotNet, "resets", "IOException, SocketException(ConnectionReset)")]
    [InlineData(SideBySideHandler.Workers, "resets", "HttpIOException(ResponseEnded)")]
    [InlineData(SideBySideHandler.DotNet, "is not there", "SocketException(ConnectionRefused)")]
    [InlineData(SideBySideHandler.Workers, "is not there", "SocketException(ConnectionRefused)")]
    [InlineData(SideBySideHandler.DotNet, "is an impostor", "AuthenticationException")]
    [InlineData(SideBySideHandler.Workers, "is an impostor", "AuthenticationException")]
    [InlineData(SideBySideHandler.DotNet, "refuses in SOCKS", "IOException")]
    [InlineData(SideBySideHandler.Workers, "refuses in SOCKS", "IOException")]
    public async Task HasTheCauseInside(SideBySideHandler which, string how, string inside)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["localhost"], rootName: "CN=the proxy's root");
        using var other = new TlsTestPki(["localhost"], rootName: "CN=nobody's root");
        using var through = new ScriptedProxy(hop =>
        {
            if (how == "refuses in SOCKS")
            {
                hop.ReadSocks();
                hop.Send([5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
                return;
            }

            hop.ReadHead();
            switch (how)
            {
                case "refuses":
                    hop.Send("HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n");
                    break;
                case "says what is no HTTP":
                    hop.Send("HELLO, WHO ARE YOU?\r\n\r\n");
                    break;
                case "resets":
                    hop.Reset();
                    break;
            }
        }, how == "is an impostor" ? other.Server : null);
        using HttpClient client = ProxyCases.Trusting(which, ProxyCases.At(how == "is not there" ? ScriptedUpstream.ClosedPort() : through.Port,
            how switch { "is an impostor" => "https", "refuses in SOCKS" => "socks5", _ => "http" }, host: "localhost"), pki.Root);
        var failed = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("https://origin.test/", TestContext.Current.CancellationToken));
        Assert.Equal(inside, ProxyCases.Inside(failed));
    }

    /// <summary>Proxies that are not there, by how a program names them.</summary>
    public static TheoryData<SideBySideHandler, string> Unreachable => Each("http://nobody.invalid:3128 http", "http://nobody.invalid:3128 https", "http://127.0.0.1:CLOSED http", "http://127.0.0.1:CLOSED https", "https://127.0.0.1:CLOSED https");

    /// <summary>A proxy whose name nobody knows, or where nothing listens: what a program hears is the proxy's failure, not the server's, and the server is not reached some other way.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="case">The proxy and the request's scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Unreachable))]
    public async Task FailsWhereNoProxyIs(SideBySideHandler which, string @case)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("directly"));
        string[] words = @case.Replace("CLOSED", $"{ScriptedUpstream.ClosedPort()}", StringComparison.Ordinal).Split(' ');
        using HttpClient client = ProxyCases.Client(which, new WebProxy(new Uri(words[0])));
        string outcome = await ProxyCases.AskAsync(client, $"{words[1]}://127.0.0.1:{origin.Port}/");
        Assert.Equal(words[0].Contains("invalid", StringComparison.Ordinal) ? "HttpRequestException: NameResolutionError" : "HttpRequestException: ConnectionError", outcome);
        Assert.Equal(0, origin.Connections);
    }

    /// <summary>An https proxy proves itself as every server does: by a certificate for its own name from a root that is trusted. One that does not, or speaks no TLS, is not asked for anything.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="how">What is wrong.</param>
    /// <param name="url">The request.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "another root", "https://origin.test/")]
    [InlineData(SideBySideHandler.Workers, "another root", "https://origin.test/")]
    [InlineData(SideBySideHandler.DotNet, "another root", "http://origin.test/")]
    [InlineData(SideBySideHandler.Workers, "another root", "http://origin.test/")]
    [InlineData(SideBySideHandler.DotNet, "another name", "https://origin.test/")]
    [InlineData(SideBySideHandler.Workers, "another name", "https://origin.test/")]
    [InlineData(SideBySideHandler.DotNet, "no TLS", "https://origin.test/")]
    [InlineData(SideBySideHandler.Workers, "no TLS", "https://origin.test/")]
    [InlineData(SideBySideHandler.DotNet, "no TLS", "http://origin.test/")]
    [InlineData(SideBySideHandler.Workers, "no TLS", "http://origin.test/")]
    [InlineData(SideBySideHandler.DotNet, "no word", "https://origin.test/")]
    [InlineData(SideBySideHandler.Workers, "no word", "https://origin.test/")]
    [InlineData(SideBySideHandler.DotNet, "no word", "http://origin.test/")]
    [InlineData(SideBySideHandler.Workers, "no word", "http://origin.test/")]
    public async Task TrustsAnHttpsProxyAsAnyServer(SideBySideHandler which, string how, string url)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["localhost"], rootName: "CN=the proxy's root");
        using var other = new TlsTestPki([how == "another name" ? "origin.test" : "localhost"], [], how == "another root" ? "CN=nobody's root" : "CN=the proxy's root");
        using var through = new ScriptedProxy(how is "no TLS" or "no word"
            ? hop =>
            {
                hop.Read(5);                                                 // (a ClientHello's first octets)
                if (how == "no TLS")
                {
                    hop.Send("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            }
            : ProxyCases.Reading((_, _) => ProxyCases.Ok("told")), how is "no TLS" or "no word" ? null : other.Server);
        using HttpClient client = ProxyCases.Trusting(which, ProxyCases.At(through, "https", host: "localhost"), how == "another name" ? other.Root : pki.Root);
        // (The library has one word for a proxy that closes before a tunnel is open, be it inside its own handshake or in the place of an answer to CONNECT: there the handler says what the second one means.)
        bool ended = which == SideBySideHandler.Workers && how == "no word" && url.StartsWith("https", StringComparison.Ordinal);
        Assert.Equal($"HttpRequestException: {(ended ? "ResponseEnded" : "SecureConnectionError")}", await ProxyCases.AskAsync(client, url));
        Assert.Empty(through.Heads);
    }

    /// <summary>An https proxy that a program names by its address, of either kind, is held to a certificate for that address, and is told no name in the TLS handshake (RFC 6066 3 allows none).</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="host">The address as the program writes it.</param>
    /// <param name="named">Whether its certificate names the address.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "127.0.0.1", true)]
    [InlineData(SideBySideHandler.Workers, "127.0.0.1", true)]
    [InlineData(SideBySideHandler.DotNet, "127.0.0.1", false)]
    [InlineData(SideBySideHandler.Workers, "127.0.0.1", false)]
    [InlineData(SideBySideHandler.DotNet, "[::1]", true)]
    [InlineData(SideBySideHandler.Workers, "[::1]", true)]
    [InlineData(SideBySideHandler.DotNet, "[::1]", false)]
    [InlineData(SideBySideHandler.Workers, "[::1]", false)]
    public async Task TrustsAnHttpsProxyByItsAddress(SideBySideHandler which, string host, bool named)
    {
        Platform.RequireLinuxX64();
        IPAddress address = IPAddress.Parse(host.Trim('[', ']'));
        using var pki = new TlsTestPki(["localhost"], [named ? address : IPAddress.Parse("10.1.2.3")]);
        using var through = new ScriptedProxy(ProxyCases.Reading((_, _) => ProxyCases.Ok("told")), pki.Server, address);
        using HttpClient client = ProxyCases.Trusting(which, ProxyCases.At(through, "https", host: host), pki.Root);
        Assert.Equal(named ? "1.1 200 told" : "HttpRequestException: SecureConnectionError", await ProxyCases.AskAsync(client, "http://origin.test/"));
        if (named)
        {
            Assert.Equal([""], through.ServerNames);
        }
    }

    /// <summary>A proxy may have an IPv6 address, whatever the servers behind it have.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "http")]
    [InlineData(SideBySideHandler.Workers, "http")]
    [InlineData(SideBySideHandler.DotNet, "socks5")]
    [InlineData(SideBySideHandler.Workers, "socks5")]
    public async Task ReachesAProxyOverIPv6(SideBySideHandler which, string scheme)
    {
        Platform.RequireLinuxX64();
        using var through = new RawUpstream((socket, _) =>
        {
            byte[] room = new byte[100];
            if (scheme == "socks5")
            {
                socket.Receive(room);                                       // (the greeting, and then the request: each comes whole, for each is one write that waits for its answer)
                socket.Send([5, 0]);
                socket.Receive(room);
                socket.Send([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
            }

            string head = RawUpstream.ReadHead(socket).Head;
            socket.Send(Encoding.Latin1.GetBytes(ProxyCases.Ok(head.Split(' ')[1])));
            RawUpstream.WaitForClose(socket);
        }, IPAddress.IPv6Loopback);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through.Port, scheme, host: "[::1]"));
        Assert.Equal($"1.1 200 {(scheme == "http" ? "http://10.1.2.3/a" : "/a")}", await ProxyCases.AskAsync(client, "http://10.1.2.3/a"));
        Assert.Equal(1, through.Connections);
    }

    /// <summary>The server at a tunnel's end is judged as without a proxy: the proxy cannot put itself, or anyone, in its place.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task JudgesTheServerInsideTheTunnel(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using var other = new TlsTestPki(["another.test"], rootName: "CN=HttpAsm C1 test root");
        using TlsOrigin impostor = ProxyCases.Https(other);
        using ScriptedProxy through = ScriptedProxy.Tunnels(impostor.Port);
        using HttpClient client = ProxyCases.Trusting(which, ProxyCases.At(through), pki.Root);
        Assert.Equal("HttpRequestException: SecureConnectionError", await ProxyCases.AskAsync(client, "https://origin.test/"));
        Assert.Single(through.Heads);
    }

    /// <summary>One server through two proxies and directly: each way has connections of its own, whatever order they are taken in.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task KeepsTheWaysApart(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki(["localhost"]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        using ScriptedProxy one = ScriptedProxy.Tunnels(origin.Port), two = ScriptedProxy.Tunnels(origin.Port);
        var proxy = new AskedProxy(uri => uri.AbsolutePath switch { "/one" => new Uri($"http://127.0.0.1:{one.Port}"), "/two" => new Uri($"http://127.0.0.1:{two.Port}"), _ => null });
        using HttpClient client = ProxyCases.Client(which, proxy, pki.Root);
        for (int i = 0; i < 2; i++)
        {
            foreach (string path in new[] { "/one", "/direct", "/two" })
            {
                Assert.Equal($"GET {path} localhost:{origin.Port} ", await client.GetStringAsync($"https://localhost:{origin.Port}{path}", ct));
            }
        }

        Assert.Equal((1, 1, 3), (one.Connections, two.Connections, origin.Connections));
    }

    /// <summary>A synchronous send goes the same ways.</summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Both))]
    public async Task SendsSynchronouslyToo(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        using var through = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                if (head.StartsWith("CONNECT", StringComparison.Ordinal))
                {
                    hop.Send("HTTP/1.1 200 OK\r\n\r\n");
                    hop.Relay(origin.Port);
                    return;
                }

                hop.Send(ProxyCases.Ok(head.Split(' ')[1]));
            }
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root);
        Assert.Equal(("http://origin.test/", "GET / origin.test "), await Task.Run(() => (Get("http://origin.test/"), Get("https://origin.test/")), TestContext.Current.CancellationToken));

        string Get(string url)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, url);
            using HttpResponseMessage response = client.Send(request, TestContext.Current.CancellationToken);
            using var reader = new StreamReader(response.Content.ReadAsStream(TestContext.Current.CancellationToken));
            return reader.ReadToEnd();
        }
    }

    /// <summary>Where a request can be waiting on its way through a proxy.</summary>
    public static TheoryData<SideBySideHandler, string> Waits => Each("for CONNECT's answer", "for the server's TLS", "for the answer", "for the answer in the tunnel", "for the rest of the content");

    /// <summary>A request that is cancelled while it waits, wherever that is, ends at once and as a cancellation; the handler goes on, and what is disposed leaves no connection behind. (.NET's handler goes on with a dial that nobody waits
    /// for, for five seconds; that is not waited for here.)</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="where">Where it waits.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Waits))]
    public async Task EndsARequestThatWaitsBehindAProxy(SideBySideHandler which, string where)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki(["origin.test"]);
        using var waiting = new SemaphoreSlim(0);
        int open = 0, requests = 0;
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is not null)
            {
                if (Interlocked.Increment(ref requests) == 1 && where == "for the answer in the tunnel")
                {
                    waiting.Release();
                    continue;
                }

                TlsOrigin.Answer(connection.Stream, "ok"u8.ToArray());
            }
        });
        int calls = 0;
        using var through = new ScriptedProxy(hop =>
        {
            Interlocked.Increment(ref open);
            try
            {
                while (hop.ReadHead() is { } head)
                {
                    bool first = Interlocked.Increment(ref calls) == 1;
                    if (head.StartsWith("CONNECT", StringComparison.Ordinal))
                    {
                        if (first && where == "for CONNECT's answer")
                        {
                            waiting.Release();
                            hop.ReadToEnd();
                            return;
                        }

                        hop.Send("HTTP/1.1 200 OK\r\n\r\n");
                        if (first && where == "for the server's TLS")
                        {
                            waiting.Release();
                            hop.ReadToEnd();
                            return;
                        }

                        hop.Relay(origin.Port);
                        return;
                    }

                    if (first)
                    {
                        if (where == "for the rest of the content")
                        {
                            hop.Send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nthis much");
                        }

                        waiting.Release();
                        hop.ReadToEnd();
                        return;
                    }

                    hop.Send(ProxyCases.Ok("ok"));
                }
            }
            finally
            {
                Interlocked.Decrement(ref open);
            }
        });
        string url = where is "for the answer" or "for the rest of the content" ? "http://origin.test/" : "https://origin.test/";
        using (HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root))
        {
            using var cancel = new CancellationTokenSource();
            Task<string> sending = client.GetStringAsync(url, cancel.Token);
            Assert.True(await waiting.WaitAsync(10_000, ct), "the request never came to where it should wait");
            await Task.Delay(50, ct);
            Assert.False(sending.IsCompleted);
            long begun = Environment.TickCount64;
            await cancel.CancelAsync();
            var cancelled = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
            Assert.Equal(cancel.Token, cancelled.CancellationToken);
            Assert.InRange(Environment.TickCount64 - begun, 0, 2_000);
            Assert.Equal("ok", await client.GetStringAsync(url, ct));
        }

        if (which != SideBySideHandler.DotNet)
        {
            await ProxyCases.UntilAsync(() => Volatile.Read(ref open) == 0, "every connection to the proxy closed");
        }

        through.AssertNoFailures();
    }

    /// <summary>A handler disposed while a request waits for its tunnel: the request ends, and so does the connection to the proxy, at once.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EndsItsTunnelsWhenItGoes()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var asked = new SemaphoreSlim(0);
        using var closed = new SemaphoreSlim(0);
        using var through = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            asked.Release();
            try
            {
                hop.ReadToEnd();
            }
            finally
            {
                closed.Release();
            }
        });
        HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(through));
        Task<string> sending = client.GetStringAsync("https://origin.test/", ct);
        Assert.True(await asked.WaitAsync(10_000, ct), "no CONNECT came");
        client.Dispose();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending.WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.True(await closed.WaitAsync(10_000, ct), "the connection to the proxy stayed");
    }

    /// <summary>
    /// The blocking engine goes through no proxy. It refuses the request, in words that name the proxy, the server and both ways out, and sends nothing anywhere - to the server directly least of all, which the program or its machine's settings
    /// ruled out. Without a proxy it goes on as ever.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task IsRefusedByTheBlockingEngine()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("directly"));
        using var through = new ScriptedProxy(ProxyCases.Reading((_, _) => ProxyCases.Ok("through")));
        var proxy = new AskedProxy(_ => new Uri($"http://me:secret@127.0.0.1:{through.Port}"), uri => uri.AbsolutePath == "/bypassed");
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Blocking, proxy);
        var refused = await Assert.ThrowsAsync<NotSupportedException>(() => client.GetStringAsync($"http://127.0.0.1:{origin.Port}/", ct));
        Assert.Contains($"http://127.0.0.1:{origin.Port} is behind the proxy http://127.0.0.1:{through.Port},", refused.Message, StringComparison.Ordinal);
        Assert.Contains("HttpAsmClientEngine.Workers", refused.Message, StringComparison.Ordinal);
        Assert.Contains("HttpAsmClientOptions.Proxy to null", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", refused.ToString(), StringComparison.Ordinal);
        Assert.Equal((0, 0), (origin.Connections, through.Connections));
        Assert.Equal("directly", await client.GetStringAsync($"http://127.0.0.1:{origin.Port}/bypassed", ct));
    }

    /// <summary>Failures name the proxy and the server, and say what to do - those of the way and those of what went over it -; none shows what the proxy's address says of a user.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task NamesTheProxyInItsWords()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki(["another.test"]);
        using TlsOrigin impostor = ProxyCases.Https(pki);
        using var through = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                if (head.StartsWith("CONNECT impostor.test:443 ", StringComparison.Ordinal))
                {
                    hop.Send("HTTP/1.1 200 OK\r\n\r\n");
                    hop.Relay(impostor.Port);
                    return;
                }

                if (head.StartsWith("GET ", StringComparison.Ordinal))
                {
                    return;                                                 // no answer: the connection ends
                }

                hop.Send("HTTP/1.1 407 No\r\nContent-Length: 0\r\n\r\n");
            }
        });
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, new AskedProxy(uri => new Uri($"http://me:secret@127.0.0.1:{(uri.Host == "elsewhere.test" ? ScriptedUpstream.ClosedPort() : through.Port)}")));
        var over = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("https://impostor.test/", ct));
        Assert.Contains($"failed the request to impostor.test:443 through the proxy http://127.0.0.1:{through.Port}: HttpAsm's TLS client refused the server", over.Message, StringComparison.Ordinal);
        var ended = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("http://origin.test/", ct));
        Assert.Contains($"failed the request to origin.test through the proxy http://127.0.0.1:{through.Port}: the connection was reset", ended.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", over.ToString() + ended, StringComparison.Ordinal);
        var refused = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("https://origin.test/", ct));
        Assert.Contains($"to origin.test:443 through the proxy http://127.0.0.1:{through.Port}: it wants to know who asks (407 Proxy Authentication Required)", refused.Message, StringComparison.Ordinal);
        Assert.Contains("DefaultProxyCredentials", refused.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", refused.ToString(), StringComparison.Ordinal);
        var closed = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("http://elsewhere.test/", ct));
        Assert.Contains("connection refused (ECONNREFUSED)", closed.Message, StringComparison.Ordinal);
        Assert.Contains("through the proxy http://127.0.0.1:", closed.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", closed.ToString(), StringComparison.Ordinal);
    }

    /// <summary>
    /// A name is looked up once, and again after a request that failed, whether its way was refused or its time passed: the name of what is dialled, the server's or the proxy's. The server's own is looked up behind no proxy but one of SOCKS 4.
    /// </summary>
    /// <param name="scheme">The proxy's scheme; "" for none.</param>
    /// <param name="silent">Whether the dial meets a listener that says nothing until the time for it has passed; else nobody listens.</param>
    /// <param name="looked">The names that each request looks up, in their order.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("", false, "origin.test")]
    [InlineData("", true, "origin.test")]
    [InlineData("http", false, "proxy.test")]
    [InlineData("http", true, "proxy.test")]
    [InlineData("socks5", false, "proxy.test")]
    [InlineData("socks4", true, "proxy.test origin.test")]
    public async Task LooksANameUpAgainAfterAFailure(string scheme, bool silent, string looked)
    {
        Platform.RequireLinuxX64();
        using var listener = new ScriptedProxy(hop => hop.ReadToEnd());
        int port = silent ? listener.Port : ScriptedUpstream.ClosedPort();
        var names = new ConcurrentQueue<string>();
        var resolver = new HostResolver((name, _) =>
        {
            names.Enqueue(name);
            return Task.FromResult<IPAddress[]>([IPAddress.Loopback]);
        });
        using var engine = new WorkersEngine(new HttpAsmClientOptions { Workers = 1, ConnectTimeout = silent ? TimeSpan.FromMilliseconds(200) : TimeSpan.FromSeconds(20) }.Clone(), resolver);
        using var stage = new HttpConnectionHandler(engine, resolver, scheme.Length == 0 ? null : ProxyCases.At(port, scheme, host: "proxy.test"), null);
        for (int time = 1; time <= 3; time++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://origin.test:{port}/");
            Exception failed = await Assert.ThrowsAnyAsync<Exception>(() => stage.SendAsync(request, async: true, TestContext.Current.CancellationToken).AsTask());
            Assert.Equal(silent ? typeof(TaskCanceledException) : typeof(HttpRequestException), failed.GetType());
            Assert.Equal(string.Join(' ', Enumerable.Repeat(looked, time)), string.Join(' ', names));
        }
    }

    /// <summary>
    /// A handler whose program set no proxy takes the system's, which .NET reads out of the environment once in a process: so this runs in one of its own. http_proxy is for http, https_proxy for https, no_proxy for neither; and a proxy set to
    /// null is none, whatever the environment says.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task FindsTheSystemsProxyInTheEnvironment()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        if (await ProxyChild.RunsElsewhereAsync(typeof(HttpClientProxyTests), nameof(FindsTheSystemsProxyInTheEnvironment)))
        {
            return;
        }

        using var pki = new TlsTestPki(["origin.test"]);
        using TlsOrigin origin = ProxyCases.Https(pki);
        using var direct = new ScriptedUpstream(_ => UpstreamReply.Ok("directly"));
        using var http = new ScriptedProxy(ProxyCases.Reading((head, _) => ProxyCases.Ok(head.Split(' ')[1])));
        using ScriptedProxy https = ScriptedProxy.Tunnels(origin.Port);
        Environment.SetEnvironmentVariable("http_proxy", $"http://127.0.0.1:{http.Port}");
        Environment.SetEnvironmentVariable("https_proxy", $"http://127.0.0.1:{https.Port}");
        Environment.SetEnvironmentVariable("no_proxy", "127.0.0.1");
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using HttpClient client = SideBySide.Client(which, root: pki.Root);
            Assert.Equal("http://origin.test/", await client.GetStringAsync("http://origin.test/", ct));
            Assert.Equal("GET / origin.test ", await client.GetStringAsync("https://origin.test/", ct));
            Assert.Equal("directly", await client.GetStringAsync($"http://127.0.0.1:{direct.Port}/", ct));
            using HttpClient without = SideBySide.Client(which, handler => handler.UseProxy = false);
            Assert.Equal("HttpRequestException: NameResolutionError", await ProxyCases.AskAsync(without, "http://origin.test/"));
        }

        Assert.Equal((2, 2, 2), (http.Connections, https.Connections, direct.Connections));
        using HttpClient blocking = SideBySide.Client(SideBySideHandler.Blocking);
        Assert.Equal("directly", await blocking.GetStringAsync($"http://127.0.0.1:{direct.Port}/", ct));
        Assert.Equal("NotSupportedException", await ProxyCases.AskAsync(blocking, "http://origin.test/"));
    }
}

/// <summary>
/// (M5's client, C5) A test that runs in a process of its own, for what a process says once: its environment's proxy, which .NET reads at the first look. The test calls <see cref="RunsElsewhereAsync"/> first; there it starts the tests' own
/// program again with that one test, and in the child it goes on.
/// </summary>
internal static class ProxyChild
{
    /// <summary>What tells the child that it is one, and which case of its test it is there for.</summary>
    private const string Mark = "HTTPASM_TESTS_PROXY_CHILD";

    /// <summary>In a child, the case it is there for; null in the process that runs all the tests.</summary>
    internal static string? Case => Environment.GetEnvironmentVariable(Mark);

    /// <summary>Runs a test in a child of its own, unless this is the child.</summary>
    /// <param name="type">The test's class.</param>
    /// <param name="method">The test's method: the child runs all its rows, and each asks <see cref="Case"/> whether it is the one.</param>
    /// <param name="only">The case, for a method that has several.</param>
    /// <param name="tests">How many rows the method has.</param>
    /// <param name="runtime">A setting of .NET's own for the child, "DOTNET_name=value"; null: none.</param>
    /// <returns>True: it ran there, and passed; the caller is done. False: this is the child, and the test goes on.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">It failed there; the message has what it said.</exception>
    internal static async Task<bool> RunsElsewhereAsync(Type type, string method, string only = "the one", int tests = 1, string? runtime = null)
    {
        if (Case is not null)
        {
            return false;
        }

        CancellationToken ct = TestContext.Current.CancellationToken;
        string host = Environment.ProcessPath!;
        string[] assembly = Path.GetFileNameWithoutExtension(host) == "dotnet" ? [type.Assembly.Location] : [];                     // (else the tests' own executable)
        var start = new ProcessStartInfo(host, [.. assembly, "-method", $"{type.FullName}.{method}"]) { RedirectStandardOutput = true, RedirectStandardError = true, Environment = { [Mark] = only } };
        foreach (string variable in new[] { "http_proxy", "https_proxy", "all_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "GATEWAY_INTERFACE" })
        {
            start.Environment.Remove(variable);
        }

        if (runtime?.Split('=', 2) is { } setting)
        {
            start.Environment[setting[0]] = setting[1];
        }

        using Process child = Process.Start(start)!;
        Task<string> complaints = child.StandardError.ReadToEndAsync(ct);
        string said = await child.StandardOutput.ReadToEndAsync(ct);
        await child.WaitForExitAsync(ct);
        Assert.True(child.ExitCode == 0 && said.Contains($"Total: {tests}, Errors: 0, Failed: 0, Skipped: 0", StringComparison.Ordinal), $"exit {child.ExitCode}\n{said}\n{await complaints}");
        return true;
    }
}
