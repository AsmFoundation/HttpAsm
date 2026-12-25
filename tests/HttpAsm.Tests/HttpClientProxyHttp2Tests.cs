using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HttpAsm.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Which protocol a request speaks where a proxy stands between: HTTP/2 in a tunnel, chosen by the server as without a proxy, or known to it beforehand; HTTP/3 never, whatever the request asks for. Both handlers run each case,
/// against ASP.NET Core's Kestrel behind the scripted proxies.
/// </summary>
/// <remarks>In the collection of the tests that make upstreams of one worker, as the handler's are for HTTP/2: they run in turn.</remarks>
[Collection(nameof(OneWorkerCollection))]
public sealed class HttpClientProxyHttp2Tests
{
    /// <summary>A Kestrel server on 127.0.0.1.</summary>
    /// <param name="App">The application.</param>
    /// <param name="Port">Its port.</param>
    private sealed record Server(WebApplication App, int Port) : IAsyncDisposable
    {
        /// <summary>Stops it.</summary>
        /// <returns>The work.</returns>
        public async ValueTask DisposeAsync()
        {
            await App.StopAsync();
            await App.DisposeAsync();
        }
    }

    /// <summary>Kestrel with these protocols: GET / says the protocol and the authority it was asked in; POST / the protocol, and its content's length and hash.</summary>
    /// <param name="protocols">The protocols.</param>
    /// <param name="certificate">Its certificate, or null: in the clear.</param>
    /// <returns>It, running.</returns>
    private static async Task<Server> ServeAsync(HttpProtocols protocols, X509Certificate2? certificate)
    {
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(kestrel => kestrel.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = protocols;
            if (certificate is not null)
            {
                listen.UseHttps(certificate);
            }
        }));
        builder.Logging.ClearProviders();
        WebApplication app = builder.Build();
        app.MapGet("/", (HttpContext context) => $"{context.Request.Protocol} {context.Request.Scheme} {context.Request.Host}");
        app.MapPost("/", async (HttpContext context) =>
        {
            using var copy = new MemoryStream();
            await context.Request.Body.CopyToAsync(copy, context.RequestAborted);
            await context.Response.WriteAsync($"{context.Request.Protocol} {copy.Length} {Convert.ToHexString(SHA256.HashData(copy.ToArray()))}", context.RequestAborted);
        });
        await app.StartAsync(TestContext.Current.CancellationToken);
        int port = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()).Port;
        return new Server(app, port);
    }

    /// <summary>A proxy that opens every tunnel to one origin, CONNECT's or SOCKS 5's.</summary>
    /// <param name="scheme">http or socks5.</param>
    /// <param name="origin">The origin's port.</param>
    /// <returns>It.</returns>
    private static ScriptedProxy Tunnels(string scheme, int origin) => scheme == "http" ? ScriptedProxy.Tunnels(origin) : new ScriptedProxy(hop =>
    {
        hop.GrantSocks(hop.ReadSocks());
        hop.Relay(origin);
    });

    /// <summary>
    /// Every version and policy, to an https server that speaks HTTP/2 and 1.1 and to one that speaks 1.1 alone: what is spoken is what .NET's handler speaks. HTTP/3 is out behind a proxy: a request that may go lower goes lower - at once, with no
    /// race for it -, and one that may not fails for its version, before the proxy is asked for anything.
    /// </summary>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http")]
    [InlineData("socks5")]
    public async Task SpeaksWhatTheServerChooses(string scheme)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        await using Server both = await ServeAsync(HttpProtocols.Http1AndHttp2, pki.Server), old = await ServeAsync(HttpProtocols.Http1, pki.Server);
        const string Two = "2.0 200 HTTP/2 https origin.test", One = "1.1 200 HTTP/1.1 https origin.test", Version = "HttpRequestException: VersionNegotiationError", Tls = "HttpRequestException: SecureConnectionError";
        (string Version, HttpVersionPolicy Policy, string Both, string Old)[] cases =
        [
            ("1.0", HttpVersionPolicy.RequestVersionOrLower, One, One),
            ("1.1", HttpVersionPolicy.RequestVersionOrLower, One, One),
            ("1.1", HttpVersionPolicy.RequestVersionExact, One, One),
            ("1.1", HttpVersionPolicy.RequestVersionOrHigher, Two, One),
            ("2.0", HttpVersionPolicy.RequestVersionOrLower, Two, One),
            ("2.0", HttpVersionPolicy.RequestVersionExact, Two, Tls),
            ("2.0", HttpVersionPolicy.RequestVersionOrHigher, Two, Tls),
            ("3.0", HttpVersionPolicy.RequestVersionOrLower, Two, One),
            ("3.0", HttpVersionPolicy.RequestVersionExact, Version, Version),
            ("3.0", HttpVersionPolicy.RequestVersionOrHigher, Version, Version),
        ];
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            foreach ((string version, HttpVersionPolicy policy, string toBoth, string toOld) in cases)
            {
                foreach ((Server server, string due) in new[] { (both, toBoth), (old, toOld) })
                {
                    using ScriptedProxy through = Tunnels(scheme, server.Port);
                    using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, scheme), pki.Root);
                    string got = await ProxyCases.AskAsync(client, "https://origin.test/", version, policy);
                    if (version == "1.0")
                    {
                        got = got.Replace("HTTP/1.0", "HTTP/1.1", StringComparison.Ordinal);        // (.NET's says 1.0 in its request-line, ours 1.1)
                    }

                    string asked = $"{which}, HTTP/{version} {policy}, {(server == both ? "HTTP/2 and 1.1" : "1.1 alone")}";
                    Assert.True(due == got, $"{asked}: due {due}, got {got}");
                    // One connection serves the request, whatever the server chose on it. On a busy machine .NET's handler dials a second one at times when it has to go down to HTTP/1.1 (in 1 of 120 runs on the lab, and once in CI).
                    int connections = through.Connections, most = which == SideBySideHandler.DotNet && got == One ? 2 : 1;
                    Assert.True(due == Version ? connections == 0 : connections >= 1 && connections <= most, $"{asked}: {connections} connections to the proxy");
                    through.AssertNoFailures();
                }
            }
        }
    }

    /// <summary>
    /// HTTP/2 in the clear, which the program must know its server to speak: through SOCKS as without a proxy; through an HTTP proxy, which reads HTTP/1.1 alone, in a tunnel by CONNECT. There .NET's handler gives up
    /// (<see cref="HttpRequestError.VersionNegotiationError"/>), where gRPC's clients of other languages do as ours. A request that may go lower goes as HTTP/1.1, for the proxy to read.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <param name="policy">The request's policy: exactly 2.0, or no lower.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "socks5", HttpVersionPolicy.RequestVersionExact)]
    [InlineData(SideBySideHandler.Workers, "socks5", HttpVersionPolicy.RequestVersionExact)]
    [InlineData(SideBySideHandler.DotNet, "http", HttpVersionPolicy.RequestVersionExact)]
    [InlineData(SideBySideHandler.Workers, "http", HttpVersionPolicy.RequestVersionExact)]
    [InlineData(SideBySideHandler.DotNet, "http", HttpVersionPolicy.RequestVersionOrHigher)]
    [InlineData(SideBySideHandler.Workers, "http", HttpVersionPolicy.RequestVersionOrHigher)]
    public async Task CarriesHttp2InTheClearThroughATunnel(SideBySideHandler which, string scheme, HttpVersionPolicy policy)
    {
        Platform.RequireLinuxX64();
        await using Server server = await ServeAsync(HttpProtocols.Http2, null);
        using ScriptedProxy through = Tunnels(scheme, server.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, scheme));
        bool fails = which == SideBySideHandler.DotNet && scheme == "http";
        Assert.Equal(fails ? "HttpRequestException: VersionNegotiationError" : "2.0 200 HTTP/2 http origin.test:8080", await ProxyCases.AskAsync(client, "http://origin.test:8080/", "2.0", policy));
        if (scheme == "http" && !fails)
        {
            Assert.Equal("CONNECT origin.test:8080 HTTP/1.1 | host: origin.test:8080", ProxyCases.Text(Assert.Single(through.Heads)));
        }

        Assert.Equal(fails ? 0 : 1, through.Connections);
        through.AssertNoFailures();
    }

    /// <summary>Where a lower version may do, a request in the clear is one that an HTTP proxy reads, in HTTP/1.1.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="version">The request's version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "2.0")]
    [InlineData(SideBySideHandler.Workers, "2.0")]
    [InlineData(SideBySideHandler.DotNet, "3.0")]
    [InlineData(SideBySideHandler.Workers, "3.0")]
    public async Task HandsARequestThatMayGoLowerToTheProxy(SideBySideHandler which, string version)
    {
        Platform.RequireLinuxX64();
        using var through = new ScriptedProxy(ProxyCases.Reading((_, _) => ProxyCases.Ok("ok")));
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through));
        Assert.Equal("1.1 200 ok", await ProxyCases.AskAsync(client, "http://origin.test/", version));
        Assert.Equal("GET http://origin.test/ HTTP/1.1 | host: origin.test", ProxyCases.Text(Assert.Single(through.Heads)));
    }

    /// <summary>Many requests at once share one connection of HTTP/2 in one tunnel, contents and all: the proxy is asked once.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">The proxy's scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "http")]
    [InlineData(SideBySideHandler.Workers, "http")]
    [InlineData(SideBySideHandler.DotNet, "socks5")]
    [InlineData(SideBySideHandler.Workers, "socks5")]
    public async Task SharesOneTunnelAmongRequests(SideBySideHandler which, string scheme)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        await using Server server = await ServeAsync(HttpProtocols.Http1AndHttp2, pki.Server);
        using ScriptedProxy through = Tunnels(scheme, server.Port);
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through, scheme), pki.Root, ours: options => options.Workers = 4);
        byte[] content = UpstreamH2Tests.Pattern(200_000);
        string due = $"2.0 200 HTTP/2 {content.Length} {Convert.ToHexString(SHA256.HashData(content))}";
        string[] answers = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => ProxyCases.AskAsync(client, "https://origin.test/", "2.0", HttpVersionPolicy.RequestVersionExact, new ByteArrayContent(content))));
        Assert.All(answers, answer => Assert.Equal(due, answer));
        Assert.Equal(1, through.Connections);
        through.AssertNoFailures();
    }

    /// <summary>
    /// A way that comes to nothing holds nobody for good. Where the proxy says nothing to the CONNECT, or the server nothing to the TLS hello in the tunnel, the request that began it is given up by its program sooner or later, and one that
    /// comes after gets its answer over a way of its own. (.NET's handler ends an attempt five seconds after the request that began it was over.)
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="opens">Whether the first tunnel opens, with nobody who speaks at its other end.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, true)]
    public async Task BeginsAnewWhereAWayCameToNothing(SideBySideHandler which, bool opens)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["origin.test"]);
        await using Server server = await ServeAsync(HttpProtocols.Http1AndHttp2, pki.Server);
        using var through = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            if (hop.Number > 1 || opens)
            {
                hop.Send("HTTP/1.1 200 OK\r\n\r\n");
            }

            if (hop.Number == 1)
            {
                hop.Socket.ReceiveTimeout = 0;                              // (silent for as long as it takes the client to go)
                hop.ReadToEnd();
                return;
            }

            hop.Relay(server.Port);
        });
        using HttpClient client = ProxyCases.Client(which, ProxyCases.At(through), pki.Root);
        using (var soon = new CancellationTokenSource(500))
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, "https://origin.test/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.SendAsync(request, soon.Token));
        }

        Assert.Equal("2.0 200 HTTP/2 https origin.test", await ProxyCases.AskAsync(client, "https://origin.test/", "2.0", HttpVersionPolicy.RequestVersionExact));
        Assert.Equal(2, through.Connections);
        through.AssertNoFailures();
    }

    /// <summary>
    /// Behind a proxy no server's word about its HTTP/3 is listened to (RFC 7838 leaves that to the client): the requests after an answer with Alt-Svc go as the ones before, and nothing goes past the proxy.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesPastNoProxyForHttp3()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["localhost"]);
        using var http3 = new HttpClientHttp3Tests.Http3Origin(pki, exchange => exchange.Respond(200, "past the proxy"));
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            while (TlsOrigin.ReadHead(connection.Stream) is not null)
            {
                connection.Stream.Write(System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nAlt-Svc: h3=\":{http3.Port}\"; ma=3600\r\nContent-Length: 2\r\n\r\nok"));
            }
        });
        using ScriptedProxy through = ScriptedProxy.Tunnels(origin.Port);
        using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(through), pki.Root);
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal("1.1 200 ok", await ProxyCases.AskAsync(client, $"https://localhost:{http3.Port}/", "3.0"));
            await Task.Delay(20, TestContext.Current.CancellationToken);
        }

        through.AssertNoFailures();
    }
}
