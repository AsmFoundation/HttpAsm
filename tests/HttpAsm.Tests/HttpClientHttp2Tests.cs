using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C3c step 1) HTTP/2 through HttpAsmHandler's workers engine: a request's version and policy choose its
/// protocol as .NET's SocketsHttpHandler does - checked case by case beside SocketsHttpHandler itself, against ASP.NET
/// Core's Kestrel over TLS (HTTP/1.1 and HTTP/2 by ALPN: an independent HTTP/2 and TLS) and the library's own server in
/// the clear (HTTP/1.1 and HTTP/2 by prior knowledge on one port) -, HttpResponseMessage.Version is the answer's own,
/// and over HTTP/2 the handler streams answers, uploads, expects 100 (Continue) and multiplexes many requests on one
/// connection. The blocking engine speaks HTTP/1.1 alone: a request that may go lower goes as HTTP/1.1 there, one that
/// must be HTTP/2 or HTTP/3 is refused. (HTTP/3 itself: <see cref="HttpClientHttp3Tests"/>; no origin here has it.)
/// (C3c step 2) .NET's HTTP/2 options act as in SocketsHttpHandler,
/// beside it against the same raw origin (<see cref="RawH2Origin"/>): the keep-alive ping after the delay's silence,
/// none by default, a connection broken when its ping goes unanswered, and more connections past the server's stream
/// limit only with EnableMultipleHttp2Connections.
/// </summary>
[Collection(nameof(OneWorkerCollection))]          // (C3e) its handler's HTTP/2 upstreams are ONE_WORKER ones by default
public sealed class HttpClientHttp2Tests
{
    /// <summary>A Kestrel server on 127.0.0.1 (its own port), and the protocol of every request it served.</summary>
    /// <param name="App">The application (stop and dispose it).</param>
    /// <param name="Port">Its port.</param>
    /// <param name="Connections">Each request's connection id, for the multiplexing's count.</param>
    private sealed record KestrelOrigin(WebApplication App, int Port, ConcurrentBag<string> Connections) : IAsyncDisposable
    {
        /// <summary>Stops the server and disposes it.</summary>
        /// <returns>The work.</returns>
        public async ValueTask DisposeAsync()
        {
            await App.StopAsync();
            await App.DisposeAsync();
        }
    }

    /// <summary>
    /// Kestrel on 127.0.0.1 with these protocols, over TLS with the certificate when one is given: GET /protocol answers
    /// the request's protocol ("HTTP/1.1", "HTTP/2"); POST /echo answers its protocol, the body's length and SHA-256;
    /// GET /big streams 1 MiB in 64 KiB writes, flushed one by one.
    /// </summary>
    /// <param name="protocols">The protocols the endpoint takes.</param>
    /// <param name="certificate">The server's certificate with its key, or null for the clear.</param>
    /// <param name="ct">Cancels the start.</param>
    /// <returns>The running origin.</returns>
    private static async Task<KestrelOrigin> Kestrel(HttpProtocols protocols, X509Certificate2? certificate, CancellationToken ct)
    {
        var connections = new ConcurrentBag<string>();
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, OriginPorts.Free(), listen =>    // (HTTP/3 may be raced there: C4d)
        {
            listen.Protocols = protocols;
            if (certificate is not null)
            {
                listen.UseHttps(certificate);
            }
        }));
        builder.Logging.ClearProviders();
        var app = builder.Build();
        app.MapGet("/protocol", (HttpContext context) =>
        {
            connections.Add(context.Connection.Id);
            return context.Request.Protocol;
        });
        app.MapPost("/echo", async (HttpContext context) =>
        {
            using var copy = new MemoryStream();
            await context.Request.Body.CopyToAsync(copy, context.RequestAborted);
            byte[] body = copy.ToArray();
            await context.Response.WriteAsync($"{context.Request.Protocol} {body.Length}|{Convert.ToHexString(SHA256.HashData(body))}", context.RequestAborted);
        });
        app.MapGet("/big", async (HttpContext context) =>
        {
            context.Response.Headers["x-protocol"] = context.Request.Protocol;
            byte[] piece = UpstreamH2Tests.Pattern(64 * 1024);
            for (int i = 0; i < 16; i++)
            {
                await context.Response.Body.WriteAsync(piece, context.RequestAborted);
                await context.Response.Body.FlushAsync(context.RequestAborted);
            }
        });
        await app.StartAsync(ct);
        int port = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()).Port;
        return new KestrelOrigin(app, port, connections);
    }

    /// <summary>HttpAsmHandler trusting the test root, one worker, the engine given.</summary>
    /// <param name="root">The root its TLS trusts.</param>
    /// <param name="engine">The engine.</param>
    /// <returns>The client (dispose it).</returns>
    private static HttpClient Ours(X509Certificate2 root, HttpAsmClientEngine engine = HttpAsmClientEngine.Workers) =>
        new(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Engine = engine,
            Workers = 1,
            Tls = new HttpAsmTlsOptions { TrustedRoots = [root] },
        }));

    /// <summary>.NET's own handler, the reference: it accepts the test server's certificate (the test's PKI is no
    /// system anchor).</summary>
    /// <returns>The client (dispose it).</returns>
    private static HttpClient Theirs() =>
        new(new SocketsHttpHandler
        {
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        });

    /// <summary>A GET of /protocol with this version and policy: the answer's version and body, or the exception's
    /// type.</summary>
    /// <param name="client">The client.</param>
    /// <param name="url">The URL.</param>
    /// <param name="version">The request's version.</param>
    /// <param name="policy">Its policy.</param>
    /// <returns>"version body", or the exception's type name.</returns>
    private static async Task<string> Probe(HttpClient client, string url, Version version, HttpVersionPolicy policy)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url) { Version = version, VersionPolicy = policy };
        try
        {
            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            return $"{response.Version} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";
        }
        catch (Exception e) when (e is HttpRequestException or NotSupportedException)
        {
            return e.GetType().Name;
        }
    }

    /// <summary>
    /// Over https (Kestrel: HTTP/1.1 and HTTP/2 by ALPN) each version and policy is carried as SocketsHttpHandler carries
    /// it, and the answer's version says so: 1.x under OrLower or Exact HTTP/1.1, under OrHigher HTTP/2; 2.0 under any
    /// policy HTTP/2; 3.0 under OrLower HTTP/2, for this server has no HTTP/3. The server's own word (its request's
    /// protocol) agrees with the version.
    /// </summary>
    /// <param name="major">The request's major version.</param>
    /// <param name="policy">Its policy.</param>
    /// <param name="expected">The answer's version and the server's protocol.</param>
    [Theory]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrLower, "1.1 HTTP/1.1")]
    [InlineData(1, HttpVersionPolicy.RequestVersionExact, "1.1 HTTP/1.1")]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrHigher, "2.0 HTTP/2")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrLower, "2.0 HTTP/2")]
    [InlineData(2, HttpVersionPolicy.RequestVersionExact, "2.0 HTTP/2")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrHigher, "2.0 HTTP/2")]
    [InlineData(3, HttpVersionPolicy.RequestVersionOrLower, "2.0 HTTP/2")]
    public async Task ChoosesTheProtocolOverTlsAsDotNetDoes(int major, HttpVersionPolicy policy, string expected)
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        await using KestrelOrigin origin = await Kestrel(HttpProtocols.Http1AndHttp2, pki.Server, ct);
        using HttpClient ours = Ours(pki.Root);
        using HttpClient theirs = Theirs();
        var version = new Version(major, major == 1 ? 1 : 0);
        string url = $"https://localhost:{origin.Port}/protocol";
        Assert.Equal(expected, await Probe(ours, url, version, policy));
        if (major < 3)
        {
            // .NET's handler tries HTTP/3 for 3.0 (no QUIC here, so its fallback is its own matter): compared below 3.
            Assert.Equal(expected, await Probe(theirs, url, version, policy));
        }
    }

    /// <summary>
    /// In the clear (the library's own server: HTTP/1.1, and HTTP/2 by prior knowledge, on one port) HTTP/2 is spoken
    /// only where no lower version is allowed - 2.0 under Exact or OrHigher -, as SocketsHttpHandler does: every other
    /// request is HTTP/1.1, 2.0 under OrLower included, and 1.1 under OrHigher (no h2c upgrade in either handler). The
    /// server reads the version each request came in (11 or 20).
    /// </summary>
    /// <param name="major">The request's major version.</param>
    /// <param name="policy">Its policy.</param>
    /// <param name="expected">The answer's version and the version the server read.</param>
    [Theory]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrLower, "1.1 11")]
    [InlineData(1, HttpVersionPolicy.RequestVersionExact, "1.1 11")]
    [InlineData(1, HttpVersionPolicy.RequestVersionOrHigher, "1.1 11")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrLower, "1.1 11")]
    [InlineData(2, HttpVersionPolicy.RequestVersionExact, "2.0 20")]
    [InlineData(2, HttpVersionPolicy.RequestVersionOrHigher, "2.0 20")]
    public async Task ChoosesTheProtocolInTheClearAsDotNetDoes(int major, HttpVersionPolicy policy, string expected)
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, $"{x.Version}"));
        using var pki = new TlsTestPki();
        using HttpClient ours = Ours(pki.Root);
        using HttpClient theirs = Theirs();
        var version = new Version(major, major == 1 ? 1 : 0);
        string url = $"http://127.0.0.1:{server.Port}/protocol";
        Assert.Equal(expected, await Probe(ours, url, version, policy));
        Assert.Equal(expected, await Probe(theirs, url, version, policy));
    }

    /// <summary>
    /// HTTP/2 alone against a server that speaks HTTP/1.1 alone (Kestrel over TLS, Http1): 2.0 under Exact fails - the
    /// server cannot choose h2 -, as it does for SocketsHttpHandler; 2.0 under OrLower is answered over HTTP/1.1.
    /// </summary>
    [Fact]
    public async Task FailsHttp2AloneAgainstAnHttp11Server()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        await using KestrelOrigin origin = await Kestrel(HttpProtocols.Http1, pki.Server, ct);
        using HttpClient ours = Ours(pki.Root);
        using HttpClient theirs = Theirs();
        string url = $"https://localhost:{origin.Port}/protocol";
        Assert.Equal(nameof(HttpRequestException), await Probe(ours, url, HttpVersion.Version20, HttpVersionPolicy.RequestVersionExact));
        Assert.Equal(nameof(HttpRequestException), await Probe(theirs, url, HttpVersion.Version20, HttpVersionPolicy.RequestVersionExact));
        Assert.Equal("1.1 HTTP/1.1", await Probe(ours, url, HttpVersion.Version20, HttpVersionPolicy.RequestVersionOrLower));
    }

    /// <summary>
    /// What cannot be carried is refused, never sent as something else: on the blocking engine - HTTP/1.1 alone - a request
    /// that must be HTTP/2 or HTTP/3; one that may go lower is answered over HTTP/1.1 there.
    /// </summary>
    [Fact]
    public async Task RefusesWhatItCannotCarry()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        await using KestrelOrigin origin = await Kestrel(HttpProtocols.Http1AndHttp2, pki.Server, ct);
        string url = $"https://localhost:{origin.Port}/protocol";
        using HttpClient blocking = Ours(pki.Root, HttpAsmClientEngine.Blocking);
        foreach ((Version version, HttpVersionPolicy policy) in new[]
        {
            (HttpVersion.Version20, HttpVersionPolicy.RequestVersionExact), (HttpVersion.Version20, HttpVersionPolicy.RequestVersionOrHigher),
            (HttpVersion.Version30, HttpVersionPolicy.RequestVersionExact), (HttpVersion.Version30, HttpVersionPolicy.RequestVersionOrHigher),
        })
        {
            Assert.Equal(nameof(NotSupportedException), await Probe(blocking, url, version, policy));
        }

        Assert.Equal("1.1 HTTP/1.1", await Probe(blocking, url, HttpVersion.Version20, HttpVersionPolicy.RequestVersionOrLower));
        Assert.Equal("1.1 HTTP/1.1", await Probe(blocking, url, HttpVersion.Version30, HttpVersionPolicy.RequestVersionOrLower));
        Assert.Equal("1.1 HTTP/1.1", await Probe(blocking, url, HttpVersion.Version11, HttpVersionPolicy.RequestVersionOrHigher));
    }

    /// <summary>
    /// Over HTTP/2 the handler's C2 paths hold: a 1 MiB answer read as a stream as it comes, a 3 MiB upload of unknown
    /// length (a StreamContent: the library's pieces as DATA frames), a whole body (ByteArrayContent), and an upload that
    /// expects 100 (Continue) - Kestrel over TLS with h2 chosen, every answer saying HTTP/2, every body whole.
    /// </summary>
    [Fact]
    public async Task CarriesStreamsUploadsAndExpectationsOverHttp2()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        await using KestrelOrigin origin = await Kestrel(HttpProtocols.Http1AndHttp2, pki.Server, ct);
        using HttpClient client = Ours(pki.Root);
        client.DefaultRequestVersion = HttpVersion.Version20;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        string baseUrl = $"https://localhost:{origin.Port}";

        using (HttpResponseMessage big = await client.GetAsync($"{baseUrl}/big", HttpCompletionOption.ResponseHeadersRead, ct))
        {
            Assert.Equal("HTTP/2", big.Headers.GetValues("x-protocol").Single());
            Assert.Equal(HttpVersion.Version20, big.Version);
            await using Stream stream = await big.Content.ReadAsStreamAsync(ct);
            using var copy = new MemoryStream();
            await stream.CopyToAsync(copy, ct);
            byte[] piece = UpstreamH2Tests.Pattern(64 * 1024);
            Assert.Equal(Enumerable.Repeat(piece, 16).SelectMany(p => p).ToArray(), copy.ToArray());
        }

        byte[] upload = UpstreamH2Tests.Pattern(3 << 20);
        using (var content = new StreamContent(new MemoryStream(upload, writable: false)))
        {
            content.Headers.ContentLength = null;                   // unknown length: the pieces end the stream
            using HttpResponseMessage echoed = await client.PostAsync($"{baseUrl}/echo", content, ct);
            Assert.Equal($"HTTP/2 {upload.Length}|{UpstreamH2Tests.Digest(upload)}", await echoed.Content.ReadAsStringAsync(ct));
        }

        byte[] whole = UpstreamH2Tests.Pattern(100_000);
        using (HttpResponseMessage echoed = await client.PostAsync($"{baseUrl}/echo", new ByteArrayContent(whole), ct))
        {
            Assert.Equal($"HTTP/2 {whole.Length}|{UpstreamH2Tests.Digest(whole)}", await echoed.Content.ReadAsStringAsync(ct));
        }

        // A message of the caller's carries its own version (HttpClient's defaults are for the messages it makes).
        using (var expecting = new HttpRequestMessage(HttpMethod.Post, $"{baseUrl}/echo")
        {
            Content = new StreamContent(new MemoryStream(upload, writable: false)),
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        })
        {
            expecting.Headers.ExpectContinue = true;
            using HttpResponseMessage echoed = await client.SendAsync(expecting, ct);
            Assert.Equal(HttpVersion.Version20, echoed.Version);
            Assert.Equal($"HTTP/2 {upload.Length}|{UpstreamH2Tests.Digest(upload)}", await echoed.Content.ReadAsStringAsync(ct));
        }
    }

    /// <summary>
    /// Thirty-two requests at once over HTTP/2 share one connection (one worker, EnableMultipleHttp2Connections off by
    /// the library's default): Kestrel sees every one of them on a single connection, in the clear by prior knowledge
    /// (Kestrel's HTTP/2-only endpoint) and over TLS.
    /// </summary>
    /// <param name="tls">Over TLS (h2 by ALPN), else in the clear (prior knowledge).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MultiplexesRequestsOnOneConnection(bool tls)
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        await using KestrelOrigin origin = await Kestrel(tls ? HttpProtocols.Http1AndHttp2 : HttpProtocols.Http2, tls ? pki.Server : null, ct);
        using HttpClient client = Ours(pki.Root);
        client.DefaultRequestVersion = HttpVersion.Version20;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        string url = $"{(tls ? "https" : "http")}://{(tls ? "localhost" : "127.0.0.1")}:{origin.Port}/protocol";
        string[] answers = await Task.WhenAll(Enumerable.Range(0, 32).Select(_ => client.GetStringAsync(url, ct)));
        Assert.All(answers, a => Assert.Equal("HTTP/2", a));
        Assert.Single(origin.Connections.Distinct());
    }

    /// <summary>
    /// (C3c step 2) A raw HTTP/2 origin in the clear for the keep-alive ping: each connection's first request is held
    /// while the origin reads the client's frames - answering every PING of .NET's round-trip estimate (a negative
    /// payload) - until a keep-alive PING (a payload of 0 or more) came: its silence before it (since the origin last
    /// sent anything) recorded, then the PING answered and the request answered "pinged" - or, unacknowledged, neither
    /// answered, the connection left to the client.
    /// </summary>
    /// <param name="acknowledge">Answer the keep-alive PING and the request.</param>
    /// <param name="silences">Each keep-alive PING's silence before it, ms.</param>
    /// <returns>The origin (dispose it).</returns>
    private static RawH2Origin PingOrigin(bool acknowledge, ConcurrentQueue<long> silences) =>
        new((peer, _) =>
        {
            peer.Handshake();
            var quiet = Stopwatch.StartNew();                       // the client heard nothing from the origin since
            H2Request request = peer.Next();
            while (peer.ReadFrame() is { } frame)
            {
                if (frame.Type != H2Peer.Ping || (frame.Flags & H2Peer.Ack) != 0)
                {
                    continue;
                }

                if (BinaryPrimitives.ReadInt64BigEndian(frame.Payload) < 0)
                {
                    peer.SendFrame(H2Peer.Ping, H2Peer.Ack, 0, frame.Payload);  // .NET's round-trip ping: no keep-alive
                    quiet.Restart();
                    continue;
                }

                silences.Enqueue(quiet.ElapsedMilliseconds);
                if (acknowledge)
                {
                    peer.SendFrame(H2Peer.Ping, H2Peer.Ack, 0, frame.Payload);
                    peer.Respond(request.Stream, 200, "pinged"u8.ToArray());
                }

                break;
            }

            peer.WaitForClose();
        });

    /// <summary>A GET of / over HTTP/2 by prior knowledge (2.0, RequestVersionExact, in the clear).</summary>
    /// <param name="client">The client.</param>
    /// <param name="port">The origin's port.</param>
    /// <param name="ct">Cancels the request.</param>
    /// <returns>The answer's body.</returns>
    /// <exception cref="HttpRequestException">The request failed.</exception>
    private static async Task<string> H2Get(HttpClient client, int port, CancellationToken ct)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{port}/")
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using HttpResponseMessage response = await client.SendAsync(request, ct);
        return await response.Content.ReadAsStringAsync(ct);
    }

    /// <summary>
    /// (C5) A request whose header fields come to more than its server says that it takes fails alone, before anything of it was sent, with the server's number in the exception's message, over either handler; one that was under way on the same
    /// connection has its answer, and the next one goes over it. (Until 2026-12-25 ours sent it, and a server that ends the connection for that, as Kestrel does, ended every other request on it.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task RefusesAHeadThatIsTooLargeForItsServer()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using var origin = new RawH2Origin((peer, _) =>
            {
                peer.Handshake((6, 4321));
                peer.Respond(peer.Next().Stream, 200, "first"u8.ToArray());
                H2Request held = peer.Next(), next = peer.Next();
                peer.Respond(next.Stream, 200, Encoding.ASCII.GetBytes($"{next.Get("x-large")?.Length}"));
                peer.Respond(held.Stream, 200, "held"u8.ToArray());
                peer.WaitForClose();
            });
            using HttpClient client = SideBySide.Client(which);
            async Task<string> AskAsync(int octets)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
                if (octets > 0)
                {
                    request.Headers.Add("x-large", new string('x', octets));
                }

                using HttpResponseMessage response = await client.SendAsync(request, ct);
                return await response.Content.ReadAsStringAsync(ct);
            }

            Assert.Equal((which, "first"), (which, await AskAsync(0)));
            Task<string> held = AskAsync(0);
            await Task.Delay(100, ct);                                      // (the server has it: what follows comes behind it)
            var refused = await Assert.ThrowsAsync<HttpRequestException>(() => AskAsync(4321));
            Assert.Equal((which, HttpRequestError.Unknown), (which, refused.HttpRequestError));
            Assert.Contains("4321", refused.Message, StringComparison.Ordinal);
            Assert.Equal((which, "3000"), (which, await AskAsync(3000)));
            Assert.Equal((which, "held"), (which, await held));
            Assert.Equal((which, 1), (which, origin.Connections));
            origin.AssertNoFailures();
        }
    }

    /// <summary>
    /// (C3c step 2) KeepAlivePingDelay - 1 s, .NET's least - pings the connection of a request held by a silent server,
    /// as SocketsHttpHandler does with the same option: a keep-alive PING after a second of silence or more, then the
    /// answer once the origin acknowledged it, for both handlers. By default (an infinite delay) ours sends none.
    /// </summary>
    [Fact]
    public async Task PingsAWaitingRequestsConnectionAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var ourSilences = new ConcurrentQueue<long>();
        var theirSilences = new ConcurrentQueue<long>();
        using RawH2Origin ourOrigin = PingOrigin(acknowledge: true, ourSilences);
        using RawH2Origin theirOrigin = PingOrigin(acknowledge: true, theirSilences);
        // (A client's timeout of 30 s rather than 100: a ping that never comes fails the test sooner.)
        using var ours = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, KeepAlivePingDelay = TimeSpan.FromSeconds(1) }))
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        using var theirs = new HttpClient(new SocketsHttpHandler { KeepAlivePingDelay = TimeSpan.FromSeconds(1) })
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        Assert.Equal("pinged", await H2Get(ours, ourOrigin.Port, ct));
        Assert.Equal("pinged", await H2Get(theirs, theirOrigin.Port, ct));
        Assert.InRange(Assert.Single(ourSilences), 900, 5_000);
        Assert.InRange(Assert.Single(theirSilences), 900, 5_000);
        ourOrigin.AssertNoFailures();
        theirOrigin.AssertNoFailures();

        // The default: no pings - the origin answers after 1.5 s without one.
        using var quietOrigin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, peer.NoFrameFor(H2Peer.Ping, 1_500) ? "quiet"u8.ToArray() : "pinged"u8.ToArray());
            peer.WaitForClose();
        });
        using var plain = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }))
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        Assert.Equal("quiet", await H2Get(plain, quietOrigin.Port, ct));
        quietOrigin.AssertNoFailures();
    }

    /// <summary>
    /// (C3c step 2) A keep-alive ping that goes unanswered within KeepAlivePingTimeout (1 s, after a delay of 1 s)
    /// breaks the connection, and the request held on it fails - an HttpRequestException from ours, as from
    /// SocketsHttpHandler with the same options, (C5) and of the same kind, PROTOCOL_ERROR in it - after the delay and the timeout,
    /// not the caller's own timeout.
    /// </summary>
    [Fact]
    public async Task BreaksAConnectionWhosePingGoesUnansweredAsDotNetDoes()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var silences = new ConcurrentQueue<long>();
        using RawH2Origin ourOrigin = PingOrigin(acknowledge: false, silences);
        using RawH2Origin theirOrigin = PingOrigin(acknowledge: false, silences);
        using var ours = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1,
            KeepAlivePingDelay = TimeSpan.FromSeconds(1),
            KeepAlivePingTimeout = TimeSpan.FromSeconds(1),
        }))
        {
            Timeout = TimeSpan.FromSeconds(30),                    // a break that never comes fails sooner
        };
        using var theirs = new HttpClient(new SocketsHttpHandler
        {
            KeepAlivePingDelay = TimeSpan.FromSeconds(1),
            KeepAlivePingTimeout = TimeSpan.FromSeconds(1),
        })
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        foreach ((HttpClient client, int port) in new[] { (ours, ourOrigin.Port), (theirs, theirOrigin.Port) })
        {
            var clock = Stopwatch.StartNew();
            Exception failure = await Assert.ThrowsAnyAsync<Exception>(() => H2Get(client, port, ct));
            Assert.True(failure is HttpRequestException { HttpRequestError: HttpRequestError.HttpProtocolError, InnerException: HttpProtocolException { ErrorCode: H2Peer.ProtocolError } }, $"{(client == ours ? "ours" : "theirs")}: {failure}");
            Assert.InRange(clock.ElapsedMilliseconds, 1_500, 10_000);
        }

        Assert.Equal(2, silences.Count);
        ourOrigin.AssertNoFailures();
        theirOrigin.AssertNoFailures();
    }

    /// <summary>
    /// (C3c step 2) Past an HTTP/2 server's stream limit (SETTINGS_MAX_CONCURRENT_STREAMS 1, its first answer held until
    /// the second request arrives, or 1.5 s): with EnableMultipleHttp2Connections the second request opens a second
    /// connection and is answered there; without it, it waits for the first stream to end and goes on the one
    /// connection - for ours (one worker) as for SocketsHttpHandler with the same option. (C3c step 3's coverage gate:
    /// holding the first answer only until the second connection was accepted let .NET's handler, under load, put the
    /// second request on the first connection's freed stream before its second connection's handshake ended.)
    /// </summary>
    /// <param name="enable">EnableMultipleHttp2Connections.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OpensMoreConnectionsPastTheStreamLimitAsDotNetDoes(bool enable)
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var ours = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, EnableMultipleHttp2Connections = enable }))
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        using var theirs = new HttpClient(new SocketsHttpHandler { EnableMultipleHttp2Connections = enable })
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        foreach (HttpClient client in new[] { ours, theirs })
        {
            var held = new ManualResetEventSlim();
            var second = new ManualResetEventSlim();                // a request other than the first, on any connection
            using var limited = new RawH2Origin((peer, index) =>
            {
                peer.Handshake((3, 1));                             // SETTINGS_MAX_CONCURRENT_STREAMS: one stream
                bool first = index == 1;
                while (peer.ReadRequest() is { } request)
                {
                    if (first)
                    {
                        held.Set();
                        second.Wait(1_500);                         // the stream held until the second came, if it can
                        first = false;
                    }
                    else
                    {
                        second.Set();
                    }

                    peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes($"{index}"));
                }
            });
            Task<string> one = H2Get(client, limited.Port, ct);
            Assert.True(held.Wait(10_000, ct), "the first request never came");
            Pause.AtLeast(100);                                     // the server's SETTINGS read by now
            Task<string> two = H2Get(client, limited.Port, ct);
            string[] answers = await Task.WhenAll(one, two);
            string who = client == ours ? "ours" : "theirs";
            Assert.True(answers is ["1", var other] && other == (enable ? "2" : "1"), $"{who}: {string.Join(",", answers)}");
            Assert.True(limited.Connections == (enable ? 2 : 1), $"{who}: {limited.Connections} connections");
            limited.AssertNoFailures();
        }
    }

    /// <summary>
    /// (C3e) An origin carried on one worker - HTTP/2's default, one connection per origin - holds
    /// MaxConnectionsPerOrigin whole there: with four workers, a limit of 2 and EnableMultipleHttp2Connections, a server
    /// of one stream a connection gets two connections (a worker's share, 2 / 4, would have been one) and two requests
    /// in flight at once, and a third request waits for a stream. The server holds each answer until two requests are in
    /// flight (or 1.5 s); the first request goes alone, so the server's SETTINGS are read before the others (the client
    /// sends its first requests without waiting for them).
    /// </summary>
    [Fact]
    public async Task HoldsTheWholeConnectionLimitOnTheOriginsWorker()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        int inFlight = 0;
        var held = new ManualResetEventSlim();
        var two = new ManualResetEventSlim();
        using var limited = new RawH2Origin((peer, index) =>
        {
            peer.Handshake((3, 1));                                 // SETTINGS_MAX_CONCURRENT_STREAMS: one stream
            while (peer.ReadRequest() is { } request)
            {
                if (Interlocked.Increment(ref inFlight) >= 2)
                {
                    two.Set();
                }

                held.Set();
                two.Wait(1_500);                                    // two in flight at once, if the client allows it
                Interlocked.Decrement(ref inFlight);
                peer.Respond(request.Stream, 200, Encoding.ASCII.GetBytes($"{index}"));
            }
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 4,
            MaxConnectionsPerOrigin = 2,
            EnableMultipleHttp2Connections = true,
        }))
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        Task<string> one = H2Get(client, limited.Port, ct);
        Assert.True(held.Wait(10_000, ct), "the first request never came");
        Pause.AtLeast(100);                                         // the server's SETTINGS read by now
        string[] answers = await Task.WhenAll(one, H2Get(client, limited.Port, ct), H2Get(client, limited.Port, ct));
        Assert.Equal(3, answers.Length);
        Assert.True(two.IsSet, $"never two requests in flight at once ({limited.Connections} connections): the origin's limit was a worker's share");
        Assert.Equal(2, limited.Connections);
        limited.AssertNoFailures();
    }

    /// <summary>
    /// (C3e) .NET's rule for an origin whose server chose HTTP/1.1 when offered h2 too (2.0 under RequestVersionOrLower
    /// over TLS: the Either kind) - SocketsHttpHandler's pool "disables further HTTP2 attempts" -: from the first HTTP/1.1
    /// answer on, the engine routes the origin's requests as HTTP/1.1 (its own upstream, offering http/1.1 alone, spread
    /// over the workers), so they leave the one-worker upstream HTTP/2's model gives an Either origin. Proven on the
    /// workers engine itself (four workers) against Kestrel over TLS: speaking HTTP/1.1 alone, the routing turns at the
    /// first answer and every later request - twelve at once - is answered over HTTP/1.1 on connections other than the
    /// first answer's; speaking both, h2 is chosen and the routing stays.
    /// </summary>
    /// <param name="http2">Whether Kestrel speaks HTTP/2 beside HTTP/1.1.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SpeaksHttp11ToAnOriginWhoseServerChoseIt(bool http2)
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        await using KestrelOrigin server = await Kestrel(http2 ? HttpProtocols.Http1AndHttp2 : HttpProtocols.Http1, pki.Server, ct);
        // The handler's own copy of the options (Clone: the trusted roots read into DER, as the engine takes them).
        using var engine = new WorkersEngine(new HttpAsmClientOptions
        {
            Workers = 4,
            Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] },
        }.Clone());
        var origin = new Origin(IPAddress.Loopback, (ushort)server.Port, $"localhost:{server.Port}", Tls: true, Host: "localhost",
                                Kind: ProtocolKind.Either);
        Assert.Equal(ProtocolKind.Either, engine.Route(origin).Kind);

        async Task<string> Get()
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"https://localhost:{server.Port}/protocol")
            {
                Version = HttpVersion.Version20,
                VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
            };
            using HttpResponseMessage response = await engine.SendAsync(request, origin, null, ct);
            return $"{response.Version} {await response.Content.ReadAsStringAsync(ct)}";
        }

        string expected = http2 ? "2.0 HTTP/2" : "1.1 HTTP/1.1";
        Assert.Equal(expected, await Get());
        string first = Assert.Single(server.Connections);
        Assert.Equal(http2 ? ProtocolKind.Either : ProtocolKind.Http11, engine.Route(origin).Kind);
        string[] later = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => Get()));
        Assert.All(later, answer => Assert.Equal(expected, answer));
        if (!http2)
        {
            // Every later request went through the HTTP/1.1 upstream: the first answer's connection, idle in the Either
            // upstream, carried none of them.
            Assert.Equal(1, server.Connections.Count(id => id == first));
        }
    }
}
