using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1) https through HttpAsmHandler, both engines: the workers engine's TLS members (the handshake in the
/// worker loops, records sealed and opened as the socket allows) and the blocking engine's TLS client - each against
/// an origin whose TLS is .NET's SslStream over OpenSSL (<see cref="TlsOrigin"/>), so every handshake, record and close
/// is judged by an independent implementation. The server's chain is validated by HttpAsm's engine against the
/// handler's trust (the test CA, or the system's anchors) and held to the request's host.
/// </summary>
public sealed class HttpClientTlsTests
{
    /// <summary>How soon a cancelled request's task must end.</summary>
    private const int Prompt = 3_000;

    /// <summary>"http/1.1" over ALPN, as the origins take it.</summary>
    private static readonly List<SslApplicationProtocol> Http11 = [SslApplicationProtocol.Http11];

    /// <summary>A handler trusting the given root alone, one worker, the engine given.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="root">The root to trust (null: the system's anchors).</param>
    /// <param name="connections">The connection limit per origin.</param>
    /// <returns>The client (dispose it).</returns>
    private static HttpClient Client(HttpAsmClientEngine engine, X509Certificate2? root, int connections = int.MaxValue) =>
        new(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Engine = engine,
            Workers = 1,
            MaxConnectionsPerOrigin = connections,
            Tls = new HttpAsmTlsOptions { TrustedRoots = root is null ? null : [root] },
        }));

    /// <summary>Serves requests on one connection until it ends: each answered with what <paramref name="answer"/> makes
    /// of its head and body.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="answer">The answer's body for a request.</param>
    private static void ServeEach(TlsOrigin.Connection connection, Func<string, byte[], byte[]> answer)
    {
        while (TlsOrigin.ReadHead(connection.Stream) is { } head)
        {
            var body = TlsOrigin.ReadBody(connection.Stream, head);
            TlsOrigin.Answer(connection.Stream, answer(head, body));
        }
    }

    /// <summary>
    /// A GET over TLS: answered, the host sent as the server name (SNI) and in Host with its port, http/1.1 chosen
    /// over ALPN, TLS 1.3 by default.
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task GetsOverTlsWithTheHostAsServerName(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        string? host = null;
        using var origin = new TlsOrigin(pki.Server, c => ServeEach(c, (head, _) =>
        {
            host = head.Split("\r\n").First(l => l.StartsWith("Host:", StringComparison.Ordinal));
            return "hello over tls"u8.ToArray();
        }), alpn: Http11);
        using var client = Client(engine, pki.Root);

        var text = await client.GetStringAsync($"https://localhost:{origin.Port}/hello", TestContext.Current.CancellationToken);

        Assert.Equal("hello over tls", text);
        Assert.Equal($"Host: localhost:{origin.Port}", host);
        Assert.Equal(["localhost"], origin.ServerNames);
        Assert.Equal(["http/1.1"], origin.Protocols);
        Assert.Equal([SslProtocols.Tls13], origin.Versions);
        Assert.Empty(origin.Failures);
    }

    /// <summary>Three requests in turn with one connection allowed: one TLS connection carries them all.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task KeepsOneConnectionForSeveralRequests(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, c => ServeEach(c, (head, _) => Encoding.ASCII.GetBytes(head.Split(' ')[1])), alpn: Http11);
        using var client = Client(engine, pki.Root, connections: 1);

        for (var i = 0; i < 3; i++)
            Assert.Equal($"/r{i}", await client.GetStringAsync($"https://localhost:{origin.Port}/r{i}", TestContext.Current.CancellationToken));

        Assert.Equal(1, origin.Connections);
        Assert.Empty(origin.Failures);
    }

    /// <summary>
    /// An 8 MiB upload and a 3 MiB answer over TLS: both cross many records and fill the sockets (the workers engine
    /// seals the body as the socket takes it and waits for room; the answer's plaintext comes record by record, more
    /// than the input holds at once), and both arrive whole - the origin hashes what it read, the client what came.
    /// The origin reads the upload only after a pause, and the upload is larger than loopback's socket buffers can
    /// hold (the sender's at most 4 MiB, the receiver's not grown while nothing reads it): the client's socket fills
    /// and it waits for room in every run, whatever the machine's speed. With 1 MiB read as it came, a fast runner
    /// took it all into the buffers (CI 50234435686's coverage build: up_write's wait for room over TLS never ran).
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task CarriesLargeBodiesBothWays(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        var upload = RandomNumberGenerator.GetBytes(8 << 20);
        var download = RandomNumberGenerator.GetBytes(3 << 20);
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            while (TlsOrigin.ReadHead(c.Stream) is { } head)
            {
                Pause.AtLeast(200);                                         // the client fills its socket meanwhile
                var body = TlsOrigin.ReadBody(c.Stream, head);
                // the answer carries the upload's hash first, then the large body
                TlsOrigin.Answer(c.Stream, [.. SHA256.HashData(body), .. download]);
            }
        }, alpn: Http11);
        using var client = Client(engine, pki.Root);

        using var response = await client.PostAsync($"https://localhost:{origin.Port}/up", new ByteArrayContent(upload), TestContext.Current.CancellationToken);
        var answer = await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);

        Assert.Equal(SHA256.HashData(upload), answer[..32]);
        Assert.Equal(SHA256.HashData(download), SHA256.HashData(answer.AsSpan(32)));
        Assert.Empty(origin.Failures);
    }

    /// <summary>
    /// A server whose chain reaches no trusted root: the request fails with our engine's unknown_ca, and no handshake
    /// finishes. A trusted root of the issuer's very name but another key is found and its signature refused:
    /// bad_certificate.
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task RefusesAServerNoTrustedRootVouchesFor(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var other = new TlsTestPki(rootName: "CN=HttpAsm C1 other root");
        using var twin = new TlsTestPki();                                  // the issuer's name, another key
        using var origin = new TlsOrigin(pki.Server, c => ServeEach(c, (_, _) => [1]), alpn: Http11);
        using var client = Client(engine, other.Root);
        using var fooled = Client(engine, twin.Root);

        var e = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));
        var f = await Assert.ThrowsAsync<HttpRequestException>(() => fooled.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));

        Assert.Contains("refused the server with the alert unknown_ca (48)", e.Message);
        Assert.Contains("refused the server with the alert bad_certificate (42)", f.Message);
        Assert.Empty(origin.ServerNames);                   // no handshake finished
    }

    /// <summary>The system's trust anchors by default: the test CA is not among them, so its server is refused
    /// (unknown_ca) - the store loaded from the distribution's bundle.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task JudgesByTheSystemAnchorsByDefault(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, c => ServeEach(c, (_, _) => [1]), alpn: Http11);
        using var client = Client(engine, null);

        var e = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));

        Assert.Contains("unknown_ca (48)", e.Message);
    }

    /// <summary>A certificate that names another host: bad_certificate, though its chain is trusted.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task RefusesACertificateForAnotherHost(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(dnsNames: ["other.example"], addresses: []);
        using var origin = new TlsOrigin(pki.Server, c => ServeEach(c, (_, _) => [1]), alpn: Http11);
        using var client = Client(engine, pki.Root);

        var e = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));

        Assert.Contains("refused the server with the alert bad_certificate (42)", e.Message);
    }

    /// <summary>A request to an address: no server name is sent (RFC 6066 3), and the certificate must name the
    /// address - it does, so the request is answered.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task JudgesAnAddressHostByTheAddress(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, c => ServeEach(c, (_, _) => "by address"u8.ToArray()), alpn: Http11);
        using var client = Client(engine, pki.Root);

        Assert.Equal("by address", await client.GetStringAsync($"https://127.0.0.1:{origin.Port}/", TestContext.Current.CancellationToken));
        Assert.Equal([""], origin.ServerNames);
    }

    /// <summary>
    /// A request to the address whose own Host header names the server (virtual hosting by address): the header's name
    /// is sent as the server name and is what the certificate must carry, as .NET's handler takes it - the connection
    /// still goes to the address.
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task NamesTheServerByTheRequestsHost(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(addresses: []);                      // the certificate names localhost alone
        using var origin = new TlsOrigin(pki.Server, c => ServeEach(c, (_, _) => "virtual"u8.ToArray()), alpn: Http11);
        using var client = Client(engine, pki.Root);
        using var request = new HttpRequestMessage(HttpMethod.Get, $"https://127.0.0.1:{origin.Port}/");
        request.Headers.Host = $"localhost:{origin.Port}";

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal("virtual", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(["localhost"], origin.ServerNames);
    }

    /// <summary>An origin that speaks TLS 1.2 alone, and takes no ALPN: answered over TLS 1.2.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task SpeaksTls12(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, c => ServeEach(c, (_, _) => "twelve"u8.ToArray()), SslProtocols.Tls12);
        using var client = Client(engine, pki.Root);

        Assert.Equal("twelve", await client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));
        Assert.Equal([SslProtocols.Tls12], origin.Versions);
    }

    /// <summary>
    /// The origin answers, then closes the connection properly (close_notify) while it idles: the next request is
    /// carried by a new connection, the closed one never used again.
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task ReconnectsAfterTheServerClosesAnIdleConnection(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var closed = new ManualResetEventSlim();
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            var head = TlsOrigin.ReadHead(c.Stream)!;
            TlsOrigin.ReadBody(c.Stream, head);
            TlsOrigin.Answer(c.Stream, Encoding.ASCII.GetBytes($"connection {c.Number}"));
            if (c.Number == 1)
            {
                c.Stream.ShutdownAsync().GetAwaiter().GetResult();          // close_notify
                c.Socket.Shutdown(SocketShutdown.Send);
                closed.Set();
                return;
            }
            ServeEach(c, (_, _) => [1]);
        }, alpn: Http11);
        using var client = Client(engine, pki.Root, connections: 1);

        Assert.Equal("connection 1", await client.GetStringAsync($"https://localhost:{origin.Port}/a", TestContext.Current.CancellationToken));
        Assert.True(closed.Wait(10_000, TestContext.Current.CancellationToken));
        await Task.Delay(200, TestContext.Current.CancellationToken);       // the close reaches the idle connection
        Assert.Equal("connection 2", await client.GetStringAsync($"https://localhost:{origin.Port}/b", TestContext.Current.CancellationToken));
        Assert.Equal(2, origin.Connections);
    }

    /// <summary>A body delimited by the connection's close ends at the server's close_notify (RFC 9112 9.8): whole.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task EndsABodyDelimitedByTheCloseAtCloseNotify(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            TlsOrigin.ReadHead(c.Stream);
            c.Stream.Write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil the close"u8);
            c.Stream.Flush();
            c.Stream.ShutdownAsync().GetAwaiter().GetResult();
            c.Socket.Shutdown(SocketShutdown.Send);
            Pause.AtLeast(500);                                             // the client reads before the socket goes
        }, alpn: Http11);
        using var client = Client(engine, pki.Root);

        Assert.Equal("until the close", await client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));
    }

    /// <summary>The same body cut by a FIN without close_notify: an incomplete close (RFC 9112 9.8), so the request
    /// fails rather than taking a truncated body as whole.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task FailsABodyCutWithoutCloseNotify(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            TlsOrigin.ReadHead(c.Stream);
            c.Stream.Write("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ncut short"u8);
            c.Stream.Flush();
            c.Socket.Shutdown(SocketShutdown.Send);                         // FIN, no close_notify
            Pause.AtLeast(500);
        }, alpn: Http11);
        using var client = Client(engine, pki.Root);

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// A request whose handshake never ends (the server reads the hello and answers nothing), cancelled: the workers
    /// engine's cancel finds the connection mid-handshake and ends the task at once, the connection closed.
    /// </summary>
    [Fact]
    public async Task CancelsAStalledHandshakeAtOnce()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var hello = new ManualResetEventSlim();
        using var closed = new ManualResetEventSlim();
        using var upstream = new RawUpstream((socket, _) =>
        {
            var buffer = new byte[4096];
            if (socket.Receive(buffer) > 0)
                hello.Set();                                                // the ClientHello came; nothing goes back
            RawUpstream.WaitForClose(socket);
            closed.Set();
        });
        using var client = Client(HttpAsmClientEngine.Workers, pki.Root);
        using var cancel = new CancellationTokenSource();

        var stalled = client.GetAsync($"https://localhost:{upstream.Port}/", cancel.Token);
        Assert.True(hello.Wait(10_000, TestContext.Current.CancellationToken), "no ClientHello came");
        var clock = Stopwatch.StartNew();
        cancel.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stalled);
        Assert.True(clock.ElapsedMilliseconds < Prompt, $"the task ended after {clock.ElapsedMilliseconds} ms");
        Assert.True(closed.Wait(10_000, TestContext.Current.CancellationToken), "the connection was never closed");
    }

    /// <summary>A handshake that outlasts the connect timeout fails the request (the dial's window covers it), (C5) as a cancellation
    /// with a <see cref="TimeoutException"/> inside, .NET's way: the connection is closed, and the request does not wait for the 30 s
    /// response timeout.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task FailsAHandshakeThatOutlastsTheConnectTimeout(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var closed = new ManualResetEventSlim();
        using var upstream = new RawUpstream((socket, _) =>
        {
            RawUpstream.WaitForClose(socket);                               // reads the hello, answers nothing
            closed.Set();
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Engine = engine,
            Workers = 1,
            ConnectTimeout = TimeSpan.FromMilliseconds(500),
            Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] },
        }));
        var clock = Stopwatch.StartNew();

        await Assert.ThrowsAsync<TaskCanceledException>(() => client.GetStringAsync($"https://localhost:{upstream.Port}/", TestContext.Current.CancellationToken));

        // Both engines fail at the 500 ms timeout: the workers engine's upstream fails fast (HTTPASM_UPSTREAM_FAIL_FAST,
        // C1's options - before them it rested the member and waited its 5 s try window), the blocking client's
        // handshake runs under the same timeout.
        Assert.True(clock.ElapsedMilliseconds < 4_000, $"the request failed after {clock.ElapsedMilliseconds} ms");
        Assert.Contains("ETIMEDOUT", (await Assert.ThrowsAsync<TaskCanceledException>(() => client.GetStringAsync($"https://localhost:{upstream.Port}/again", TestContext.Current.CancellationToken))).Message);
        Assert.True(closed.Wait(10_000, TestContext.Current.CancellationToken), "the connection was never closed");
    }

    /// <summary>
    /// A server that reads the ClientHello and drops the connection - by a FIN, or by a reset - fails the request at
    /// once (the workers engine's dial fails fast), the connection's end named (ECONNRESET).
    /// </summary>
    /// <param name="engine">The engine.</param>
    /// <param name="reset">True: a reset (SO_LINGER 0); false: a FIN.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, false)]
    [InlineData(HttpAsmClientEngine.Workers, true)]
    [InlineData(HttpAsmClientEngine.Blocking, false)]
    [InlineData(HttpAsmClientEngine.Blocking, true)]
    public async Task FailsAHandshakeTheServerCutsShort(HttpAsmClientEngine engine, bool reset)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var upstream = new RawUpstream((socket, _) =>
        {
            var hello = new byte[4096];
            socket.Receive(hello);                                          // the ClientHello, answered by nothing
            if (reset)
                socket.LingerState = new LingerOption(true, 0);
        });
        using var client = Client(engine, pki.Root);
        var clock = Stopwatch.StartNew();

        var e = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{upstream.Port}/", TestContext.Current.CancellationToken));

        Assert.Contains("ECONNRESET", e.Message);
        Assert.True(clock.ElapsedMilliseconds < 4_000, $"the request failed after {clock.ElapsedMilliseconds} ms");
    }

    /// <summary>
    /// A server that answers the ClientHello with a close_notify alert (a plaintext alert record, as a TLS server that
    /// declines to talk sends one): the handshake ends there and the request fails at once.
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task FailsAHandshakeTheServerClosesProperly(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var upstream = new RawUpstream((socket, _) =>
        {
            var hello = new byte[4096];
            socket.Receive(hello);
            socket.Send([0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00]);       // alert: warning, close_notify
            RawUpstream.WaitForClose(socket);
        });
        using var client = Client(engine, pki.Root);
        var clock = Stopwatch.StartNew();

        await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{upstream.Port}/", TestContext.Current.CancellationToken));

        Assert.True(clock.ElapsedMilliseconds < 4_000, $"the request failed after {clock.ElapsedMilliseconds} ms");
    }

    /// <summary>
    /// A record that does not open, in place of the answer (octets written under the TLS stream, straight to its
    /// socket): the engine refuses it with bad_record_mac, the request fails naming it, and the connection is not kept.
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task FailsAnAnswerWhoseRecordDoesNotOpen(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            TlsOrigin.ReadHead(c.Stream);
            c.Socket.Send(ForgedRecord());                                  // application data no key opens
            RawUpstream.WaitForClose(c.Socket);
        }, alpn: Http11);
        using var client = Client(engine, pki.Root);

        var e = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));

        Assert.Contains("bad_record_mac (20)", e.Message);
    }

    /// <summary>
    /// (M5's client, C5) The same on a connection that was kept: a request that may be repeated goes again over a new one (RFC 9112 9.3.1), so a GET is answered there; an order fails and says how, for its server may have carried it out.
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task AsksAgainWhereAKeptConnectionsAnswerDoesNotOpen(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            // Each connection's first request is answered, its second one with a record that no key opens.
            string head = TlsOrigin.ReadHead(c.Stream)!;
            TlsOrigin.ReadBody(c.Stream, head);
            TlsOrigin.Answer(c.Stream, Encoding.ASCII.GetBytes($"connection {c.Number}"));
            if (TlsOrigin.ReadHead(c.Stream) is { } second)
            {
                TlsOrigin.ReadBody(c.Stream, second);
                c.Socket.Send(ForgedRecord());
                RawUpstream.WaitForClose(c.Socket);
            }
        }, alpn: Http11);
        using var client = Client(engine, pki.Root, connections: 1);
        string address = $"https://localhost:{origin.Port}/";

        Assert.Equal("connection 1", await client.GetStringAsync(address, TestContext.Current.CancellationToken));
        Assert.Equal("connection 2", await client.GetStringAsync(address, TestContext.Current.CancellationToken));
        var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.PostAsync(address, new StringContent("an order"), TestContext.Current.CancellationToken));

        Assert.Contains("bad_record_mac (20)", failure.Message);
        Assert.Equal((HttpRequestError.SecureConnectionError, 2), (failure.HttpRequestError, origin.Connections));
    }

    /// <summary>
    /// What an idle connection meets after its answer - application data no request asked for, a record that does not
    /// open, or the server's FIN without close_notify - ends it: the next request is answered on a new connection, one that
    /// may not be repeated too, for nothing of it was sent on the old.
    /// </summary>
    /// <param name="engine">The engine.</param>
    /// <param name="what">"stray" (application data), "forged" (a record no key opens) or "fin" (the TCP connection
    /// closed without close_notify).</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, "stray")]
    [InlineData(HttpAsmClientEngine.Workers, "forged")]
    [InlineData(HttpAsmClientEngine.Workers, "fin")]
    [InlineData(HttpAsmClientEngine.Blocking, "stray")]
    [InlineData(HttpAsmClientEngine.Blocking, "forged")]
    [InlineData(HttpAsmClientEngine.Blocking, "fin")]
    public async Task EndsAnIdleConnectionOnWhatNoRequestAskedFor(HttpAsmClientEngine engine, string what)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var sent = new ManualResetEventSlim();
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            var head = TlsOrigin.ReadHead(c.Stream)!;
            TlsOrigin.ReadBody(c.Stream, head);
            TlsOrigin.Answer(c.Stream, Encoding.ASCII.GetBytes($"connection {c.Number}"));
            if (c.Number == 1)
            {
                Pause.AtLeast(100);                                         // the client idles the connection first
                switch (what)
                {
                    case "stray":
                        c.Stream.Write("unasked"u8);                        // a record of its own, after the answer
                        c.Stream.Flush();
                        break;
                    case "forged":
                        c.Socket.Send(ForgedRecord());
                        break;
                    default:
                        c.Socket.Shutdown(SocketShutdown.Send);             // FIN, no close_notify
                        break;
                }
                sent.Set();
                RawUpstream.WaitForClose(c.Socket);
                return;
            }
            ServeEach(c, (_, _) => [1]);
        }, alpn: Http11);
        using var client = Client(engine, pki.Root, connections: 1);

        Assert.Equal("connection 1", await client.GetStringAsync($"https://localhost:{origin.Port}/a", TestContext.Current.CancellationToken));
        Assert.True(sent.Wait(10_000, TestContext.Current.CancellationToken));
        await Task.Delay(200, TestContext.Current.CancellationToken);       // the idle connection meets it
        using HttpResponseMessage ordered = await client.PostAsync($"https://localhost:{origin.Port}/b", new StringContent("an order"), TestContext.Current.CancellationToken);
        Assert.Equal("connection 2", await ordered.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(2, origin.Connections);
    }

    /// <summary>A TLS 1.2/1.3 application_data record header and 32 random octets: no key the connection holds opens
    /// it (its tag cannot verify).</summary>
    /// <returns>The record's octets.</returns>
    private static byte[] ForgedRecord() => [0x17, 0x03, 0x03, 0x00, 0x20, .. RandomNumberGenerator.GetBytes(32)];

    /// <summary>An empty collection of trusted roots is refused when the handler is built: nothing could be trusted.</summary>
    [Fact]
    public void RefusesEmptyTrustedRoots()
    {
        var options = new HttpAsmClientOptions { Tls = new HttpAsmTlsOptions { TrustedRoots = [] } };

        Assert.Throws<ArgumentException>(() => new HttpAsmHandler(options));
    }

    /// <summary>The handler keeps the roots it was built with: a collection cleared afterwards changes nothing.</summary>
    [Fact]
    public async Task KeepsTheRootsItWasBuiltWith()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new TlsOrigin(pki.Server, c => ServeEach(c, (_, _) => "kept"u8.ToArray()), alpn: Http11);
        var roots = new X509Certificate2Collection { pki.Root };
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, Tls = new HttpAsmTlsOptions { TrustedRoots = roots } }));
        roots.Clear();

        Assert.Equal("kept", await client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));
    }
}
