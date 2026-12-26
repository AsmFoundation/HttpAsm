using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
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
/// The C client over TLS (M2 step 5: httpasm_client_connect_tls, httpasm_client_tls,
/// httpasm_client_session): against our own HTTPS server on both backends, against Kestrel
/// (.NET's TLS over OpenSSL), and against our engine as a scripted server
/// (<see cref="EngineTlsServer"/>) for what an HTTP server never does on its own - a KeyUpdate
/// before an answer, a post-handshake CertificateRequest, a body ended by the close with and
/// without close_notify, application data while idle, a record that does not open. And every
/// refusal: configurations and options the client refuses, alerts from either side as their
/// error codes, a silent server, a vanished one.
/// </summary>
public sealed class HttpsClientTests
{
    /// <summary>The protocols an HTTP/1.1 client offers.</summary>
    private static readonly string[] Http11 = ["http/1.1"];

    /// <summary>HTTPASM_ERROR_TLS_ALERT.</summary>
    private const int TlsAlert = 0x1000;

    /// <summary>HTTPASM_ERROR_TLS_PEER.</summary>
    private const int TlsPeer = 0x0100;

    /// <summary>The protocol the client's handshake chose (httpasm_tls13_alpn on httpasm_client_tls).</summary>
    /// <param name="client">The client.</param>
    /// <returns>The protocol, or "" for none.</returns>
    private static unsafe string Protocol(AsmClient client)
    {
        byte* name;
        nuint n = Native.Tls13Alpn(Native.ClientTls(client.Handle), &name);
        return n == 0 ? "" : Encoding.ASCII.GetString(name, (int)n);
    }

    /// <summary>The client's saved session through httpasm_client_session: asked with no room
    /// (minus its length), then copied into exactly that room (M3 step 9d's TLS 1.2 tests share it).</summary>
    /// <param name="client">The client.</param>
    /// <returns>The session, or null when there is none.</returns>
    internal static unsafe byte[]? Session(AsmClient client)
    {
        long needed = Native.ClientSession(client.Handle, null, 0);
        if (needed == 0)
        {
            return null;
        }

        Assert.True(needed < 0, $"no room answered {needed}");
        byte[] session = new byte[-needed];
        fixed (byte* s = session)
        {
            Assert.Equal(-needed, Native.ClientSession(client.Handle, s, (nuint)session.Length));
            Assert.Equal(needed, Native.ClientSession(client.Handle, s, (nuint)session.Length - 1));   // one short: refused
        }

        return session;
    }

    /// <summary>A connect that must succeed.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="config">The configuration.</param>
    /// <param name="session">A session to offer, or null.</param>
    /// <returns>The client.</returns>
    private static AsmClient Connect(int port, HttpsClientConfig config, byte[]? session = null)
    {
        (AsmClient? client, int error) = AsmClient.ConnectTls(port, config, session: session);
        Assert.True(client is not null, $"httpasm_client_connect_tls: {error}");
        Assert.Equal(0, error);
        return client;
    }

    /// <summary>
    /// (M3 step 9d) The C client forgets the session of a connection a fatal alert ended over TLS 1.3 as over TLS 1.2
    /// (RFC 9846 6: the PSKs of a failed connection's tickets "SHOULD be discarded if possible";
    /// HttpsTls12Tests.TheCClientForgetsTheSessionOfAFailedConnection holds TLS 1.2 to RFC 5246 7.2's MUST): the TLS 1.3
    /// model as the server (<see cref="TlsTestServer"/> over a socket) answers the first request with a NewSessionTicket
    /// and the answer - httpasm_client_session then holds the session the ticket made - and the second with its fatal
    /// internal_error: that send fails with the server's alert, and httpasm_client_session answers 0 from then on.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    [Requirement("RFC9846-6-3#4")]
    public async Task ForgetsTheSessionOfAFailedConnection()
    {
        Platform.RequireLinuxX64();
        byte[] answer = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var model = new TlsTestServer();
        Task serving = Task.Run(() =>
        {
            using Socket socket = listener.AcceptSocket();
            socket.ReceiveTimeout = 10_000;
            socket.Send(model.Answer(HttpsTls12Tests.ReadRecord(socket)));     // the hello: one record
            while (!model.ClientFinished)
            {
                model.Take(HttpsTls12Tests.ReadRecord(socket));
            }

            while (model.Data.Count == 0)
            {
                model.Take(HttpsTls12Tests.ReadRecord(socket));
            }

            socket.Send([.. model.Ticket([]), .. model.Seal(23, answer)]);     // a ticket with the first answer
            int first = model.Data.Count;
            while (model.Data.Count == first)
            {
                model.Take(HttpsTls12Tests.ReadRecord(socket));
            }

            socket.Send(model.Seal(21, [2, 80]));                               // fatal internal_error for the second
            try
            {
                while (true)
                {
                    model.Take(HttpsTls12Tests.ReadRecord(socket));
                }
            }
            catch (Exception e) when (e is EndOfStreamException or SocketException)
            {
                // the client's end, a FIN or a reset
            }
        }, TestContext.Current.CancellationToken);
        using (var settings = new HttpsClientConfig(Http11))
        using (AsmClient client = Connect(((IPEndPoint)listener.LocalEndpoint).Port, settings))
        {
            ClientResult first = client.Send("GET", "/");
            Assert.True(first.Result == 0, $"the first request: {first.Result}");
            Assert.NotNull(Session(client));
            Assert.Equal(-(TlsAlert + TlsPeer + 80), client.Send("GET", "/").Result);
            Assert.Null(Session(client));
        }

        await serving.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// (M5's client, C5) A server that goes on with session tickets behind its answer, more of them than the kernel holds: the look that the C client has at its connection before the next request ends after sixteen reads, and the
    /// connection counts as ended, with nothing sent. (The look went on for as long as such a server did, and no bound of the caller's held there. Here the tickets end after 2 MB, and the request went out behind them.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TakesAServerThatTalksOnForGone()
    {
        Platform.RequireLinuxX64();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var model = new TlsTestServer();
        using var full = new ManualResetEventSlim();
        Task<int> serving = Task.Run(() =>
        {
            using Socket socket = listener.AcceptSocket();
            socket.ReceiveTimeout = 10_000;
            socket.Send(model.Answer(HttpsTls12Tests.ReadRecord(socket)));     // the hello: one record
            Asked(0);
            byte[] answer = model.Seal(23, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
            byte[] message = [.. Enumerable.Repeat(TlsTestServer.TicketMessage(7200, 1, [1], [9], []), 36).SelectMany(ticket => ticket)];
            byte[] tickets = [.. Enumerable.Range(0, 2_000_000 / message.Length).SelectMany(_ => model.Seal(22, message))];
            socket.Send(answer);
            int went = 0;
            socket.Blocking = false;
            while (went < tickets.Length)
            {
                int now = socket.Send(tickets.AsSpan(went), SocketFlags.None, out SocketError error);
                if (error == SocketError.WouldBlock)
                {
                    break;                                                      // the kernel holds what it can
                }

                went += now;
            }

            full.Set();
            socket.Blocking = true;
            try
            {
                socket.Send(tickets.AsSpan(went));
                Asked(model.Data.Count);
                socket.Send(model.Seal(23, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nlate"u8.ToArray()));
            }
            catch (Exception e) when (e is EndOfStreamException or SocketException)
            {
                // the client's end
            }

            return went;

            void Asked(int before)
            {
                while (!model.ClientFinished || model.Data.Count == before)
                {
                    model.Take(HttpsTls12Tests.ReadRecord(socket));
                }
            }
        }, TestContext.Current.CancellationToken);
        using (var settings = new HttpsClientConfig(Http11))
        using (AsmClient client = Connect(((IPEndPoint)listener.LocalEndpoint).Port, settings))
        {
            Assert.Equal("ok", Encoding.ASCII.GetString(client.Send("GET", "/").Body));
            Assert.True(full.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken), "the kernel took no tickets");
            Assert.Equal(-107, client.Send("GET", "/").Result);                 // ENOTCONN: nothing of it was sent
            Assert.Equal(-107, client.Send("GET", "/").Result);
        }

        int held = await serving.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken);
        Assert.True(held > 17 * 19_456, $"the kernel held {held} octets of tickets, fewer than sixteen reads take");
    }

    /// <summary>
    /// The C client against our HTTPS server: answers of 0 octets to 3 MiB and uploads of up to
    /// 1 MiB echoed, around a record's 16 KiB and across many records, on one kept-alive
    /// connection; ALPN "http/1.1" chosen when offered (the server prefers h2, which the client
    /// does not offer), none when the client offers none - HTTP/1.1 either way.
    /// </summary>
    [Fact]
    public void SpeaksHttp11ToOurServer()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig server = HttpsServerTests.Config();
        using var http = new TestServer(HttpsServerTests.Echo, maxBody: 4 << 20, tls: server);
        foreach (string[]? offered in new[] { Http11, null })
        {
            using var config = new HttpsClientConfig(offered);
            using AsmClient client = Connect(http.Port, config);
            Assert.Equal(offered is null ? "" : "http/1.1", Protocol(client));
            foreach (int n in new[] { 0, 1, 100, 16_383, 16_384, 16_385, 100_000, 3 << 20 })
            {
                ClientResult r = client.Send("GET", $"/?n={n}");
                Assert.Equal(0, r.Result);
                Assert.Equal(("1.1", "tls"), (r.Field("X-Version"), r.Field("X-Tls")));
                Assert.Equal(HttpsServerTests.Pattern(n), r.Body);
            }

            foreach (int n in new[] { 1, 16_384, 16_385, 70_000, 1 << 20 })
            {
                byte[] body = HttpsServerTests.Pattern(n);
                ClientResult r = client.Send("POST", "/", body);
                Assert.Equal(0, r.Result);
                Assert.Equal(body, r.Body);
            }
        }
    }

    /// <summary>
    /// Client authentication through the C client: a configuration with our key and certificate
    /// answers the server's CertificateRequest, and the server's handler reads that certificate
    /// (httpasm_exchange_tls); without them, a server that requires one refuses the client
    /// (certificate_required, the server's alert) - after the client's Finished, as TLS 1.3 has
    /// it, so the first request fails with the alert's code.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1.3-3#1")]
    public void PresentsItsCertificateWhenAsked()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential mine = TlsClientTests.Credential("p256");
        using HttpsConfig server = HttpsServerTests.Config(flags: TlsEngine.ClientAuthRequire);
        using var http = new TestServer(HttpsServerTests.Who, tls: server);
        using (var named = new HttpsClientConfig(Http11, mine))
        using (AsmClient client = Connect(http.Port, named))
        {
            ClientResult r = client.Send("GET", "/");
            Assert.Equal(0, r.Result);
            Assert.Equal(Convert.ToHexString(SHA256.HashData(mine.Certificate)), r.Field("X-Client"));
        }

        using var anonymous = new HttpsClientConfig(Http11);
        (AsmClient? refused, int error) = AsmClient.ConnectTls(http.Port, anonymous);
        if (refused is null)
        {
            Assert.Equal(-(TlsAlert + TlsPeer + 116), error);              // the alert came first
            return;
        }

        using (refused)
        {
            Assert.Equal(-(TlsAlert + TlsPeer + 116), refused.Send("GET", "/").Result);  // certificate_required
            Assert.Equal(-107, refused.Send("GET", "/").Result);          // closed with it
        }
    }

    /// <summary>
    /// Sessions: the client saves the newest session the server's tickets gave (httpasm_client_session:
    /// minus its length with no room, the octets with exactly that room, minus again one octet
    /// short); a second connection offering it resumes (httpasm_tls13_resumed); a session the
    /// engine cannot offer (octets that are none) is dropped and the handshake is a full one; a
    /// configuration without a clock saves none.
    /// </summary>
    /// <exception cref="InvalidOperationException">The first connection saved no session (the
    /// test fails with it).</exception>
    [Fact]
    public void SavesSessionsAndResumes()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.UseRealTime();
        using HttpsConfig server = HttpsServerTests.Config(configure: world.ServerSettings());
        using var http = new TestServer(HttpsServerTests.Echo, tls: server);
        using var config = new HttpsClientConfig(Http11);
        byte[] session;
        using (AsmClient first = Connect(http.Port, config))
        {
            Assert.Equal(0, first.Send("GET", "/?n=1").Result);         // the tickets come with or before it
            Assert.Equal(0, first.Send("GET", "/?n=2").Result);         // (and the idle check takes any after)
            session = Session(first) ?? throw new InvalidOperationException("no session was saved");
        }

        unsafe
        {
            using AsmClient second = Connect(http.Port, config, session);
            Assert.True(Native.Tls13Resumed(Native.ClientTls(second.Handle), null) >= 1, "the session was not resumed");
            Assert.Equal(HttpsServerTests.Pattern(9), second.Send("GET", "/?n=9").Body);

            using AsmClient junk = Connect(http.Port, config, [1, 2, 3, 4, 5, 6, 7, 8]);
            Assert.Equal(0, Native.Tls13Resumed(Native.ClientTls(junk.Handle), null));   // a full handshake
            Assert.Equal(HttpsServerTests.Pattern(3), junk.Send("GET", "/?n=3").Body);
        }

        using var clockless = new HttpsClientConfig(Http11, clock: false);
        using AsmClient none = Connect(http.Port, clockless);
        Assert.Equal(0, none.Send("GET", "/?n=1").Result);
        Assert.Equal(0, none.Send("GET", "/?n=1").Result);
        Assert.Null(Session(none));
    }

    /// <summary>
    /// (2026-12-18, the owner's "one address type everywhere": an IPv4 address and a port before) The TLS client
    /// connects to an IPv6 address too: the handshake and a request over ::1, to a server listening there alone.
    /// </summary>
    [Fact]
    public void ConnectsOverIpv6()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig both = HttpsServerTests.Config();
        using var server = new TestServer(HttpsServerTests.Echo, tls: both, edit: PeerTests.OnlyIpv6Loopback);
        using var config = new HttpsClientConfig(Http11);

        (AsmClient? client, int error) = AsmClient.ConnectTls(server.Port, config, ipv6: true);
        Assert.Equal(0, error);
        using (client)
        {
            Assert.Equal(200, client!.Send("GET", "/six").Status);
        }
    }

    /// <summary>
    /// What the client refuses before or during its handshake, each with its error: no
    /// configuration, one init never filled, 0-RTT asked for (this client completes the
    /// handshake first), a server_name the engine refuses - all -EINVAL with nothing sent; a
    /// server choosing a protocol the client cannot speak (h2: -EPROTO); no protocol in common
    /// (the server's no_application_protocol); none listening (-ECONNREFUSED). And the accessors
    /// on a cleartext client and on none: no TLS state, no session.
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.2-p1#2")]
    public unsafe void RefusesWhatItMust()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig both = HttpsServerTests.Config();
        using var http = new TestServer(HttpsServerTests.Echo, tls: both);
        using var config = new HttpsClientConfig(Http11);

        int error = 0;
        var address = HttpAsmAddress.Loopback(http.Port);
        Assert.Equal(0, Native.ClientConnectTls(&address, 1000, null, null, &error));
        Assert.Equal(-22, error);
        TlsClientConfig empty = default;
        error = 0;
        Assert.Equal(0, Native.ClientConnectTls(&address, 1000, &empty, null, &error));
        Assert.Equal(-22, error);
        Assert.Equal(0, Native.ClientConnectTls(&address, 1000, &empty, null, null));   // error may be NULL
        Assert.Equal(-22, AsmClient.ConnectTls(http.Port, config, flags: TlsEngine.ResumeEarlyData).Error);
        Assert.Equal(-22, AsmClient.ConnectTls(http.Port, config, serverName: "not a host name").Error);
        (AsmClient? plain, int noOptions) = AsmClient.ConnectTls(http.Port, config, noOptions: true);
        using (plain)
        {
            Assert.Equal(0, noOptions);                                         // NULL options: none of them
            Assert.Equal(0, plain!.Send("GET", "/").Result);
        }

        using (HttpsConfig onlyH2 = HttpsServerTests.Config(protocols: ["h2"]))
        using (var h2 = new TestServer(HttpsServerTests.Echo, tls: onlyH2))
        {
            using var offersBoth = new HttpsClientConfig(["h2", "http/1.1"]);
            Assert.Equal(-71, AsmClient.ConnectTls(h2.Port, offersBoth).Error);                       // -EPROTO
            Assert.Equal(-(TlsAlert + TlsPeer + 120), AsmClient.ConnectTls(h2.Port, config).Error);   // no_application_protocol
        }

        // a protocol of http/1.1's length that is not it: refused as h2 is
        using (HttpsConfig onlySpdy = HttpsServerTests.Config(protocols: ["spdy/3.1"]))
        using (var spdy = new TestServer(HttpsServerTests.Echo, tls: onlySpdy))
        {
            using var offersSpdy = new HttpsClientConfig(["spdy/3.1", "http/1.1"]);
            Assert.Equal(-71, AsmClient.ConnectTls(spdy.Port, offersSpdy).Error);
        }

        // a port held bound but never listening: the kernel answers its SYN with a reset, and no other
        // test's server can take it meanwhile - a port freed instead (a listener stopped) was taken
        // once by a parallel test's server, which then reset the TLS client (-104: CI run
        // 46742541095's coverage pass, 2026-12-01)
        using (var held = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            held.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            int closedPort = ((IPEndPoint)held.LocalEndPoint!).Port;
            Assert.Equal(-111, AsmClient.ConnectTls(closedPort, config).Error);   // -ECONNREFUSED
        }

        Assert.True(Native.ClientTls(0) == null);
        Assert.Equal(0, Native.ClientSession(0, null, 0));
        using var cleartext = new TestServer(HttpsServerTests.Echo);
        using var clear = new AsmClient(cleartext.Port);
        Assert.True(Native.ClientTls(clear.Handle) == null);
        Assert.Equal(0, Native.ClientSession(clear.Handle, null, 0));
    }

    /// <summary>
    /// A server that never answers the ClientHello fails the connect with -ETIMEDOUT once the
    /// timeout passed (300 ms: well within seconds); one that closes at once, nothing said, with
    /// -ECONNRESET.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task ReportsSilentAndVanishedServers()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var config = new HttpsClientConfig(Http11);
        var silent = new TcpListener(IPAddress.Loopback, 0);
        silent.Start();
        try
        {
            int port = ((IPEndPoint)silent.LocalEndpoint).Port;
            var clock = System.Diagnostics.Stopwatch.StartNew();
            Assert.Equal(-110, (await Task.Run(() => AsmClient.ConnectTls(port, config, timeoutMs: 300), ct)).Error);   // -ETIMEDOUT
            Assert.True(clock.ElapsedMilliseconds < 5000, $"{clock.ElapsedMilliseconds} ms");
            using (Socket first = await silent.AcceptSocketAsync(ct))
            {
                // the timed-out connection's socket: dropped
            }

            Task<(AsmClient? Client, int Error)> connecting = Task.Run(() => AsmClient.ConnectTls(port, config), ct);
            using (Socket second = await silent.AcceptSocketAsync(ct))
            {
                second.Close();                                               // at once, nothing said
            }

            Assert.Equal(-104, (await connecting).Error);                     // -ECONNRESET
        }
        finally
        {
            silent.Stop();
        }
    }

    /// <summary>A server engine of the test credential, its random source the library's (each
    /// connection a fresh one), offering http/1.1 when asked.</summary>
    /// <param name="flags">HTTPASM_TLS_* flags.</param>
    /// <param name="configure">More configuration, or null.</param>
    /// <returns>The factory.</returns>
    private static Func<TlsServerHarness> Engine(uint flags = 0, ConfigSetter? configure = null)
    {
        TlsInteropTests.Credential c = TlsClientTests.Credential("p256");
        return () => new TlsServerHarness(c.Key, [c.Certificate], flags: flags, libraryRandom: true, configure: configure);
    }

    /// <summary>
    /// The server's KeyUpdate asking for ours, sent before its answer (RFC 9846 4.7.3): the
    /// client opens the answer under the server's next key, and sends its own KeyUpdate before
    /// its next request, which the server opens under the client's next key; the requests go on.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.3-4#1", "RFC9112-9.8-8#1")]
    public void FollowsTheServersKeyUpdates()
    {
        Platform.RequireLinuxX64();
        int answered = 0;
        bool notified = false;
        using var server = new EngineTlsServer(Engine(), peer =>
        {
            Assert.True(peer.Handshake());
            peer.ReadRequest();
            Assert.Equal(0, peer.Tls.KeyUpdate(request: true));
            peer.Write("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none");
            ulong before = peer.Tls.WriteSequence;
            peer.ReadRequest();                                               // under the client's next key
            peer.Write("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo");
            Assert.True(before >= 1);
            Interlocked.Increment(ref answered);
            peer.WaitForEnd();
            notified = peer.PeerClosed;                                       // the client's close said close_notify first
        });
        using var config = new HttpsClientConfig(Http11);
        using (AsmClient client = Connect(server.Port, config))
        {
            Assert.Equal("one", client.Send("GET", "/").Text);
            Assert.Equal("two", client.Send("GET", "/").Text);
        }

        server.Dispose();
        Assert.Empty(server.Errors);
        Assert.Equal(1, answered);
        Assert.True(notified, "httpasm_client_close sent no close_notify before its FIN");
    }

    /// <summary>
    /// Post-handshake authentication (RFC 9846 4.6.2): a client configured for it
    /// (HTTPASM_TLS_CLIENT_POST_AUTH) with a credential answers the server's CertificateRequest
    /// that comes while it waits for an answer - its Certificate, CertificateVerify and Finished
    /// sent at once from inside httpasm_client_send - and the server, having seen
    /// AUTHENTICATED, answers.
    /// </summary>
    [Fact]
    public void AnswersAPostHandshakeCertificateRequest()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential mine = TlsClientTests.Credential("p384");
        using var server = new EngineTlsServer(Engine(TlsEngine.ClientAuthRequest), peer =>
        {
            Assert.True(peer.Handshake());
            peer.ReadRequest();
            Assert.Equal(0, peer.Tls.RequestCertificate());
            Assert.True(peer.Pump(p => p.Events.Any(e => e.Event.Kind == TlsEngine.EventAuthenticated)), "no answer to the request");
            string hash = Convert.ToHexString(SHA256.HashData(peer.Tls.PeerChain()[0]));
            peer.Write($"HTTP/1.1 200 OK\r\nContent-Length: {hash.Length}\r\n\r\n{hash}");
            peer.WaitForEnd();
        });
        using var config = new HttpsClientConfig(Http11, mine, TlsEngine.ClientPostAuth);
        using (AsmClient client = Connect(server.Port, config))
        {
            Assert.Equal(Convert.ToHexString(SHA256.HashData(mine.Certificate)), client.Send("GET", "/").Text);
        }

        server.Dispose();
        Assert.Empty(server.Errors);
    }

    /// <summary>
    /// A body delimited by the close (RFC 9112 6.3) is whole only at close_notify: with it, the
    /// answer is returned and the connection is done; with a FIN and no close_notify, the answer
    /// may have been cut short by anyone on the path (RFC 9112 9.8: an incomplete close), so the
    /// call fails with -ECONNRESET. A Content-Length answer followed by a FIN without
    /// close_notify is whole all the same.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-6.1-4", "RFC9112-9.8-4", "RFC9846-6.1-6")]
    public void TakesTheCloseOnlyWithCloseNotify()
    {
        Platform.RequireLinuxX64();
        var endings = new (string Name, string Answer, bool Notify, int Result, string Body)[]
        {
            ("close_notify", "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it", true, 0, "all of it"),
            ("FIN alone", "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nall of it?", false, -104, ""),
            ("framed, FIN alone", "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nframed", false, 0, "framed"),
        };
        foreach ((string name, string answer, bool notify, int result, string body) in endings)
        {
            using var server = new EngineTlsServer(Engine(), peer =>
            {
                Assert.True(peer.Handshake());
                peer.ReadRequest();
                peer.Write(answer);
                if (notify)
                {
                    peer.CloseNotify();
                }

                peer.Fin();
                peer.WaitForEnd();
            });
            using var config = new HttpsClientConfig(Http11);
            using (AsmClient client = Connect(server.Port, config))
            {
                ClientResult r = client.Send("GET", "/");
                Assert.True(r.Result == result, $"{name}: {r.Result}");
                Assert.True(r.Text == body, $"{name}: {r.Text}");
                Assert.Equal(-107, client.Send("GET", "/").Result);          // closed either way
            }

            server.Dispose();
            Assert.Empty(server.Errors);
        }
    }

    /// <summary>
    /// The idle check before each request reads records, not octets: tickets and KeyUpdates are
    /// the server's to send between answers and are taken quietly; application data that no
    /// request asked for fails the next send with -EPROTO (RFC 9112 9.2), and a close_notify, a
    /// FIN alone, a reset or a record that does not open (our alert, sent to the server before the
    /// close) with -ENOTCONN, the request unsent each time.
    /// </summary>
    [Fact]
    public void ChecksTheIdleConnectionByItsRecords()
    {
        Platform.RequireLinuxX64();
        var cases = new (string Name, Action<EngineTlsPeer> Idle, int Result)[]
        {
            ("a KeyUpdate", p => { Assert.Equal(0, p.Tls.KeyUpdate(request: false)); p.Flush(); }, 0),
            ("unasked data", p => p.Write("surprise"), -71),
            ("close_notify", p => p.CloseNotify(), -107),
            ("a FIN alone", p => p.Fin(), -107),
            ("a reset", p => p.Abort(), -107),
            ("a broken record", p => p.Raw([23, 3, 3, 0, 20, .. new byte[20]]), -107),
        };
        foreach ((string name, Action<EngineTlsPeer> idle, int result) in cases)
        {
            using var server = new EngineTlsServer(Engine(), peer =>
            {
                Assert.True(peer.Handshake());
                peer.ReadRequest();
                peer.Write("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst");
                idle(peer);
                if (result == 0)
                {
                    peer.ReadRequest();
                    peer.Write("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond");
                }

                peer.WaitForEnd();
            });
            using var config = new HttpsClientConfig(Http11);
            using (AsmClient client = Connect(server.Port, config))
            {
                Assert.Equal("first", client.Send("GET", "/").Text);
                Thread.Sleep(200);                                            // the idle records arrive
                ClientResult r = client.Send("GET", "/");
                Assert.True(r.Result == result, $"{name}: {r.Result}");
                if (result == 0)
                {
                    Assert.Equal("second", r.Text);
                }
            }

            server.Dispose();
            Assert.Empty(server.Errors);
        }
    }

    /// <summary>
    /// What the server says behind the handshake belongs to it: TLS 1.3's client is done first, so a
    /// server that refuses it - its certificate, say - is heard at the first request. That request is
    /// unsent too, but a new connection would hear the same again, so its result is what was said (a
    /// record that does not open, here: bad_record_mac) and not -ENOTCONN, which would send the caller
    /// there. A FIN says nothing, and is -ENOTCONN.
    /// </summary>
    /// <param name="fin">The server only closes.</param>
    /// <param name="result">What the first request hears.</param>
    [Theory]
    [InlineData(false, -(TlsAlert + 20))]
    [InlineData(true, -107)]
    public void TellsTheFirstRequestWhatTheServerSaidBehindTheHandshake(bool fin, int result)
    {
        Platform.RequireLinuxX64();
        using var server = new EngineTlsServer(Engine(), peer =>
        {
            Assert.True(peer.Handshake());
            if (fin)
            {
                peer.Fin();
            }
            else
            {
                peer.Raw([23, 3, 3, 0, 20, .. new byte[20]]);
            }

            peer.WaitForEnd();
            Assert.Empty(peer.Plain);                                     // no request came
        });
        using var config = new HttpsClientConfig(Http11);
        using (AsmClient client = Connect(server.Port, config))
        {
            Thread.Sleep(200);                                            // it has arrived
            Assert.Equal(result, client.Send("GET", "/").Result);
            Assert.Equal(-107, client.Send("GET", "/").Result);
        }

        server.Dispose();
        Assert.Empty(server.Errors);
    }

    /// <summary>
    /// An upload the server cuts off: it reads the request's head, then resets the connection
    /// while the client still seals and sends the 32 MiB body - the body's send fails
    /// (-ECONNRESET or -EPIPE, whichever the socket reports first) and the client is closed.
    /// </summary>
    [Fact]
    public void FailsAnUploadTheServerCutsOff()
    {
        Platform.RequireLinuxX64();
        using var server = new EngineTlsServer(Engine(), peer =>
        {
            Assert.True(peer.Handshake());
            Assert.True(peer.Pump(p => p.Plain.ToArray().AsSpan().IndexOf("\r\n\r\n"u8) >= 0), "the head never came");
            peer.Abort();
        });
        using var config = new HttpsClientConfig(Http11);
        using (AsmClient client = Connect(server.Port, config))
        {
            int result = client.Send("POST", "/", new byte[32 << 20]).Result;
            Assert.True(result is -104 or -32, $"the cut upload answered {result}");
            Assert.Equal(-107, client.Send("GET", "/").Result);
        }

        server.Dispose();
        Assert.Empty(server.Errors);
    }

    /// <summary>
    /// An answer that stops coming: a server that sends half of its answer's records and then
    /// nothing fails the request with -ETIMEDOUT once the client's timeout passed (300 ms: well
    /// within seconds), and the connection is closed with it.
    /// </summary>
    [Fact]
    public void TimesOutAnAnswerThatStops()
    {
        Platform.RequireLinuxX64();
        using var server = new EngineTlsServer(Engine(), peer =>
        {
            Assert.True(peer.Handshake());
            peer.ReadRequest();
            peer.Write("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhalf");
            peer.WaitForEnd();
        });
        using var config = new HttpsClientConfig(Http11);
        (AsmClient? client, int error) = AsmClient.ConnectTls(server.Port, config, timeoutMs: 300);
        Assert.Equal(0, error);
        using (client)
        {
            var clock = System.Diagnostics.Stopwatch.StartNew();
            Assert.Equal(-110, client!.Send("GET", "/").Result);              // -ETIMEDOUT
            Assert.True(clock.ElapsedMilliseconds < 5000, $"{clock.ElapsedMilliseconds} ms");
            Assert.Equal(-107, client.Send("GET", "/").Result);              // closed with it
        }

        server.Dispose();
        Assert.Empty(server.Errors);
    }

    /// <summary>
    /// Kestrel over TLS (ASP.NET Core's HTTPS, .NET's TLS over OpenSSL) as the server: a
    /// fixed-length answer, a chunked one written in pieces, an echoed POST body, on one
    /// connection - the C client's records read by an independent TLS stack and the other way.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TalksToKestrelOverTls()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using X509Certificate2 certificate = HttpsServerTests.WithKey(TlsClientTests.Credential("p256"));
        var builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, listen =>
        {
            listen.Protocols = HttpProtocols.Http1AndHttp2;
            listen.UseHttps(certificate);
        }));
        builder.Logging.ClearProviders();
        await using var app = builder.Build();
        app.MapGet("/fixed", () => "fixed answer");
        app.MapGet("/chunked", async (HttpContext context) =>
        {
            for (int i = 0; i < 5; i++)
            {
                await context.Response.WriteAsync(FormattableString.Invariant($"part{i};"), context.RequestAborted);
                await context.Response.Body.FlushAsync(context.RequestAborted);
            }
        });
        app.MapPost("/echo", async (HttpContext context) =>
        {
            using var reader = new StreamReader(context.Request.Body);
            await context.Response.WriteAsync("echo:" + await reader.ReadToEndAsync(context.RequestAborted), context.RequestAborted);
        });
        await app.StartAsync(ct);
        int port = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()).Port;

        using (var config = new HttpsClientConfig(Http11))
        using (AsmClient client = Connect(port, config))
        {
            Assert.Equal("http/1.1", Protocol(client));
            Assert.Equal("fixed answer", client.Send("GET", "/fixed").Text);
            ClientResult chunked = client.Send("GET", "/chunked");
            Assert.Equal("part0;part1;part2;part3;part4;", chunked.Text);
            Assert.NotEqual(0u, chunked.Flags & 0x0002);                        // HTTPASM_RESPONSE_HEAD_CHUNKED
            string big = new('k', 100_000);
            Assert.Equal("echo:" + big, client.Send("POST", "/echo", big).Text);
        }

        await app.StopAsync(ct);
    }

    /// <summary>
    /// httpasm_client_limit over TLS (M3 step 7d): under a bound and a deadline the client still reads answers of
    /// many records and sends uploads of many (its waits are the deadline's polls, for the time left); a record whose
    /// plaintext would take the input past the bound fails the send with -EMSGSIZE (nothing of it copied) and closes;
    /// and a server that stops reading after its handshake leaves a 16 MiB upload waiting for room until the total
    /// ends it (-ETIMEDOUT), whatever the connect's own timeout.
    /// </summary>
    [Fact]
    public void BoundsASendOverTls()
    {
        Platform.RequireLinuxX64();
        using HttpsConfig server = HttpsServerTests.Config();
        using var http = new TestServer(HttpsServerTests.Echo, maxBody: 4 << 20, tls: server);
        using var config = new HttpsClientConfig(Http11);
        using (AsmClient client = Connect(http.Port, config))
        {
            client.Limit(1 << 20, 10_000);
            ClientResult r = client.Send("GET", "/?n=100000");
            Assert.Equal(0, r.Result);
            Assert.Equal(HttpsServerTests.Pattern(100_000), r.Body);
            byte[] upload = HttpsServerTests.Pattern(70_000);
            Assert.Equal(upload, client.Send("POST", "/", upload).Body);
            client.Limit(100, 10_000);
            Assert.Equal(-90, client.Send("GET", "/?n=1000").Result);
            Assert.Equal(-107, client.Send("GET", "/").Result);
        }

        using var stop = new ManualResetEventSlim();
        using var deaf = new EngineTlsServer(Engine(), peer =>
        {
            Assert.True(peer.Handshake());
            stop.Wait(TimeSpan.FromSeconds(20));                                 // reads nothing more
        });
        using (AsmClient client = Connect(deaf.Port, config))
        {
            client.Limit(0, 400);
            long start = Environment.TickCount64;
            Assert.Equal(-110, client.Send("POST", "/", new byte[16 << 20]).Result);
            long took = Environment.TickCount64 - start;
            Assert.True(took >= 350 && took < 5000, $"took {took} ms");
        }

        stop.Set();
    }

    /// <summary>
    /// httpasm_client_limit on TLS reads (M3 step 7d), with a peer of our own choosing what each record holds: a
    /// chunked answer whole in one record - no Content-Length for the head's check to refuse first - whose plaintext
    /// would take the input past the bound fails the send with -EMSGSIZE and closes, nothing of it copied, while a
    /// bound it fits answers it; a chunked answer of 40,000 octets in three records grows the input past its first
    /// 16 KiB under a bound of 1 MiB (each growth no more than the bound); and a server that handshakes, then says
    /// nothing, leaves the read waiting only until the send's total (-ETIMEDOUT at about 300 ms), never for the
    /// connect's 10 s timeout. No other test reached any of them: the step 7d mutation run's c9 (the record's check
    /// gone, the record copied past the bound - the body complete in it answered 0) and c14 (the read's poll for the
    /// time left gone: it waited out SO_RCVTIMEO) passed every class until this one, and the coverage gate found the
    /// bounded growth unrun (a Content-Length body's input is sized at the head instead).
    /// </summary>
    [Fact]
    public void BoundsTlsReadsInOctetsAndTime()
    {
        Platform.RequireLinuxX64();
        using var config = new HttpsClientConfig(Http11);
        foreach ((uint bound, int size, int expected) in new[] { (8000u, 5000, 0), (1000u, 5000, -90), (1u << 20, 40_000, 0) })
        {
            string body = new('x', size);
            string answer = $"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{size:x}\r\n{body}\r\n0\r\n\r\n";
            using var chunked = new EngineTlsServer(Engine(), peer =>
            {
                Assert.True(peer.Handshake());
                peer.ReadRequest();
                peer.Write(answer);                                              // 5,000: one record; 40,000: three
                peer.WaitForEnd();
            });
            using AsmClient client = Connect(chunked.Port, config);
            client.Limit(bound, 10_000);
            ClientResult r = client.Send("GET", "/");
            Assert.True(r.Result == expected, $"bound {bound}: {r.Result}");
            if (expected == 0)
            {
                Assert.Equal(body, r.Text);
            }
            else
            {
                Assert.Equal(-107, client.Send("GET", "/").Result);              // -ENOTCONN: closed
            }
        }

        using var stop = new ManualResetEventSlim();
        using var silent = new EngineTlsServer(Engine(), peer =>
        {
            Assert.True(peer.Handshake());
            stop.Wait(TimeSpan.FromSeconds(20));                                 // answers nothing
        });
        (AsmClient? waiting, int error) = AsmClient.ConnectTls(silent.Port, config, timeoutMs: 10_000);
        Assert.True(waiting is not null, $"httpasm_client_connect_tls: {error}");
        using (waiting)
        {
            waiting.Limit(0, 300);
            long start = Environment.TickCount64;
            Assert.Equal(-110, waiting.Send("GET", "/").Result);
            long took = Environment.TickCount64 - start;
            Assert.True(took >= 250 && took < 3000, $"took {took} ms: the total's, not the connect's 10 s");
        }

        stop.Set();
    }
}
