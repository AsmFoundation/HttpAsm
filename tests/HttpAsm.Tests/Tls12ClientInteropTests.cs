using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's TLS 1.2 client (M3 step 9c) against TLS 1.2 servers written apart from it, over loopback TCP: .NET's
/// SslStream held to TLS 1.2 (OpenSSL 3.0's TLS 1.2 in the WSL image) under every TLS 1.2 suite of each kind of its key,
/// with client authentication; and openssl s_server -tls1_2 (3.0, and 3.5.9 where built) with every ECDHE group, every
/// kind of server key (RSA, RSASSA-PSS, the three curves, Ed25519, Ed448), client authentication with each kind of our
/// key, and its session tickets resumed in an abbreviated handshake. Each run carries a line each way and ends with
/// close_notify; our hello is the library's default one, offering TLS 1.3 beside 1.2 - the servers choose 1.2.
/// </summary>
public sealed class Tls12ClientInteropTests
{
    /// <summary>Each SslStream server certificate kind with each TLS 1.2 suite of its kind.</summary>
    /// <returns>The kinds and suites.</returns>
    public static TheoryData<string, TlsCipherSuite> SslStreamServers()
    {
        var data = new TheoryData<string, TlsCipherSuite>();
        foreach (string kind in new[] { "rsa2048", "p256", "p384", "p521" })
        {
            string auth = kind == "rsa2048" ? "RSA" : "ECDSA";
            foreach (string aead in new[] { "AES_128_GCM_SHA256", "AES_256_GCM_SHA384", "CHACHA20_POLY1305_SHA256" })
            {
                data.Add(kind, Enum.Parse<TlsCipherSuite>($"TLS_ECDHE_{auth}_WITH_{aead}"));
            }
        }

        return data;
    }

    /// <summary>
    /// SslStream as a TLS 1.2 server, the suite forced (CipherSuitesPolicy): our client connects in TLS 1.2 under that
    /// suite (httpasm_tls13_version 0x0303), verifies the ServerKeyExchange OpenSSL signed, keeps the certificate octet
    /// for octet, and a line goes each way before both close_notifys.
    /// </summary>
    /// <param name="kind">The server certificate's kind.</param>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(SslStreamServers))]
    [Requirement("RFC5246-7.4.9-p4", "RFC7627-5.2-p2", "RFC8422-2.1-p1", "RFC8422-2.2-p1", "RFC7627-5.1-p3", "RFC9325-3.1.1-2.5.1")]
    public void ConnectsToSslStreamInTls12(string kind, TlsCipherSuite suite)
    {
        Platform.RequireLinuxX64();
        using X509Certificate2 certificate = TlsClientInteropTests.ServerCertificate(kind);
        int version = 0;
        (Exception? failure, byte[] got) = TlsClientInteropTests.SslStreamServer(certificate, suite, null, client =>
        {
            Assert.True(client.Until(c => c.Connected), $"not connected: alert {client.Failed}");
            client.Send(Encoding.ASCII.GetBytes("hello from httpasm\n"));
            Assert.True(client.Until(c => c.Data.Count >= 18 && c.Closed), $"no answer, alert {client.Failed}");
            Assert.Equal("hello from dotnet\n", Encoding.ASCII.GetString([.. client.Data]));
        }, out var negotiated, out var peer, protocols: SslProtocols.Tls12, after: c => version = c.Version());
        Assert.Null(failure);
        Assert.Equal("hello from httpasm\n", Encoding.ASCII.GetString(got));
        Assert.Equal(0x0303, version);
        Assert.Equal((uint)(ushort)suite, negotiated.Suite);
        Assert.Equal(2, negotiated.Progress);
        Assert.Equal([certificate.RawData], peer);
    }

    /// <summary>
    /// SslStream as a TLS 1.2 server requiring a client certificate: our client answers its CertificateRequest with
    /// our chain and a CertificateVerify OpenSSL verifies (P-256, P-384, RSA), and the certificate SslStream reports is
    /// ours.
    /// </summary>
    /// <param name="kind">Our key's kind.</param>
    [Theory]
    [InlineData("p256")]
    [InlineData("p384")]
    [InlineData("rsa2048")]
    [Requirement("RFC5246-7.3-p12", "RFC5246-7.4.8-p6#1")]
    public void AuthenticatesToSslStreamInTls12(string kind)
    {
        Platform.RequireLinuxX64();
        using X509Certificate2 certificate = TlsClientInteropTests.ServerCertificate("p256");
        TlsInteropTests.Credential ours = TlsClientTests.Credential(kind);
        byte[]? seenByServer = null;
        (Exception? failure, _) = TlsClientInteropTests.SslStreamServer(certificate, null, c => seenByServer = c, client =>
        {
            Assert.True(client.Until(c => c.Connected), $"not connected: alert {client.Failed}");
            client.Send(Encoding.ASCII.GetBytes("hello from httpasm\n"));
            Assert.True(client.Until(c => c.Data.Count >= 18 && c.Closed), $"no answer, alert {client.Failed}");
        }, out _, out _, ours, SslProtocols.Tls12);
        Assert.Null(failure);
        Assert.Equal(ours.Certificate, seenByServer);
    }

    /// <summary>The openssl binaries a run has: the PATH's (3.0 in the WSL image), and 3.5.9 when built (also the server
    /// side's, <see cref="Tls12InteropTests"/>'s s_client runs).</summary>
    /// <returns>Their paths.</returns>
    internal static IEnumerable<string> OpenSsls() =>
        new[] { "openssl", Environment.GetEnvironmentVariable("HTTPASM_OPENSSL35") }.OfType<string>().Where(o => o.Length > 0 && (o == "openssl" || File.Exists(o))).Distinct();

    /// <summary>
    /// openssl s_server -tls1_2 in each ECDHE group (-groups: its ServerKeyExchange names it), 3.0 and 3.5.9: our
    /// ClientKeyExchange's share in it, connected in TLS 1.2 in that group, a line each way.
    /// </summary>
    /// <param name="name">s_server's name of the group.</param>
    /// <param name="group">Its NamedGroup.</param>
    [Theory]
    [InlineData("X25519", TlsEngine.X25519)]
    [InlineData("X448", TlsEngine.X448)]
    [InlineData("P-256", TlsEngine.Secp256r1)]
    [InlineData("P-384", TlsEngine.Secp384r1)]
    [InlineData("P-521", TlsEngine.Secp521r1)]
    [Requirement("RFC8422-5.10-p3", "RFC8422-5.1-p12#2")]
    public void ConnectsToOpenSslInEveryGroupInTls12(string name, ushort group)
    {
        Platform.RequireLinuxX64();
        foreach (string openssl in OpenSsls())
        {
            using var server = new TlsClientInteropTests.SServer(TlsOpenSslCliTests.Make("p256"), $"-groups {name}", openssl: openssl, version: "-tls1_2");
            using TlsClientHarness client = Tls12ClientTests.Client();
            TlsClientInteropTests.Connect(server, client, c => TlsClientInteropTests.Lines(server, c));
            Assert.Equal(0x0303, client.Version());
            Assert.True(client.Negotiated().Group == group, $"{openssl}: group {client.Negotiated().Group:X4}");
        }
    }

    /// <summary>
    /// Every kind of key openssl's TLS 1.2 server signs its ServerKeyExchange with - RSA (rsae), RSASSA-PSS (pss), the
    /// three curves, Ed25519, Ed448 - under the scheme expected from our list, which we verify; its certificate is the
    /// one we keep. OpenSSL signs with every curve under our first ECDSA code, 0x0403 - SHA-256's digest by a P-384 or
    /// P-521 key, which TLS 1.2 allows (RFC 5246 7.4.1.4.1 binds no curve to the code; TLS 1.3 would refuse it): our
    /// TLS 1.2 meaning of the scheme is what verifies it.
    /// </summary>
    /// <param name="kind">The key's kind (TlsOpenSslCliTests.Make's).</param>
    /// <param name="scheme">The scheme s_server signs with.</param>
    [Theory]
    [InlineData("rsa", (ushort)0x0804)]
    [InlineData("rsa-pss", (ushort)0x0809)]
    [InlineData("p256", (ushort)0x0403)]
    [InlineData("p384", (ushort)0x0403)]
    [InlineData("p521", (ushort)0x0403)]
    [InlineData("ed25519", (ushort)0x0807)]
    [InlineData("ed448", (ushort)0x0808)]
    [Requirement("RFC5246-7.4.3-p19#1", "RFC8422-5.10-p6",
        // (M3 step 9d) EdDSA as RFC 8032 computes it, Ed448 under the empty context: OpenSSL's signatures verify
        "RFC8422-5.10-p5#1", "RFC8422-5.10-p5#2")]
    public void VerifiesEveryKindOfOpenSslKeyInTls12(string kind, ushort scheme)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential credential = TlsOpenSslCliTests.Make(kind);
        using var server = new TlsClientInteropTests.SServer(credential, "", version: "-tls1_2");
        using TlsClientHarness client = Tls12ClientTests.Client();
        TlsClientInteropTests.Connect(server, client, c => TlsClientInteropTests.Lines(server, c));
        Assert.Equal(0x0303, client.Version());
        Assert.True(client.Negotiated().Scheme == scheme, $"scheme {client.Negotiated().Scheme:X4}");
        Assert.Equal([credential.Certificate], client.PeerChain());
    }

    /// <summary>
    /// s_server -tls1_2 requiring a client certificate (-Verify, ours its trust anchor): we answer with each kind of key
    /// a TLS 1.2 CertificateVerify of ours can sign with (the three curves, RSA, RSASSA-PSS), OpenSSL verifies it
    /// ("verify return:1"), 3.0 and 3.5.9.
    /// </summary>
    /// <param name="kind">Our key's kind.</param>
    [Theory]
    [InlineData("p256")]
    [InlineData("p384")]
    [InlineData("p521")]
    [InlineData("rsa2048")]
    [InlineData("rsa-pss")]
    [Requirement("RFC5246-7.3-p12", "RFC5246-7.4.8-p6#1", "RFC5246-7.4.8-p6#2")]
    public void AuthenticatesToOpenSslInTls12(string kind)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential ours = TlsClientTests.Credential(kind);
        foreach (string openssl in OpenSsls())
        {
            using var server = new TlsClientInteropTests.SServer(TlsOpenSslCliTests.Make("p256"), "-Verify 1 -verify_return_error", ours.Certificate,
                openssl: openssl, version: "-tls1_2");
            using TlsClientHarness client = Tls12ClientTests.Client(kind);
            TlsClientInteropTests.Connect(server, client, c => TlsClientInteropTests.Lines(server, c));
            Assert.True(server.WaitFor("verify return:1"), $"{openssl}: s_server did not verify: {server.Printed}");
        }
    }

    /// <summary>
    /// s_server -tls1_2's session ticket (RFC 5077; sent after every full handshake): our first connection saves the
    /// session it makes (CONNECTED's SESSION), our second offers it and is resumed in an abbreviated handshake
    /// (RESUMED; s_server says "Reused"), a line each way both times; 3.0 and 3.5.9.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-E.1-1", "RFC7627-5.3-p3")]
    public void ResumesOpenSslsSessionInTls12()
    {
        Platform.RequireLinuxX64();
        foreach (string openssl in OpenSsls())
        {
            using var world = new TlsTickets();
            world.UseRealTime();
            using var server = new TlsClientInteropTests.SServer(TlsOpenSslCliTests.Make("p256"), "-naccept 2", openssl: openssl, version: "-tls1_2");
            byte[] session;
            using (TlsClientHarness first = Tls12ClientTests.Client(configure: world.ClientSettings()))
            {
                TlsClientInteropTests.SocketClient? driven = null;
                ConnectOnce(server, first, c =>
                {
                    driven = c;
                    TlsClientInteropTests.Lines(server, c);
                });
                Assert.True((driven!.ConnectedFlags & TlsEngine.EventSession) != 0, $"{openssl}: no session: flags {driven.ConnectedFlags}");
                session = Assert.Single(first.Sessions);
            }

            using TlsClientHarness second = Tls12ClientTests.Client(configure: world.ClientSettings(), session: session);
            TlsClientInteropTests.SocketClient? resumed = null;
            ConnectOnce(server, second, c =>
            {
                resumed = c;
                TlsClientInteropTests.Lines(server, c);
            });
            Assert.True((resumed!.ConnectedFlags & TlsEngine.EventResumed) != 0, $"{openssl}: not resumed: flags {resumed.ConnectedFlags}\n{server.Printed}");
            Assert.True(server.WaitFor("Reused"), $"{openssl}: s_server did not reuse:\n{server.Printed}");
            Assert.True(server.Ended(), $"{openssl}: s_server did not end:\n{server.Printed}");
        }
    }

    /// <summary>One connection to a running s_server that serves more than one (-naccept 2): the client connects, the
    /// drive runs, then we close - s_server goes on to its next.</summary>
    /// <param name="server">The running s_server.</param>
    /// <param name="client">Our client (its hello queued).</param>
    /// <param name="drive">What happens on the connection.</param>
    private static void ConnectOnce(TlsClientInteropTests.SServer server, TlsClientHarness client, Action<TlsClientInteropTests.SocketClient> drive)
    {
        using var socket = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork, System.Net.Sockets.SocketType.Stream,
            System.Net.Sockets.ProtocolType.Tcp);
        socket.NoDelay = true;
        socket.Connect(System.Net.IPAddress.Loopback, server.Port);
        var driven = new TlsClientInteropTests.SocketClient(client, socket);
        Assert.True(driven.Until(c => c.Connected), $"not connected: alert {driven.Failed}\n{server.Printed}");
        drive(driven);
        Assert.Equal(0, client.Close());
        driven.Flush();
        socket.Shutdown(System.Net.Sockets.SocketShutdown.Send);
        driven.Until(c => c.Closed, 5);
    }
}
