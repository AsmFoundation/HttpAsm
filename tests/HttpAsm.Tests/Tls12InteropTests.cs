using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's TLS 1.2 server (M3 step 9b) against .NET's SslStream as the client, held to TLS 1.2 (on Linux OpenSSL's
/// TLS 1.2: 3.0 in the WSL image and on CI's runners - an implementation written apart from this one). Each handshake
/// runs over loopback TCP, the engine pumped by a thread of the test (<see cref="TlsInteropTests.Serve"/>: records read
/// off the socket, fed one at a time, its output written back), and carries application data both ways (an echo) and
/// both sides' close_notify.
/// </summary>
public sealed class Tls12InteropTests
{
    /// <summary>What one TLS 1.2 interop run saw.</summary>
    /// <param name="Suite">SslStream's negotiated suite.</param>
    /// <param name="Protocol">SslStream's negotiated protocol.</param>
    /// <param name="Echoed">What came back for what was sent.</param>
    /// <param name="Negotiated">The engine's own account (progress, suite, group, scheme).</param>
    /// <param name="Version">httpasm_tls13_version's answer.</param>
    /// <param name="ServerSawClose">Whether the engine got the client's close_notify.</param>
    /// <param name="PeerChain">The client's chain as the engine kept it (empty: none came, or the client declined).</param>
    internal sealed record Run(TlsCipherSuite Suite, SslProtocols Protocol, byte[] Echoed, (int Progress, uint Suite, uint Group, uint Scheme) Negotiated,
        int Version, bool ServerSawClose, List<byte[]> PeerChain);

    /// <summary>
    /// One TLS 1.2 handshake between SslStream (TLS 1.2 alone) and the engine over loopback TCP, then an echo of data and
    /// both close_notifys.
    /// </summary>
    /// <param name="credential">The server's key and certificate.</param>
    /// <param name="suite">The one suite the client offers (CipherSuitesPolicy), or null for its default list.</param>
    /// <param name="groups">The server's groups (null: the library's).</param>
    /// <param name="payload">What the client sends.</param>
    /// <param name="flags">The server's flags (client authentication's).</param>
    /// <param name="clientCertificate">The client's certificate with its private key, sent when the server asks; null:
    /// none.</param>
    /// <returns>What happened.</returns>
    /// <exception cref="InvalidOperationException">The server pump failed (its message says how).</exception>
    internal static Run Handshake(TlsInteropTests.Credential credential, TlsCipherSuite? suite, ushort[]? groups, byte[] payload, uint flags = 0,
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCertificate = null)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var server = new TlsServerHarness(credential.Key, [credential.Certificate], groups: groups, flags: flags);
        Assert.Equal(0, server.ConfigAnswer);
        var served = new TlsInteropTests.Served();
        var pump = new Thread(() =>
        {
            using Socket s = listener.AcceptSocket();
            TlsInteropTests.Serve(server, s, 0, served);
        }) { IsBackground = true };
        pump.Start();

        TlsCipherSuite negotiated;
        SslProtocols protocol;
        byte[] echoed = new byte[payload.Length];
        using (var client = new TcpClient())
        {
            client.NoDelay = true;
            client.Connect(IPAddress.Loopback, port);
            using var tls = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                EnabledSslProtocols = SslProtocols.Tls12,
                RemoteCertificateValidationCallback = (_, certificate, _, _) =>
                    certificate is not null && certificate.GetRawCertData().AsSpan().SequenceEqual(credential.Certificate),
            };
            // (CipherSuitesPolicy exists on Linux and macOS only; these tests run on Linux)
            if (suite is { } one && !OperatingSystem.IsWindows())
            {
                options.CipherSuitesPolicy = new CipherSuitesPolicy([one]);
            }

            if (clientCertificate is not null)
            {
                options.ClientCertificates = [clientCertificate];
            }

            tls.AuthenticateAsClient(options);
            negotiated = tls.NegotiatedCipherSuite;
            protocol = tls.SslProtocol;
            tls.Write(payload);
            tls.Flush();
            int got = 0;
            while (got < payload.Length)
            {
                int n = tls.Read(echoed, got, payload.Length - got);
                Assert.True(n > 0, $"the echo ended after {got} octets");
                got += n;
            }

            tls.ShutdownAsync().GetAwaiter().GetResult();               // close_notify
            var rest = new byte[16];
            Assert.Equal(0, tls.Read(rest, 0, rest.Length));            // the server's close_notify
        }

        Assert.True(pump.Join(TimeSpan.FromSeconds(30)), "the server pump did not finish");
        if (served.Failure is not null)
        {
            throw new InvalidOperationException(served.Failure);
        }

        return new Run(negotiated, protocol, echoed, server.Negotiated(), server.Version(), served.SawClose,
            server.PeerCertificates().Count > 0 ? server.PeerChain() : []);
    }

    /// <summary>Every key kind with every TLS 1.2 suite of its kind: (the key's kind, the suite's .NET name).</summary>
    /// <returns>The pairings.</returns>
    public static TheoryData<string, string> KindsAndSuites()
    {
        var data = new TheoryData<string, string>();
        foreach (string kind in new[] { "rsa2048", "p256", "p384", "p521" })
        {
            string auth = kind == "rsa2048" ? "RSA" : "ECDSA";
            foreach (string aead in new[] { "AES_128_GCM_SHA256", "AES_256_GCM_SHA384", "CHACHA20_POLY1305_SHA256" })
            {
                data.Add(kind, $"TLS_ECDHE_{auth}_WITH_{aead}");
            }
        }

        return data;
    }

    /// <summary>
    /// Every key kind .NET makes (RSA 2048, ECDSA on P-256, P-384, P-521) under every TLS 1.2 suite of its kind the
    /// client is made to offer alone: OpenSSL's TLS 1.2 client takes the engine's flight (its certificate, its
    /// ServerKeyExchange signed under a scheme the client offered, its Finished), the engine takes the client's
    /// ClientKeyExchange and Finished, 20,000 octets go there and back, and each side's close_notify reaches the other.
    /// The engine says what it chose: TLS 1.2, the suite forced, x25519 (OpenSSL's first group), and a scheme of the
    /// client's list the key makes.
    /// </summary>
    /// <param name="kind">The key's kind.</param>
    /// <param name="suiteName">The suite forced.</param>
    [Theory]
    [MemberData(nameof(KindsAndSuites))]
    [Requirement("RFC7627-5.1-p3", "RFC9325-3.1.1-2.5.1", "RFC9325-3.5-6")]
    public void ShakesHandsWithOpenSsl(string kind, string suiteName)
    {
        Platform.RequireLinuxX64();
        TlsCipherSuite suite = Enum.Parse<TlsCipherSuite>(suiteName);
        byte[] payload = RandomNumberGenerator.GetBytes(20000);
        Run run = Handshake(TlsInteropTests.Make(kind), suite, null, payload);
        Assert.Equal(SslProtocols.Tls12, run.Protocol);
        Assert.Equal(suite, run.Suite);
        Assert.Equal(payload, run.Echoed);
        Assert.True(run.ServerSawClose);
        Assert.Equal(0x0303, run.Version);
        Assert.Equal((2, (uint)suite, (uint)TlsEngine.X25519), (run.Negotiated.Progress, run.Negotiated.Suite, run.Negotiated.Group));
    }

    /// <summary>The client keys OpenSSL's TLS 1.2 client authenticates with here.</summary>
    /// <returns>The kinds.</returns>
    public static TheoryData<string> ClientKinds() => ["p256", "p384", "p521", "rsa2048"];

    /// <summary>
    /// OpenSSL's TLS 1.2 client (SslStream with a client certificate) authenticates to the engine under
    /// HTTPASM_TLS_CLIENT_AUTH_REQUIRE with each kind of key: it takes our CertificateRequest (TLS 1.2's: ECDSA,
    /// RSASSA-PSS and PKCS#1 v1.5 under SHA-256 and SHA-384), sends its certificate and a CertificateVerify the engine
    /// verifies under the scheme OpenSSL picked from our list (a P-521 key's ECDSA under SHA-256 or SHA-384: TLS 1.2
    /// binds no curve), and the connection carries data; the engine keeps the client's certificate as sent. Without a
    /// certificate to send, the client's empty Certificate fails the handshake under _REQUIRE (handshake_failure, as
    /// SslStream reports it).
    /// </summary>
    /// <param name="kind">The client key's kind.</param>
    [Theory]
    [MemberData(nameof(ClientKinds))]
    public void AuthenticatesOpenSslsClient(string kind)
    {
        Platform.RequireLinuxX64();
        using System.Security.Cryptography.X509Certificates.X509Certificate2 client = ClientCertificate(kind);
        byte[] payload = RandomNumberGenerator.GetBytes(5000);
        Run run = Handshake(TlsInteropTests.Make("p256"), null, null, payload, TlsEngine.ClientAuthRequire, client);
        Assert.Equal(SslProtocols.Tls12, run.Protocol);
        Assert.Equal(payload, run.Echoed);
        Assert.Equal([client.RawData], run.PeerChain);
        Assert.ThrowsAny<Exception>(() => Handshake(TlsInteropTests.Make("p256"), null, null, payload, TlsEngine.ClientAuthRequire));
    }

    /// <summary>
    /// (M3 step 9d) openssl s_client -tls1_2 offering each ECDHE group alone (-groups), 3.0 and 3.5.9, against an RSA key
    /// (which binds no curve: the group offered is the one taken): the engine's ServerKeyExchange names it, OpenSSL's
    /// ClientKeyExchange share in it is taken, the line comes back - and s_client's summary and the engine's account
    /// agree on the version and the group.
    /// </summary>
    /// <param name="name">s_client's name of the group.</param>
    /// <param name="group">Its NamedGroup.</param>
    /// <param name="summary">What s_client's "Server Temp Key" line begins with.</param>
    [Theory]
    [InlineData("X25519", TlsEngine.X25519, "X25519")]
    [InlineData("X448", TlsEngine.X448, "X448")]
    [InlineData("P-256", TlsEngine.Secp256r1, "ECDH, prime256v1")]
    [InlineData("P-384", TlsEngine.Secp384r1, "ECDH, secp384r1")]
    [InlineData("P-521", TlsEngine.Secp521r1, "ECDH, secp521r1")]
    [Requirement("RFC8422-5.1-p14", "RFC8422-5.1-p15", "RFC9325-4.2.1-3#2")]
    public void TakesEveryGroupOpenSslsClientOffers(string name, ushort group, string summary)
    {
        Platform.RequireLinuxX64();
        foreach (string openssl in Tls12ClientInteropTests.OpenSsls())
        {
            TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(TlsOpenSslCliTests.Make("rsa"), $"-groups {name}",
                ["hello over TLS 1.2\n"], openssl: openssl, version: "-tls1_2");
            Assert.True(run.Out.Contains("hello over TLS 1.2", StringComparison.Ordinal), $"{openssl}: no echo: {run.Err}");
            Assert.True(run.Err.Contains("Protocol version: TLSv1.2", StringComparison.Ordinal), $"{openssl}: {run.Err}");
            // (3.0 prints "Server Temp Key", 3.5 "Peer Temp Key")
            Assert.True(run.Err.Contains($"Server Temp Key: {summary}", StringComparison.Ordinal)
                || run.Err.Contains($"Peer Temp Key: {summary}", StringComparison.Ordinal), $"{openssl}: {run.Err}");
            Assert.True(run.Negotiated.Progress == 2 && run.Negotiated.Group == group, $"{openssl}: group {run.Negotiated.Group:X4}");
        }
    }

    /// <summary>
    /// (M3 step 9d) openssl s_client -tls1_2 offering one signature scheme (-sigalgs, TLS 1.2's hash and signature
    /// pairs), 3.0 and 3.5.9, with a key openssl made of the kind it needs: the engine signs its ServerKeyExchange under
    /// that scheme and OpenSSL verifies it - RSA under RSASSA-PSS (rsae) and PKCS#1 v1.5 at SHA-256, 384 and 512,
    /// RSASSA-PSS (pss), ECDSA on each curve under its own hash and P-384's under SHA-256 (TLS 1.2 binds no curve to the
    /// hash: RFC 5246 7.4.1.4.1), Ed25519 and Ed448 (RFC 8422 5.10's TLS 1.2 code points).
    /// </summary>
    /// <param name="kind">The key's kind (TlsOpenSslCliTests.Make's).</param>
    /// <param name="sigalg">s_client's name of the scheme.</param>
    /// <param name="scheme">Its SignatureScheme.</param>
    [Theory]
    [InlineData("rsa", "RSA-PSS+SHA256", (ushort)0x0804)]
    [InlineData("rsa", "RSA-PSS+SHA384", (ushort)0x0805)]
    [InlineData("rsa", "RSA+SHA256", (ushort)0x0401)]
    [InlineData("rsa", "RSA+SHA384", (ushort)0x0501)]
    [InlineData("rsa", "RSA+SHA512", (ushort)0x0601)]
    [InlineData("rsa-pss", "rsa_pss_pss_sha256", (ushort)0x0809)]
    [InlineData("p256", "ECDSA+SHA256", (ushort)0x0403)]
    [InlineData("p384", "ECDSA+SHA384", (ushort)0x0503)]
    [InlineData("p384", "ECDSA+SHA256", (ushort)0x0403)]
    [InlineData("p521", "ECDSA+SHA512", (ushort)0x0603)]
    [InlineData("ed25519", "ed25519", (ushort)0x0807)]
    [InlineData("ed448", "ed448", (ushort)0x0808)]
    [Requirement("RFC5246-7.4.3-p19#2", "RFC5246-7.4.3-p20#1", "RFC5246-7.4.3-p20#2")]
    public void SignsWithEverySchemeOpenSslsClientOffers(string kind, string sigalg, ushort scheme)
    {
        Platform.RequireLinuxX64();
        foreach (string openssl in Tls12ClientInteropTests.OpenSsls())
        {
            TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(TlsOpenSslCliTests.Make(kind), $"-sigalgs {sigalg}",
                ["signed over TLS 1.2\n"], openssl: openssl, version: "-tls1_2");
            Assert.True(run.Out.Contains("signed over TLS 1.2", StringComparison.Ordinal), $"{openssl} {kind} {sigalg}: no echo: {run.Err}");
            Assert.True(run.Err.Contains("Protocol version: TLSv1.2", StringComparison.Ordinal), $"{openssl}: {run.Err}");
            Assert.True(run.Negotiated.Progress == 2 && run.Negotiated.Scheme == scheme, $"{openssl} {kind} {sigalg}: scheme {run.Negotiated.Scheme:X4}");
        }
    }

    /// <summary>A self-signed client certificate of a kind, with its private key (.NET's: SslStream sends it).</summary>
    /// <param name="kind">"p256", "p384", "p521" or "rsa2048".</param>
    /// <returns>The certificate.</returns>
    private static System.Security.Cryptography.X509Certificates.X509Certificate2 ClientCertificate(string kind)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (kind == "rsa2048")
        {
            using RSA rsa = RSA.Create(2048);
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=client", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using System.Security.Cryptography.X509Certificates.X509Certificate2 made = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
            return System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(made.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12), null);
        }

        using ECDsa ec = ECDsa.Create(kind switch
        {
            "p256" => ECCurve.NamedCurves.nistP256,
            "p384" => ECCurve.NamedCurves.nistP384,
            _ => ECCurve.NamedCurves.nistP521,
        });
        var ecRequest = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=client", ec, HashAlgorithmName.SHA256);
        using System.Security.Cryptography.X509Certificates.X509Certificate2 ecMade = ecRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        return System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadPkcs12(ecMade.Export(System.Security.Cryptography.X509Certificates.X509ContentType.Pkcs12), null);
    }
}
