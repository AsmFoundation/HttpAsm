namespace HttpAsm.Tests;

/// <summary>
/// Certificate compression (M2 step 4g, RFC 8879) against OpenSSL 3.5.9 - an implementation of
/// its own, built with zlib, Brotli and zstd by tests/interop/openssl/build.sh, which
/// tests/run-linux.sh builds and names in HTTPASM_OPENSSL35 (with HTTPASM_REQUIRE_OPENSSL35=1 a
/// run without it fails instead of skipping). Each algorithm both ways - our server's
/// CompressedCertificate decoded and verified by s_client, s_server's (-cert_comp) by our
/// client - and client authentication both ways: s_client's certificate, compressed by OpenSSL,
/// taken by our server; ours, compressed by us, taken by s_server (-Verify). Each run's -msg
/// trace shows OpenSSL's side of the message ("CompressedCertificate"), and
/// httpasm_tls13_compression ours: what each side compressed and the other decoded proves the
/// message's framing (the Certificate's body compressed, uncompressed_length its length) and the
/// transcript (the message as sent: both Finished messages verify over it).
/// </summary>
public sealed class TlsCompressionInteropTests
{
    /// <summary>OpenSSL 3.5.9's binary (HTTPASM_OPENSSL35), or the test skipped - failed with
    /// HTTPASM_REQUIRE_OPENSSL35=1, so a run meant to cover the interop cannot pass without it.
    /// Internal since 7c: <see cref="TlsStaplingInteropTests"/>' 3.5.9 rows take it the same way.</summary>
    /// <returns>Its path.</returns>
    /// <exception cref="Xunit.Sdk.SkipException">It is not built, and skipping is allowed.</exception>
    /// <exception cref="Xunit.Sdk.FailException">It is not built, and HTTPASM_REQUIRE_OPENSSL35=1.</exception>
    internal static string OpenSsl()
    {
        Platform.RequireLinuxX64();
        string? openssl = Environment.GetEnvironmentVariable("HTTPASM_OPENSSL35");
        if (openssl is null || !File.Exists(openssl))
        {
            const string reason = "OpenSSL 3.5.9 is not built (HTTPASM_OPENSSL35); tests/run-linux.sh builds it with tests/interop/openssl/build.sh.";
            if (Environment.GetEnvironmentVariable("HTTPASM_REQUIRE_OPENSSL35") == "1")
            {
                Assert.Fail(reason);
            }

            Assert.Skip(reason);
        }

        return openssl;
    }

    /// <summary>The three algorithms by code point.</summary>
    /// <returns>1, 2, 3.</returns>
    public static TheoryData<int> EachAlgorithm() => [1, 2, 3];

    /// <summary>
    /// Our server, compressing in one algorithm, against s_client (which offers all three): the
    /// handshake completes and a line comes back, s_client's trace shows the
    /// CompressedCertificate it took, our server reports the algorithm it sent.
    /// </summary>
    /// <param name="algorithm">Our server's one algorithm.</param>
    [Theory]
    [MemberData(nameof(EachAlgorithm))]
    [Requirement("RFC8879-4-1", "RFC8879-4-4.2", "RFC8879-4-5#1", "RFC8879-4-5#2", "RFC8879-4-5#3")]
    public void OpenSslTakesOurCompressedCertificate(int algorithm)
    {
        string openssl = OpenSsl();
        (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
        uint bits = CertificateCompression.Bit(algorithm);
        uint sent = 0;
        TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(new TlsInteropTests.Credential(key, chain[0]), "-msg",
            ["hello from s_client\n"], configure: CertificateCompression.Server(bits), inspect: s => sent = s.Compression().Sent,
            openssl: openssl, chain: chain, certificateExtra: CertificateCompression.Room(chain, bits));
        Assert.Contains("hello from s_client", run.Out);
        Assert.Contains("CompressedCertificate", run.Out);
        Assert.Equal((uint)algorithm, sent);
    }

    /// <summary>
    /// s_server precompressing (-cert_comp) against our client offering one algorithm: our client
    /// takes the CompressedCertificate in it, connects, and a line goes each way; it reports the
    /// algorithm it decoded.
    /// </summary>
    /// <param name="algorithm">Our client's one algorithm.</param>
    [Theory]
    [MemberData(nameof(EachAlgorithm))]
    [Requirement("RFC8879-3-3", "RFC8879-5-1", "RFC8879-5-2")]
    public void TakesOpenSslsCompressedCertificate(int algorithm)
    {
        string openssl = OpenSsl();
        using var server = new TlsClientInteropTests.SServer(TlsOpenSslCliTests.Make("p256"), "-cert_comp -msg", openssl: openssl);
        using var client = new TlsClientHarness(configure: CertificateCompression.Client(CertificateCompression.Bit(algorithm)));
        TlsClientInteropTests.Connect(server, client, c => TlsClientInteropTests.Lines(server, c));
        Assert.Equal((uint)algorithm, client.Compression().Received);
        Assert.Contains("CompressedCertificate", server.Printed);
    }

    /// <summary>
    /// Client authentication with OpenSSL as the client: our server requires a certificate and
    /// its request offers every algorithm; s_client sends its certificate compressed (OpenSSL
    /// compresses as it sends), our server decodes it, verifies the CertificateVerify after it and
    /// keeps the chain.
    /// </summary>
    [Fact]
    [Requirement("RFC8879-3-3", "RFC8879-5-1")]
    public void TakesOpenSslsCompressedClientCertificate()
    {
        string openssl = OpenSsl();
        TlsInteropTests.Credential clientCredential = TlsOpenSslCliTests.Make("p256");
        string directory = Directory.CreateTempSubdirectory("httpasm-certcomp-").FullName;
        try
        {
            string keyFile = Path.Combine(directory, "key.pem");
            string certificateFile = Path.Combine(directory, "cert.der");
            File.WriteAllBytes(keyFile, clientCredential.Key);
            File.WriteAllBytes(certificateFile, clientCredential.Certificate);
            (byte[] key, List<byte[]> chain) = CertificateCompression.Chain();
            (uint Offered, uint Sent, uint Received) seen = default;
            int peers = -1;
            byte[] leaf = [];
            TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(new TlsInteropTests.Credential(key, chain[0]),
                $"-msg -cert {certificateFile} -certform DER -key {keyFile}", ["hello from s_client\n"], flags: TlsEngine.ClientAuthRequire,
                configure: CertificateCompression.Server(TlsEngine.CompressAll),
                inspect: s =>
                {
                    seen = s.Compression();
                    peers = s.PeerCount();
                    leaf = s.PeerChain() is [byte[] first, ..] ? first : [];
                },
                openssl: openssl, chain: chain, certificateExtra: CertificateCompression.Room(chain, TlsEngine.CompressAll));
            Assert.Contains("hello from s_client", run.Out);
            Assert.True(seen.Received is >= 1 and <= 3, $"OpenSSL's certificate came as it is ({seen})");
            Assert.Equal(1, peers);
            Assert.Equal(clientCredential.Certificate, leaf);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>
    /// Client authentication with OpenSSL as the server: s_server requires a certificate (-Verify,
    /// ours its trust anchor) and its request offers compress_certificate; our client sends its
    /// certificate compressed, s_server decodes it ("CompressedCertificate" in its trace),
    /// verifies it ("verify return:1") and our CertificateVerify after it.
    /// </summary>
    [Fact]
    [Requirement("RFC8879-4-1", "RFC8879-4-4.2")]
    public void AuthenticatesToOpenSslCompressed()
    {
        string openssl = OpenSsl();
        TlsInteropTests.Credential ours = TlsClientTests.Credential("p256");
        using var server = new TlsClientInteropTests.SServer(TlsOpenSslCliTests.Make("p256"), "-Verify 1 -verify_return_error -msg",
            ours.Certificate, openssl);
        using var client = new TlsClientHarness(keyFile: ours.Key, chain: [ours.Certificate], configure: CertificateCompression.Client(TlsEngine.CompressAll),
            certificateExtra: CertificateCompression.Room([ours.Certificate], TlsEngine.CompressAll));
        Assert.Equal(0, client.ConfigAnswer);
        TlsClientInteropTests.Connect(server, client, c => TlsClientInteropTests.Lines(server, c));
        Assert.Contains("verify return:1", server.Printed);
        Assert.InRange(client.Compression().Sent, 1u, 3u);
        Assert.Contains("CompressedCertificate", server.Printed);
    }
}
