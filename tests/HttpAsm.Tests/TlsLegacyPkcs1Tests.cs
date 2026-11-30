using System.Numerics;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// RFC 9963 (M2 step 4f2): the legacy RSASSA-PKCS1-v1_5 code points (rsa_pkcs1_sha256_legacy
/// 0x0420, _sha384_legacy 0x0520, _sha512_legacy 0x0620) for a client's CertificateVerify, which a
/// server may offer to clients whose RSA keys can make nothing else (smart cards, TPMs): off by
/// default; with HTTPASM_TLS_LEGACY_PKCS1 listed after the 11 schemes in every CertificateRequest
/// (the handshake's and a post-handshake one) and verified with RFC 8017's PKCS#1 v1.5 (the
/// DigestInfo's NULL parameter and DER whole); refused when not offered; never offered or taken by
/// the client. Against the tests' own client and server (<see cref="TlsTestClient"/>,
/// <see cref="TlsTestServer"/>), written apart from the engine.
/// </summary>
public sealed class TlsLegacyPkcs1Tests
{
    /// <summary>The server's credential (P-256).</summary>
    private static readonly TlsInteropTests.Credential Server = TlsClientTests.Credential("p256");

    /// <summary>The client's RSA credential (rsaEncryption, 2,048 bits).</summary>
    private static readonly TlsInteropTests.Credential Rsa = TlsClientTests.Credential("rsa2048");

    /// <summary>The 11 schemes every CertificateRequest lists (tls/sign.asm's ha_tls_request).</summary>
    private static readonly ushort[] Standard = [0x0403, 0x0807, 0x0503, 0x0808, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B];

    /// <summary>With HTTPASM_TLS_LEGACY_PKCS1: the 11, then RFC 9963's three.</summary>
    private static readonly ushort[] WithLegacy = [.. Standard, 0x0420, 0x0520, 0x0620];

    /// <summary>The hash a legacy scheme names (its high octet: 4, 5, 6).</summary>
    /// <param name="scheme">0x0420, 0x0520 or 0x0620.</param>
    /// <returns>SHA-256, -384 or -512.</returns>
    private static HashAlgorithmName HashOf(ushort scheme) => (scheme >> 8) switch
    {
        4 => HashAlgorithmName.SHA256,
        5 => HashAlgorithmName.SHA384,
        _ => HashAlgorithmName.SHA512,
    };

    /// <summary>The RSA key of a credential (PKCS#8, DER), imported.</summary>
    /// <returns>The key.</returns>
    private static RSA RsaKey()
    {
        RSA rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(Rsa.Key, out _);
        return rsa;
    }

    /// <summary>A client signer of RSASSA-PKCS1-v1_5 under a legacy scheme (.NET's own).</summary>
    /// <param name="scheme">The scheme it claims.</param>
    /// <returns>The scheme and the signer.</returns>
    private static (ushort Scheme, Func<byte[], byte[]> Sign) Pkcs1(ushort scheme)
    {
        RSA rsa = RsaKey();
        return (scheme, content => rsa.SignData(content, HashOf(scheme), RSASignaturePadding.Pkcs1));
    }

    /// <summary>
    /// An RSASSA-PKCS1-v1_5 signature made by hand (RFC 8017 9.2's EMSA-PKCS1-v1_5, then RSASP1:
    /// EM^d mod n) over SHA-256, with the DigestInfo the test gives - so a signature whose
    /// encoding RFC 9963 4.2 forbids can be made (no NULL parameter, or another hash's OID).
    /// </summary>
    /// <param name="content">What is signed.</param>
    /// <param name="digestInfoPrefix">The DigestInfo's octets before the digest.</param>
    /// <returns>The signature, the modulus' length.</returns>
    private static byte[] RawPkcs1(byte[] content, byte[] digestInfoPrefix)
    {
        using RSA rsa = RsaKey();
        RSAParameters p = rsa.ExportParameters(true);
        byte[] t = [.. digestInfoPrefix, .. SHA256.HashData(content)];
        int k = p.Modulus!.Length;
        byte[] em = new byte[k];
        em[0] = 0;
        em[1] = 1;
        Array.Fill(em, (byte)0xFF, 2, k - t.Length - 3);
        em[k - t.Length - 1] = 0;
        t.CopyTo(em, k - t.Length);
        var n = new BigInteger(p.Modulus, isUnsigned: true, isBigEndian: true);
        var d = new BigInteger(p.D, isUnsigned: true, isBigEndian: true);
        byte[] s = BigInteger.ModPow(new BigInteger(em, isUnsigned: true, isBigEndian: true), d, n).ToByteArray(isUnsigned: true, isBigEndian: true);
        return [.. new byte[k - s.Length], .. s];
    }

    /// <summary>SHA-256's DigestInfo before the digest, the NULL parameter in (RFC 8017 9.2 note 1).</summary>
    private static readonly byte[] Sha256Info = [0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20];

    /// <summary>The same without the NULL parameter (what RFC 9963 4.2 forbids: some old signers
    /// leave it out).</summary>
    private static readonly byte[] Sha256InfoNoNull = [0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20];

    /// <summary>
    /// With HTTPASM_TLS_LEGACY_PKCS1 a server's CertificateRequest lists the 11 schemes, then RFC
    /// 9963's three; a client whose RSA key signs RSASSA-PKCS1-v1_5 under each is taken - its
    /// CertificateVerify verified with the DigestInfo's NULL parameter, DER whole - and the
    /// connection keeps its certificate.
    /// </summary>
    /// <param name="scheme">The legacy scheme the client signs under.</param>
    [Theory]
    [InlineData((ushort)0x0420)]
    [InlineData((ushort)0x0520)]
    [InlineData((ushort)0x0620)]
    [Requirement("RFC9963-3-5#1", "RFC9963-4-2#1", "RFC9963-4-2#2")]
    public void TakesLegacyClientSignaturesWhenConfigured(ushort scheme)
    {
        Platform.RequireLinuxX64();
        using var server = new TlsServerHarness(Server.Key, [Server.Certificate], flags: TlsEngine.ClientAuthRequire | TlsEngine.LegacyPkcs1);
        Assert.Equal(0, server.ConfigAnswer);
        using var client = new TlsTestClient { ClientChain = [Rsa.Certificate], ClientKey = Pkcs1(scheme) };
        TlsServerRulesTests.Complete(server, client);
        Assert.Equal(WithLegacy, client.RequestedSchemes);
        Assert.Equal(1, server.PeerCount());
        Assert.Equal(Rsa.Certificate, server.PeerChain()[0]);
    }

    /// <summary>
    /// Off by default (RFC 9963 3: implementations SHOULD disable the code points): a server
    /// without the flag lists the 11 alone, and a client signing under a legacy code point anyway
    /// is refused with illegal_parameter (3: MUST NOT accept what the request did not offer).
    /// </summary>
    [Fact]
    [Requirement("RFC9963-3-5#2", "RFC9963-3-7")]
    public void RefusesLegacySignaturesNotOffered()
    {
        Platform.RequireLinuxX64();
        using var server = new TlsServerHarness(Server.Key, [Server.Certificate], flags: TlsEngine.ClientAuthRequire);
        using var client = new TlsTestClient { ClientChain = [Rsa.Certificate], ClientKey = Pkcs1(0x0420) };
        TlsServerHarness.Received r = server.Receive(client.Hello());
        Assert.True(r.Answer > 0);
        client.Take(server.TakeOutput());
        Assert.Equal(Standard, client.RequestedSchemes);
        List<TlsServerHarness.Received> answers = server.ReceiveAll(client.Finished());
        Assert.Contains(answers, a => a.Answer == -1 && a.Event.Alert == 47);
    }

    /// <summary>
    /// What the server refuses under a legacy code point it offered (RFC 9963 4.2: signatures not
    /// meeting RFC 8017's PKCS#1 v1.5 are rejected): a DigestInfo without the NULL parameter, one
    /// of another hash, an RSASSA-PSS signature, a signature of the wrong content - each
    /// decrypt_error; an RSASSA-PSS key (id-RSASSA-PSS, which RFC 4055 keeps to PSS) signing
    /// PKCS#1 v1.5 - illegal_parameter, the scheme not one its key makes; the well-formed
    /// signature made by hand is taken (the control).
    /// </summary>
    [Fact]
    [Requirement("RFC9963-4-2#3", "RFC9963-4-2#2")]
    public void RefusesSignaturesNotOfPkcs1()
    {
        Platform.RequireLinuxX64();
        using RSA rsa = RsaKey();
        byte[] sha384Info = [0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30];
        foreach ((string what, Func<byte[], byte[]> sign, uint? alert) in new (string, Func<byte[], byte[]>, uint?)[]
        {
            ("the control, by hand", c => RawPkcs1(c, Sha256Info), null),
            ("no NULL parameter", c => RawPkcs1(c, Sha256InfoNoNull), 51),
            ("another hash's DigestInfo", c => RawPkcs1(c, sha384Info), 51),
            ("an RSASSA-PSS signature", c => rsa.SignData(c, HashAlgorithmName.SHA256, RSASignaturePadding.Pss), 51),
            ("other content", c => rsa.SignData([.. c, 0], HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), 51),
        })
        {
            using var server = new TlsServerHarness(Server.Key, [Server.Certificate], flags: TlsEngine.ClientAuthRequire | TlsEngine.LegacyPkcs1);
            using var client = new TlsTestClient { ClientChain = [Rsa.Certificate], ClientKey = ((ushort)0x0420, sign) };
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer > 0, what);
            client.Take(server.TakeOutput());
            List<TlsServerHarness.Received> answers = server.ReceiveAll(client.Finished());
            if (alert is null)
            {
                Assert.True(answers.Any(a => a.Event.Kind == TlsEngine.EventConnected), $"{what}: {string.Join(',', answers.Select(a => a.Event.Alert))}");
            }
            else
            {
                Assert.True(answers.Any(a => a.Answer == -1 && a.Event.Alert == alert), $"{what}: {string.Join(',', answers.Select(a => a.Event.Alert))}");
            }
        }

        // an RSASSA-PSS key's certificate with a PKCS#1 v1.5 signature under 0x0420
        TlsInteropTests.Credential pss = TlsClientTests.Credential("rsa-pss");
        (ushort _, Func<byte[], byte[]> pssSign) = TlsTestClient.ClientSigner("rsa-pss", pss.Key);
        using (var server = new TlsServerHarness(Server.Key, [Server.Certificate], flags: TlsEngine.ClientAuthRequire | TlsEngine.LegacyPkcs1))
        {
            using var client = new TlsTestClient { ClientChain = [pss.Certificate], ClientKey = ((ushort)0x0420, pssSign) };
            server.Receive(client.Hello());
            client.Take(server.TakeOutput());
            Assert.Contains(server.ReceiveAll(client.Finished()), a => a.Answer == -1 && a.Event.Alert == 47);
        }
    }

    /// <summary>
    /// A post-handshake CertificateRequest (4.7.2) from a server with the flag lists the legacy
    /// code points too (57 octets: within the smallest record limit's one record), and a client
    /// answering under one is taken (AUTHENTICATED with its chain); the client declined the
    /// handshake's request (no certificate then: an empty Certificate).
    /// </summary>
    [Fact]
    [Requirement("RFC9963-3-5#1")]
    public void TakesThemAfterTheHandshakeToo()
    {
        Platform.RequireLinuxX64();
        using var server = new TlsServerHarness(Server.Key, [Server.Certificate], flags: TlsEngine.ClientAuthRequest | TlsEngine.LegacyPkcs1);
        using var client = new TlsTestClient();
        client.Extra.Add((49, []));                                         // post_handshake_auth
        TlsServerRulesTests.Complete(server, client);
        Assert.Equal(WithLegacy, client.RequestedSchemes);                  // the handshake's request
        client.ClientChain = [Rsa.Certificate];
        client.ClientKey = Pkcs1(0x0520);
        Assert.Equal(0, server.RequestCertificate());
        client.Take(server.TakeOutput());
        Assert.Equal(WithLegacy, client.PostRequestedSchemes);
        List<TlsServerHarness.Received> answers = server.ReceiveAll(client.PostAnswer());
        Assert.Contains(answers, a => a.Event.Kind == TlsEngine.EventAuthenticated);
        Assert.Equal(1, server.PeerCount());
        Assert.Equal(Rsa.Certificate, server.PeerChain()[0]);
    }

    /// <summary>
    /// The client side (RFC 9963 3): its hello never lists the legacy code points; a server's
    /// CertificateVerify under one is illegal_parameter (MUST NOT accept); a CertificateRequest
    /// listing only them gets our RSA key's decline, an empty Certificate (SHOULD NOT negotiate
    /// them with a key that makes RSASSA-PSS: ours always can).
    /// </summary>
    [Fact]
    [Requirement("RFC9963-3-4#1", "RFC9963-3-4#2", "RFC9963-3-6#2")]
    public void TheClientNeitherOffersNorTakesThem()
    {
        Platform.RequireLinuxX64();
        using (var client = new TlsClientHarness())
        {
            byte[] hello = client.Peek()[5..];
            byte[] schemes = TlsClientTests.Extensions(hello).Single(e => e.Type == 13).Data[2..];
            for (int i = 0; i < schemes.Length; i += 2)
            {
                Assert.True(schemes[i + 1] != 0x20 || schemes[i] < 4 || schemes[i] > 6, $"offered {schemes[i]:x2}{schemes[i + 1]:x2}");
            }
        }

        foreach (ushort legacy in new ushort[] { 0x0420, 0x0520, 0x0620 })
        {
            using var server = new TlsTestServer { VerifyScheme = legacy };
            using var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, suites: [0x1301]);
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
            Assert.Contains(answers, a => a.Answer == -1 && a.Event.Alert == 47);
        }

        using (var server = new TlsTestServer { Request = true, RequestExtensions = [(13, [0, 2, 0x04, 0x20])] })
        using (var client = new TlsClientHarness(Rsa.Key, [Rsa.Certificate], groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, suites: [0x1301]))
        {
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
            Assert.Contains(answers, a => a.Event.Kind == TlsEngine.EventConnected);
            server.Take(client.TakeOutput());
            Assert.True(server.ClientFinished);
            Assert.Equal(8, server.ClientCertificate!.Length);      // an empty Certificate: declined
            Assert.Null(server.ClientVerify);
        }
    }
}
