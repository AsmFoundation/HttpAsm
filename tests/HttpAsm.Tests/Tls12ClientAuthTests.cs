using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// Client authentication on the engine's TLS 1.2 server (tls/server12.asm; M3 step 9b; RFC 5246 7.4.4, 7.4.6, 7.4.8):
/// the CertificateRequest our flight carries before ServerHelloDone (rsa_sign and ecdsa_sign; the SHA-256 and SHA-384
/// schemes of ECDSA, RSASSA-PSS and PKCS#1 v1.5; no authorities), the client's Certificate kept in the peer-chain span
/// and judged as TLS 1.3's (its entries certificates, the leaf's key one the engine verifies, the chain validated with a
/// trust store), its CertificateVerify after its ClientKeyExchange verified under the scheme's own hash over every
/// message before it - the transcript run under both hashes from the hello on - and every refusal by its alert; against
/// <see cref="Tls12TestClient"/> (whose signers are .NET's, apart from the engine).
/// </summary>
public sealed unsafe class Tls12ClientAuthTests
{
    /// <summary>The schemes the TLS 1.2 CertificateRequest lists, in its order (tls/sign.asm's ha_tls12_request).</summary>
    private static readonly ushort[] Requested = [0x0403, 0x0503, 0x0804, 0x0805, 0x0809, 0x080A, 0x0401, 0x0501];

    /// <summary>The validation tests' PKI (a root, a CA, a client leaf under clientAuth).</summary>
    private static readonly ValidationPki World = new();

    /// <summary>
    /// A client key's TLS 1.2 CertificateVerify signer under a scheme, with TLS 1.2's meaning of the code (RFC 5246
    /// 7.4.1.4.1, RFC 9846 4.2.3) and .NET's signers: ECDSA (0x0403, 0x0503, 0x0603) under the code's hash whatever the
    /// key's curve, DER; RSASSA-PKCS1-v1_5 (0x0401, 0x0501, 0x0601) for an rsaEncryption key; RSASSA-PSS rsae
    /// (0x0804-0x0806) for an rsaEncryption key and pss (0x0809-0x080B) for an RSASSA-PSS key, a salt of the hash's
    /// length. Any pairing the test asks for is made (a scheme the key should not use included): the engine's refusal
    /// is what the test judges.
    /// </summary>
    /// <param name="kind">"p256", "p384", "p521", "rsa2048" or "rsa-pss".</param>
    /// <param name="key">The key's PKCS#8: DER (.NET's credentials) or PEM (openssl's).</param>
    /// <param name="scheme">The SignatureAndHashAlgorithm the CertificateVerify names.</param>
    /// <param name="hash">The hash actually signed under (null: the scheme's own) - a test's way to sign under another.</param>
    /// <returns>The scheme and the signer (content in, signature out).</returns>
    /// <exception cref="ArgumentException">A kind or scheme this helper does not make.</exception>
    internal static (ushort Scheme, Func<byte[], byte[]> Sign) Signer(string kind, byte[] key, ushort scheme, HashAlgorithmName? hash = null)
    {
        byte[] pkcs8 = key;
        if (key.Length > 0 && key[0] == (byte)'-')
        {
            // PEM: its base64 between the BEGIN and END lines is the DER (RFC 7468)
            string text = System.Text.Encoding.ASCII.GetString(key);
            PemFields pem = PemEncoding.Find(text);
            pkcs8 = Convert.FromBase64String(text[pem.Base64Data]);
        }

        HashAlgorithmName named = (scheme >> 8, scheme & 0xFF) switch
        {
            (4, _) or (8, 4) or (8, 9) => HashAlgorithmName.SHA256,
            (5, _) or (8, 5) or (8, 0x0A) => HashAlgorithmName.SHA384,
            (6, _) or (8, 6) or (8, 0x0B) => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA256,                  // (a code of no hash: signed under SHA-256, refused all the same)
        };
        HashAlgorithmName h = hash ?? named;
        switch (kind)
        {
            case "p256":
            case "p384":
            case "p521":
                {
                    ECDsa ec = ECDsa.Create();
                    ec.ImportPkcs8PrivateKey(pkcs8, out _);
                    return (scheme, content => ec.SignData(content, h, DSASignatureFormat.Rfc3279DerSequence));
                }

            case "rsa2048":
                {
                    RSA rsa = RSA.Create();
                    rsa.ImportPkcs8PrivateKey(pkcs8, out _);
                    RSASignaturePadding padding = (scheme & 0xFF) == 1 ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss;
                    return (scheme, content => rsa.SignData(content, h, padding));
                }

            case "rsa-pss":
                {
                    // PKCS#8's privateKey OCTET STRING holds the RSAPrivateKey whatever the algorithm's parameters (RFC
                    // 4055 1.2): .NET imports that, not the OID
                    var reader = new System.Formats.Asn1.AsnReader(pkcs8, System.Formats.Asn1.AsnEncodingRules.DER);
                    System.Formats.Asn1.AsnReader info = reader.ReadSequence();
                    _ = info.ReadInteger();
                    _ = info.ReadSequence();
                    byte[] inner = info.ReadOctetString();
                    RSA rsa = RSA.Create();
                    rsa.ImportRSAPrivateKey(inner, out _);
                    RSASignaturePadding padding = (scheme & 0xFF) == 1 ? RSASignaturePadding.Pkcs1 : RSASignaturePadding.Pss;
                    return (scheme, content => rsa.SignData(content, h, padding));
                }

            default:
                throw new ArgumentException($"no TLS 1.2 signer for {kind}", nameof(kind));
        }
    }

    /// <summary>A test client answering a CertificateRequest with a credential's certificate (and a second after it),
    /// signing under a scheme.</summary>
    /// <param name="kind">The credential's kind (<see cref="Tls12ServerTests.Credential"/>'s).</param>
    /// <param name="scheme">The CertificateVerify's scheme.</param>
    /// <param name="extra">Certificates after the leaf.</param>
    /// <returns>The client.</returns>
    private static Tls12TestClient ClientWith(string kind, ushort scheme, params byte[][] extra)
    {
        TlsInteropTests.Credential c = Tls12ServerTests.Credential(kind);
        return new Tls12TestClient { ClientChain = [c.Certificate, .. extra], ClientKey = Signer(kind, c.Key, scheme) };
    }

    /// <summary>The handshake up to the client's flight: the hello taken, the server's flight read (its ServerHelloDone
    /// come).</summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The client.</param>
    private static void Open(TlsServerHarness server, Tls12TestClient client)
    {
        TlsServerHarness.Received r = server.Receive(client.Hello());
        Assert.True(r.Answer > 0, $"the hello: alert {r.Event.Alert}");
        client.Take(server.TakeOutput());
        Assert.True(client.ServerDone, "no ServerHelloDone");
    }

    /// <summary>The client's flight given to the server record by record: the last answer (the first that failed).</summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The client.</param>
    /// <returns>The answer.</returns>
    private static TlsServerHarness.Received FlightAnswer(TlsServerHarness server, Tls12TestClient client) =>
        server.ReceiveAll(client.Flight())[^1];

    /// <summary>Every client key kind with every scheme of the request it makes in TLS 1.2's terms, under a SHA-256 suite
    /// (0xC02B) and a SHA-384 one (0xC02C): the scheme's hash the suite's, or the other one the transcript also runs.</summary>
    /// <returns>(kind, scheme, suite).</returns>
    public static TheoryData<string, ushort, ushort> KindsSchemesSuites()
    {
        var data = new TheoryData<string, ushort, ushort>();
        foreach ((string kind, ushort[] schemes) in new (string, ushort[])[]
        {
            ("p256", [0x0403, 0x0503]), ("p384", [0x0403, 0x0503]), ("p521", [0x0403, 0x0503]),
            ("rsa2048", [0x0804, 0x0805, 0x0401, 0x0501]), ("rsa-pss", [0x0809, 0x080A]),
        })
        {
            foreach (ushort scheme in schemes)
            {
                data.Add(kind, scheme, 0xC02B);
                data.Add(kind, scheme, 0xC02C);
            }
        }

        return data;
    }

    /// <summary>
    /// A client of each key kind authenticates under every scheme of the request its key makes in TLS 1.2's terms
    /// (HTTPASM_TLS_CLIENT_AUTH_REQUIRE), under a SHA-256 suite and a SHA-384 one: the server's flight carries a
    /// CertificateRequest right before ServerHelloDone - certificate_types rsa_sign and ecdsa_sign, the 8 schemes in
    /// ha_tls12_request's order, no authorities; the client's Certificate (its leaf and a second certificate) and its
    /// CertificateVerify after its ClientKeyExchange (ECDSA under either hash on any curve - TLS 1.2 binds none -, RSASSA-PSS
    /// rsae and pss, PKCS#1 v1.5) are taken, both Finished messages verify, and the connection keeps the chain as the
    /// client sent it (2 entries, octet for octet, read back through httpasm_tls13_peer_certificates' TLS 1.3 form).
    /// Before the client's Certificate the chain is not there (-1); data flows after.
    /// </summary>
    /// <param name="kind">The client key's kind.</param>
    /// <param name="scheme">The CertificateVerify's scheme.</param>
    /// <param name="suite">The suite the client offers alone.</param>
    [Theory]
    [MemberData(nameof(KindsSchemesSuites))]
    [Requirement("RFC5246-7.4.8-p2", "RFC5246-7.4.8-p6#1", "RFC5246-7.4.8-p6#2", "RFC5246-7.4.8-p6#3", "RFC9155-3-1", "RFC9846-4.3.3-10.3.1", "RFC9846-4.3.3-10.4.1")]
    public void AuthenticatesEveryKindOfClientKey(string kind, ushort scheme, ushort suite)
    {
        Platform.RequireLinuxX64();
        byte[] second = Tls12ServerTests.Credential("p384").Certificate;
        using TlsServerHarness server = Tls12ServerTests.Server("p256", flags: TlsEngine.ClientAuthRequire);
        using Tls12TestClient client = ClientWith(kind, scheme, second);
        client.Suites = [suite];
        Open(server, client);
        Assert.Equal([1, 64], client.Request!.Value.Types);
        Assert.Equal(Requested, client.Request.Value.Schemes);
        Assert.Empty(client.Request.Value.Authorities);
        Assert.Equal([2, 11, 12, 13, 14], client.ServerMessages.Select(m => (int)m[0]));
        Assert.Equal(-1, server.PeerCertificates().Count);
        bool connected = false;
        foreach (TlsServerHarness.Received f in server.ReceiveAll(client.Flight()))
        {
            Assert.True(f.Answer > 0, $"{kind} {scheme:X4}: the client's flight: alert {f.Event.Alert}");
            connected |= f.Event.Kind == TlsEngine.EventConnected;
        }

        Assert.True(connected);
        client.Take(server.TakeOutput());
        Assert.True(client.ServerFinished);
        Assert.Equal(2, server.PeerCertificates().Count);
        Assert.Equal([Tls12ServerTests.Credential(kind).Certificate, second], server.PeerChain());
        byte[] data = RandomNumberGenerator.GetBytes(300);
        Assert.Equal(data, server.Receive(client.SealData(data)).Data);
    }

    /// <summary>
    /// (M3 step 9d) RFC 5246 4.7 on the server's side: a client's CertificateVerify under rsa_pkcs1_sha256 or -384 (the
    /// request's PKCS#1 v1.5 schemes) whose DigestInfo carries no parameters is taken, as one with NULL parameters is
    /// ("implementations MUST accept both without parameters and with NULL parameters"): the connection completes, the
    /// server's Finished verifying; one whose parameters are an empty OCTET STRING - neither form - is refused
    /// decrypt_error (51). Each signature made raw over the DigestInfo the row writes
    /// (<see cref="Tls12TestServer.Pkcs1SignerWith"/>).
    /// </summary>
    /// <param name="scheme">rsa_pkcs1_sha256 or rsa_pkcs1_sha384.</param>
    [Theory]
    [InlineData((ushort)0x0401)]
    [InlineData((ushort)0x0501)]
    [Requirement("RFC5246-4.7-p5#3")]
    public void TakesEitherDigestInfoForm(ushort scheme)
    {
        Platform.RequireLinuxX64();
        int length = scheme >> 8 == 4 ? 32 : 48;
        byte arc = (byte)((scheme >> 8) - 3);                           // id-sha256's last arc 1, -384's 2
        foreach ((string what, byte[] parameters, uint alert) in new (string, byte[], uint)[]
        {
            ("no parameters", [], 0),
            ("the NULL parameters", [0x05, 0x00], 0),
            ("an empty OCTET STRING for parameters", [0x04, 0x00], 51),
        })
        {
            byte[] algorithm = [0x30, (byte)(11 + parameters.Length), 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc, .. parameters];
            byte[] prefix = [0x30, (byte)(algorithm.Length + 2 + length), .. algorithm, 0x04, (byte)length];
            using TlsServerHarness server = Tls12ServerTests.Server("p256", flags: TlsEngine.ClientAuthRequire);
            using var client = new Tls12TestClient
            {
                ClientChain = [Tls12ServerTests.Credential("rsa2048").Certificate],
                ClientKey = Tls12TestServer.Pkcs1SignerWith("rsa2048", scheme, prefix),
            };
            Open(server, client);
            TlsServerHarness.Received last = FlightAnswer(server, client);
            if (alert != 0)
            {
                Assert.True(last.Answer == -1 && last.Event.Alert == alert, $"{what}: answer {last.Answer}, alert {last.Event.Alert}");
                continue;
            }

            Assert.True(last.Answer > 0 && last.Event.Kind == TlsEngine.EventConnected, $"{what}: answer {last.Answer}, alert {last.Event.Alert}");
            client.Take(server.TakeOutput());
            Assert.True(client.ServerFinished, what);
        }
    }

    /// <summary>
    /// A client that declines - an empty Certificate (RFC 5246 7.4.6: it MUST send one), then its ClientKeyExchange, no
    /// CertificateVerify - is taken under HTTPASM_TLS_CLIENT_AUTH_REQUEST: the connection completes, its chain empty (0
    /// entries); under HTTPASM_TLS_CLIENT_AUTH_REQUIRE it is handshake_failure (7.4.6's fatal alert: TLS 1.2 has no
    /// certificate_required), sent before any ChangeCipherSpec. Without client authentication configured - or with
    /// HTTPASM_TLS_CLIENT_AUTH_POST alone (TLS 1.3's post-handshake request: TLS 1.2 has none, and
    /// httpasm_tls13_request_certificate refuses the connection) - the flight asks nothing and the chain is never there
    /// (-1); a configuration that turns client authentication on after the connection started (no peer-chain span) asks
    /// nothing either.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.6-p2#2")]
    public void TakesOrRefusesAClientThatDeclines()
    {
        Platform.RequireLinuxX64();
        using (TlsServerHarness server = Tls12ServerTests.Server("p256", flags: TlsEngine.ClientAuthRequest))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            Assert.NotNull(client.Request);
            Assert.Equal(0, server.PeerCertificates().Count);
            Assert.Equal(0, server.Verified().Answer);
        }

        using (TlsServerHarness server = Tls12ServerTests.Server("p256", flags: TlsEngine.ClientAuthRequire))
        using (var client = new Tls12TestClient())
        {
            Open(server, client);
            Tls12ServerTests.Refused(server, client, FlightAnswer(server, client), 40, "an empty Certificate under REQUIRE");
            Assert.Equal(0, client.ChangeCipherSpecs);
        }

        foreach ((string what, Func<TlsServerHarness> make) in new (string, Func<TlsServerHarness>)[]
        {
            ("no client authentication", () => Tls12ServerTests.Server("p256")),
            ("POST alone", () => Tls12ServerTests.Server("p256", flags: TlsEngine.ClientAuthPost)),
            ("turned on after the connection started", () =>
            {
                TlsServerHarness s = Tls12ServerTests.Server("p256");
                s.EditConfig(cfg => cfg->Flags = TlsEngine.ClientAuthRequire);
                return s;
            }),
        })
        {
            using TlsServerHarness server = make();
            using var client = new Tls12TestClient();
            Tls12ServerTests.Complete(server, client);
            Assert.True(client.Request is null, what);
            Assert.Equal(-1, server.PeerCertificates().Count);
            Assert.Equal(-1, server.RequestCertificate());
        }
    }

    /// <summary>
    /// The client's CertificateVerify refused by its alert (RFC 5246 7.4.8), each before any ChangeCipherSpec of ours:
    /// a scheme the request did not list (ECDSA-SHA512, rsae-SHA512, Ed25519's code, RSA-SHA1: illegal_parameter - TLS
    /// 1.2's "MUST be one of those present", as OpenSSL and BoringSSL answer); a listed scheme the key does not make
    /// (PKCS#1 v1.5 or rsae for an EC key, ECDSA or pss for an rsaEncryption key, rsae or PKCS#1 v1.5 for an RSASSA-PSS
    /// one: illegal_parameter); a signature that does not verify - a flipped octet, signed under the other hash than the
    /// scheme names, over the messages less the ClientKeyExchange, an ECDSA DER that is not minimal (decrypt_error);
    /// a message that does not parse - cut short, octets after the signature (decode_error).
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.8-p6#1", "RFC5246-7.4.8-p6#2", "RFC9155-5-1#2")]
    public void RefusesCertificateVerifiesItMust()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential p256 = Tls12ServerTests.Credential("p256");
        TlsInteropTests.Credential rsa = Tls12ServerTests.Credential("rsa2048");
        TlsInteropTests.Credential pss = Tls12ServerTests.Credential("rsa-pss");
        Tls12TestClient With(TlsInteropTests.Credential c, (ushort, Func<byte[], byte[]>) key) =>
            new() { ClientChain = [c.Certificate], ClientKey = key };
        Func<byte[], byte[]> Shaped(Func<byte[], byte[]> sign, Func<byte[], byte[]> shape) => content => shape(sign(content));

        foreach ((string what, Func<Tls12TestClient> make, uint alert) in new (string, Func<Tls12TestClient>, uint)[]
        {
            ("ECDSA-SHA512, not listed", () => With(p256, Signer("p256", p256.Key, 0x0603)), 47),
            ("rsae-SHA512, not listed", () => With(rsa, Signer("rsa2048", rsa.Key, 0x0806)), 47),
            ("Ed25519's code, not listed", () => With(p256, (0x0807, _ => new byte[64])), 47),
            ("RSA-SHA1, not listed", () => With(rsa, Signer("rsa2048", rsa.Key, 0x0201, HashAlgorithmName.SHA256)), 47),
            ("PKCS#1 v1.5 for an EC key", () => With(p256, (0x0401, Signer("p256", p256.Key, 0x0403).Sign)), 47),
            ("rsae for an EC key", () => With(p256, (0x0804, Signer("p256", p256.Key, 0x0403).Sign)), 47),
            ("ECDSA for an RSA key", () => With(rsa, (0x0403, Signer("rsa2048", rsa.Key, 0x0804).Sign)), 47),
            ("pss for an rsaEncryption key", () => With(rsa, Signer("rsa2048", rsa.Key, 0x0809)), 47),
            ("rsae for an RSASSA-PSS key", () => With(pss, Signer("rsa-pss", pss.Key, 0x0804)), 47),
            ("PKCS#1 v1.5 for an RSASSA-PSS key", () => With(pss, Signer("rsa-pss", pss.Key, 0x0401)), 47),
            ("a flipped octet", () =>
            {
                (ushort s, Func<byte[], byte[]> sign) = Signer("p256", p256.Key, 0x0403);
                return With(p256, (s, Shaped(sign, x => { x[^1] ^= 1; return x; })));
            }, 51),
            ("signed under SHA-384, named SHA-256", () => With(p256, Signer("p256", p256.Key, 0x0403, HashAlgorithmName.SHA384)), 51),
            ("PKCS#1 v1.5 signed under SHA-256, named SHA-384", () => With(rsa, Signer("rsa2048", rsa.Key, 0x0501, HashAlgorithmName.SHA256)), 51),
            ("over the messages less the last", () =>
            {
                (ushort s, Func<byte[], byte[]> sign) = Signer("p256", p256.Key, 0x0403);
                return With(p256, (s, content => sign(content[..^(4 + 33)])));     // (the ClientKeyExchange: X25519's 32 + 1)
            }, 51),
            ("an ECDSA DER that is not minimal", () =>
            {
                (ushort s, Func<byte[], byte[]> sign) = Signer("p256", p256.Key, 0x0403);
                return With(p256, (s, Shaped(sign, NonMinimal)));
            }, 51),
        })
        {
            using TlsServerHarness server = Tls12ServerTests.Server("p256", flags: TlsEngine.ClientAuthRequire);
            using Tls12TestClient client = make();
            Open(server, client);
            Tls12ServerTests.Refused(server, client, FlightAnswer(server, client), alert, what);
            Assert.Equal(0, client.ChangeCipherSpecs);
        }

        // the message's own shape: cut short after the scheme, or octets after the signature
        foreach ((string what, Func<byte[], byte[]> edit) in new (string, Func<byte[], byte[]>)[]
        {
            ("cut short", m => m[0] == 15 ? TlsTestClient.Message(15, m[4..6]) : m),
            ("octets after the signature", m => m[0] == 15 ? TlsTestClient.Message(15, [.. m[4..], 0]) : m),
        })
        {
            using TlsServerHarness server = Tls12ServerTests.Server("p256", flags: TlsEngine.ClientAuthRequire);
            using Tls12TestClient client = ClientWith("p256", 0x0403);
            client.EditOwn = edit;
            Open(server, client);
            Tls12ServerTests.Refused(server, client, FlightAnswer(server, client), 50, what);
        }
    }

    /// <summary>A DER ECDSA-Sig-Value with r's INTEGER given a needless leading zero (not minimal: DER forbids it).</summary>
    /// <param name="der">The signature.</param>
    /// <returns>The same value, not minimal.</returns>
    private static byte[] NonMinimal(byte[] der)
    {
        int rLength = der[3];
        byte[] content = [0x02, (byte)(rLength + 1), 0x00, .. der[4..(4 + rLength)], .. der[(4 + rLength)..]];
        return [0x30, (byte)content.Length, .. content];
    }

    /// <summary>
    /// The client's flight out of RFC 5246 7.3's order, each unexpected_message before any ChangeCipherSpec of ours: no
    /// Certificate where we asked (its ClientKeyExchange first); a Certificate we did not ask for; the CertificateVerify
    /// before the ClientKeyExchange; none after a Certificate with certificates (the ChangeCipherSpec comes where it is
    /// owed: the engine's receive refuses that record); one after an empty Certificate (under REQUEST: the decline taken,
    /// then a message where the ChangeCipherSpec must come); a second ClientKeyExchange where the CertificateVerify is
    /// owed.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.3-p12", "RFC5246-7.4.8-p2", "RFC5246-7.4-p4#1", "RFC8422-3-p4#3")]
    public void RefusesTheClientsMessagesOutOfTurn()
    {
        Platform.RequireLinuxX64();
        foreach ((string what, uint flags, Action<Tls12TestClient> shape) in new (string, uint, Action<Tls12TestClient>)[]
        {
            ("no Certificate where asked", TlsEngine.ClientAuthRequire, c => c.OmitCertificate = true),
            ("a Certificate not asked for", 0, c => c.CertificateUnasked = true),
            ("the CertificateVerify first", TlsEngine.ClientAuthRequire, c => c.VerifyFirst = true),
            ("no CertificateVerify", TlsEngine.ClientAuthRequire, c => c.OmitCertificateVerify = true),
            ("a CertificateVerify after an empty Certificate", TlsEngine.ClientAuthRequest, c => { c.ClientChain = []; c.VerifyEmpty = true; }),
            ("a ClientKeyExchange where the CertificateVerify goes", TlsEngine.ClientAuthRequire,
                c => c.EditOwn = m => m[0] == 15 ? TlsTestClient.Message(16, [1, 0]) : m),
        })
        {
            using TlsServerHarness server = Tls12ServerTests.Server("p256", flags: flags);
            using Tls12TestClient client = ClientWith("p256", 0x0403);
            shape(client);
            Open(server, client);
            Tls12ServerTests.Refused(server, client, FlightAnswer(server, client), 10, what);
            Assert.Equal(0, client.ChangeCipherSpecs);
        }
    }

    /// <summary>
    /// The client's Certificate read as RFC 5246 7.4.6 has it, refused by its alert: a body of two octets, a
    /// certificate_list whose length is not the body's, an entry's length cut short, an empty entry - alone, and after the
    /// leaf, where nothing later would refuse it (no trust store: no certificate past the leaf is read) - (ASN.1Cert&lt;1..2^24-1&gt;)
    /// and one past the list's end (decode_error); a leaf that is no certificate (bad_certificate); a leaf whose key is
    /// X25519, none a CertificateVerify can be checked against (unsupported_certificate). And the peer-chain span's bound
    /// (max_message 4,096 here): a list whose TLS 1.3 form - two octets more an entry - fills the span exactly is read
    /// (then judged: its 1-octet "certificates" are bad_certificate), one octet more is illegal_parameter (the
    /// reassembly's answer to a message over max_message) - though both messages fit max_message themselves.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.6-p7")]
    public void RefusesCertificatesItCannotRead()
    {
        Platform.RequireLinuxX64();
        using ECDsa issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var x25519 = new System.Security.Cryptography.X509Certificates.PublicKey(new Oid("1.3.101.110"), null,
            new AsnEncodedData(RandomNumberGenerator.GetBytes(32)));          // (the namespace's: the tests have a PublicKey of their own)
        var request = new CertificateRequest(new X500DistinguishedName("CN=client"), x25519, HashAlgorithmName.SHA256);
        using X509Certificate2 x25519Leaf = request.Create(new X500DistinguishedName("CN=issuer"), X509SignatureGenerator.CreateForECDsa(issuer),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [7]);
        static byte[] Entry(int length) => [.. TlsTestClient.U24(length), .. new byte[length]];
        static byte[] List(params byte[][] entries) => [.. entries.SelectMany(e => e)];
        // the client's own leaf (ClientWith's credential), for an empty entry where nothing after the walk would refuse
        // it: a server without a trust store reads no certificate past the leaf
        byte[] leaf = Tls12ServerTests.Credential("p256").Certificate;
        foreach ((string what, byte[] body, uint alert, uint maxMessage) in new (string, byte[], uint, uint)[]
        {
            ("a body of two octets", [0, 0], 50, 0),
            ("a list longer than the body", [.. TlsTestClient.U24(8), .. Entry(4)], 50, 0),
            ("a list shorter than the body", [.. TlsTestClient.U24(6), .. Entry(4)], 50, 0),
            ("an entry's length cut short", [.. TlsTestClient.U24(2), 0, 0], 50, 0),
            ("an empty entry", [.. TlsTestClient.U24(3), .. Entry(0)], 50, 0),
            ("an empty entry after the leaf", [.. TlsTestClient.U24(leaf.Length + 6), .. TlsTestClient.U24(leaf.Length), .. leaf, .. Entry(0)], 50, 0),
            ("an entry past the list's end", [.. TlsTestClient.U24(5), .. TlsTestClient.U24(3), 0, 0], 50, 0),
            ("a leaf that is no certificate", [.. TlsTestClient.U24(8), .. TlsTestClient.U24(5), 0x30, 0x03, 0x02, 0x01, 0x01], 42, 0),
            ("a leaf with an X25519 key", [.. TlsTestClient.U24(x25519Leaf.RawData.Length + 3), .. TlsTestClient.U24(x25519Leaf.RawData.Length),
                .. x25519Leaf.RawData], 43, 0),
            // (4 entries: 3 of one octet and one of 4,073 - the list 4,088 octets, its TLS 1.3 form 4,096, the span's)
            ("a TLS 1.3 form that fills the span", [.. TlsTestClient.U24(4088), .. List(Entry(1), Entry(1), Entry(1), Entry(4073))], 42, 4096),
            ("a TLS 1.3 form one octet over it", [.. TlsTestClient.U24(4089), .. List(Entry(1), Entry(1), Entry(1), Entry(4074))], 47, 4096),
        })
        {
            TlsInteropTests.Credential c = Tls12ServerTests.Credential("p256");
            using var server = new TlsServerHarness(c.Key, [c.Certificate], flags: TlsEngine.ClientAuthRequire, maxMessage: maxMessage);
            using Tls12TestClient client = ClientWith("p256", 0x0403);
            client.EditOwn = m => m[0] == 11 ? TlsTestClient.Message(11, body) : m;
            Open(server, client);
            Tls12ServerTests.Refused(server, client, FlightAnswer(server, client), alert, what);
            Assert.Equal(-1, server.PeerCertificates().Count);
        }
    }

    /// <summary>
    /// A server with a trust store validates the TLS 1.2 client's chain under clientAuth, as TLS 1.3's does (the same
    /// tls/verify.asm, the chain in the span's TLS 1.3 form): a valid one completes the handshake with VERIFIED on the
    /// connected event and httpasm_tls13_peer_verified's 1 with the path [0, 1]; a chain under another root ends it
    /// unknown_ca, a leaf whose extKeyUsage holds serverAuth alone unsupported_certificate - each at the Certificate,
    /// before the ClientKeyExchange is read. A client that declines under REQUEST is not validated (0).
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.6-p2#3")]
    public void ValidatesClientChains()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        Tls12TestClient Client(Cert leaf, byte[][] chain) => new()
        {
            ClientChain = chain,
            ClientKey = Signer("p256", leaf.Key.ExportPkcs8PrivateKey(), 0x0403),
            ServerName = "www.example.com",
        };

        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock))
        using (Tls12TestClient client = Client(World.ClientLeaf, World.ClientChain))
        {
            Open(server, client);
            List<TlsServerHarness.Received> answers = server.ReceiveAll(client.Flight());
            Assert.All(answers, a => Assert.True(a.Answer > 0, $"alert {a.Event.Alert}"));
            Assert.Equal((TlsEngine.EventConnected, TlsEngine.EventVerified), (answers[^1].Event.Kind, answers[^1].Event.Flags));
            (int answer, ChainResult result) = server.Verified();
            Assert.Equal(1, answer);
            Assert.Equal([0u, 1u], new ReadOnlySpan<uint>(result.Order, (int)result.Length).ToArray());
        }

        using Cert foreign = World.OtherRoot.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ValidationPki.ClientAuth));
        using Cert serverOnly = World.Ca.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ValidationPki.ServerAuth));
        foreach ((Cert leaf, byte[][] chain, uint alert) in new[]
        {
            (foreign, new[] { foreign.Der }, 48u),
            (serverOnly, new[] { serverOnly.Der, World.Ca.Der }, 43u),
        })
        {
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire, trust: trust, clock: clock);
            using Tls12TestClient client = Client(leaf, chain);
            Open(server, client);
            List<TlsServerHarness.Received> answers = server.ReceiveAll(client.Flight());
            Assert.Single(answers);                         // (refused at the Certificate's record, the first)
            Tls12ServerTests.Refused(server, client, answers[^1], alert, $"a chain of alert {alert}");
            Assert.Equal(0, server.Verified().Answer);
        }

        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequest, trust: trust, clock: clock))
        using (var client = new Tls12TestClient { ServerName = "www.example.com" })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Equal(0, server.Verified().Answer);
        }
    }
}
