using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M3 step 6a: signatures under X.509 AlgorithmIdentifiers (asn1/certsig.asm) - httpasm_signature_verify
/// and httpasm_certificate_verify. Held to what .NET signs (ECDSA on every curve with every SHA-2 hash,
/// RSASSA-PKCS1-v1_5 and RSASSA-PSS), to the library's own EdDSA signatures, to Project Wycheproof's
/// signature files read through AlgorithmIdentifiers (ECDSA's DER edge cases, PKCS #1's DigestInfo
/// variants, PSS at every salt and every hash-and-MGF pairing), to the parameter rules of RFC 4055,
/// RFC 8017, RFC 5758 and RFC 8410 one by one and to structure-aware sweeps of the algorithms and
/// signatures, and to the machine's trust store (every self-signed root verifies under its own key, or
/// is SHA-1's).
/// </summary>
public sealed unsafe class CertificateVerifyTests
{
    /// <summary>httpasm_signature_verify's answers.</summary>
    private const int Valid = 0, Invalid = -1, Unsupported = -4;

    // ---- what .NET and the library sign ----------------------------------------------------------

    /// <summary>
    /// A certificate .NET signs verifies under its issuer's key: ECDSA issuers on P-256, P-384 and P-521
    /// each with SHA-256, SHA-384 and SHA-512 (X.509 pairs any curve with any hash: a P-384 issuer
    /// signing with SHA-256 too), RSA issuers with PKCS #1 v1.5 and with PSS under each hash (.NET's PSS
    /// parameters written out: the hash, MGF1 over it, a salt of its length). Each fails under another
    /// key (the leaf's own: a curve's of the wrong pair, or another kind), with one bit of its TBS
    /// changed, and with one bit of its signature changed.
    /// </summary>
    [Fact]
    [Requirement("RFC8017-A.2.4-p1#2", "RFC8017-A.2.3-p3", "RFC8017-C-p14#1", "RFC8017-C-p15#1", "RFC8017-C-p19#1",
        "RFC4055-3.1-p1#1", "RFC4055-3.1-p1#2", "RFC4055-5-p14#1", "RFC4055-6-p14", "RFC4055-6-p16#1", "RFC4055-6-p18#1",
        "RFC4055-3.2-p3#1", "RFC5280-1-p6", "RFC5280-4.1.1.2-p3", "RFC5280-A.1-p80", "RFC8017-A.2.4-p1#1", "RFC9846-9.1-2.2.1#1")]
    public void VerifiesWhatDotNetSigns()
    {
        Platform.RequireLinuxX64();
        var failures = new List<string>();
        HashAlgorithmName[] hashes = [HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512];
        foreach (ECCurve curve in new[] { ECCurve.NamedCurves.nistP256, ECCurve.NamedCurves.nistP384, ECCurve.NamedCurves.nistP521 })
        {
            using ECDsa issuer = ECDsa.Create(curve);
            foreach (HashAlgorithmName hash in hashes)
            {
                Check($"ECDSA {curve.Oid.FriendlyName} {hash.Name}", X509SignatureGenerator.CreateForECDsa(issuer), issuer.ExportSubjectPublicKeyInfo(), hash);
            }
        }

        using RSA rsa = RSA.Create(2048);
        foreach (HashAlgorithmName hash in hashes)
        {
            Check($"RSA PKCS #1 {hash.Name}", X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1), rsa.ExportSubjectPublicKeyInfo(), hash);
            Check($"RSA PSS {hash.Name}", X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pss), rsa.ExportSubjectPublicKeyInfo(), hash);
        }

        Assert.True(failures.Count == 0, string.Join("; ", failures));

        void Check(string what, X509SignatureGenerator generator, byte[] issuerSpki, HashAlgorithmName hash)
        {
            using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=leaf.verify.example", leafKey, hash);
            using X509Certificate2 leaf = request.Create(new X500DistinguishedName("CN=Verify CA"), generator,
                DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), [1, 2, 3]);
            byte[] der = leaf.RawData;
            int name = IndexOf(der, "leaf.verify"u8);
            byte[] tbsChanged = [.. der];
            tbsChanged[name] ^= 0x20;                               // 'l' to 'L': still DER, other octets signed
            byte[] signatureChanged = [.. der];
            signatureChanged[^1] ^= 0x01;                           // the signature's last octet
            (string Case, int Got, int Want)[] results =
            [
                ("as signed", CheckCertificate(der, issuerSpki), Valid),
                ("under the leaf's own key", CheckCertificate(der, leafKey.ExportSubjectPublicKeyInfo()), Invalid),
                ("a bit of the TBS changed", CheckCertificate(tbsChanged, issuerSpki), Invalid),
                ("a bit of the signature changed", CheckCertificate(signatureChanged, issuerSpki), Invalid),
            ];
            foreach ((string c, int got, int want) in results)
            {
                if (got != want)
                {
                    failures.Add($"{what}, {c}: {got}, not {want}");
                }
            }
        }
    }

    /// <summary>
    /// Ed25519 and Ed448 issuers (RFC 8410: .NET makes no EdDSA certificate, so the library signs the
    /// TBS): each certificate verifies under its issuer's key - pure EdDSA over the tbsCertificate, Ed448's
    /// context empty - and fails under the other curve's key, under another key of its own curve, with a
    /// bit of its TBS or its signature changed, and with a signature one octet short.
    /// </summary>
    [Fact]
    [Requirement("RFC8410-6-p3", "RFC8410-3-p7", "RFC5280-4.1.1.2-p1", "RFC5280-4.1.2.3-p2#2")]
    public void VerifiesEdwardsSignatures()
    {
        Platform.RequireLinuxX64();
        foreach (bool ed448 in new[] { false, true })
        {
            EdwardsKey issuer = EdwardsKey.Create(ed448, 1), other = EdwardsKey.Create(ed448, 2), otherCurve = EdwardsKey.Create(!ed448, 3);
            byte[] tbs = Tbs(issuer.Algorithm, issuer.Spki);
            byte[] signature = issuer.Sign(tbs);
            byte[] certificate = KeyTests.Der(0x30, tbs, issuer.Algorithm, KeyTests.Der(0x03, [0, .. signature]));
            string what = ed448 ? "Ed448" : "Ed25519";
            Assert.True(CheckCertificate(certificate, issuer.Spki) == Valid, what);
            Assert.True(CheckCertificate(certificate, other.Spki) == Invalid, $"{what} under another key");
            Assert.True(CheckCertificate(certificate, otherCurve.Spki) == Invalid, $"{what} under the other curve's key");
            Assert.True(Verify(issuer.Spki, issuer.Algorithm, [.. tbs[..^1], (byte)(tbs[^1] ^ 1)], signature) == Invalid, $"{what}, the TBS changed");
            Assert.True(Verify(issuer.Spki, issuer.Algorithm, tbs, [.. signature[..^1], (byte)(signature[^1] ^ 1)]) == Invalid, $"{what}, the signature changed");
            Assert.True(Verify(issuer.Spki, issuer.Algorithm, tbs, signature[..^1]) == Invalid, $"{what}, a signature one octet short");
        }
    }

    /// <summary>
    /// What OpenSSL signs (data/certsig, OpenSSL 3.0.13's self-signed certificates: make-openssl.sh):
    /// ECDSA on each curve with its own hash and with another (P-256 with SHA-512, P-384 with SHA-256),
    /// PKCS #1 v1.5 at 2048, 3072 and 4096 bits, PSS under an rsaEncryption key with the digest's salt
    /// and with an empty one, an id-RSASSA-PSS key signing with exactly its parameters, Ed25519 and
    /// Ed448 - each verifies under its own key (and fails under another file's); sha1WithRSAEncryption
    /// answers -4.
    /// </summary>
    [Fact]
    [Requirement("RFC4055-1.2-p6#1", "RFC8017-C-p14#1")]
    public void VerifiesWhatOpenSslSigns()
    {
        Platform.RequireLinuxX64();
        string folder = Path.Combine(AppContext.BaseDirectory, "data", "certsig");
        string[] files = [.. Directory.GetFiles(folder, "*.crt").Order()];
        Assert.Equal(15, files.Length);
        var failures = new List<string>();
        using ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] otherSpki = otherKey.ExportSubjectPublicKeyInfo();
        foreach (string file in files)
        {
            using X509Certificate2 certificate = X509Certificate2.CreateFromPem(File.ReadAllText(file));
            byte[] der = certificate.RawData;
            // the key as the certificate carries it (.NET exports an id-RSASSA-PSS key's info as it reads it)
            byte[] spki = SubjectPublicKeyInfo(der);
            string name = Path.GetFileName(file);
            int want = name.Contains("sha1") ? Unsupported : Valid;
            int got = CheckCertificate(der, spki);
            if (got != want)
            {
                failures.Add($"{name}: {got}, not {want}");
            }

            int other = CheckCertificate(der, otherSpki);
            if (other != (want == Unsupported ? Unsupported : Invalid))
            {
                failures.Add($"{name} under another key: {other}");
            }
        }

        Assert.True(failures.Count == 0, string.Join("; ", failures));
    }

    // ---- Project Wycheproof ----------------------------------------------------------------------

    /// <summary>
    /// Wycheproof's signature files read through AlgorithmIdentifiers: each group's key (its
    /// SubjectPublicKeyInfo) and algorithm (ECDSA's, PKCS #1's with NULL parameters, PSS's parameters
    /// from the group's hash, MGF and salt length), each test's message and signature. Valid ones
    /// verify (0), invalid ones do not (-1, never -4: every group here names an algorithm the library
    /// verifies) - ECDSA's DER edge cases (BER's long lengths, extra zeros, wrong tags, r and s out of
    /// range or cut, a hash longer or shorter than the curve's order), PKCS #1's DigestInfo variants (its
    /// hash's identifier changed or another hash's among them: RFC 4055 5 has the encoding name SHA-2's
    /// by id-sha256, -384 and -512, and no other identifier passes) and PSS's salts and masks; an
    /// "acceptable" one (PKCS #1's DigestInfo without its NULL) may go either way. rsa_pss_misc pairs
    /// every hash with every MGF1 hash: those not of one SHA-2 hash (SHA-1, SHA-224, mixed) answer -4
    /// for every test, valid ones included.
    /// </summary>
    /// <param name="file">The Wycheproof file (testvectors_v1).</param>
    /// <param name="count">Its tests (a changed file fails loudly).</param>
    [Theory]
    [InlineData("ecdsa_secp256r1_sha256_test.json", 484)]
    [InlineData("ecdsa_secp256r1_sha512_test.json", 0)]
    [InlineData("ecdsa_secp384r1_sha256_test.json", 0)]
    [InlineData("ecdsa_secp384r1_sha384_test.json", 0)]
    [InlineData("ecdsa_secp384r1_sha512_test.json", 0)]
    [InlineData("ecdsa_secp521r1_sha512_test.json", 0)]
    [InlineData("rsa_signature_2048_sha256_test.json", 259)]
    [InlineData("rsa_signature_2048_sha384_test.json", 0)]
    [InlineData("rsa_signature_2048_sha512_test.json", 0)]
    [InlineData("rsa_signature_3072_sha256_test.json", 0)]
    [InlineData("rsa_signature_4096_sha512_test.json", 0)]
    [InlineData("rsa_pss_2048_sha256_mgf1_0_test.json", 0)]
    [InlineData("rsa_pss_2048_sha256_mgf1_32_test.json", 0)]
    [InlineData("rsa_pss_3072_sha256_mgf1_32_test.json", 0)]
    [InlineData("rsa_pss_4096_sha512_mgf1_32_test.json", 0)]
    [InlineData("rsa_pss_misc_test.json", 150)]
    [Requirement("RFC4055-3.1-p7#5", "RFC4055-3.1-p9#2", "RFC8017-C-p19#2", "RFC4055-5-p5")]
    public void HoldsWycheproofsSignatures(string file, int count)
    {
        Platform.RequireLinuxX64();
        var tests = Vectors.WycheproofTests(Vectors.Path(Path.Combine("wycheproof", file))).ToList();
        Assert.True(count == 0 || tests.Count == count, $"{file}: {tests.Count} tests");
        var failures = new List<string>();
        foreach ((System.Text.Json.JsonElement group, System.Text.Json.JsonElement test) in tests)
        {
            byte[] spki = Convert.FromHexString(group.GetProperty("publicKeyDer").GetString()!);
            string type = group.GetProperty("type").GetString()!;
            string sha = group.GetProperty("sha").GetString()!;
            byte[] algorithm;
            bool supported = true;
            if (type == "EcdsaVerify")
            {
                algorithm = Ecdsa(sha);
            }
            else if (type == "RsassaPkcs1Verify")
            {
                algorithm = Pkcs1(sha);
            }
            else
            {
                string mgfSha = group.GetProperty("mgfSha").GetString()!;
                int salt = group.GetProperty("sLen").GetInt32();
                supported = group.GetProperty("mgf").GetString() == "MGF1" && sha == mgfSha && sha is "SHA-256" or "SHA-384" or "SHA-512";
                algorithm = Pss(sha, salt, mgfSha);
            }

            byte[] message = Convert.FromHexString(test.GetProperty("msg").GetString()!);
            byte[] signature = Convert.FromHexString(test.GetProperty("sig").GetString()!);
            string result = test.GetProperty("result").GetString()!;
            int got = VerifyGuarded(spki, algorithm, message, signature);
            bool ok = !supported ? got == Unsupported
                : result switch { "valid" => got == Valid, "invalid" => got == Invalid, _ => got is Valid or Invalid };
            if (!ok)
            {
                failures.Add($"{file} #{test.GetProperty("tcId").GetInt32()} ({result}, {test.GetProperty("comment").GetString()}): {got}");
            }
        }

        Assert.True(failures.Count == 0, $"{failures.Count} of {tests.Count}: " + string.Join("; ", failures.Take(20)));
    }

    // ---- RSASSA-PSS's parameters -------------------------------------------------------------------

    /// <summary>
    /// RSASSA-PSS's parameters read whole (RFC 4055 3.1): salts of 0, 1, 20, 32, 64 and the longest the
    /// modulus holds verify under each hash (SHA-256, -384, -512: RFC 4055 3 lets a validator take
    /// section 2.1's other hashes; its SHA-1, which 3 has every validator take, is refused instead -
    /// RefusesWhatItDoesNotVerify); a trailerField of 1 written out verifies as absent does
    /// (3.1: recognized either way); MGF1's HashAlgorithm with NULL parameters or none (RFC 8017 B.1: both
    /// accepted). An id-RSASSA-PSS key without parameters takes any of them; one with parameters takes
    /// only its own hash and its own salt length (RFC 9846 4.3.3: identical), a longer salt refused too;
    /// an id-RSASSA-PSS key never takes a PKCS #1 v1.5 signature (RFC 4055 1.2).
    /// </summary>
    [Fact]
    [Requirement("RFC4055-3.1-p14#1", "RFC4055-3.1-p14#3", "RFC4055-3.3-p4#1", "RFC4055-3.3-p4#2", "RFC4055-1.2-p17#1", "RFC4055-1.2-p17#2",
        "RFC8017-B.1-p15", "RFC8017-C-p29#3", "RFC4055-5-p14#2", "RFC9846-4.3.3-7.10.1#4", "RFC4055-3-p4#2")]
    public void VerifiesEveryPssParameterSet()
    {
        Platform.RequireLinuxX64();
        using RSA rsa = RSA.Create(2048);
        byte[] spki = rsa.ExportSubjectPublicKeyInfo();
        byte[] data = "the signed octets"u8.ToArray();
        var failures = new List<string>();
        foreach (string hash in new[] { "SHA-256", "SHA-384", "SHA-512" })
        {
            int hLen = Digest(hash, []).Length, longest = (2048 / 8) - hLen - 2;
            foreach (int salt in new[] { 0, 1, 20, 32, 64, longest })
            {
                byte[] signature = SignPss(rsa, hash, data, salt);
                Expect($"{hash}, salt {salt}", Verify(spki, Pss(hash, salt), data, signature), Valid);
                Expect($"{hash}, salt {salt}, the salt misnamed", Verify(spki, Pss(hash, salt == 0 ? 1 : salt - 1), data, signature), Invalid);
            }

            byte[] standard = SignPss(rsa, hash, data, hLen);
            Expect($"{hash}, trailerField 1 written out", Verify(spki, Pss(hash, hLen, trailer: 1), data, standard), Valid);
            Expect($"{hash}, MGF1's hash without NULL", Verify(spki, Pss(hash, hLen, mgfHashNull: false), data, standard), Valid);
            Expect($"{hash}, the hash without NULL", Verify(spki, Pss(hash, hLen, hashNull: false), data, standard), Valid);

            // id-RSASSA-PSS keys: without parameters any; with parameters their own hash and salt alone
            byte[] pssKey = PssSpki(rsa, null, 0), boundKey = PssSpki(rsa, hash, hLen);
            Expect($"{hash}, a PSS key without parameters", Verify(pssKey, Pss(hash, 7), data, SignPss(rsa, hash, data, 7)), Valid);
            Expect($"{hash}, a PSS key of its parameters", Verify(boundKey, Pss(hash, hLen), data, standard), Valid);
            Expect($"{hash}, a PSS key of a longer salt", Verify(boundKey, Pss(hash, hLen + 1), data, SignPss(rsa, hash, data, hLen + 1)), Invalid);
            Expect($"{hash}, a PSS key of a shorter salt", Verify(boundKey, Pss(hash, hLen - 1), data, SignPss(rsa, hash, data, hLen - 1)), Invalid);
            string otherHash = hash == "SHA-256" ? "SHA-384" : "SHA-256";
            int otherLength = Digest(otherHash, []).Length;
            Expect($"{hash}, a PSS key of another hash", Verify(boundKey, Pss(otherHash, otherLength), data, SignPss(rsa, otherHash, data, otherLength)), Invalid);
            // (the key's own salt length under another hash: the hash alone refuses it)
            Expect($"{hash}, a PSS key of another hash, its salt", Verify(boundKey, Pss(otherHash, hLen), data, SignPss(rsa, otherHash, data, hLen)), Invalid);
            byte[] pkcs1 = rsa.SignData(data, Name(hash), RSASignaturePadding.Pkcs1);
            Expect($"{hash}, PKCS #1 v1.5 under a PSS key", Verify(pssKey, Pkcs1(hash), data, pkcs1), Invalid);
            Expect($"{hash}, PKCS #1 v1.5 under an rsaEncryption key", Verify(spki, Pkcs1(hash), data, pkcs1), Valid);
            Expect($"{hash}, PKCS #1 v1.5 without NULL", Verify(spki, Pkcs1(hash, withNull: false), data, pkcs1), Valid);
        }

        Assert.True(failures.Count == 0, string.Join("; ", failures));

        void Expect(string what, int got, int want)
        {
            if (got != want)
            {
                failures.Add($"{what}: {got}, not {want}");
            }
        }
    }

    // ---- refusals ----------------------------------------------------------------------------------

    /// <summary>
    /// Algorithms the library does not verify answer -4, real signatures under them included: SHA-1 in
    /// every role (sha1WithRSAEncryption and ecdsa-with-SHA1 over .NET's own SHA-1 signatures; RSASSA-PSS
    /// with its defaults left out, written out as sha1 and mgf1SHA1, or with SHA-256 under MGF1-SHA-1 -
    /// RFC 4055 3.1's SHA-1 recognized, then refused: RFC 9155, RFC 9846 4.2.3), MD2 and MD5, SHA-224
    /// (PKCS #1's, ECDSA's, PSS's), the SHA-512 truncations, SHA-3's (ECDSA's and PKCS #1's), DSA, an
    /// MGF other than MGF1, an unknown hash inside PSS (an unassigned identifier; RIPEMD-160's and SHA-0's,
    /// five octets long as SHA-1's is - the first beside SHA-1's arc, the second on it - so the SHA-1
    /// recognizer's two compares each meet an identifier they turn away), and identifiers no one assigned.
    /// </summary>
    [Fact]
    [Requirement("RFC9155-1-1", "RFC4055-3.1-p10", "RFC9325-4.5-6#3")]
    public void RefusesWhatItDoesNotVerify()
    {
        Platform.RequireLinuxX64();
        using RSA rsa = RSA.Create(2048);
        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] data = "signed with what this library refuses"u8.ToArray();
        byte[] rsaSha1 = rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
        byte[] ecSha1 = ec.SignData(data, HashAlgorithmName.SHA1, DSASignatureFormat.Rfc3279DerSequence);
        byte[] pssSha1 = rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pss);
        byte[] rsaSpki = rsa.ExportSubjectPublicKeyInfo(), ecSpki = ec.ExportSubjectPublicKeyInfo();
        (string What, byte[] Spki, byte[] Algorithm, byte[] Signature)[] cases =
        [
            ("sha1WithRSAEncryption", rsaSpki, Algorithm("1.2.840.113549.1.1.5", Null), rsaSha1),
            ("ecdsa-with-SHA1", ecSpki, Algorithm("1.2.840.10045.4.1"), ecSha1),
            ("RSASSA-PSS of its defaults (SHA-1)", rsaSpki, Algorithm("1.2.840.113549.1.1.10", [0x30, 0x00]), pssSha1),
            ("RSASSA-PSS of sha1 and mgf1SHA1 written out", rsaSpki, Pss("SHA-1", 20, "SHA-1"), pssSha1),
            ("RSASSA-PSS of SHA-256 under MGF1-SHA-1", rsaSpki, Pss("SHA-256", 32, "SHA-1"), rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss)),
            ("RSASSA-PSS of SHA-224", rsaSpki, Pss("SHA-224", 28, "SHA-224"), rsaSha1),
            ("RSASSA-PSS of SHA-256 under MGF1-SHA-512", rsaSpki, Pss("SHA-256", 32, "SHA-512"), rsaSha1),
            ("RSASSA-PSS of an unknown hash", rsaSpki, PssRaw(Explicit(0, Algorithm("1.2.3.4"))), rsaSha1),
            ("RSASSA-PSS of RIPEMD-160 (1.3.36.3.2.1)", rsaSpki, PssRaw(Explicit(0, Algorithm("1.3.36.3.2.1", Null))), rsaSha1),
            ("RSASSA-PSS of SHA-0 (1.3.14.3.2.18)", rsaSpki, PssRaw(Explicit(0, Algorithm("1.3.14.3.2.18", Null))), rsaSha1),
            ("RSASSA-PSS under another MGF", rsaSpki, PssRaw([.. Explicit(0, Algorithm("2.16.840.1.101.3.4.2.1")),
                .. Explicit(1, Algorithm("1.2.3.4", Algorithm("2.16.840.1.101.3.4.2.1")))]), rsaSha1),
            ("md2WithRSAEncryption", rsaSpki, Algorithm("1.2.840.113549.1.1.2", Null), rsaSha1),
            ("md5WithRSAEncryption", rsaSpki, Algorithm("1.2.840.113549.1.1.4", Null), rsaSha1),
            ("sha224WithRSAEncryption", rsaSpki, Algorithm("1.2.840.113549.1.1.14", Null), rsaSha1),
            ("sha512-224WithRSAEncryption", rsaSpki, Algorithm("1.2.840.113549.1.1.15", Null), rsaSha1),
            ("sha512-256WithRSAEncryption", rsaSpki, Algorithm("1.2.840.113549.1.1.16", Null), rsaSha1),
            ("ecdsa-with-SHA224", ecSpki, Algorithm("1.2.840.10045.4.3.1"), ecSha1),
            ("ecdsa-with-SHA3-256", ecSpki, Algorithm("2.16.840.1.101.3.4.3.10"), ecSha1),
            ("id-rsassa-pkcs1-v1_5-with-sha3-256", rsaSpki, Algorithm("2.16.840.1.101.3.4.3.14", Null), rsaSha1),
            ("dsa-with-sha256", rsaSpki, Algorithm("2.16.840.1.101.3.4.3.2"), rsaSha1),
            ("an unassigned identifier", rsaSpki, Algorithm("1.2.3.4"), rsaSha1),
            ("an Edwards-like identifier", rsaSpki, Algorithm("1.3.101.114"), rsaSha1),
        ];
        var failures = new List<string>();
        foreach ((string what, byte[] spki, byte[] algorithm, byte[] signature) in cases)
        {
            int got = VerifyGuarded(spki, algorithm, data, signature);
            if (got != Unsupported)
            {
                failures.Add($"{what}: {got}");
            }
        }

        Assert.True(failures.Count == 0, string.Join("; ", failures));
    }

    /// <summary>
    /// What breaks an algorithm's rules answers -1 (never 0, never -4), over signatures that would
    /// otherwise verify: ECDSA with parameters (RFC 5758 3.2: absent), PKCS #1 with parameters other
    /// than NULL, PSS without parameters (RFC 4055 3.1, as RFC 5756 2 restates it: present) or with parameters that are not its
    /// SEQUENCE - fields out of order, twice, numbered past [3], primitive, holding two elements, a
    /// negative, nine-octet or malformed salt, a trailerField other than 1 (0, 2, 256), followed by more
    /// or malformed, a hash with parameters other than NULL, MGF1 without its HashAlgorithm, the
    /// parameters or a field of them in BER (RFC 9846 4.3.3: DER in certificate signatures) - EdDSA
    /// with parameters (RFC 8410 6: absent; Ed25519's and Ed448's each), an
    /// AlgorithmIdentifier that is no SEQUENCE, has octets after it, or two parameters; a key of
    /// another kind than the algorithm's (ECDSA under RSA, PKCS #1 and PSS under a curve, EdDSA under
    /// the other curve, a P-256 signature under a P-384 key); an ECDSA signature that is no
    /// ECDSA-Sig-Value in DER (r negative, wider than the order, trailing octets, a third INTEGER).
    /// Then two structure-aware sweeps (<see cref="DerMutations"/>): every mutant of an ECDSA
    /// signature fails (-1: DER has one encoding per value, so a mutant never names the same r and
    /// s), and every mutant of a PSS AlgorithmIdentifier answers 0, -1 or -4 - 0 only when it still
    /// reads (by .NET's reader) as the same hash, MGF1 hash, salt and trailer.
    /// </summary>
    [Fact]
    [Requirement("RFC8017-C-p14#2", "RFC8017-C-p15#2", "RFC8017-C-p19#2", "RFC4055-6-p16#2", "RFC4055-6-p18#2", "RFC4055-3.1-p1#2",
        "RFC4055-5-p14#1", "RFC8410-6-p3", "RFC9846-4.3.3-7.10.1#3", "RFC8017-C-p29#2", "RFC4055-6-p22#2", "RFC5756-2-p6")]
    public void RefusesMalformedAlgorithmsAndSignatures()
    {
        Platform.RequireLinuxX64();
        using RSA rsa = RSA.Create(2048);
        using ECDsa p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256), p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        byte[] data = "the signed octets"u8.ToArray();
        byte[] rsaSpki = rsa.ExportSubjectPublicKeyInfo(), ecSpki = p256.ExportSubjectPublicKeyInfo();
        byte[] ecSig = p256.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        byte[] pkcs1Sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        byte[] pssSig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
        EdwardsKey ed25519 = EdwardsKey.Create(false, 4), ed448 = EdwardsKey.Create(true, 5);
        byte[] edSig = ed25519.Sign(data), ed448Sig = ed448.Sign(data);
        // the controls: each signature verifies under its algorithm written right, so a case below
        // fails by the one rule it breaks
        Assert.Equal(Valid, Verify(ecSpki, Ecdsa("SHA-256"), data, ecSig));
        Assert.Equal(Valid, Verify(rsaSpki, Pkcs1("SHA-256"), data, pkcs1Sig));
        Assert.Equal(Valid, Verify(rsaSpki, Pss("SHA-256", 32), data, pssSig));
        Assert.Equal(Valid, Verify(ed25519.Spki, ed25519.Algorithm, data, edSig));
        Assert.Equal(Valid, Verify(ed448.Spki, ed448.Algorithm, data, ed448Sig));
        byte[] hash256 = Algorithm("2.16.840.1.101.3.4.2.1", Null), mgf = Algorithm("1.2.840.113549.1.1.8", hash256);
        // Pss("SHA-256", 32)'s fields (verified above), for the BER cases: the same values, a length in
        // the long form where DER has the short one (52 octets: one length octet)
        byte[] pssFields = [.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0x20])];
        Assert.Equal(Pss("SHA-256", 32), PssRaw(pssFields));
        (string What, byte[] Spki, byte[] Algorithm, byte[] Signature)[] cases =
        [
            ("ECDSA with NULL parameters", ecSpki, Algorithm("1.2.840.10045.4.3.2", Null), ecSig),
            ("ECDSA with a curve as parameters", ecSpki, Algorithm("1.2.840.10045.4.3.2", Oid("1.2.840.10045.3.1.7")), ecSig),
            ("PKCS #1 with INTEGER parameters", rsaSpki, Algorithm("1.2.840.113549.1.1.11", [0x02, 0x01, 0x00]), pkcs1Sig),
            ("PSS without parameters", rsaSpki, Algorithm("1.2.840.113549.1.1.10"), pssSig),
            ("PSS with NULL parameters", rsaSpki, Algorithm("1.2.840.113549.1.1.10", Null), pssSig),
            ("PSS fields out of order", rsaSpki, PssRaw([.. Explicit(1, mgf), .. Explicit(0, hash256), .. Explicit(2, [0x02, 0x01, 0x20])]), pssSig),
            ("PSS's hash twice", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(0, hash256)]), pssSig),
            ("PSS's field [4]", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0x20]), .. Explicit(4, [0x02, 0x01, 0x01])]), pssSig),
            ("PSS's field primitive", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), 0x82, 0x01, 0x20]), pssSig),
            ("PSS's [0] of two elements", rsaSpki, PssRaw([.. Explicit(0, [.. hash256, .. hash256]), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0x20])]), pssSig),
            ("PSS's salt negative", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0xE0])]), pssSig),
            ("PSS's salt of nine octets", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x09, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0x20])]), pssSig),
            ("PSS's salt no INTEGER", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x04, 0x01, 0x20])]), pssSig),
            ("PSS's salt and more", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0x20, 0x05, 0x00])]), pssSig),
            // (the reader leaves [n]'s contents unread: the INTEGER's own length past them is found there)
            ("PSS's salt of a malformed INTEGER", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x05, 0x20])]), pssSig),
            ("PSS's trailerField 2", rsaSpki, Pss("SHA-256", 32, trailer: 2), pssSig),
            ("PSS's trailerField 0", rsaSpki, Pss("SHA-256", 32, trailer: 0), pssSig),
            ("PSS's trailerField 256", rsaSpki, Pss("SHA-256", 32, trailer: 256), pssSig),
            ("PSS's trailerField no INTEGER", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0x20]), .. Explicit(3, Null)]), pssSig),
            ("PSS's trailerField and more", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0x20]), .. Explicit(3, [0x02, 0x01, 0x01, 0x05, 0x00])]), pssSig),
            ("PSS's trailerField of a malformed INTEGER", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0x20]), .. Explicit(3, [0x02, 0x05, 0x01])]), pssSig),
            ("PSS's hash with BOOLEAN parameters", rsaSpki, PssRaw([.. Explicit(0, Algorithm("2.16.840.1.101.3.4.2.1", [0x01, 0x01, 0xFF])), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0x20])]), pssSig),
            ("PSS's hash no SEQUENCE", rsaSpki, PssRaw([.. Explicit(0, Oid("2.16.840.1.101.3.4.2.1")), .. Explicit(1, mgf), .. Explicit(2, [0x02, 0x01, 0x20])]), pssSig),
            ("PSS's MGF1 without parameters", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, Algorithm("1.2.840.113549.1.1.8")), .. Explicit(2, [0x02, 0x01, 0x20])]), pssSig),
            ("PSS's MGF1 of an OID", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, Algorithm("1.2.840.113549.1.1.8", Oid("2.16.840.1.101.3.4.2.1"))), .. Explicit(2, [0x02, 0x01, 0x20])]), pssSig),
            ("PSS's MGF no SEQUENCE", rsaSpki, PssRaw([.. Explicit(0, hash256), .. Explicit(1, Null), .. Explicit(2, [0x02, 0x01, 0x20])]), pssSig),
            ("PSS's parameters in BER (a long-form length)", rsaSpki, Algorithm("1.2.840.113549.1.1.10", [0x30, 0x81, (byte)pssFields.Length, .. pssFields]), pssSig),
            ("PSS's hash in BER (a long-form length)", rsaSpki, PssRaw([0xA0, 0x81, (byte)hash256.Length, .. hash256, .. pssFields[(2 + hash256.Length)..]]), pssSig),
            ("Ed25519 with NULL parameters", ed25519.Spki, Algorithm("1.3.101.112", Null), edSig),
            ("Ed448 with NULL parameters", ed448.Spki, Algorithm("1.3.101.113", Null), ed448Sig),
            ("an AlgorithmIdentifier that is a SET", ecSpki, [0x31, .. Ecdsa("SHA-256")[1..]], ecSig),
            ("an AlgorithmIdentifier and an octet", ecSpki, [.. Ecdsa("SHA-256"), 0x00], ecSig),
            ("an AlgorithmIdentifier of two parameters", rsaSpki, KeyTests.Der(0x30, Oid("1.2.840.113549.1.1.11"), Null, Null), pkcs1Sig),
            ("an AlgorithmIdentifier of no identifier", rsaSpki, KeyTests.Der(0x30, Null), pkcs1Sig),
            ("an empty AlgorithmIdentifier", rsaSpki, [0x30, 0x00], pkcs1Sig),
            ("no AlgorithmIdentifier", rsaSpki, [], pkcs1Sig),
            ("ECDSA under an RSA key", rsaSpki, Ecdsa("SHA-256"), ecSig),
            ("PKCS #1 under a curve's key", ecSpki, Pkcs1("SHA-256"), pkcs1Sig),
            ("PSS under a curve's key", ecSpki, Pss("SHA-256", 32), pssSig),
            ("Ed25519 under an Ed448 key", ed448.Spki, ed25519.Algorithm, edSig),
            ("Ed448 under an Ed25519 key", ed25519.Spki, ed448.Algorithm, ed448Sig),
            ("Ed25519 under a curve's key", ecSpki, ed25519.Algorithm, edSig),
            ("a P-256 signature under a P-384 key", p384.ExportSubjectPublicKeyInfo(), Ecdsa("SHA-256"), ecSig),
            ("ECDSA's r negative", ecSpki, Ecdsa("SHA-256"), EcdsaSignature([0x80, .. new byte[31]], [0x01])),
            ("ECDSA's r wider than the order", ecSpki, Ecdsa("SHA-256"), EcdsaSignature([0x01, .. new byte[32]], [0x01])),
            ("ECDSA's signature and an octet", ecSpki, Ecdsa("SHA-256"), [.. ecSig, 0x00]),
            ("ECDSA's third INTEGER", ecSpki, Ecdsa("SHA-256"), KeyTests.Der(0x30, [.. ecSig[2..], 0x02, 0x01, 0x01])),
            ("ECDSA's signature in P1363's form", ecSpki, Ecdsa("SHA-256"), p256.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)),
            ("ECDSA's empty signature", ecSpki, Ecdsa("SHA-256"), []),
        ];
        var failures = new List<string>();
        foreach ((string what, byte[] spki, byte[] algorithm, byte[] signature) in cases)
        {
            int got = VerifyGuarded(spki, algorithm, data, signature);
            if (got != Invalid)
            {
                failures.Add($"{what}: {got}");
            }
        }

        // every mutant of an ECDSA signature fails
        int mutants = 0;
        foreach ((string name, byte[] mutated) in DerMutations.Of(ecSig, ["1.2.3.4"]))
        {
            mutants++;
            int got = VerifyGuarded(ecSpki, Ecdsa("SHA-256"), data, mutated);
            if (got != Invalid)
            {
                failures.Add($"the ECDSA signature, {name}: {got}");
            }
        }

        // every mutant of a PSS AlgorithmIdentifier: 0 only when it reads as the same parameters
        string[] oids = ["2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3", "1.3.14.3.2.26", "1.2.840.113549.1.1.8",
            "1.2.840.113549.1.1.10", "1.2.840.113549.1.1.11", "1.2.3.4"];
        byte[] pss = Pss("SHA-256", 32);
        (string, string, long, long)? want = PssModel(pss);
        foreach ((string name, byte[] mutated) in DerMutations.Of(pss, oids))
        {
            mutants++;
            int got = VerifyGuarded(rsaSpki, mutated, data, pssSig);
            bool ok = got is Invalid or Unsupported || (got == Valid && PssModel(mutated) == want);
            if (!ok)
            {
                failures.Add($"the PSS AlgorithmIdentifier, {name}: {got}");
            }
        }

        Assert.True(mutants > 400, $"{mutants} mutants");
        Assert.True(failures.Count == 0, $"{failures.Count}: " + string.Join("; ", failures.Take(20)));
    }

    // ---- certificates -------------------------------------------------------------------------------

    /// <summary>
    /// httpasm_certificate_verify over a chain .NET builds (a root, an intermediate it signs, a leaf the
    /// intermediate signs): each link verifies under its issuer's key and fails under the other's; the
    /// root's self-signature under its own key. An RFC 9925 unsigned certificate answers -1 under any key
    /// (9925 4: never in a certification path). And the machine's trust store
    /// (/etc/ssl/certs/ca-certificates.crt): every self-signed root verifies under its own key, or names
    /// SHA-1 (-4) - no root answers -1.
    /// </summary>
    [Fact]
    [Requirement("RFC9925-4-2.2.1", "RFC9925-4-3", "RFC4055-3.2-p3#2")]
    public void ChecksCertificatesAsTheirIssuersSigned()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset from = DateTimeOffset.UtcNow.AddDays(-1), to = DateTimeOffset.UtcNow.AddDays(30);
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP384), intermediateKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using RSA leafKey = RSA.Create(2048);
        var rootRequest = new CertificateRequest("CN=Verify Root", rootKey, HashAlgorithmName.SHA384);
        rootRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 root = rootRequest.CreateSelfSigned(from, to);
        var intermediateRequest = new CertificateRequest("CN=Verify Intermediate", intermediateKey, HashAlgorithmName.SHA256);
        intermediateRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 intermediate = intermediateRequest.Create(root, from, to, [7]);
        using X509Certificate2 leaf = new CertificateRequest("CN=verify.example", leafKey, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1)
            .Create(intermediate.SubjectName, X509SignatureGenerator.CreateForECDsa(intermediateKey), from, to, [8]);
        byte[] rootSpki = rootKey.ExportSubjectPublicKeyInfo(), intermediateSpki = intermediateKey.ExportSubjectPublicKeyInfo();
        Assert.Equal(Valid, CheckCertificate(root.RawData, rootSpki));
        Assert.Equal(Valid, CheckCertificate(intermediate.RawData, rootSpki));
        Assert.Equal(Valid, CheckCertificate(leaf.RawData, intermediateSpki));
        Assert.Equal(Invalid, CheckCertificate(intermediate.RawData, intermediateSpki));
        Assert.Equal(Invalid, CheckCertificate(leaf.RawData, rootSpki));

        // RFC 9925's unsigned certificate: the factory's id-alg-unsigned, under any key
        byte[] unsigned = CertificateFactory.Make([], signatureAlgorithm: [0x30, 0x0A, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x24],
            signatureValue: []);
        Assert.Equal(Invalid, CheckCertificate(unsigned, rootSpki));

        // the machine's trust store: each root's self-signature
        string bundle = "/etc/ssl/certs/ca-certificates.crt";
        Assert.True(File.Exists(bundle), $"{bundle} is not there");
        int verified = 0, sha1 = 0;
        var failures = new List<string>();
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(File.ReadAllText(bundle),
            "-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", System.Text.RegularExpressions.RegexOptions.Singleline))
        {
            byte[] der = Convert.FromBase64String(m.Groups[1].Value.Replace("\n", "").Replace("\r", ""));
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            if (certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData) is false)
            {
                continue;                                           // (a cross-signed one: its issuer is elsewhere)
            }

            int got = CheckCertificate(der, certificate.PublicKey.ExportSubjectPublicKeyInfo());
            if (got == Valid)
            {
                verified++;
            }
            else if (got == Unsupported && certificate.SignatureAlgorithm.Value is "1.2.840.113549.1.1.5")
            {
                sha1++;
            }
            else
            {
                failures.Add($"{certificate.Subject} ({certificate.SignatureAlgorithm.Value}): {got}");
            }
        }

        Assert.True(failures.Count == 0 && verified > 50, $"{verified} verified, {sha1} SHA-1; " + string.Join("; ", failures));
    }

    // ---- the fuzzer's seeds -----------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes tests/fuzz/certsig.c's seeds into the folder HTTPASM_CERTSIG_SEEDS names, run by
    /// name only (explicit). Each seed is the fuzzer's framing - the key, the AlgorithmIdentifier and the
    /// signature each after a two-octet length, then the signed data - of a real signature: four tests of
    /// each Wycheproof file's first groups (valid and invalid), every OpenSSL certificate of data/certsig
    /// (the data the certificate itself: httpasm_certificate_verify's path; and its TBS: the signature's),
    /// and the Edwards certificates the library signs.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_CERTSIG_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_CERTSIG_SEEDS") ?? throw new InvalidOperationException("HTTPASM_CERTSIG_SEEDS: the seeds' folder");
        Directory.CreateDirectory(folder);
        int n = 0;
        void Seed(byte[] spki, byte[] algorithm, byte[] signature, byte[] data) =>
            File.WriteAllBytes(Path.Combine(folder, $"seed-{n++:D3}"), [.. Framed(spki), .. Framed(algorithm), .. Framed(signature), .. data]);
        foreach (string file in new[] { "ecdsa_secp256r1_sha256_test.json", "ecdsa_secp384r1_sha384_test.json", "ecdsa_secp521r1_sha512_test.json",
            "ecdsa_secp256r1_sha512_test.json", "rsa_signature_2048_sha256_test.json", "rsa_signature_4096_sha512_test.json",
            "rsa_pss_2048_sha256_mgf1_32_test.json", "rsa_pss_2048_sha256_mgf1_0_test.json", "rsa_pss_misc_test.json" })
        {
            int taken = 0;
            foreach ((System.Text.Json.JsonElement group, System.Text.Json.JsonElement test) in Vectors.WycheproofTests(Vectors.Path(Path.Combine("wycheproof", file))))
            {
                if (taken++ % 9 != 0 || taken > 40)
                {
                    continue;                                       // (every ninth of the first forty)
                }

                string type = group.GetProperty("type").GetString()!, sha = group.GetProperty("sha").GetString()!;
                byte[] algorithm = type == "EcdsaVerify" ? Ecdsa(sha) : type == "RsassaPkcs1Verify" ? Pkcs1(sha)
                    : Pss(sha, group.GetProperty("sLen").GetInt32(), group.GetProperty("mgfSha").GetString());
                Seed(Convert.FromHexString(group.GetProperty("publicKeyDer").GetString()!), algorithm,
                    Convert.FromHexString(test.GetProperty("sig").GetString()!), Convert.FromHexString(test.GetProperty("msg").GetString()!));
            }
        }

        foreach (string file in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "data", "certsig"), "*.crt").Order())
        {
            byte[] der = X509Certificate2.CreateFromPem(File.ReadAllText(file)).RawData;
            (byte[] tbs, byte[] algorithm, byte[] signature) = Parts(der);
            Seed(SubjectPublicKeyInfo(der), algorithm, signature, der);
            Seed(SubjectPublicKeyInfo(der), algorithm, signature, tbs);
        }

        foreach (bool ed448 in new[] { false, true })
        {
            EdwardsKey key = EdwardsKey.Create(ed448, 6);
            byte[] tbs = Tbs(key.Algorithm, key.Spki);
            byte[] signature = key.Sign(tbs);
            Seed(key.Spki, key.Algorithm, signature, KeyTests.Der(0x30, tbs, key.Algorithm, KeyTests.Der(0x03, [0, .. signature])));
            Seed(key.Spki, key.Algorithm, signature, tbs);
        }

        Assert.True(n > 40, $"{n} seeds");

        // a part after its two-octet length
        static byte[] Framed(byte[] part) => [(byte)(part.Length >> 8), (byte)part.Length, .. part];
    }

    // ---- helpers -----------------------------------------------------------------------------------

    /// <summary>A certificate's SubjectPublicKeyInfo as it carries it (the TBS's seventh field, whole).</summary>
    /// <param name="certificate">The certificate's DER.</param>
    /// <returns>The SubjectPublicKeyInfo's DER.</returns>
    /// <exception cref="AsnContentException">The certificate is not one (a test fixture's mistake).</exception>
    private static byte[] SubjectPublicKeyInfo(byte[] certificate)
    {
        AsnReader tbs = new AsnReader(certificate, AsnEncodingRules.DER).ReadSequence().ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            tbs.ReadEncodedValue();                                 // version
        }

        for (int field = 0; field < 5; field++)
        {
            tbs.ReadEncodedValue();                                 // serial, signature, issuer, validity, subject
        }

        return tbs.ReadEncodedValue().ToArray();
    }

    /// <summary>A certificate's three parts: its tbsCertificate's whole encoding, its signatureAlgorithm's,
    /// and its signature's octets (after the BIT STRING's unused-bits octet).</summary>
    /// <param name="certificate">The certificate's DER.</param>
    /// <returns>The three.</returns>
    /// <exception cref="AsnContentException">The certificate is not one (a test fixture's mistake).</exception>
    private static (byte[] Tbs, byte[] Algorithm, byte[] Signature) Parts(byte[] certificate)
    {
        AsnReader outer = new AsnReader(certificate, AsnEncodingRules.DER).ReadSequence();
        byte[] tbs = outer.ReadEncodedValue().ToArray();
        byte[] algorithm = outer.ReadEncodedValue().ToArray();
        byte[] signature = outer.ReadBitString(out _);
        return (tbs, algorithm, signature);
    }

    /// <summary>The NULL element.</summary>
    private static readonly byte[] Null = [0x05, 0x00];

    /// <summary>An OBJECT IDENTIFIER's whole encoding.</summary>
    /// <param name="dotted">The identifier.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Oid(string dotted)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteObjectIdentifier(dotted);
        return w.Encode();
    }

    /// <summary>An AlgorithmIdentifier: SEQUENCE { the identifier, the parameters' encoding (none when empty) }.</summary>
    /// <param name="oid">The algorithm.</param>
    /// <param name="parameters">The parameters' whole encoding, or nothing.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Algorithm(string oid, byte[]? parameters = null) => KeyTests.Der(0x30, Oid(oid), parameters ?? []);

    /// <summary>ecdsa-with-SHA256/384/512's AlgorithmIdentifier (parameters absent).</summary>
    /// <param name="hash">"SHA-256", "SHA-384" or "SHA-512".</param>
    /// <returns>Its DER.</returns>
    /// <exception cref="ArgumentException">Another hash's name (a test's own mistake).</exception>
    private static byte[] Ecdsa(string hash) => Algorithm(hash switch
    {
        "SHA-256" => "1.2.840.10045.4.3.2",
        "SHA-384" => "1.2.840.10045.4.3.3",
        "SHA-512" => "1.2.840.10045.4.3.4",
        _ => throw new ArgumentException(hash, nameof(hash)),
    });

    /// <summary>sha256/384/512WithRSAEncryption's AlgorithmIdentifier.</summary>
    /// <param name="hash">"SHA-256", "SHA-384" or "SHA-512".</param>
    /// <param name="withNull">Write the NULL parameters (RFC 8017's form) or leave them out.</param>
    /// <returns>Its DER.</returns>
    /// <exception cref="ArgumentException">Another hash's name (a test's own mistake).</exception>
    private static byte[] Pkcs1(string hash, bool withNull = true) => Algorithm(hash switch
    {
        "SHA-256" => "1.2.840.113549.1.1.11",
        "SHA-384" => "1.2.840.113549.1.1.12",
        "SHA-512" => "1.2.840.113549.1.1.13",
        _ => throw new ArgumentException(hash, nameof(hash)),
    }, withNull ? Null : null);

    /// <summary>A hash's identifier (RFC 8017 and NIST's), by name.</summary>
    /// <param name="hash">"SHA-1", "SHA-224", "SHA-256", "SHA-384" or "SHA-512".</param>
    /// <returns>The dotted identifier.</returns>
    /// <exception cref="ArgumentException">Another hash's name (a test's own mistake).</exception>
    private static string HashOid(string hash) => hash switch
    {
        "SHA-1" => "1.3.14.3.2.26",
        "SHA-224" => "2.16.840.1.101.3.4.2.4",
        "SHA-256" => "2.16.840.1.101.3.4.2.1",
        "SHA-384" => "2.16.840.1.101.3.4.2.2",
        "SHA-512" => "2.16.840.1.101.3.4.2.3",
        _ => throw new ArgumentException(hash, nameof(hash)),
    };

    /// <summary>[n] EXPLICIT around an encoding.</summary>
    /// <param name="n">The tag number.</param>
    /// <param name="inner">The encoding inside.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Explicit(int n, byte[] inner) => KeyTests.Der((byte)(0xA0 | n), inner);

    /// <summary>id-RSASSA-PSS with parameters of the given contents (the SEQUENCE's fields as given).</summary>
    /// <param name="fields">The RSASSA-PSS-params' contents.</param>
    /// <returns>The AlgorithmIdentifier's DER.</returns>
    private static byte[] PssRaw(byte[] fields) => Algorithm("1.2.840.113549.1.1.10", KeyTests.Der(0x30, fields));

    /// <summary>id-RSASSA-PSS's AlgorithmIdentifier as .NET writes it: the hash, MGF1 over a hash (the same
    /// by default), the salt, the trailer (left out unless given).</summary>
    /// <param name="hash">The hash's name.</param>
    /// <param name="salt">saltLength.</param>
    /// <param name="mgfHash">MGF1's hash (the signature's when null).</param>
    /// <param name="trailer">A trailerField to write (none when null).</param>
    /// <param name="hashNull">Write the hash's NULL parameters.</param>
    /// <param name="mgfHashNull">Write MGF1's hash's NULL parameters.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Pss(string hash, int salt, string? mgfHash = null, int? trailer = null, bool hashNull = true, bool mgfHashNull = true)
    {
        byte[] hashAlgorithm = Algorithm(HashOid(hash), hashNull ? Null : null);
        byte[] mgf = Algorithm("1.2.840.113549.1.1.8", Algorithm(HashOid(mgfHash ?? hash), mgfHashNull ? Null : null));
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.WriteInteger(salt);
        byte[] saltField = Explicit(2, w.Encode());
        byte[] trailerField = [];
        if (trailer is { } t)
        {
            var tw = new AsnWriter(AsnEncodingRules.DER);
            tw.WriteInteger(t);
            trailerField = Explicit(3, tw.Encode());
        }

        return PssRaw([.. Explicit(0, hashAlgorithm), .. Explicit(1, mgf), .. saltField, .. trailerField]);
    }

    /// <summary>A PSS AlgorithmIdentifier's parameters as .NET's lenient reader takes them, for judging a
    /// sweep's mutants: the hash, MGF1's hash, the salt and the trailer (defaults filled in), or null when
    /// it is no such AlgorithmIdentifier.</summary>
    /// <param name="algorithm">The AlgorithmIdentifier's DER.</param>
    /// <returns>(hash OID, MGF1 hash OID, salt, trailer), or null.</returns>
    /// <exception cref="AsnContentException">Never escapes: the reader's refusals (and a hash's parameters
    /// followed by more, thrown inside) are caught and answered null.</exception>
    private static (string, string, long, long)? PssModel(byte[] algorithm)
    {
        try
        {
            var reader = new AsnReader(algorithm, AsnEncodingRules.DER);
            AsnReader sequence = reader.ReadSequence();
            if (reader.HasData || sequence.ReadObjectIdentifier() != "1.2.840.113549.1.1.10")
            {
                return null;
            }

            AsnReader parameters = sequence.ReadSequence();
            if (sequence.HasData)
            {
                return null;
            }

            string hash = "1.3.14.3.2.26", mgfHash = "1.3.14.3.2.26";
            long salt = 20, trailer = 1;
            int next = 0;
            while (parameters.HasData)
            {
                Asn1Tag tag = parameters.PeekTag();
                if (tag.TagClass != TagClass.ContextSpecific || !tag.IsConstructed || tag.TagValue < next || tag.TagValue > 3)
                {
                    return null;
                }

                next = tag.TagValue + 1;
                AsnReader field = parameters.ReadSequence(tag);
                switch (tag.TagValue)
                {
                    case 0:
                        hash = ReadHash(field);
                        break;
                    case 1:
                        AsnReader mgf = field.ReadSequence();
                        if (mgf.ReadObjectIdentifier() != "1.2.840.113549.1.1.8")
                        {
                            return null;
                        }

                        mgfHash = ReadHash(mgf);
                        if (mgf.HasData)
                        {
                            return null;
                        }

                        break;
                    case 2:
                        salt = (long)field.ReadInteger();
                        break;
                    default:
                        trailer = (long)field.ReadInteger();
                        break;
                }

                if (field.HasData)
                {
                    return null;
                }
            }

            return (hash, mgfHash, salt, trailer);
        }
        catch (Exception e) when (e is AsnContentException or OverflowException or InvalidCastException)
        {
            return null;
        }

        static string ReadHash(AsnReader r)
        {
            AsnReader h = r.ReadSequence();
            string oid = h.ReadObjectIdentifier();
            if (h.HasData)
            {
                h.ReadNull();
            }

            return h.HasData ? throw new AsnContentException("more after the parameters") : oid;
        }
    }

    /// <summary>An id-RSASSA-PSS SubjectPublicKeyInfo of an RSA key, with parameters binding a hash and salt
    /// (none when hash is null).</summary>
    /// <param name="rsa">The key.</param>
    /// <param name="hash">The bound hash's name, or null for no parameters.</param>
    /// <param name="salt">The bound salt length.</param>
    /// <returns>Its DER.</returns>
    private static byte[] PssSpki(RSA rsa, string? hash, int salt)
    {
        byte[] rsaPublicKey = rsa.ExportRSAPublicKey();
        byte[] algorithm = hash is null ? Algorithm("1.2.840.113549.1.1.10") : Pss(hash, salt);
        return KeyTests.Der(0x30, algorithm, KeyTests.Der(0x03, [0, .. rsaPublicKey]));
    }

    /// <summary>An RSASSA-PSS signature of any salt length: RsaTests' EMSA-PSS encoding (MGF1 over the same
    /// hash), then RSASP1 with the key's private exponent (.NET signs PSS with the hash's own salt length
    /// alone).</summary>
    /// <param name="rsa">The key (exportable).</param>
    /// <param name="hash">The hash's name.</param>
    /// <param name="data">The octets signed.</param>
    /// <param name="saltLength">The salt's octets.</param>
    /// <returns>The signature, the modulus' length.</returns>
    private static byte[] SignPss(RSA rsa, string hash, byte[] data, int saltLength)
    {
        RSAParameters p = rsa.ExportParameters(true);
        var n = new BigInteger(p.Modulus, isUnsigned: true, isBigEndian: true);
        var d = new BigInteger(p.D, isUnsigned: true, isBigEndian: true);
        int bits = (int)n.GetBitLength();
        byte[] em = RsaTests.EncodePss(hash, Digest(hash, data), RandomNumberGenerator.GetBytes(saltLength), bits - 1);
        byte[] s = BigInteger.ModPow(new BigInteger(em, isUnsigned: true, isBigEndian: true), d, n).ToByteArray(isUnsigned: true, isBigEndian: true);
        return [.. new byte[p.Modulus!.Length - s.Length], .. s];
    }

    /// <summary>A hash of the data, by name.</summary>
    /// <param name="hash">"SHA-1", "SHA-256", "SHA-384" or "SHA-512".</param>
    /// <param name="data">The data.</param>
    /// <returns>The digest.</returns>
    /// <exception cref="ArgumentException">Another hash's name (a test's own mistake).</exception>
    private static byte[] Digest(string hash, byte[] data) => hash switch
    {
        "SHA-1" => SHA1.HashData(data),
        "SHA-256" => SHA256.HashData(data),
        "SHA-384" => SHA384.HashData(data),
        "SHA-512" => SHA512.HashData(data),
        _ => throw new ArgumentException(hash, nameof(hash)),
    };

    /// <summary>.NET's name for a hash.</summary>
    /// <param name="hash">"SHA-256", "SHA-384" or "SHA-512".</param>
    /// <returns>The HashAlgorithmName.</returns>
    private static HashAlgorithmName Name(string hash) => new(hash.Replace("-", ""));

    /// <summary>A DER ECDSA-Sig-Value of two INTEGER contents as given (any octets: malformed ones included).</summary>
    /// <param name="r">r's contents.</param>
    /// <param name="s">s's contents.</param>
    /// <returns>The signature.</returns>
    private static byte[] EcdsaSignature(byte[] r, byte[] s) => KeyTests.Der(0x30, KeyTests.Der(0x02, r), KeyTests.Der(0x02, s));

    /// <summary>A TBSCertificate of a subject key, issued and signed under an algorithm (for the Edwards
    /// issuers, whose certificates .NET does not make).</summary>
    /// <param name="algorithm">The signature AlgorithmIdentifier.</param>
    /// <param name="spki">The subject's key (here the issuer's own: self-signed).</param>
    /// <returns>Its DER.</returns>
    private static byte[] Tbs(byte[] algorithm, byte[] spki)
    {
        byte[] name = KeyTests.Der(0x30, KeyTests.Der(0x31, KeyTests.Der(0x30, [0x06, 0x03, 0x55, 0x04, 0x03], KeyTests.Der(0x0C, Encoding.ASCII.GetBytes("edwards.verify.example")))));
        byte[] validity = KeyTests.Der(0x30, KeyTests.Der(0x17, Encoding.ASCII.GetBytes("260101000000Z")), KeyTests.Der(0x18, Encoding.ASCII.GetBytes("20500101000000Z")));
        return KeyTests.Der(0x30, KeyTests.Der(0xA0, [0x02, 0x01, 0x02]), [0x02, 0x01, 0x09], algorithm, name, validity, name, spki);
    }

    /// <summary>The first index of a pattern in octets.</summary>
    /// <param name="octets">Where to look.</param>
    /// <param name="pattern">What.</param>
    /// <returns>Its index.</returns>
    /// <exception cref="ArgumentException">It is not there.</exception>
    private static int IndexOf(byte[] octets, ReadOnlySpan<byte> pattern)
    {
        int at = octets.AsSpan().IndexOf(pattern);
        return at >= 0 ? at : throw new ArgumentException("the pattern is not there", nameof(pattern));
    }

    /// <summary>A key read with httpasm_public_key_read (which must take it).</summary>
    /// <param name="spki">The SubjectPublicKeyInfo.</param>
    /// <returns>The key.</returns>
    private static PublicKey ReadKey(byte[] spki)
    {
        PublicKey key;
        fixed (byte* s = spki)
        {
            int kind = Native.PublicKeyRead(&key, s, (nuint)spki.Length);
            Assert.True(kind > 0, $"the key does not read: {kind}");
        }

        return key;
    }

    /// <summary>httpasm_signature_verify.</summary>
    /// <param name="spki">The key's SubjectPublicKeyInfo.</param>
    /// <param name="algorithm">The AlgorithmIdentifier's DER.</param>
    /// <param name="data">The octets signed.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>Its answer.</returns>
    private static int Verify(byte[] spki, byte[] algorithm, byte[] data, byte[] signature)
    {
        PublicKey key = ReadKey(spki);
        fixed (byte* a = algorithm, d = data, s = signature)
        {
            return Native.SignatureVerify(&key, a, (nuint)algorithm.Length, d, (nuint)data.Length, s, (nuint)signature.Length);
        }
    }

    /// <summary>httpasm_signature_verify with the AlgorithmIdentifier and the signature each ending against a
    /// guard page (any read past them faults and ends the process; over a page, a pinned array instead).</summary>
    /// <param name="spki">The key's SubjectPublicKeyInfo.</param>
    /// <param name="algorithm">The AlgorithmIdentifier's DER.</param>
    /// <param name="data">The octets signed.</param>
    /// <param name="signature">The signature.</param>
    /// <returns>Its answer.</returns>
    private static int VerifyGuarded(byte[] spki, byte[] algorithm, byte[] data, byte[] signature)
    {
        PublicKey key = ReadKey(spki);
        using var algorithmGuard = new GuardedBuffer();
        using var signatureGuard = new GuardedBuffer();
        byte[] algorithmSpill = GC.AllocateArray<byte>(Math.Max(algorithm.Length, 1), pinned: true);
        byte[] signatureSpill = GC.AllocateArray<byte>(Math.Max(signature.Length, 1), pinned: true);
        algorithm.CopyTo(algorithmSpill, 0);
        signature.CopyTo(signatureSpill, 0);
        fixed (byte* d = data, aSpill = algorithmSpill, sSpill = signatureSpill)
        {
            byte* a = algorithm.Length <= GuardedBuffer.PageSize ? algorithmGuard.AtPageEnd(algorithm) : aSpill;
            byte* s = signature.Length <= GuardedBuffer.PageSize ? signatureGuard.AtPageEnd(signature) : sSpill;
            return Native.SignatureVerify(&key, a, (nuint)algorithm.Length, d, (nuint)data.Length, s, (nuint)signature.Length);
        }
    }

    /// <summary>httpasm_certificate_verify of a certificate (read first, which must succeed) under a key.</summary>
    /// <param name="der">The certificate.</param>
    /// <param name="issuerSpki">The key's SubjectPublicKeyInfo.</param>
    /// <returns>Its answer.</returns>
    private static int CheckCertificate(byte[] der, byte[] issuerSpki)
    {
        PublicKey key = ReadKey(issuerSpki);
        fixed (byte* d = der)
        {
            Certificate c;
            Assert.Equal(0, Native.CertificateRead(&c, d, (nuint)der.Length));
            return Native.CertificateVerify(&c, &key);
        }
    }

    /// <summary>An Ed25519 or Ed448 key the library signs with: its seed (a fixed pattern by number), its
    /// SubjectPublicKeyInfo and its AlgorithmIdentifier.</summary>
    /// <param name="Ed448">Ed448 rather than Ed25519.</param>
    /// <param name="Seed">The private key's seed.</param>
    /// <param name="Spki">The SubjectPublicKeyInfo.</param>
    /// <param name="Algorithm">The AlgorithmIdentifier (parameters absent).</param>
    private sealed record EdwardsKey(bool Ed448, byte[] Seed, byte[] Spki, byte[] Algorithm)
    {
        /// <summary>A key of a seed made from a number.</summary>
        /// <param name="ed448">Ed448 rather than Ed25519.</param>
        /// <param name="number">Which key.</param>
        /// <returns>The key.</returns>
        public static EdwardsKey Create(bool ed448, int number)
        {
            // (SHA-512's 64 octets cover either seed: 32 for Ed25519, 57 for Ed448)
            byte[] seed = SHA512.HashData(BitConverter.GetBytes(number))[..(ed448 ? 57 : 32)];
            byte[] algorithm = KeyTests.Der(0x30, [0x06, 0x03, 0x2B, 0x65, (byte)(ed448 ? 0x71 : 0x70)]);
            byte[] publicKey = new byte[ed448 ? 57 : 32];
            fixed (byte* s = seed, p = publicKey)
            {
                if (ed448)
                {
                    Native.Ed448PublicKey(p, s);
                }
                else
                {
                    Ed25519PrivateKey prepared;
                    Native.Ed25519PrivateKeyInit(&prepared, s);
                    new ReadOnlySpan<byte>(prepared.Public, 32).CopyTo(publicKey);
                }
            }

            return new EdwardsKey(ed448, seed, KeyTests.Der(0x30, algorithm, KeyTests.Der(0x03, [0, .. publicKey])), algorithm);
        }

        /// <summary>Pure EdDSA over the octets (Ed448's context empty).</summary>
        /// <param name="message">The octets.</param>
        /// <returns>The signature (64 or 114 octets).</returns>
        public byte[] Sign(byte[] message)
        {
            byte[] signature = new byte[Ed448 ? 114 : 64];
            fixed (byte* s = Seed, m = message, g = signature)
            {
                if (Ed448)
                {
                    Ed448PrivateKey prepared;
                    Native.Ed448PrivateKeyInit(&prepared, s);
                    Assert.Equal(0, Native.Ed448Sign(g, &prepared, m, (nuint)message.Length, null, 0));
                }
                else
                {
                    Ed25519PrivateKey prepared;
                    Native.Ed25519PrivateKeyInit(&prepared, s);
                    Native.Ed25519Sign(g, &prepared, m, (nuint)message.Length);
                }
            }

            return signature;
        }
    }
}
