using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// Delegated credentials (M2 step 4f3, RFC 9345): the maker (httpasm_tls_delegated_credential_make)
/// against OpenSSL's verification; the certificate-extension finder; both configurations' credential
/// (its fields, its checks, its second Certificate message, its sizes); the server sending its
/// credential to clients that take one and keeping its leaf's key from the rest; the client
/// offering, validating and refusing what 4.1.3 refuses, against a scripted server that breaks one
/// rule at a time; client authentication with a credential, in the handshake and after it (the
/// request in two records under a 64-octet record_size_limit); and credentials made by OpenSSL
/// taken by both engines. Leaves and keys are OpenSSL's (<see cref="Delegation"/>).
/// </summary>
public sealed unsafe class TlsDelegatedTests
{
    /// <summary>One group (x25519), so no test waits on a hybrid share.</summary>
    private static readonly ushort[] X25519 = [TlsEngine.X25519];

    /// <summary>The delegating leaves and their delegation schemes the maker is tried with.</summary>
    public static TheoryData<string, ushort> Delegators => new()
    {
        { "p256", 0x0403 },
        { "p384", 0x0503 },
        { "p521", 0x0603 },
        { "ed25519", 0x0807 },
        { "ed448", 0x0808 },
        { "rsa", 0x0804 },
        { "rsa", 0x0806 },
        { "rsa-pss", 0x0809 },
    };

    /// <summary>The credential key kinds a peer takes (every scheme ha_tls_dc_offer lists).</summary>
    public static TheoryData<string> CredentialKinds => new() { "p256", "p384", "p521", "ed25519", "ed448", "rsa-pss" };

    /// <summary>
    /// The maker signs a credential for every kind of delegating key under each scheme it makes,
    /// as a server's and as a client's: the fields are the ones asked for (valid_time,
    /// dc_cert_verify_algorithm, the SPKI whole, algorithm), and OpenSSL's pkeyutl - an
    /// implementation apart from the library - verifies the delegation's signature over 9345 4's
    /// content rebuilt here (64 spaces, the role's context string, 0, the certificate's DER, cred
    /// and algorithm).
    /// </summary>
    /// <param name="kind">The delegating key's kind.</param>
    /// <param name="algorithm">The delegation's scheme.</param>
    [Theory]
    [MemberData(nameof(Delegators))]
    [Requirement("RFC9345-3-6")]
    public void MakesCredentialsOpenSslVerifies(string kind, ushort algorithm)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf(kind);
        (_, byte[] spki) = Delegation.Key("p256");
        (long notBefore, long notAfter) = Delegation.Validity(leaf.Certificate);
        foreach (uint role in new[] { TlsEngine.DelegationServer, TlsEngine.DelegationClient })
        {
            uint valid = (uint)(notAfter - notBefore - 60);
            (long n, byte[] dc) = Delegation.Make(leaf, spki, algorithm, 0x0403, valid, role);
            Assert.True(n > 0, $"{kind} {algorithm:x4} role {role}: {n}");
            Delegation.Fields f = Delegation.Read(dc);
            Assert.Equal(valid, f.ValidTime);
            Assert.Equal(0x0403, f.Scheme);
            Assert.Equal(spki, f.Spki);
            Assert.Equal(algorithm, f.Algorithm);
            Assert.Equal(dc.Length, f.SignedLength + 2 + f.Signature.Length);
            byte[] content = Delegation.Content(leaf.Certificate, dc[..f.SignedLength], role);
            Assert.True(Delegation.OpenSslVerifies(leaf.Certificate, algorithm, content, f.Signature), $"{kind} {algorithm:x4} role {role}");
            // the other role's context does not verify it: the two contexts keep a server's
            // credential from serving a client (9345 7.2)
            byte[] other = Delegation.Content(leaf.Certificate, dc[..f.SignedLength], 1 - role);
            Assert.False(Delegation.OpenSslVerifies(leaf.Certificate, algorithm, other, f.Signature));
        }
    }

    /// <summary>
    /// EdDSA over the delegation's three parts (ha_ed25519_sign_parts, ha_ed448_sign_parts) makes
    /// the signature the one-shot EdDSA makes over their concatenation: EdDSA is deterministic, so
    /// the maker's signature equals the library's httpasm_ed25519_sign / httpasm_ed448_sign of the
    /// content this test builds whole - the parts walk is the hash of the whole.
    /// </summary>
    /// <param name="kind">"ed25519" or "ed448".</param>
    [Theory]
    [InlineData("ed25519")]
    [InlineData("ed448")]
    public void SignsEdDsaPartsAsTheWhole(string kind)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf(kind);
        (_, byte[] spki) = Delegation.Key("ed25519");
        ushort algorithm = Delegation.SchemeOf(kind);
        (long n, byte[] dc) = Delegation.Make(leaf, spki, algorithm, 0x0807, 3600);
        Assert.True(n > 0);
        Delegation.Fields f = Delegation.Read(dc);
        (_, Func<byte[], byte[]> sign) = TlsTestClient.ClientSigner(kind, leaf.Key);
        Assert.Equal(sign(Delegation.Content(leaf.Certificate, dc[..f.SignedLength], TlsEngine.DelegationServer)), f.Signature);
    }

    /// <summary>
    /// What the maker refuses (RFC 9345 3-6 and 4, 4.2), each with nothing written but a refused
    /// signature's wipe: a credential of rsa_pss_rsae_* or of a scheme its key does not make (an
    /// RSASSA-PSS key whose parameters bind another hash, or a salt over the hash's length), an
    /// rsaEncryption key, a key that does not read, a delegation scheme the certificate's key does
    /// not make (or none the engine verifies), a certificate_key that is not the certificate's, a
    /// certificate that does not read or whose key does not, an expiry at the certificate's
    /// notAfter, an expiry already passed or more than seven days past now, a certificate without
    /// DelegationUsage, with it critical, not NULL or of three octets, without keyUsage, without
    /// its digitalSignature or with a value that is not one whole short BIT STRING of at most 7
    /// unused bits, each reserved field, an unknown role, a field missing (the certificate, its
    /// key, the public key's octets, the random source) or a public key past a uint24; -2 for too
    /// little room (nothing written); -3 when the random source fails (ECDSA's hedge). An
    /// RSASSA-PSS key bound to SHA-256 and a salt of 32 makes rsa_pss_pss_sha256's credential.
    /// </summary>
    [Fact]
    [Requirement("RFC9345-3-6", "RFC9345-4-3.4.1", "RFC9345-4.2-3#2")]
    public void RefusesWhatItMustNotMake()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf("p256");
        (_, byte[] p256) = Delegation.Key("p256");
        (_, byte[] ed25519) = Delegation.Key("ed25519");
        (_, byte[] rsa) = Delegation.Key("rsa");
        (_, byte[] pssSha256) = Delegation.Key("rsa-pss-sha256");
        (_, byte[] pssSalt64) = Delegation.Key("rsa-pss-salt64");
        (long notBefore, long notAfter) = Delegation.Validity(leaf.Certificate);
        uint span = (uint)(notAfter - notBefore);
        ulong now = (ulong)notBefore + 3600;
        // the leaf with its subjectPublicKeyInfo's algorithm made unknown (id-ecPublicKey's last
        // arc 1 -> 127): the certificate still reads (its signature is not checked), its key not
        byte[] unknownKey = [.. leaf.Certificate];
        byte[] ecPublicKeyOid = [0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
        int ecPublicKey = unknownKey.AsSpan().IndexOf(ecPublicKeyOid);
        Assert.True(ecPublicKey > 0);
        unknownKey[ecPublicKey + 8] = 0x7F;
        var unknownKeyLeaf = new TlsInteropTests.Credential(leaf.Key, unknownKey);
        foreach ((string what, Func<(long, byte[])> make) in new (string, Func<(long, byte[])>)[]
        {
            ("rsa_pss_rsae_sha256 for the credential", () => Delegation.Make(leaf, rsa, 0x0403, 0x0804, 3600)),
            ("a P-256 key under ed25519", () => Delegation.Make(leaf, p256, 0x0403, 0x0807, 3600)),
            ("an Ed25519 key under ecdsa_secp256r1_sha256", () => Delegation.Make(leaf, ed25519, 0x0403, 0x0403, 3600)),
            ("an rsaEncryption key under rsa_pss_pss_sha256", () => Delegation.Make(leaf, rsa, 0x0403, 0x0809, 3600)),
            ("a delegation under ed25519 by a P-256 key", () => Delegation.Make(leaf, p256, 0x0807, 0x0403, 3600)),
            ("a delegation under rsa_pkcs1_sha256", () => Delegation.Make(leaf, p256, 0x0401, 0x0403, 3600)),
            ("another key as the certificate's", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, certificateKey: Delegation.Key("p256").Key)),
            ("an expiry at notAfter", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, span)),
            ("an expiry passed", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3599, now: now)),
            ("eight days ahead", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600 + 8 * 86400, now: now)),
            ("no DelegationUsage", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.NoDelegationUsage), p256, 0x0403, 0x0403, 3600)),
            ("DelegationUsage critical", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.CriticalDelegationUsage), p256, 0x0403, 0x0403, 3600)),
            ("DelegationUsage not NULL", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.DelegationUsageNotNull), p256, 0x0403, 0x0403, 3600)),
            ("no keyUsage", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.NoKeyUsage), p256, 0x0403, 0x0403, 3600)),
            ("no digitalSignature", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.NoDigitalSignature), p256, 0x0403, 0x0403, 3600)),
            ("a reserved field", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, edit: d => ((TlsDelegation*)d)->Reserved[1] = 1)),
            ("the first reserved field", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, edit: d => ((TlsDelegation*)d)->Reserved[0] = 1)),
            ("role 2", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, role: 2)),
            ("no public key", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, edit: d => ((TlsDelegation*)d)->PublicKeyLength = 0)),
            // the fields missing or past their bounds, each refused before anything is read
            ("no certificate key", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, edit: d => ((TlsDelegation*)d)->CertificateKey = null)),
            ("no random source", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, edit: d => ((TlsDelegation*)d)->Random = null)),
            ("a public key past a uint24", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600,
                edit: d => ((TlsDelegation*)d)->PublicKeyLength = 0x1000000)),
            ("a public key's length without its octets", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600,
                edit: d => ((TlsDelegation*)d)->PublicKey = null)),
            ("no certificate", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, edit: d => ((TlsDelegation*)d)->Certificate = null)),
            ("a certificate that does not read", () => Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600,
                edit: d => ((TlsDelegation*)d)->CertificateLength = 10)),
            ("a certificate whose key does not read", () => Delegation.Make(unknownKeyLeaf, p256, 0x0403, 0x0403, 3600)),
            ("a credential key that does not read", () => Delegation.Make(leaf, [0x30, 0x03, 0x02, 0x01, 0x00], 0x0403, 0x0403, 3600)),
            // RSASSA-PSS parameters (ha_tls_dc_key_makes): the bound hash, the salt's minimum
            ("a key bound to SHA-256 under rsa_pss_pss_sha384", () => Delegation.Make(leaf, pssSha256, 0x0403, 0x080A, 3600)),
            ("a key whose salt passes its hash's length", () => Delegation.Make(leaf, pssSalt64, 0x0403, 0x0809, 3600)),
            // the leaf's DelegationUsage and keyUsage values, broken one way each
            ("DelegationUsage of three octets", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.DelegationUsageLong), p256, 0x0403, 0x0403, 3600)),
            ("keyUsage of three octets", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.KeyUsageShort), p256, 0x0403, 0x0403, 3600)),
            ("keyUsage not a BIT STRING", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.KeyUsageNotBitString), p256, 0x0403, 0x0403, 3600)),
            ("keyUsage's length in the long form", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.KeyUsageLongForm), p256, 0x0403, 0x0403, 3600)),
            ("an octet after keyUsage's BIT STRING", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.KeyUsageTrailing), p256, 0x0403, 0x0403, 3600)),
            ("keyUsage with 8 unused bits", () => Delegation.Make(Delegation.Leaf("p256", LeafRule.KeyUsageUnusedBits), p256, 0x0403, 0x0403, 3600)),
        })
        {
            (long n, byte[] output) = make();
            Assert.True(n == -1, $"{what}: {n}");
            Assert.True(output.All(o => o == 0), $"{what}: octets left in the output");
        }

        // the RSASSA-PSS key bound to SHA-256 (a salt of 32) under the one scheme it allows
        Assert.True(Delegation.Make(leaf, pssSha256, 0x0403, 0x0809, 3600).Answer > 0);

        (long small, byte[] room) = Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, capacity: 100);
        Assert.Equal(-2, small);
        Assert.True(room.All(o => o == 0));
        (long failed, _) = Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, failingRandom: true);
        Assert.Equal(-3, failed);
        // the edges taken: an expiry a second before notAfter; exactly now; exactly now + 7 days
        Assert.True(Delegation.Make(leaf, p256, 0x0403, 0x0403, span - 1).Answer > 0);
        Assert.True(Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600, now: now).Answer > 0);
        Assert.True(Delegation.Make(leaf, p256, 0x0403, 0x0403, 3600 + 7 * 86400, now: now).Answer > 0);
    }

    /// <summary>
    /// httpasm_certificate_extension: a leaf's DelegationUsage (1: present, not critical) with its
    /// NULL value, its keyUsage (BIT STRING 03 02 07 80: digitalSignature), a critical
    /// DelegationUsage (2), none (0), and a certificate (built here, never signed: the reader does
    /// not verify) carrying the same extension twice (-1: RFC 5280 4.2's MUST NOT, the first's
    /// value given).
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.2-3#2")]
    public void FindsCertificateExtensions()
    {
        Platform.RequireLinuxX64();
        byte[] usage = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xDA, 0x4B, 0x2C];
        byte[] keyUsage = [0x55, 0x1D, 0x0F];
        (int present, byte[] nullValue) = Find(Delegation.Leaf("p256").Certificate, usage);
        Assert.Equal(1, present);
        Assert.Equal([0x05, 0x00], nullValue);
        (int found, byte[] bits) = Find(Delegation.Leaf("p256").Certificate, keyUsage);
        Assert.True(found is 1 or 2);
        Assert.Equal([0x03, 0x02, 0x07, 0x80], bits);
        Assert.Equal(2, Find(Delegation.Leaf("p256", LeafRule.CriticalDelegationUsage).Certificate, usage).Found);
        Assert.Equal(0, Find(Delegation.Leaf("p256", LeafRule.NoDelegationUsage).Certificate, usage).Found);
        Assert.Equal(0, Find(Delegation.Leaf("p256", LeafRule.NoKeyUsage).Certificate, keyUsage).Found);

        // the same extension twice: the leaf's own TBSCertificate, its extensions doubled
        byte[] twice = Doubled(Delegation.Leaf("p256").Certificate);
        Assert.Equal(-1, Find(twice, usage).Found);

        // neither out pointer (the header lets both be NULL): the answer alone
        byte[] der = Delegation.Leaf("p256").Certificate;
        Certificate c;
        fixed (byte* d = der, o = usage)
        {
            Assert.Equal(0, Native.CertificateRead(&c, d, (nuint)der.Length));
            Assert.Equal(1, Native.CertificateExtension(&c, o, (nuint)usage.Length, null, null));
        }
    }

    /// <summary>
    /// httpasm_certificate_extension over Extensions that do not read as RFC 5280 4.1's - a
    /// certificate structure the reader did not fill (built here: the finder trusts nothing in it)
    /// - answers -1 for each way they break: not DER, not a SEQUENCE, an Extension that does not
    /// read or is not a SEQUENCE, an extnID that does not read or is not an OBJECT IDENTIFIER, the
    /// extnID sought with nothing after it, a critical BOOLEAN with nothing after it, an extnValue
    /// that is not an OCTET STRING. A BOOLEAN FALSE written out (DER omits it; the reader would
    /// refuse it, this finder reads it as not critical) answers 1.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2-p2")]
    public void AnswersMinusOneForExtensionsThatDoNotRead()
    {
        Platform.RequireLinuxX64();
        byte[] keyUsage = [0x55, 0x1D, 0x0F];
        foreach ((string what, byte[] extensions, int expected) in new (string, byte[], int)[]
        {
            ("not DER", [0x30, 0x05, 0x30], -1),
            ("not a SEQUENCE", [0x04, 0x00], -1),
            ("an Extension that does not read", [0x30, 0x02, 0x30, 0x05], -1),
            ("an Extension that is not a SEQUENCE", [0x30, 0x02, 0x04, 0x00], -1),
            ("an extnID that does not read", [0x30, 0x04, 0x30, 0x02, 0x06, 0x05], -1),
            ("an extnID that is not an OBJECT IDENTIFIER", [0x30, 0x04, 0x30, 0x02, 0x04, 0x00], -1),
            ("the extnID sought, then nothing", [0x30, 0x07, 0x30, 0x05, 0x06, 0x03, 0x55, 0x1D, 0x0F], -1),
            ("critical TRUE, then nothing", [0x30, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0xFF], -1),
            ("an extnValue that is an INTEGER", [0x30, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x02, 0x01, 0x00], -1),
            ("critical FALSE written out", [0x30, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x0F, 0x01, 0x01, 0x00, 0x04, 0x00], 1),
        })
        {
            Certificate c = default;
            byte* value = null;
            nuint length = 99;
            fixed (byte* e = extensions, o = keyUsage)
            {
                c.Extensions = e;
                c.ExtensionsLength = (nuint)extensions.Length;
                int found = Native.CertificateExtension(&c, o, (nuint)keyUsage.Length, &value, &length);
                Assert.True(found == expected, $"{what}: {found}");
                if (expected == 1)
                {
                    // the empty OCTET STRING's contents: no octets, right after its 04 00
                    Assert.True(value == e + extensions.Length && length == 0, $"{what}: the value");
                }
            }
        }
    }

    /// <summary>httpasm_certificate_extension over a certificate the library reads.</summary>
    /// <param name="der">The certificate.</param>
    /// <param name="oid">The extnID's contents.</param>
    /// <returns>The answer and the value (empty when none).</returns>
    private static (int Found, byte[] Value) Find(byte[] der, byte[] oid)
    {
        Certificate c;
        byte* value = null;
        nuint length = 0;
        fixed (byte* d = der, o = oid)
        {
            Assert.Equal(0, Native.CertificateRead(&c, d, (nuint)der.Length));
            int found = Native.CertificateExtension(&c, o, (nuint)oid.Length, &value, &length);
            return (found, value == null || found == 0 ? [] : new ReadOnlySpan<byte>(value, (int)length).ToArray());
        }
    }

    /// <summary>A certificate whose extensions are its own twice over (re-encoded by .NET's DER
    /// writer; the signature kept, now over other octets: no reader here verifies it).</summary>
    /// <param name="der">The certificate.</param>
    /// <returns>The doubled certificate.</returns>
    private static byte[] Doubled(byte[] der)
    {
        var reader = new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.DER);
        System.Formats.Asn1.AsnReader certificate = reader.ReadSequence();
        System.Formats.Asn1.AsnReader tbs = certificate.ReadSequence();
        var writer = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                var extensionsTag = new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 3, true);
                while (tbs.HasData)
                {
                    if (tbs.PeekTag() == extensionsTag)
                    {
                        System.Formats.Asn1.AsnReader wrapper = tbs.ReadSequence(extensionsTag);
                        System.Formats.Asn1.AsnReader list = wrapper.ReadSequence();
                        var entries = new List<ReadOnlyMemory<byte>>();
                        while (list.HasData)
                        {
                            entries.Add(list.ReadEncodedValue());
                        }

                        using (writer.PushSequence(extensionsTag))
                        using (writer.PushSequence())
                        {
                            foreach (ReadOnlyMemory<byte> e in entries.Concat(entries))
                            {
                                writer.WriteEncodedValue(e.Span);
                            }
                        }
                    }
                    else
                    {
                        writer.WriteEncodedValue(tbs.ReadEncodedValue().Span);
                    }
                }
            }

            while (certificate.HasData)
            {
                writer.WriteEncodedValue(certificate.ReadEncodedValue().Span);
            }
        }

        return writer.Encode();
    }

    /// <summary>
    /// A server serves its credential to a client that takes one (RFC 9345 4.1.1), for every kind
    /// of credential key: the client's hello offers delegated_credential with ha_tls_dc_offer's 8
    /// schemes; the server's Certificate carries the credential in the leaf's entry; its
    /// CertificateVerify is the credential key's, under its dc_cert_verify_algorithm (what
    /// httpasm_tls13_negotiated reports); the client reports the credential
    /// (httpasm_tls13_peer_delegated) and the chain as sent. Application data goes each way.
    /// </summary>
    /// <param name="kind">The credential key's kind.</param>
    [Theory]
    [MemberData(nameof(CredentialKinds))]
    [Requirement("RFC9345-4.1.1-1", "RFC9345-4.1.1-4#1", "RFC9345-4.1.1-5#1")]
    public void ServesItsCredentialToClientsThatTakeOne(string kind)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf("p256");
        (byte[] dcKey, byte[] spki) = Delegation.Key(kind);
        ushort scheme = Delegation.SchemeOf(kind);
        (long notBefore, _) = Delegation.Validity(leaf.Certificate);
        (long n, byte[] dc) = Delegation.Make(leaf, spki, 0x0403, scheme, 86400);
        Assert.True(n > 0, $"{kind}: {n}");
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        using var clock = new TlsClock((ulong)(notBefore + 3600) * 1000);
        using var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Server(native, key, clock),
            certificateExtra: Delegation.Extra([leaf.Certificate], dc));
        Assert.Equal(0, server.ConfigAnswer);
        using var client = new TlsClientHarness(groups: X25519, configure: Delegation.Client(null, null, clock, TlsEngine.ClientDelegatedCredentials));
        List<(ushort Type, byte[] Data)> hello = TlsClientTests.Extensions(client.Peek()[5..]);
        Assert.Equal(Delegation.Offer(Delegation.Offered), hello.Single(e => e.Type == 34).Data);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"{kind}: alerts {seen.ClientAlert}/{seen.ServerAlert}");
        Assert.Equal(dc, client.PeerDelegated());
        Assert.Equal((nuint)dc.Length, client.PeerDelegatedLength());
        Assert.Equal(scheme, client.Negotiated().Scheme);
        Assert.Equal(leaf.Certificate, client.PeerChain()[0]);
        Assert.Equal(dc.Length, client.Send("over the credential"u8) > 0 ? dc.Length : -1);
    }

    /// <summary>
    /// The server keeps its leaf's key when a credential would not be taken (4.1.1-4#1: it MAY
    /// send one; 4.1.1-4#2: never without the extension): a client that does not offer
    /// delegated_credential; one whose list lacks the credential's scheme, or whose
    /// signature_algorithms lack its delegation's (both scripted: 4.1.1-6#1; the second with an
    /// RSA leaf, whose key still signs under another scheme of the list); by the server's clock, a
    /// credential expired or more than seven days ahead, or no reading at all (the clock answers
    /// 0). Each completes with the leaf's key (the scripted client verifies the CertificateVerify
    /// by the leaf, and no extension rides the leaf's entry). A server without a clock sends it
    /// regardless (the client's clock judges).
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.1-4#1", "RFC9345-4.1.1-4#2", "RFC9345-4.1.1-6#1")]
    public void KeepsTheLeafKeyWhenTheCredentialWouldNotBeTaken()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf("p256");
        (byte[] dcKey, byte[] spki) = Delegation.Key("p384");
        (long notBefore, _) = Delegation.Validity(leaf.Certificate);
        (_, byte[] dc) = Delegation.Make(leaf, spki, 0x0403, 0x0503, 86400);
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        using var clock = new TlsClock((ulong)(notBefore + 3600) * 1000);
        int extra = Delegation.Extra([leaf.Certificate], dc);

        // our client without the flag: no extension in the hello, the leaf's key
        using (var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Server(native, key, clock), certificateExtra: extra))
        using (var client = new TlsClientHarness(groups: X25519, configure: Delegation.Client(null, null, clock)))
        {
            Assert.DoesNotContain(TlsClientTests.Extensions(client.Peek()[5..]), e => e.Type == 34);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Null(client.PeerDelegated());
            Assert.Equal((nuint)0, client.PeerDelegatedLength());
            Assert.Equal(0x0403u, client.Negotiated().Scheme);
        }

        // an RSA leaf whose delegation is under rsa_pss_rsae_sha512, to a scripted client listing
        // the credential's scheme but only rsa_pss_rsae_sha256 of the leaf's: the leaf's key signs
        // under rsae_sha256, and the credential is not valid to this client (4.1.1-6#1)
        TlsInteropTests.Credential rsaLeaf = Delegation.Leaf("rsa");
        (long rsaNotBefore, _) = Delegation.Validity(rsaLeaf.Certificate);
        (long rsaMade, byte[] rsaDc) = Delegation.Make(rsaLeaf, spki, 0x0806, 0x0503, 86400);
        Assert.True(rsaMade > 0);
        using (var rsaNative = new NativeOctets(rsaDc))
        using (var rsaClock = new TlsClock((ulong)(rsaNotBefore + 3600) * 1000))
        using (var server = new TlsServerHarness(rsaLeaf.Key, [rsaLeaf.Certificate], groups: X25519, configure: Delegation.Server(rsaNative, key, rsaClock),
            certificateExtra: Delegation.Extra([rsaLeaf.Certificate], rsaDc)))
        using (var scripted = new TlsTestClient { SignatureAlgorithms = [0x0804, 0x0503] })
        {
            Assert.Equal(0, server.ConfigAnswer);
            scripted.Extra.Add((34, Delegation.Offer(0x0503)));
            TlsServerHarness.Received r = server.Receive(scripted.Hello());
            Assert.True(r.Answer > 0, $"rsae_sha512 unlisted: alert {r.Event.Alert}");
            scripted.Take(server.TakeOutput());
            Assert.True(scripted.ServerFinished, "rsae_sha512 unlisted: the flight did not verify by the leaf's key");
            Assert.Equal(0x0804, scripted.Scheme);
        }

        // the server's clock gives no reading (0): the leaf's key, as for a credential it cannot
        // judge
        using (var unreadable = new TlsClock(0))
        using (var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Server(native, key, unreadable), certificateExtra: extra))
        using (var client = new TlsClientHarness(groups: X25519, configure: Delegation.Client(null, null, clock, TlsEngine.ClientDelegatedCredentials)))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"an unreadable clock: alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Null(client.PeerDelegated());
            Assert.Equal(0x0403u, client.Negotiated().Scheme);
        }

        // scripted clients offering a list without the credential's scheme, or signature_algorithms
        // without the delegation's: the leaf's key (the scripted client verifies it by the leaf)
        foreach ((string what, ushort[] list, ushort[] algorithms) in new (string, ushort[], ushort[])[]
        {
            ("its list without ecdsa_secp384r1_sha384", [0x0403, 0x0807], [0x0403, 0x0503]),
            ("its signature_algorithms without ecdsa_secp256r1_sha256", [0x0503], [0x0503, 0x0807, 0x0403]),
        })
        {
            using var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Server(native, key, clock), certificateExtra: extra);
            using var scripted = new TlsTestClient { SignatureAlgorithms = algorithms };
            scripted.Extra.Add((34, Delegation.Offer(list)));
            if (what.Contains("signature_algorithms", StringComparison.Ordinal))
            {
                // ecdsa_secp256r1_sha256 kept off the front, so the leaf's key signs under it only
                // when chosen from the list's end - still the leaf's (the credential's algorithm
                // 0x0403 must be listed for the credential)
                scripted.SignatureAlgorithms = [0x0503, 0x0807];
            }

            TlsServerHarness.Received r = server.Receive(scripted.Hello());
            if (what.Contains("signature_algorithms", StringComparison.Ordinal))
            {
                // the leaf's key (P-256) makes nothing in that list: handshake_failure, never
                // the credential
                Assert.True(r.Answer == -1 && r.Event.Alert == 40, $"{what}: {r.Event.Alert}");
                continue;
            }

            Assert.True(r.Answer > 0, $"{what}: alert {r.Event.Alert}");
            scripted.Take(server.TakeOutput());
            Assert.True(scripted.ServerFinished, $"{what}: the flight did not verify by the leaf's key");
        }

        // the server's clock: expired, and more than seven days ahead
        foreach ((string what, long at) in new (string, long)[]
        {
            ("expired", notBefore + 86400 + 1),
            ("eight days ahead", notBefore + 86400 - 8 * 86400),
        })
        {
            using var serverClock = new TlsClock((ulong)at * 1000);
            using var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Server(native, key, serverClock), certificateExtra: extra);
            using var client = new TlsClientHarness(groups: X25519, configure: Delegation.Client(null, null, clock, TlsEngine.ClientDelegatedCredentials));
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"{what}: alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Null(client.PeerDelegated());
        }

        // a server without a clock sends it; the client's clock (within it) takes it
        using (var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Server(native, key, null), certificateExtra: extra))
        using (var client = new TlsClientHarness(groups: X25519, configure: Delegation.Client(null, null, clock, TlsEngine.ClientDelegatedCredentials)))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null, $"no clock: alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(dc, client.PeerDelegated());
        }
    }

    /// <summary>A scripted server's flight with a credential in its leaf's entry, against our
    /// client (its clock 1 hour past the leaf's notBefore): the client's answers.</summary>
    /// <param name="leaf">The delegating leaf.</param>
    /// <param name="dc">The credential's octets.</param>
    /// <param name="scheme">The CertificateVerify's scheme.</param>
    /// <param name="sign">Its signer.</param>
    /// <param name="flags">The client's flags (its offer).</param>
    /// <param name="at">The client's clock (seconds; 0: notBefore + 3600).</param>
    /// <param name="chainExtensions">Each entry's extensions instead (null: the credential on the
    /// leaf's).</param>
    /// <param name="chain">The chain (null: the leaf alone).</param>
    /// <param name="unreadable">The client's clock gives no reading (0) instead.</param>
    /// <returns>The client's answers to the flight.</returns>
    private static List<TlsServerHarness.Received> Scripted(TlsInteropTests.Credential leaf, byte[] dc, ushort scheme, Func<byte[], byte[]> sign,
        uint flags = TlsEngine.ClientDelegatedCredentials, long at = 0, List<byte[]>? chainExtensions = null, List<byte[]>? chain = null,
        bool unreadable = false)
    {
        (long notBefore, _) = Delegation.Validity(leaf.Certificate);
        using var clock = new TlsClock(unreadable ? 0 : (ulong)(at != 0 ? at : notBefore + 3600) * 1000);
        using var server = new TlsTestServer
        {
            Chain = chain ?? [leaf.Certificate],
            LeafExtensions = Delegation.Entry(dc),
            ChainExtensions = chainExtensions,
            VerifyScheme = scheme,
            Signer = sign,
        };
        using var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, suites: [0x1301],
            configure: Delegation.Client(null, null, clock, flags));
        return client.ReceiveAll(server.Answer(client.TakeOutput()));
    }

    /// <summary>
    /// What a client refuses of a server's credential (RFC 9345 4.1.1, 4.1.3), each against a
    /// scripted server whose flight is otherwise right (the control: the same credential and the
    /// credential key's CertificateVerify connect): a credential not asked for
    /// (unexpected_message); one that does not parse (decode_error: no room for valid_time, a
    /// signature past the end, a key of no octets or running past the end, a signature of no
    /// octets); two in the leaf's entry (illegal_parameter: the reader's, 4.1.1-5#5); a credential
    /// beside another extension in the leaf's entry (unsupported_extension); a credential our
    /// clock cannot judge (no reading: internal_error); and illegal_parameter for every 4.1.3 rule -
    /// the delegation signed with the client's context, signed by another key, under a delegation
    /// scheme we do not list, a credential scheme we do not list or an rsae one, an rsaEncryption
    /// key, an expiry passed, more than seven days ahead or at the leaf's notAfter, a leaf without
    /// DelegationUsage, with it critical or not NULL, without keyUsage or digitalSignature, a
    /// CertificateVerify under another scheme than the credential's. A CertificateVerify by the
    /// leaf's key under the credential's scheme does not verify with the credential's key
    /// (decrypt_error). A credential on an entry past the leaf's is ignored (4.1.1-5#3): the
    /// handshake completes by the leaf's key.
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.1-3", "RFC9345-4.1.1-5#2", "RFC9345-4.1.1-5#3", "RFC9345-4.1.1-5#5", "RFC9345-4.1.1-6#2",
        "RFC9345-4.1.1-6#3", "RFC9345-4.1.3-3", "RFC9345-4.2-3#2", "RFC9345-4-3.4.1", "RFC9345-4.2-3#1")]
    public void RefusesServerCredentialsItMustNot()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf("p256");
        (byte[] dcKey, byte[] spki) = Delegation.Key("p256");
        (_, Func<byte[], byte[]> dcSign) = TlsTestClient.ClientSigner("p256", dcKey);
        (_, Func<byte[], byte[]> leafSign) = TlsTestClient.ClientSigner("p256", leaf.Key);
        (long notBefore, long notAfter) = Delegation.Validity(leaf.Certificate);
        (_, byte[] good) = Delegation.Make(leaf, spki, 0x0403, 0x0403, 86400);

        // the control: connected, the credential reported
        Assert.Contains(Scripted(leaf, good, 0x0403, dcSign), a => a.Event.Kind == TlsEngine.EventConnected);

        // a credential made by hand: cred || algorithm signed by the leaf's key (OpenSSL), or
        // whatever a case needs
        byte[] Made(TlsInteropTests.Credential by, byte[] key, ushort scheme, ushort algorithm, uint valid, uint role = TlsEngine.DelegationServer)
        {
            byte[] signed = Delegation.Signed(valid, scheme, key, algorithm);
            return Delegation.Encode(signed, Delegation.OpenSslSigns(by.Key, algorithm == 0x0401 ? (ushort)0x0403 : algorithm,
                Delegation.Content(by.Certificate, signed, role)));
        }

        (_, byte[] rsaSpki) = Delegation.Key("rsa");
        (_, byte[] edSpki) = Delegation.Key("ed25519");
        uint span = (uint)(notAfter - notBefore);
        foreach ((string what, Func<List<TlsServerHarness.Received>> run, uint alert) in new (string, Func<List<TlsServerHarness.Received>>, uint)[]
        {
            ("not asked for", () => Scripted(leaf, good, 0x0403, dcSign, flags: 0), 10),
            ("no valid_time's room", () => Scripted(leaf, [0, 0, 0], 0x0403, dcSign), 50),
            ("a signature past the end", () => Scripted(leaf, [.. good[..^1]], 0x0403, dcSign), 50),
            // the reader's syntax (xc_delegated), each at its 15-octet minimum or over it: a
            // key of no octets; a key of 256 with one there; a signature of no octets
            ("a key of no octets", () => Scripted(leaf, [0, 1, 0x51, 0x80, 0x04, 0x03, 0, 0, 0, 0x04, 0x03, 0, 2, 0xAA, 0xBB], 0x0403, dcSign), 50),
            ("a key past the end", () => Scripted(leaf, [0, 1, 0x51, 0x80, 0x04, 0x03, 0, 1, 0, 0x30, 0x04, 0x03, 0, 1, 0xAA], 0x0403, dcSign), 50),
            ("a signature of no octets", () => Scripted(leaf, [0, 1, 0x51, 0x80, 0x04, 0x03, 0, 0, 2, 0x30, 0x00, 0x04, 0x03, 0, 0], 0x0403, dcSign), 50),
            ("two in the leaf's entry", () => Scripted(leaf, good, 0x0403, dcSign,
                chainExtensions: [[.. Delegation.Entry(good), .. Delegation.Entry(good)]]), 47),
            ("beside another extension", () => Scripted(leaf, good, 0x0403, dcSign,
                chainExtensions: [[.. Delegation.Entry(good), 0x12, 0x34, 0, 0]]), 110),
            ("our clock gives no reading", () => Scripted(leaf, good, 0x0403, dcSign, unreadable: true), 80),
            ("the client's context", () => Scripted(leaf, Made(leaf, spki, 0x0403, 0x0403, 86400, TlsEngine.DelegationClient), 0x0403, dcSign), 47),
            ("signed by another key", () => Scripted(leaf, Made(Delegation.Leaf("p384"), spki, 0x0403, 0x0503, 86400), 0x0403, dcSign), 47),
            ("a delegation scheme we do not list", () => Scripted(leaf, Made(leaf, spki, 0x0403, 0x0401, 86400), 0x0403, dcSign), 47),
            ("rsa_pss_rsae_sha256 for the credential", () => Scripted(leaf, Made(leaf, rsaSpki, 0x0804, 0x0403, 86400), 0x0804, dcSign), 47),
            ("a credential scheme we do not list", () => Scripted(leaf, Made(leaf, spki, 0x0201, 0x0403, 86400), 0x0201, dcSign), 47),
            ("an rsaEncryption key", () => Scripted(leaf, Made(leaf, rsaSpki, 0x0809, 0x0403, 86400), 0x0809, dcSign), 47),
            ("expired", () => Scripted(leaf, good, 0x0403, dcSign, at: notBefore + 86400 + 1), 47),
            ("more than seven days ahead", () => Scripted(leaf, Made(leaf, spki, 0x0403, 0x0403, 9 * 86400), 0x0403, dcSign), 47),
            ("at the leaf's notAfter", () => Scripted(leaf, Made(leaf, spki, 0x0403, 0x0403, span), 0x0403, dcSign, at: notAfter - 3600), 47),
            ("a CertificateVerify under another scheme", () => Scripted(leaf, Made(leaf, edSpki, 0x0807, 0x0403, 86400), 0x0403, leafSign), 47),
            ("the leaf's key signing", () => Scripted(leaf, good, 0x0403, leafSign), 51),
        })
        {
            List<TlsServerHarness.Received> answers = run();
            Assert.True(answers.Any(a => a.Answer == -1 && a.Event.Alert == alert), $"{what}: {string.Join(',', answers.Select(a => $"{a.Answer}/{a.Event.Alert}"))}");
        }

        // the leaf's 4.2 rules
        foreach (LeafRule rule in new[] { LeafRule.NoDelegationUsage, LeafRule.CriticalDelegationUsage, LeafRule.DelegationUsageNotNull, LeafRule.NoKeyUsage, LeafRule.NoDigitalSignature })
        {
            TlsInteropTests.Credential broken = Delegation.Leaf("p256", rule);
            byte[] signed = Delegation.Signed(86400, 0x0403, spki, 0x0403);
            byte[] dc = Delegation.Encode(signed, Delegation.OpenSslSigns(broken.Key, 0x0403, Delegation.Content(broken.Certificate, signed, TlsEngine.DelegationServer)));
            List<TlsServerHarness.Received> answers = Scripted(broken, dc, 0x0403, dcSign);
            Assert.True(answers.Any(a => a.Answer == -1 && a.Event.Alert == 47), $"{rule}: {string.Join(',', answers.Select(a => a.Event.Alert))}");
        }

        // a credential on the second entry only: ignored, the leaf's key verifies
        TlsInteropTests.Credential issuer = Delegation.Leaf("p384");
        List<TlsServerHarness.Received> ignored = Scripted(leaf, good, 0x0403, leafSign, chain: [leaf.Certificate, issuer.Certificate],
            chainExtensions: [[], Delegation.Entry(good)]);
        Assert.Contains(ignored, a => a.Event.Kind == TlsEngine.EventConnected);
    }

    /// <summary>
    /// Client authentication with a credential (RFC 9345 4.1.2): a server configured with
    /// HTTPASM_TLS_DELEGATED_CREDENTIALS asks with delegated_credential in its CertificateRequest
    /// (4.1.2-1#1), the client answers with its credential (its Certificate's leaf entry carrying
    /// it, its CertificateVerify the credential key's), and the server reports it; after the
    /// handshake a post-handshake request asks again and is answered the same way. A server
    /// without the flag asks without the extension and the client answers with its key (4.1.2-2#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.2-1#1", "RFC9345-4.1.2-2#1", "RFC9345-4.1.2-2#2", "RFC9345-4.1.2-3#1", "RFC9345-4.1.2-4#1",
        "RFC9846-4.3-8#1")]
    public void AuthenticatesClientsByTheirCredentials()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential serverLeaf = Delegation.Leaf("p256");
        TlsInteropTests.Credential clientLeaf = Delegation.Leaf("ed25519");
        (byte[] dcKey, byte[] spki) = Delegation.Key("p384");
        (long notBefore, _) = Delegation.Validity(clientLeaf.Certificate);
        (long n, byte[] dc) = Delegation.Make(clientLeaf, spki, 0x0807, 0x0503, 86400, TlsEngine.DelegationClient);
        Assert.True(n > 0);
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        using var clock = new TlsClock((ulong)(notBefore + 3600) * 1000);
        using (var server = new TlsServerHarness(serverLeaf.Key, [serverLeaf.Certificate], groups: X25519,
            flags: TlsEngine.ClientAuthRequire, configure: Delegation.Server(null, null, clock, TlsEngine.DelegatedCredentials)))
        using (var client = new TlsClientHarness(clientLeaf.Key, [clientLeaf.Certificate], groups: X25519, flags: TlsEngine.ClientPostAuth,
            configure: Delegation.Client(native, key, clock), certificateExtra: Delegation.Extra([clientLeaf.Certificate], dc)))
        {
            Assert.Equal(0, client.ConfigAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Equal(dc, server.PeerDelegated());
            Assert.Equal(clientLeaf.Certificate, server.PeerChain()[0]);

            // after the handshake: asked again, answered again by the credential
            Assert.Equal(0, server.RequestCertificate());
            TlsPump.Seen after = TlsPump.Run(client, server);
            Assert.True(after.ServerSaw(TlsEngine.EventAuthenticated), $"alerts {after.ClientAlert}/{after.ServerAlert}");
            Assert.Equal(dc, server.PeerDelegated());
        }

        // a server that does not take credentials: our key answers
        using (var server = new TlsServerHarness(serverLeaf.Key, [serverLeaf.Certificate], groups: X25519,
            flags: TlsEngine.ClientAuthRequire, configure: Delegation.Server(null, null, clock)))
        using (var client = new TlsClientHarness(clientLeaf.Key, [clientLeaf.Certificate], groups: X25519,
            configure: Delegation.Client(native, key, clock), certificateExtra: Delegation.Extra([clientLeaf.Certificate], dc)))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ServerConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            Assert.Null(server.PeerDelegated());
        }
    }

    /// <summary>
    /// What a server refuses of a client's credential (RFC 9345 4.1.2, 4.1.3): our server asks
    /// with delegated_credential (HTTPASM_TLS_DELEGATED_CREDENTIALS, its clock within the
    /// credential's life) and requires a certificate; each client is scripted with an otherwise
    /// right answer (the control - the leaf's entry carrying the credential, the CertificateVerify
    /// the credential key's - connects, the credential reported). Refused: two credentials in the
    /// leaf's entry (illegal_parameter, 4.1.2-3#5); a delegation under a scheme the
    /// CertificateRequest's signature_algorithms did not list, a credential scheme its
    /// delegated_credential did not list (illegal_parameter, 4.1.2-4#2); credentials that are not
    /// valid (illegal_parameter, 4.1.2-4#3): signed with the server's context, signed by another
    /// key, an rsaEncryption key, expired by the server's clock, more than seven days ahead of it;
    /// a CertificateVerify under another scheme than the credential's (illegal_parameter), and
    /// one by the leaf's key under the credential's scheme (decrypt_error: the credential's key
    /// is the one that verifies). A credential on an entry past the leaf's is not used
    /// (4.1.2-3#2) but ignored (4.1.2-3#3, not 3#4's abort): the handshake completes by the
    /// leaf's key, no credential reported.
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.2-3#2", "RFC9345-4.1.2-3#3", "RFC9345-4.1.2-3#5", "RFC9345-4.1.2-4#2", "RFC9345-4.1.2-4#3",
        "RFC9846-4.5.1-8#2")]
    public void RefusesClientCredentialsItMustNot()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential serverLeaf = Delegation.Leaf("p256");
        TlsInteropTests.Credential clientLeaf = Delegation.Leaf("p256");
        (byte[] dcKey, byte[] spki) = Delegation.Key("p384");
        (_, byte[] rsaSpki) = Delegation.Key("rsa");
        (_, Func<byte[], byte[]> dcSign) = TlsTestClient.ClientSigner("p384", dcKey);
        (_, Func<byte[], byte[]> leafSign) = TlsTestClient.ClientSigner("p256", clientLeaf.Key);
        (long notBefore, _) = Delegation.Validity(clientLeaf.Certificate);
        ulong within = (ulong)(notBefore + 3600) * 1000;
        (long n, byte[] good) = Delegation.Make(clientLeaf, spki, 0x0403, 0x0503, 86400, TlsEngine.DelegationClient);
        Assert.True(n > 0);

        // a credential made by hand: cred || algorithm signed by a leaf's key (OpenSSL); a
        // delegation scheme the leaf's key cannot make (rsa_pkcs1_sha256) is signed as ECDSA,
        // refused before any check of the signature
        byte[] Made(TlsInteropTests.Credential by, byte[] key, ushort scheme, ushort algorithm, uint valid, uint role = TlsEngine.DelegationClient)
        {
            byte[] signed = Delegation.Signed(valid, scheme, key, algorithm);
            return Delegation.Encode(signed, Delegation.OpenSslSigns(by.Key, algorithm == 0x0401 ? (ushort)0x0403 : algorithm,
                Delegation.Content(by.Certificate, signed, role)));
        }

        // a server judging the client's credential by the clock given (the clock outlives it:
        // the configuration points at its cell)
        TlsServerHarness Server(TlsClock clock) => new(serverLeaf.Key, [serverLeaf.Certificate], groups: X25519,
            flags: TlsEngine.ClientAuthRequire, configure: Delegation.Server(null, null, clock, TlsEngine.DelegatedCredentials));

        // the control: connected, the credential reported
        using (var clock = new TlsClock(within))
        using (TlsServerHarness server = Server(clock))
        using (var client = new TlsTestClient { ClientChain = [clientLeaf.Certificate], ClientKey = (0x0503, dcSign), LeafExtensions = Delegation.Entry(good) })
        {
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal(good, server.PeerDelegated());
        }

        var cases = new (string What, byte[] LeafExtensions, (ushort, Func<byte[], byte[]>) Verify, ulong ClockMs, uint Alert)[]
        {
            ("two in the leaf's entry", [.. Delegation.Entry(good), .. Delegation.Entry(good)], (0x0503, dcSign), within, 47),
            ("a delegation scheme the request did not list", Delegation.Entry(Made(clientLeaf, spki, 0x0503, 0x0401, 86400)), (0x0503, dcSign), within, 47),
            ("a credential scheme the request did not list", Delegation.Entry(Made(clientLeaf, spki, 0x0201, 0x0403, 86400)), (0x0503, dcSign), within, 47),
            ("the server's context", Delegation.Entry(Made(clientLeaf, spki, 0x0503, 0x0403, 86400, TlsEngine.DelegationServer)), (0x0503, dcSign), within, 47),
            ("signed by another key", Delegation.Entry(Made(Delegation.Leaf("p384"), spki, 0x0503, 0x0503, 86400)), (0x0503, dcSign), within, 47),
            ("an rsaEncryption key", Delegation.Entry(Made(clientLeaf, rsaSpki, 0x0809, 0x0403, 86400)), (0x0503, dcSign), within, 47),
            ("expired by the server's clock", Delegation.Entry(good), (0x0503, dcSign), (ulong)(notBefore + 86400 + 1) * 1000, 47),
            ("more than seven days ahead", Delegation.Entry(Made(clientLeaf, spki, 0x0503, 0x0403, 9 * 86400)), (0x0503, dcSign), within, 47),
            ("a CertificateVerify under another scheme", Delegation.Entry(good), (0x0403, leafSign), within, 47),
            ("the leaf's key under the credential's scheme", Delegation.Entry(good), (0x0503, leafSign), within, 51),
        };
        foreach ((string what, byte[] extensions, (ushort, Func<byte[], byte[]>) verify, ulong clockMs, uint alert) in cases)
        {
            using var clock = new TlsClock(clockMs);
            using TlsServerHarness server = Server(clock);
            using var client = new TlsTestClient { ClientChain = [clientLeaf.Certificate], ClientKey = verify, LeafExtensions = extensions };
            Assert.True(server.Receive(client.Hello()).Answer > 0, what);
            client.Take(server.TakeOutput());
            TlsServerRulesTests.Refused(server, client, server.ReceiveAll(client.Finished()).Last(), alert, what);
        }

        // a credential on the second entry only: ignored, the leaf's key verifies
        TlsInteropTests.Credential issuer = Delegation.Leaf("p384");
        using (var clock = new TlsClock(within))
        using (TlsServerHarness server = Server(clock))
        using (var client = new TlsTestClient
        {
            ClientChain = [clientLeaf.Certificate, issuer.Certificate],
            ClientKey = (0x0403, leafSign),
            EntryExtensions = [Delegation.Entry(good)],
        })
        {
            TlsServerRulesTests.Complete(server, client);
            Assert.Null(server.PeerDelegated());
            Assert.Equal(clientLeaf.Certificate, server.PeerChain()[0]);
        }
    }

    /// <summary>
    /// Our client answers a CertificateRequest with its key where its credential would not be
    /// taken (RFC 9345 4.1.2), each request scripted: delegated_credential listing every scheme
    /// but the credential's; signature_algorithms without the delegation's (4.1.2-4#1: an RSA
    /// leaf, whose key still signs under rsa_pss_rsae_sha256 there); by our clock, the credential
    /// expired, more than seven days ahead, or no reading (the clock answers 0). The control - both
    /// listed, our clock within - and a client without a clock (the server's alone then judges the
    /// time) answer with the credential: the Certificate's leaf entry carrying it, the
    /// CertificateVerify under its ecdsa_secp384r1_sha384. Every handshake completes (the scripted
    /// server verifies our Finished).
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.2-2#1", "RFC9345-4.1.2-3#1", "RFC9345-4.1.2-4#1")]
    public void KeepsItsKeyWhenItsCredentialWouldNotBeTaken()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf("rsa");
        (byte[] dcKey, byte[] spki) = Delegation.Key("p384");
        (long notBefore, _) = Delegation.Validity(leaf.Certificate);
        (long n, byte[] dc) = Delegation.Make(leaf, spki, 0x0806, 0x0503, 86400, TlsEngine.DelegationClient);
        Assert.True(n > 0);
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        ushort[] all = [0x0804, 0x0806, 0x0503];
        ulong within = (ulong)(notBefore + 3600) * 1000;
        foreach ((string what, ushort[] algorithms, ushort[] offered, ulong? clockMs, bool taken) in new (string, ushort[], ushort[], ulong?, bool)[]
        {
            ("the control", all, [0x0503], within, true),
            ("no clock", all, [0x0503], null, true),
            ("a list without ecdsa_secp384r1_sha384", all, [0x0403, 0x0807, 0x0603], within, false),
            ("signature_algorithms without rsa_pss_rsae_sha512", [0x0804, 0x0503], [0x0503], within, false),
            ("expired by our clock", all, [0x0503], (ulong)(notBefore + 86400 + 1) * 1000, false),
            ("eight days ahead of our clock", all, [0x0503], (ulong)(notBefore + 86400 - 8 * 86400) * 1000, false),
            ("no reading from our clock", all, [0x0503], 0, false),
        })
        {
            using TlsClock? clock = clockMs is null ? null : new TlsClock(clockMs.Value);
            using var server = new TlsTestServer
            {
                Request = true,
                RequestExtensions = [(13, TlsTestClient.V16([.. algorithms.SelectMany(TlsTestClient.U16)])), (34, Delegation.Offer(offered))],
            };
            using var client = new TlsClientHarness(leaf.Key, [leaf.Certificate], groups: [TlsEngine.X25519], shareCount: 1,
                configure: Delegation.Client(native, key, clock), certificateExtra: Delegation.Extra([leaf.Certificate], dc));
            Assert.Equal(0, client.ConfigAnswer);
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
            Assert.True(answers.Any(a => a.Event.Kind == TlsEngine.EventConnected), $"{what}: {string.Join(',', answers.Select(a => a.Event.Alert))}");
            server.Take(client.TakeOutput());
            Assert.True(server.ClientFinished, $"{what}: our Finished");
            ushort scheme = (ushort)((server.ClientVerify![4] << 8) | server.ClientVerify[5]);
            Assert.True(scheme == (taken ? 0x0503 : 0x0804), $"{what}: {scheme:x4}");
            Assert.True(CarriesCredential(server.ClientCertificate!) == taken, $"{what}: the leaf's entry");
        }
    }

    /// <summary>Whether a handshake Certificate message's first entry (the leaf's) carries
    /// delegated_credential (its context empty, as in a handshake).</summary>
    /// <param name="message">The Certificate message, its 4-octet header included.</param>
    /// <returns>Whether the leaf's extensions hold type 34 first.</returns>
    private static bool CarriesCredential(byte[] message)
    {
        int at = 4 + 1 + 3;                                             // header, context, list
        int certificate = (message[at] << 16) | (message[at + 1] << 8) | message[at + 2];
        at += 3 + certificate;
        int extensions = (message[at] << 8) | message[at + 1];
        return extensions >= 4 && message[at + 2] == 0 && message[at + 3] == 34;
    }

    /// <summary>
    /// A post-handshake CertificateRequest whose records would pass AES-GCM's limit under the
    /// write key (RFC 9846 5.5: 2^24.5 records; ha_tls_out_handshake keeps the two records
    /// httpasm_tls13_send keeps): with the write sequence 2 short of HTTPASM_TLS_GCM_RECORDS, our
    /// KeyUpdate (update_not_requested) goes first under the old key, then the request under the
    /// new one, which the scripted client reads after updating its own (its read sequence set to
    /// match); 3 short, the request goes alone under the old key. Either way the request carries
    /// delegated_credential.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-5.5-1#1", "RFC9345-4.1.2-1#1")]
    public void UpdatesItsKeyBeforeARequestPastAesGcmsLimit()
    {
        Platform.RequireLinuxX64();
        const ulong gcmRecords = 23726566;                              // HTTPASM_TLS_GCM_RECORDS
        TlsInteropTests.Credential serverLeaf = Delegation.Leaf("p256");
        using var clock = new TlsClock(1_798_761_600_000);
        foreach ((ulong shortBy, bool updated) in new[] { (2ul, true), (3ul, false) })
        {
            using var server = new TlsServerHarness(serverLeaf.Key, [serverLeaf.Certificate], groups: [TlsEngine.X25519],
                flags: TlsEngine.ClientAuthRequest, configure: Delegation.Server(null, null, clock, TlsEngine.DelegatedCredentials));
            using var client = new TlsTestClient { Suites = [0x1301] };
            client.Extra.Add((49, []));                                 // post_handshake_auth
            TlsServerRulesTests.Complete(server, client);
            client.Take(server.TakeOutput());                           // whatever followed the handshake (tickets)
            server.WriteSequence = gcmRecords - shortBy;
            client.SetReadSequence(gcmRecords - shortBy);
            Assert.Equal(0, server.RequestCertificate());
            byte[] records = server.TakeOutput();
            Assert.Equal(updated ? 2 : 1, TlsTestServer.Records(records).Count);
            client.Take(records);
            Assert.Equal(Delegation.Offer(Delegation.Offered), client.PostRequestExtensions.Single(e => e.Type == 34).Data);
            // the new key sealed one record (the request); the old one went on by one
            Assert.Equal(updated ? 1 : gcmRecords - shortBy + 1, server.WriteSequence);
        }
    }

    /// <summary>
    /// A credential whose second Certificate message's body would pass a uint24 (the first's
    /// within it: a leaf and a filler certificate sized to the octet) is a chain no message
    /// carries (-2); one octet less and the second message's body is 2^24 - 1 exactly, taken, and
    /// the buffer holding the first alone is the refusal (-3). The credential's octets are not
    /// read before the sizes (100 octets of anything, with a key).
    /// </summary>
    [Fact]
    public void RefusesASecondMessagePastTheUint24()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf("p256");
        (byte[] dcKey, _) = Delegation.Key("p256");
        using var key = new NativeKey(dcKey);
        const int dcLength = 100;
        using var native = new NativeOctets(new byte[dcLength]);
        foreach ((int over, int answer) in new[] { (1, -2), (0, -3) })
        {
            // the first body: its context and list lengths (4), each entry's 5 octets of framing
            // and its certificate; the second's adds the extension's 4 and the credential's
            int firstBody = 0xFFFFFF - dcLength - 4 + over;
            byte[] filler = Filler(firstBody - 4 - 10 - leaf.Certificate.Length);
            Assert.Equal(firstBody, 4 + leaf.Certificate.Length + 5 + filler.Length + 5);
            using var server = new TlsServerHarness(leaf.Key, [leaf.Certificate, filler], groups: X25519, configure: Delegation.Server(native, key, null));
            Assert.True(server.ConfigAnswer == answer, $"{over} over: {server.ConfigAnswer}");
        }
    }

    /// <summary>A certificate of exactly <paramref name="size"/> octets (a private extension's
    /// value sized to it; RSA's fixed-length signature, a fixed serial and validity keep the size
    /// from varying between attempts).</summary>
    /// <param name="size">The DER's octets.</param>
    /// <returns>The certificate.</returns>
    /// <exception cref="InvalidOperationException">No attempt came to the size.</exception>
    private static byte[] Filler(int size)
    {
        using RSA rsa = RSA.Create(2048);
        var generator = System.Security.Cryptography.X509Certificates.X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1);
        var notBefore = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        int value = size - 1000;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            var request = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=filler", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new System.Security.Cryptography.X509Certificates.X509Extension("1.3.6.1.4.1.99999.1", new byte[value], false));
            using System.Security.Cryptography.X509Certificates.X509Certificate2 c = request.Create(
                new System.Security.Cryptography.X509Certificates.X500DistinguishedName("CN=filler"), generator, notBefore, notBefore.AddYears(10), [1, 2, 3]);
            byte[] der = c.RawData;
            if (der.Length == size)
            {
                return der;
            }

            value += size - der.Length;                                 // the DER's framing grows with it only at length-octet steps
        }

        throw new InvalidOperationException($"no filler of {size} octets");
    }

    /// <summary>
    /// The server's requests carry delegated_credential with ha_tls_dc_offer's list, the
    /// handshake's and a post-handshake one; under a client's record_size_limit of 64 the
    /// post-handshake request (79 octets with RFC 9963's points) goes in two records (63 octets of
    /// content each at most: ha_tls_out_handshake) that the scripted client joins. A client's
    /// credential the server did not ask for is unexpected_message (4.1.2-1#2).
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.2-1#1", "RFC9345-4.1.2-1#2", "RFC8449-4-p4")]
    public void AsksForClientCredentialsInEveryRequest()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential serverLeaf = Delegation.Leaf("p256");
        TlsInteropTests.Credential clientLeaf = Delegation.Leaf("p256");
        using var clock = new TlsClock(1_798_761_600_000);
        using (var server = new TlsServerHarness(serverLeaf.Key, [serverLeaf.Certificate], groups: [TlsEngine.X25519, TlsEngine.Secp256r1],
            flags: TlsEngine.ClientAuthRequest | TlsEngine.LegacyPkcs1, configure: Delegation.Server(null, null, clock, TlsEngine.DelegatedCredentials)))
        {
            using var client = new TlsTestClient();
            client.Extra.Add((49, []));                                 // post_handshake_auth
            client.Extra.Add((28, [0, 64]));                            // record_size_limit 64
            TlsServerRulesTests.Complete(server, client);
            Assert.Equal(Delegation.Offer(Delegation.Offered), client.RequestExtensions.Single(e => e.Type == 34).Data);
            Assert.Equal(0, server.RequestCertificate());
            byte[] records = server.TakeOutput();
            Assert.True(TlsTestServer.Records(records).Count >= 2, $"{TlsTestServer.Records(records).Count} records");
            client.Take(records);
            Assert.Equal(Delegation.Offer(Delegation.Offered), client.PostRequestExtensions.Single(e => e.Type == 34).Data);
        }

        // a client's credential the server did not ask for
        (_, byte[] spki) = Delegation.Key("p256");
        (_, byte[] dc) = Delegation.Make(clientLeaf, spki, 0x0403, 0x0403, 86400, TlsEngine.DelegationClient);
        using (var server = new TlsServerHarness(serverLeaf.Key, [serverLeaf.Certificate], groups: [TlsEngine.X25519, TlsEngine.Secp256r1],
            flags: TlsEngine.ClientAuthRequire))
        {
            using var client = new TlsTestClient
            {
                ClientChain = [clientLeaf.Certificate],
                ClientKey = TlsTestClient.ClientSigner("p256", clientLeaf.Key),
                LeafExtensions = Delegation.Entry(dc),
            };
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer > 0);
            client.Take(server.TakeOutput());
            Assert.Contains(server.ReceiveAll(client.Finished()), a => a.Answer == -1 && a.Event.Alert == 10);
        }
    }

    /// <summary>
    /// Both configurations' credential (httpasm_tls13_*_config_init): taken with its key and a
    /// buffer for both messages - .dc_expiry (the leaf's notBefore + valid_time) and .dc_schemes
    /// out, the second Certificate message right after the first, the leaf's entry carrying the
    /// credential, as built here; -3 with the room both messages need; -1 for its fields apart
    /// (no length, no key, a key without a credential, a length past HTTPASM_TLS_DC_MAX), a
    /// credential of another leaf, of the other role, whose key is not .dc_key, whose scheme
    /// .dc_key does not make, expiring at the leaf's notAfter, a client credential without a
    /// client key, and either flag that takes the peer's credential without a clock.
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.1-5#1", "RFC9345-4.1.2-3#1")]
    public void HoldsConfigurationsToTheirCredential()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf("p256");
        (byte[] dcKey, byte[] spki) = Delegation.Key("ed25519");
        (long notBefore, long notAfter) = Delegation.Validity(leaf.Certificate);
        (_, byte[] dc) = Delegation.Make(leaf, spki, 0x0403, 0x0807, 86400);
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        using var clock = new TlsClock(1);
        int extra = Delegation.Extra([leaf.Certificate], dc);
        using (var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Server(native, key, clock), certificateExtra: extra))
        {
            Assert.Equal(0, server.ConfigAnswer);
            TlsServerConfig c = *server.ConfigPointer;
            Assert.Equal((ulong)(notBefore + 86400), c.DcExpiry);
            Assert.Equal(0x0807UL | (0x0403UL << 16), c.DcSchemes);
            byte[] first = new ReadOnlySpan<byte>(c.Certificate, (int)c.CertificateLength).ToArray();
            byte[] second = new ReadOnlySpan<byte>(c.Certificate + c.CertificateLength, (int)c.CertificateLength + 4 + dc.Length).ToArray();
            byte[] entry = [.. TlsTestClient.U24(leaf.Certificate.Length), .. leaf.Certificate, .. TlsTestClient.V16(Delegation.Entry(dc))];
            Assert.Equal(TlsTestClient.Message(11, [0, .. TlsTestClient.U24(entry.Length), .. entry]), second);
            Assert.Equal(first.Length + 4 + dc.Length, second.Length);
        }

        using (var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Server(native, key, clock), certificateExtra: extra - 1))
        {
            Assert.Equal(-3, server.ConfigAnswer);
            Assert.Equal((nuint)(8 + leaf.Certificate.Length + 5 + extra), server.ConfigPointer->CertificateLength);
        }

        (_, byte[] otherDc) = Delegation.Make(Delegation.Leaf("p384"), spki, 0x0503, 0x0807, 86400);
        (_, byte[] clientDc) = Delegation.Make(leaf, spki, 0x0403, 0x0807, 86400, TlsEngine.DelegationClient);
        (byte[] p256Key, _) = Delegation.Key("p256");
        using var otherNative = new NativeOctets(otherDc);
        using var clientNative = new NativeOctets(clientDc);
        using var wrongKey = new NativeKey(p256Key);
        byte[] signed = Delegation.Signed(86400, 0x0403, spki, 0x0403);
        byte[] mismatched = Delegation.Encode(signed, Delegation.OpenSslSigns(leaf.Key, 0x0403, Delegation.Content(leaf.Certificate, signed, TlsEngine.DelegationServer)));
        using var mismatchedNative = new NativeOctets(mismatched);
        (_, byte[] long1) = (0L, Delegation.Encode(Delegation.Signed((uint)(notAfter - notBefore), 0x0807, spki, 0x0403), [1]));
        using var longNative = new NativeOctets(long1);
        foreach ((string what, ConfigSetter setter) in new (string, ConfigSetter)[]
        {
            ("no length", Delegation.Server(native, key, clock, length: 0)),
            ("no key", Delegation.Server(native, null, clock)),
            ("a key without a credential", Delegation.Server(null, key, clock)),
            ("a length without a credential", Delegation.Server(null, null, clock, length: 10)),
            ("a length past HTTPASM_TLS_DC_MAX", Delegation.Server(native, key, clock, length: TlsEngine.DcMax + 1)),
            ("another leaf's credential", Delegation.Server(otherNative, key, clock)),
            ("a client's credential", Delegation.Server(clientNative, key, clock)),
            ("another key", Delegation.Server(native, wrongKey, clock)),
            ("a scheme its key does not make", Delegation.Server(mismatchedNative, key, clock)),
            ("an expiry at notAfter", Delegation.Server(longNative, key, clock)),
            ("the flag without a clock", Delegation.Server(null, null, null, TlsEngine.DelegatedCredentials)),
        })
        {
            using var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: setter, certificateExtra: extra + 64);
            Assert.True(server.ConfigAnswer == -1, $"{what}: {server.ConfigAnswer}");
        }

        using (var client = new TlsClientHarness(groups: X25519, configure: Delegation.Client(null, null, null, TlsEngine.ClientDelegatedCredentials)))
        {
            Assert.Equal(-1, client.ConfigAnswer);
        }

        using (var client = new TlsClientHarness(groups: X25519, configure: Delegation.Client(clientNative, key, clock)))
        {
            Assert.Equal(-1, client.ConfigAnswer);                      // a credential, no key of ours
        }

        using (var client = new TlsClientHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Client(native, key, clock),
            certificateExtra: extra))
        {
            Assert.Equal(-1, client.ConfigAnswer);                      // a server's credential
        }
    }

    /// <summary>
    /// Credentials made apart from the library - cred and algorithm written here, the delegation
    /// signed by OpenSSL with the leaf's key - are taken by a server's configuration and by our
    /// client (for P-384, Ed25519, Ed448 and RSASSA-PSS leaves), the format and the signed content
    /// agreeing with another implementation's.
    /// </summary>
    /// <param name="kind">The delegating leaf's kind.</param>
    [Theory]
    [InlineData("p384")]
    [InlineData("ed25519")]
    [InlineData("ed448")]
    [InlineData("rsa-pss")]
    [Requirement("RFC9345-4.1.3-3")]
    public void TakesCredentialsOpenSslMade(string kind)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf(kind);
        (byte[] dcKey, byte[] spki) = Delegation.Key("p256");
        (long notBefore, _) = Delegation.Validity(leaf.Certificate);
        ushort algorithm = Delegation.SchemeOf(kind);
        byte[] signed = Delegation.Signed(86400, 0x0403, spki, algorithm);
        byte[] dc = Delegation.Encode(signed, Delegation.OpenSslSigns(leaf.Key, algorithm, Delegation.Content(leaf.Certificate, signed, TlsEngine.DelegationServer)));
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        using var clock = new TlsClock((ulong)(notBefore + 3600) * 1000);
        using var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], groups: X25519, configure: Delegation.Server(native, key, clock),
            certificateExtra: Delegation.Extra([leaf.Certificate], dc));
        Assert.Equal(0, server.ConfigAnswer);
        using var client = new TlsClientHarness(groups: X25519, configure: Delegation.Client(null, null, clock, TlsEngine.ClientDelegatedCredentials));
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ClientConnected is not null, $"{kind}: alerts {seen.ClientAlert}/{seen.ServerAlert}");
        Assert.Equal(dc, client.PeerDelegated());
    }
}
