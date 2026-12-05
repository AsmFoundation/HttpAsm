using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M3 step 6g's rules of httpasm_path_validate and httpasm_chain_verify (asn1/path.asm,
/// asn1/chain.asm), from x509-limbo's cases: HTTPASM_PATH_STRICT's profile checks
/// (HTTPASM_PATH_ERROR_PROFILE), each on the certificate that breaks it - the end entity, a CA, the
/// anchor - and taken without the flag; the RSA minimum (2048 bits) on every key of a path and an
/// end entity's key the library must take; names that are no names of their form under
/// constraints of that form, with the trailing "." constraints and identity matching both leave
/// out (a constraint bypass before 6g); the name constraints' walk charged before it runs (names
/// times subtrees, OpenSSL's rule); and HTTPASM_PATH_DEPTH in validation and in path building.
/// </summary>
public sealed class PathProfileTests
{
    // HTTPASM_PATH_ERROR_*
    private const int None = 0;
    private const int KeyError = 5;
    private const int KeyUsageError = 11;
    private const int NameError = 12;
    private const int LengthError = 17;
    private const int WorkError = 18;
    private const int ProfileError = 21;

    // HTTPASM_PATH_* flags
    private const uint AnchorAsGiven = 8;
    private const uint Strict = 16;
    private const uint Depth = 32;

    /// <summary>The root's key identifier (any 20 octets: the library compares, never derives).</summary>
    private static readonly byte[] RootId = [.. Enumerable.Repeat((byte)0x01, 20)];

    /// <summary>The CA's key identifier.</summary>
    private static readonly byte[] CaId = [.. Enumerable.Repeat((byte)0x02, 20)];

    /// <summary>The hand-signed certificates' serial numbers' source (distinct per certificate).</summary>
    private static int serials = 0x4000;

    // ---- a chain that keeps the profile, and its parts ----------------------------------------------------

    /// <summary>basicConstraints (2.5.29.19).</summary>
    /// <param name="ca">cA.</param>
    /// <param name="critical">Its criticality.</param>
    /// <param name="pathLength">pathLenConstraint, or null.</param>
    /// <returns>The extension.</returns>
    private static X509Extension Basic(bool ca, bool critical = true, int? pathLength = null) =>
        new X509BasicConstraintsExtension(ca, pathLength.HasValue, pathLength ?? 0, critical);

    /// <summary>keyUsage (2.5.29.15).</summary>
    /// <param name="flags">Its bits.</param>
    /// <param name="critical">Its criticality.</param>
    /// <returns>The extension.</returns>
    private static X509Extension Usage(X509KeyUsageFlags flags, bool critical = true) => new X509KeyUsageExtension(flags, critical);

    /// <summary>A CA's keyUsage: keyCertSign and cRLSign, critical.</summary>
    /// <returns>The extension.</returns>
    private static X509Extension CaUsage() => Usage(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign);

    /// <summary>subjectKeyIdentifier (2.5.29.14).</summary>
    /// <param name="id">The identifier.</param>
    /// <param name="critical">Its criticality (the profile's MUST: false).</param>
    /// <returns>The extension.</returns>
    private static X509Extension Ski(byte[] id, bool critical = false) => new X509SubjectKeyIdentifierExtension(id, critical);

    /// <summary>authorityKeyIdentifier (2.5.29.35) with its keyIdentifier alone.</summary>
    /// <param name="id">The identifier.</param>
    /// <param name="critical">Its criticality (the profile's MUST: false).</param>
    /// <returns>The extension.</returns>
    private static X509Extension Aki(byte[] id, bool critical = false) => Critical(Pki.AuthorityKeyId(id), critical);

    /// <summary>An extension with its criticality set.</summary>
    /// <param name="extension">The extension.</param>
    /// <param name="critical">The criticality wanted.</param>
    /// <returns>The same extension, marked so.</returns>
    private static X509Extension Critical(X509Extension extension, bool critical = true) => new(extension.Oid!, extension.RawData, critical);

    /// <summary>The end entity's name, as every chain here carries it.</summary>
    /// <returns>subjectAltName with dNSName www.example.com.</returns>
    private static X509Extension Names() => Pki.SubjectAltName(Gn.Dns("www.example.com"));

    /// <summary>A root's extensions that keep the profile: basicConstraints cA and keyUsage, critical; its key identifier.</summary>
    /// <returns>The extensions.</returns>
    private static X509Extension[] RootExtensions() => [Basic(true), CaUsage(), Ski(RootId)];

    /// <summary>A CA's: the root's set, its own key identifier, and the root's as its authority's.</summary>
    /// <returns>The extensions.</returns>
    private static X509Extension[] CaExtensions() => [Basic(true), CaUsage(), Ski(CaId), Aki(RootId)];

    /// <summary>A leaf's: its authority's key identifier and its name.</summary>
    /// <returns>The extensions.</returns>
    private static X509Extension[] LeafExtensions() => [Aki(CaId), Names()];

    /// <summary>
    /// A root, a CA under it and a leaf under the CA, each with the extensions given (default: the
    /// profile kept), the root self-signed (self-issued: it owes no authorityKeyIdentifier).
    /// </summary>
    private sealed class Chain : IDisposable
    {
        /// <summary>Makes the chain.</summary>
        /// <param name="root">The root's extensions, or null for <see cref="RootExtensions"/>.</param>
        /// <param name="ca">The CA's, or null for <see cref="CaExtensions"/>.</param>
        /// <param name="leaf">The leaf's, or null for <see cref="LeafExtensions"/>.</param>
        /// <param name="caSubject">The CA's subject (the leaf's issuer).</param>
        /// <param name="leafSubject">The leaf's subject.</param>
        public Chain(X509Extension[]? root = null, X509Extension[]? ca = null, X509Extension[]? leaf = null, string caSubject = "CN=Profile CA",
            string leafSubject = "CN=leaf")
        {
            Root = Pki.SelfSigned("CN=Profile Root", root ?? RootExtensions());
            Ca = Root.Issue(caSubject, ca ?? CaExtensions());
            Leaf = Ca.Issue(leafSubject, leaf ?? LeafExtensions());
        }

        /// <summary>The anchor.</summary>
        public Cert Root { get; }

        /// <summary>The intermediate.</summary>
        public Cert Ca { get; }

        /// <summary>The end entity.</summary>
        public Cert Leaf { get; }

        /// <summary>The path [leaf, CA] from the root, validated under the flags given.</summary>
        /// <param name="flags">HTTPASM_PATH_* flags (default STRICT).</param>
        /// <returns>Status, error and index.</returns>
        public (int Status, int Error, int Index) Validate(uint flags = Strict) => Short(Pki.Validate(Root.Der, [Leaf.Der, Ca.Der], flags: flags));

        /// <summary>Disposes the keys.</summary>
        public void Dispose()
        {
            Leaf.Dispose();
            Ca.Dispose();
            Root.Dispose();
        }
    }

    /// <summary>A verdict's status, error and index.</summary>
    /// <param name="v">The verdict.</param>
    /// <returns>The three.</returns>
    private static (int Status, int Error, int Index) Short(Verdict v) => (v.Status, v.Error, v.Index);

    /// <summary>
    /// A version 3 certificate signed by hand (ECDSA with SHA-256): its serialNumber's contents and
    /// its names exactly as given - what .NET's CertificateRequest will not write (a zero or negative
    /// serial, 21 octets of one, an empty issuer).
    /// </summary>
    /// <param name="issuerName">The issuer name written.</param>
    /// <param name="issuerKey">The key that signs.</param>
    /// <param name="subject">Its subject.</param>
    /// <param name="serial">The serialNumber's contents (two's complement, as written).</param>
    /// <param name="extensions">Its extensions.</param>
    /// <param name="key">Its key (default: a new P-256 key) - the issuer's for a self-signed one.</param>
    /// <returns>The certificate, with its key.</returns>
    /// <remarks>Footgun: a key passed in is the certificate's to dispose too (and the caller's, when
    /// it is the issuer's: <see cref="ECDsa"/> takes a second Dispose).</remarks>
    private static Cert HandIssued(X500DistinguishedName issuerName, ECDsa issuerKey, string subject, byte[] serial, X509Extension[] extensions,
        ECDsa? key = null)
    {
        key ??= ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var name = new X500DistinguishedName(subject);
        byte[] algorithm = Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteObjectIdentifier("1.2.840.10045.4.3.2");
            w.PopSequence();
        });
        byte[] tbs = Pki.Der(w =>
        {
            w.PushSequence();
            var version = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            w.PushSequence(version);
            w.WriteInteger(2);
            w.PopSequence(version);
            w.WriteEncodedValue([0x02, (byte)serial.Length, .. serial]);
            w.WriteEncodedValue(algorithm);
            w.WriteEncodedValue(issuerName.RawData);
            w.PushSequence();
            w.WriteUtcTime(Pki.From);
            w.WriteUtcTime(Pki.To);
            w.PopSequence();
            w.WriteEncodedValue(name.RawData);
            w.WriteEncodedValue(key.ExportSubjectPublicKeyInfo());
            var three = new Asn1Tag(TagClass.ContextSpecific, 3, isConstructed: true);
            w.PushSequence(three);
            w.PushSequence();
            foreach (X509Extension extension in extensions)
            {
                w.PushSequence();
                w.WriteObjectIdentifier(extension.Oid!.Value!);
                if (extension.Critical)
                {
                    w.WriteBoolean(true);
                }

                w.WriteOctetString(extension.RawData);
                w.PopSequence();
            }

            w.PopSequence();
            w.PopSequence(three);
            w.PopSequence();
        });
        byte[] signature = issuerKey.SignData(tbs, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        byte[] der = Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteEncodedValue(tbs);
            w.WriteEncodedValue(algorithm);
            w.WriteBitString(signature);
            w.PopSequence();
        });
        return new Cert(der, key, name);
    }

    /// <summary>The next distinct serial number for a hand-signed certificate (two octets, positive).</summary>
    /// <returns>Its contents.</returns>
    private static byte[] NextSerial()
    {
        int n = Interlocked.Increment(ref serials);
        return [(byte)(n >> 8), (byte)n];
    }

    // ---- HTTPASM_PATH_STRICT: RFC 5280's profile -------------------------------------------------------

    /// <summary>
    /// A chain that keeps every rule of the profile validates with HTTPASM_PATH_STRICT and without:
    /// the baseline each refusal below breaks one rule of.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.1-p2#1", "RFC5280-4.2.1.2-p2#1", "RFC5280-4.2.1.1-p2#2")]
    public void ValidatesAChainThatKeepsTheProfile()
    {
        Platform.RequireLinuxX64();
        using var chain = new Chain();
        Assert.Equal((0, None, -1), chain.Validate());
        Assert.Equal((0, None, -1), chain.Validate(0));
    }

    /// <summary>
    /// Each rule of RFC 5280's profile broken by one certificate - the end entity (index 0), the CA
    /// (1) or the anchor (2) - refuses the path with HTTPASM_PATH_ERROR_PROFILE named by that
    /// certificate under HTTPASM_PATH_STRICT; without the flag the same chain validates (or, where a
    /// rule of 6.1 itself is broken too, fails as 6.1 has it: a CA's keyUsage without keyCertSign).
    /// The rules: the key identifiers present (4.2.1.1: authorityKeyIdentifier's keyIdentifier in
    /// every certificate but a self-issued one; 4.2.1.2: subjectKeyIdentifier in every CA) and never
    /// critical; keyUsage in a certificate that issues (4.2.1.3); basicConstraints present and
    /// critical in one (4.2.1.9); keyCertSign and a pathLenConstraint only with cA, the second only
    /// beside keyCertSign (4.2.1.9); nameConstraints in a CA alone, critical, its dNSName bases domain
    /// names - no leading or trailing "." (4.2.1.10); policyConstraints and inhibitAnyPolicy critical
    /// (4.2.1.11, 4.2.1.14); subjectDirectoryAttributes, freshestCRL, authorityInfoAccess and
    /// subjectInfoAccess never critical (4.2.1.8, 4.2.1.15, 4.2.2.1, 4.2.2.2). And two certificates
    /// the rules take: a CA's certificate as the end entity, its pathLenConstraint with no keyUsage
    /// at all, and a dNSName base of no octets (every name).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.1-p2#1", "RFC5280-4.2.1.2-p2#1", "RFC5280-4.2.1.9-p4#1", "RFC5280-4.2.1.9-p5",
        "RFC5280-4.2.1.9-p2#1", "RFC5280-4.2.1.10-p1#1", "RFC5280-4.2.1.10-p3#1", "RFC5280-4.2.1.1-p5", "RFC5280-4.2.1.2-p10",
        "RFC5280-4.2.1.3-p2#1", "RFC5280-4.2.1.3-p11", "RFC5280-4.2.1.8-p1", "RFC5280-4.2.1.9-p4#2", "RFC5280-4.2.1.11-p6",
        "RFC5280-4.2.1.14-p2", "RFC5280-4.2.1.15-p1", "RFC5280-4.2.2.1-p1", "RFC5280-4.2.2.2-p1")]
    public void HoldsEachCertificateToTheProfile()
    {
        Platform.RequireLinuxX64();
        byte[] Sequence(Action<AsnWriter> write) => Pki.Der(w =>
        {
            w.PushSequence();
            write(w);
            w.PopSequence();
        });

        // a subjectInfoAccess (caRepository at a URI), a freshestCRL (one distribution point), a
        // subjectDirectoryAttributes (one attribute): each well formed, so only its criticality counts
        var uri = new Asn1Tag(TagClass.ContextSpecific, 6);
        byte[] sia = Sequence(w =>
        {
            w.PushSequence();
            w.WriteObjectIdentifier("1.3.6.1.5.5.7.48.5");
            w.WriteCharacterString(UniversalTagNumber.IA5String, "http://example.com/ca/", uri);
            w.PopSequence();
        });
        byte[] freshest = CertificateRevocationListBuilder.BuildCrlDistributionPointExtension(["http://example.com/delta.crl"]).RawData;
        byte[] sda = Sequence(w =>
        {
            w.PushSequence();
            w.WriteObjectIdentifier("2.5.4.12");                        // title
            w.PushSetOf();
            w.WriteCharacterString(UniversalTagNumber.UTF8String, "Officer");
            w.PopSetOf();
            w.PopSequence();
        });
        X509Extension Raw(string oid, byte[] value) => new(new Oid(oid), value, true);
        X509Extension NameConstraints(string dnsBase, bool critical = true) => Critical(Pki.NameConstraints([Gn.Dns(dnsBase)]), critical);
        (string Rule, X509Extension[]? Root, X509Extension[]? Ca, X509Extension[]? Leaf, int Index, int DefaultError)[] cases =
        [
            ("the leaf without an authorityKeyIdentifier", null, null, [Names()], 0, None),
            ("the leaf's authorityKeyIdentifier without its keyIdentifier", null, null,
                [X509AuthorityKeyIdentifierExtension.CreateFromIssuerNameAndSerialNumber(new X500DistinguishedName("CN=Profile Root"), [0x01]), Names()], 0, None),
            ("a critical authorityKeyIdentifier", null, null, [Aki(CaId, true), Names()], 0, None),
            ("the CA without an authorityKeyIdentifier", null, [Basic(true), CaUsage(), Ski(CaId)], null, 1, None),
            ("the CA without a subjectKeyIdentifier", null, [Basic(true), CaUsage(), Aki(RootId)], null, 1, None),
            ("a critical subjectKeyIdentifier", null, [Basic(true), CaUsage(), Ski(CaId, true), Aki(RootId)], null, 1, None),
            ("the root without a subjectKeyIdentifier", [Basic(true), CaUsage()], null, null, 2, None),
            ("a critical subjectKeyIdentifier in the root", [Basic(true), CaUsage(), Ski(RootId, true)], null, null, 2, None),
            ("the leaf a CA without a subjectKeyIdentifier", null, null, [Aki(CaId), Names(), Basic(true)], 0, None),
            ("the CA without keyUsage", null, [Basic(true), Ski(CaId), Aki(RootId)], null, 1, None),
            ("the root without keyUsage", [Basic(true), Ski(RootId)], null, null, 2, None),
            ("the CA's basicConstraints not critical", null, [Basic(true, false), CaUsage(), Ski(CaId), Aki(RootId)], null, 1, None),
            ("the root without basicConstraints", [CaUsage(), Ski(RootId)], null, null, 2, None),
            ("the root's basicConstraints not critical", [Basic(true, false), CaUsage(), Ski(RootId)], null, null, 2, None),
            ("keyCertSign in the leaf", null, null,
                [Aki(CaId), Names(), Usage(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign)], 0, None),
            ("a pathLenConstraint without cA", null, null, [Aki(CaId), Names(), Basic(false, true, 0)], 0, None),
            ("a pathLenConstraint beside keyUsage without keyCertSign", null,
                [Basic(true, true, 0), Usage(X509KeyUsageFlags.CrlSign), Ski(CaId), Aki(RootId)], null, 1, KeyUsageError),
            ("nameConstraints in the leaf", null, null, [Aki(CaId), Names(), NameConstraints("example.com")], 0, None),
            ("nameConstraints not critical", null, [.. CaExtensions(), NameConstraints("example.com", false)], null, 1, None),
            ("a dNSName base with a leading dot", null, [.. CaExtensions(), NameConstraints(".example.com")], null, 1, None),
            ("a dNSName base with a trailing dot", null, [.. CaExtensions(), NameConstraints("example.com.")], null, 1, None),
            ("a dNSName base of a dot alone", null, [.. CaExtensions(), Critical(Pki.NameConstraints(null, [Gn.Dns(".")]))], null, 1, None),
            ("policyConstraints not critical", null, [.. CaExtensions(), Critical(Pki.PolicyConstraints(5, 5), false)], null, 1, None),
            ("inhibitAnyPolicy not critical", null, [.. CaExtensions(), Critical(Pki.InhibitAnyPolicy(5), false)], null, 1, None),
            ("a critical authorityInfoAccess", null, null,
                [Aki(CaId), Names(), new X509AuthorityInformationAccessExtension(["http://ocsp.example.com/"], null, critical: true)], 0, None),
            ("a critical subjectInfoAccess", null, null, [Aki(CaId), Names(), Raw("1.3.6.1.5.5.7.1.11", sia)], 0, None),
            ("a critical freshestCRL", null, null, [Aki(CaId), Names(), Raw("2.5.29.46", freshest)], 0, None),
            ("a critical subjectDirectoryAttributes", null, null, [Aki(CaId), Names(), Raw("2.5.29.9", sda)], 0, None),
        ];
        foreach ((string rule, X509Extension[]? root, X509Extension[]? ca, X509Extension[]? leaf, int index, int defaultError) in cases)
        {
            using var chain = new Chain(root, ca, leaf);
            Assert.True((-1, ProfileError, index) == chain.Validate(), $"{rule}: {chain.Validate()}");
            (int, int, int) plain = defaultError == None ? (0, None, -1) : (-1, defaultError, index);
            Assert.True(plain == chain.Validate(0), $"{rule}, without STRICT: {chain.Validate(0)}");
        }

        // and what the rules leave alone: a CA's certificate as the end entity, a pathLenConstraint
        // beside cA and no keyUsage at all (4.2.1.9 asks keyCertSign beside it only where keyUsage
        // is; a certificate that issues nothing owes no keyUsage); a dNSName base of no octets
        // (every name: no domain name to judge)
        using (var leafCa = new Chain(leaf: [Aki(CaId), Names(), Basic(true, true, 0), Ski([.. Enumerable.Repeat((byte)0x03, 20)])]))
        {
            Assert.Equal((0, None, -1), leafCa.Validate());
        }

        using (var everyName = new Chain(ca: [.. CaExtensions(), Critical(Pki.NameConstraints([Gn.Dns("")]))]))
        {
            Assert.Equal((0, None, -1), everyName.Validate());
        }
    }

    /// <summary>
    /// The names a certificate carries, under the profile: a CA with an empty subject (4.1.2.6: a CA's
    /// subject MUST be populated) - the CA named, before anything below it is read; without the flag
    /// the certificate below it fails instead, its empty issuer being the reader's own refusal
    /// (4.1.2.4: httpasm_certificate_read's MALFORMED, with or without HTTPASM_PATH_STRICT); an end
    /// entity with an empty subject beside a subjectAltName that is not critical, or none (4.2.1.6),
    /// refused - and taken beside a critical one; and a CA whose subject is empty beside a critical
    /// subjectAltName refused all the same, as an anchor - the anchor named, before what it issued
    /// is read (the rule apart from 4.2.1.6's: a CA's subject is populated, whatever else names it).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.1.2.6-p1#2", "RFC5280-4.2.1.6-p3#3", "RFC5280-4.1.2.4-p1", "RFC5280-4.1.2.6-p1#1",
        "RFC5280-4.1.2.6-p1#5", "RFC5280-4.2.1.6-p3#2")]
    public void HoldsTheNamesToTheProfile()
    {
        Platform.RequireLinuxX64();
        using (var chain = new Chain(caSubject: ""))
        {
            Assert.Equal((-1, ProfileError, 1), chain.Validate());
            Assert.Equal((-1, 1, 0), chain.Validate(0));                    // MALFORMED: the leaf's empty issuer
        }

        using (var chain = new Chain(leafSubject: ""))
        {
            Assert.Equal((-1, ProfileError, 0), chain.Validate());
            Assert.Equal((0, None, -1), chain.Validate(0));
        }

        using (var chain = new Chain(leaf: [Aki(CaId)], leafSubject: ""))
        {
            Assert.Equal((-1, ProfileError, 0), chain.Validate());
        }

        using (var chain = new Chain(leaf: [Aki(CaId), Critical(Names())], leafSubject: ""))
        {
            Assert.Equal((0, None, -1), chain.Validate());
        }

        // a CA that names itself only in a critical subjectAltName, its subject empty: a critical
        // subjectAltName excuses an end entity's empty subject, never a CA's. As an anchor (issued
        // by another root - an empty issuer is the reader's MALFORMED, so it cannot be
        // self-signed) it is refused under the profile as the anchor, before the certificate it
        // issued, whose issuer is empty, is read; without the flag that certificate fails the reader
        using Cert other = Pki.SelfSigned("CN=Other Root", RootExtensions());
        using Cert nameless = other.Issue("", [Basic(true), CaUsage(), Ski(CaId), Aki(RootId), Critical(Pki.SubjectAltName(Gn.Dns("ca.example.com")))]);
        using Cert issued = nameless.Issue("CN=leaf", LeafExtensions());
        Assert.Equal((-1, ProfileError, 1), Short(Pki.Validate(nameless.Der, [issued.Der], flags: Strict)));
        Assert.Equal((-1, 1, 0), Short(Pki.Validate(nameless.Der, [issued.Der])));
    }

    /// <summary>
    /// The serialNumber under the profile (4.1.2.2: a positive integer of 20 octets at most): zero,
    /// negative, and 21 octets are refused - each on the certificate that carries it; 20 octets, and
    /// one octet, are taken. Without HTTPASM_PATH_STRICT every one of them validates (4.1.2.2:
    /// certificate users SHOULD be prepared to handle such certificates gracefully).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.1.2.2-p1#1", "RFC5280-4.1.2.2-p2#1", "RFC5280-4.1.2.2-p2#2", "RFC5280-4.1.2.2-p1#3",
        "RFC5280-4.1.2.2-p3", "RFC5280-B-p1#1", "RFC5280-B-p1#2", "RFC5280-B-p2#1", "RFC5280-B-p2#2")]
    public void HoldsTheSerialNumberToTheProfile()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.SelfSigned("CN=Serial Root", RootExtensions());
        (byte[] Serial, bool Taken)[] cases =
        [
            ([0x00], false), ([0x80], false), ([0xFF, 0x01], false), ([.. Enumerable.Repeat((byte)0x01, 21)], false),
            ([.. Enumerable.Repeat((byte)0x01, 20)], true), ([0x01], true), ([0x00, 0x80], true),
        ];
        foreach ((byte[] serial, bool taken) in cases)
        {
            using Cert leaf = HandIssued(root.Name, root.Key, "CN=leaf", serial, [Aki(RootId), Names()]);
            var expected = taken ? (0, None, -1) : (-1, ProfileError, 0);
            Assert.True(expected == Short(Pki.Validate(root.Der, [leaf.Der], flags: Strict)), $"serial {Convert.ToHexString(serial)}");
            Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [leaf.Der])));
        }
    }

    /// <summary>
    /// The anchor is trusted as given (RFC 5280 6.1.1 (d)): under the profile its serialNumber and
    /// its authorityKeyIdentifier are not judged - neither has a part in validating with it, and an
    /// anchor is revoked by its removal, never by serial. A cross-signed anchor without an
    /// authorityKeyIdentifier (x509-limbo's cve-2024-0567 trusts one) and a root whose serial is 0
    /// (Starfield Root G2, x509-limbo's online::fastly.com) validate under HTTPASM_PATH_STRICT; the
    /// rest of the profile still holds the anchor - a critical authorityKeyIdentifier on it is
    /// refused, named by the anchor (the path's count).
    /// </summary>
    [Fact]
    public void TakesTheAnchorsSerialAndKeyIdentifierAsGiven()
    {
        Platform.RequireLinuxX64();
        using Cert other = Pki.SelfSigned("CN=Other Root", RootExtensions());
        using Cert crossed = other.Issue("CN=Profile Root", RootExtensions());
        using Cert leaf = crossed.Issue("CN=leaf", [Aki(RootId), Names()]);
        Assert.Equal((0, None, -1), Short(Pki.Validate(crossed.Der, [leaf.Der], flags: Strict)));

        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootName = new X500DistinguishedName("CN=Serial Zero Root");
        using Cert zero = HandIssued(rootName, rootKey, "CN=Serial Zero Root", [0x00], RootExtensions(), rootKey);
        using Cert under = HandIssued(rootName, rootKey, "CN=leaf", NextSerial(), [Aki(RootId), Names()]);
        Assert.Equal((0, None, -1), Short(Pki.Validate(zero.Der, [under.Der], flags: Strict)));

        using Cert critical = Pki.SelfSigned("CN=Profile Root", [.. RootExtensions(), Aki(RootId, true)]);
        using Cert below = critical.Issue("CN=leaf", [Aki(RootId), Names()]);
        Assert.Equal((-1, ProfileError, 1), Short(Pki.Validate(critical.Der, [below.Der], flags: Strict)));
    }

    // ---- keys ------------------------------------------------------------------------------------------

    /// <summary>A certificate with an RSA key, signed by an RSA issuer (PKCS #1 v1.5, SHA-256).</summary>
    /// <param name="subject">Its subject.</param>
    /// <param name="key">Its key.</param>
    /// <param name="issuer">The issuer's name.</param>
    /// <param name="issuerKey">The key that signs.</param>
    /// <param name="extensions">Its extensions.</param>
    /// <returns>Its DER.</returns>
    private static byte[] RsaIssued(string subject, RSA key, string issuer, RSA issuerKey, X509Extension[] extensions)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        foreach (X509Extension extension in extensions)
        {
            request.CertificateExtensions.Add(extension);
        }

        using X509Certificate2 made = request.Create(new X500DistinguishedName(issuer), X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1),
            Pki.From, Pki.To, NextSerial());
        return made.RawData;
    }

    /// <summary>
    /// No RSA key under 2048 bits serves a path (M3 6g; x509-limbo's forbidden-weak-rsa-key-in-root
    /// and forbidden-weak-rsa-in-leaf): an anchor's 1024-bit key - refused before anything it signs
    /// is read, named by the anchor (the path's count), as given or not; a CA's - named by the CA,
    /// read when it becomes the working key; an end entity's - named by the end entity at the
    /// wrap-up. 2048 bits everywhere validates, and so does an id-RSASSA-PSS key of 2048 bits (a
    /// self-signed certificate trusted as itself), while an id-RSASSA-PSS key of 1024 bits in an end
    /// entity is KEY: both of the key's kinds are held to the same bound.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1.3-p2")]
    public void RefusesRsaKeysUnderTwoThousandFortyEightBits()
    {
        Platform.RequireLinuxX64();
        using RSA weak = RSA.Create(1024);
        using RSA root = RSA.Create(2048);
        using RSA ca = RSA.Create(2048);
        using RSA leaf = RSA.Create(2048);
        X509Extension[] caExtensions = [Basic(true), CaUsage()];
        byte[] weakRoot = RsaIssued("CN=Weak Root", weak, "CN=Weak Root", weak, caExtensions);
        byte[] underWeak = RsaIssued("CN=leaf", leaf, "CN=Weak Root", weak, []);
        Assert.Equal((-1, KeyError, 1), Short(Pki.Validate(weakRoot, [underWeak])));
        Assert.Equal((-1, KeyError, 1), Short(Pki.Validate(weakRoot, [underWeak], flags: AnchorAsGiven)));

        byte[] goodRoot = RsaIssued("CN=Root", root, "CN=Root", root, caExtensions);
        byte[] weakCa = RsaIssued("CN=Weak CA", weak, "CN=Root", root, caExtensions);
        byte[] underWeakCa = RsaIssued("CN=leaf", leaf, "CN=Weak CA", weak, []);
        Assert.Equal((-1, KeyError, 1), Short(Pki.Validate(goodRoot, [underWeakCa, weakCa])));

        byte[] goodCa = RsaIssued("CN=CA", ca, "CN=Root", root, caExtensions);
        byte[] weakLeaf = RsaIssued("CN=leaf", weak, "CN=CA", ca, []);
        Assert.Equal((-1, KeyError, 0), Short(Pki.Validate(goodRoot, [weakLeaf, goodCa])));
        byte[] goodLeaf = RsaIssued("CN=leaf", leaf, "CN=CA", ca, []);
        Assert.Equal((0, None, -1), Short(Pki.Validate(goodRoot, [goodLeaf, goodCa])));

        // an id-RSASSA-PSS key of 1024 bits (the key's other kind, its parameters absent: any PSS)
        // in the end entity: KEY there, as an rsaEncryption key of that size is - the bound holds
        // both kinds
        // (.NET's PublicKey by its full name: the tests' own PublicKey is the library's struct)
        var pssWeak = new System.Security.Cryptography.X509Certificates.PublicKey(
            new Oid("1.2.840.113549.1.1.10"), null, new AsnEncodedData(weak.ExportRSAPublicKey()));
        var pssRequest = new CertificateRequest(new X500DistinguishedName("CN=leaf"), pssWeak, HashAlgorithmName.SHA256);
        using (X509Certificate2 pssLeaf = pssRequest.Create(new X500DistinguishedName("CN=CA"),
            X509SignatureGenerator.CreateForRSA(ca, RSASignaturePadding.Pkcs1), Pki.From, Pki.To, NextSerial()))
        {
            Assert.Equal((-1, KeyError, 0), Short(Pki.Validate(goodRoot, [pssLeaf.RawData, goodCa])));
        }

        byte[] pss = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "data", "certsig", "rsapss-sha256.crt"));
        byte[] pssDer = Convert.FromBase64String(string.Concat(Encoding.ASCII.GetString(pss).Split('\n')
            .Where(line => line.Length > 0 && !line.StartsWith("-----", StringComparison.Ordinal)).Select(line => line.Trim())));
        using X509Certificate2 parsed = X509CertificateLoader.LoadCertificate(pssDer);
        long within = new DateTimeOffset(parsed.NotBefore.ToUniversalTime()).ToUnixTimeSeconds() + 60;   // inside its own validity
        Assert.Equal((0, None, -1), Short(Pki.Validate(pssDer, [pssDer], time: within)));
    }

    // ---- names under constraints -------------------------------------------------------------------------

    /// <summary>A leaf under a CA whose name constraints are given (both under a root that keeps the profile), validated.</summary>
    /// <param name="nameConstraints">The CA's nameConstraints.</param>
    /// <param name="subject">The leaf's subject.</param>
    /// <param name="leafExtensions">The leaf's extensions.</param>
    /// <returns>Status, error and index.</returns>
    private static (int Status, int Error, int Index) Constrained(X509Extension nameConstraints, string subject, params X509Extension[] leafExtensions)
    {
        using Cert root = Pki.Root("CN=Names Root");
        using Cert ca = root.IssueCa("CN=Names CA", nameConstraints);
        using Cert leaf = ca.Issue(subject, leafExtensions);
        return Short(Pki.Validate(root, leaf, ca));
    }

    /// <summary>
    /// A dNSName under dNSName constraints is held to RFC 1034/1123's preferred syntax with RFC 9525's
    /// wildcard - the syntax 6e's identity check reads names by - and an absolute name's trailing "."
    /// is left out as that check leaves it out. Before 6g a name "bar.example.com." stood outside an
    /// excluded "bar.example.com" (its octets compared as written) while identity matching took it
    /// for that very name: a CA's exclusion bypassed by one dot. Now it is inside, and a name that is
    /// no name (".example.com", "a..example.com", "x_y.example.com", "*.com", an all-digit top label)
    /// is refused under either list (no subtree can say where it lies); an absolute name within a
    /// permitted base is taken; a name of no constrained form is not judged at all.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p1#2", "RFC5280-4.2.1.6-p6#2")]
    public unsafe void HoldsDomainNamesUnderConstraintsToTheirSyntax()
    {
        Platform.RequireLinuxX64();
        X509Extension excluded = Pki.NameConstraints(null, [Gn.Dns("bar.example.com")]);
        X509Extension permitted = Pki.NameConstraints([Gn.Dns("example.com")]);
        Assert.Equal((-1, NameError, 0), Constrained(excluded, "CN=leaf", Pki.SubjectAltName(Gn.Dns("bar.example.com."))));
        Assert.Equal((-1, NameError, 0), Constrained(excluded, "CN=leaf", Pki.SubjectAltName(Gn.Dns("BAR.example.com."))));
        Assert.Equal((0, None, -1), Constrained(excluded, "CN=leaf", Pki.SubjectAltName(Gn.Dns("foo.example.com."))));

        // the identity check takes that name for the excluded one: the two must judge one name
        using (Cert any = Pki.Root("CN=Any"))
        using (Cert leaf = any.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns("bar.example.com."))))
        {
            Certificate certificate;
            X509Extensions extensions;
            byte[] reference = Encoding.ASCII.GetBytes("bar.example.com");
            fixed (byte* d = leaf.Der)
            fixed (byte* r = reference)
            {
                Assert.Equal(0, Native.CertificateRead(&certificate, d, (nuint)leaf.Der.Length));
                Assert.Equal(0, Native.CertificateExtensions(&extensions, &certificate));
                Assert.Equal(1, Native.IdentityDns(&extensions, r, (nuint)reference.Length));
            }
        }

        // (an empty dNSName never gets here: RFC 5280 4.2.1.6 has no empty GeneralName in a
        // subjectAltName, and the reader refuses one - MALFORMED, the certificate's)
        Assert.Equal((-1, 1, 0), Constrained(permitted, "CN=leaf", Pki.SubjectAltName(Gn.Dns(""))));
        foreach (string name in new[] { ".example.com", "a..example.com", "x_y.example.com", "*.com", "www.example.123", "f*.example.com", "-a.example.com" })
        {
            (int, int, int) underPermitted = Constrained(permitted, "CN=leaf", Pki.SubjectAltName(Gn.Dns(name)));
            Assert.True((-1, NameError, 0) == underPermitted, $"permitted, \"{name}\": {underPermitted}");
            (int, int, int) underExcluded = Constrained(excluded, "CN=leaf", Pki.SubjectAltName(Gn.Dns(name)));
            Assert.True((-1, NameError, 0) == underExcluded, $"excluded, \"{name}\": {underExcluded}");
        }

        Assert.Equal((0, None, -1), Constrained(permitted, "CN=leaf", Pki.SubjectAltName(Gn.Dns("www.example.com."))));
        Assert.Equal((0, None, -1), Constrained(permitted, "CN=leaf", Pki.SubjectAltName(Gn.Dns("*.example.com"))));
        Assert.Equal((0, None, -1), Constrained(Pki.NameConstraints([Gn.Email("example.com")]), "CN=leaf", Pki.SubjectAltName(Gn.Dns(".example.com"))));
    }

    /// <summary>
    /// An rfc822Name under rfc822Name constraints is held to RFC 5321 4.1.2's Mailbox: a Dot-string
    /// or a Quoted-string local part of 64 octets at most, "@", and a domain name (no wildcard) or an
    /// address-literal. A malformed name - "invalid@address@example.com", whose last "@" would
    /// otherwise put it at example.com (x509-limbo's nc-permits-invalid-email-san), a Quoted-string
    /// holding a control octet or DEL, octets after the closing quote, an address-literal empty or
    /// without its "]" - is refused under a permitted and under an excluded base alike (octets past
    /// ASCII never get there: the readers refuse an IA5String that is not ASCII, in a
    /// subjectAltName and in a subject's emailAddress); a well-formed one is compared as before
    /// (a quoted local part may hold an "@"; a literal host lies in no host's base, and outside an
    /// excluded one). A subject's emailAddress attribute, the rfc822Name of a certificate without a
    /// subjectAltName, is held the same way.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p7", "RFC5280-4.2.1.6-p4")]
    public void HoldsMailboxesUnderConstraintsToTheirSyntax()
    {
        Platform.RequireLinuxX64();
        X509Extension permitted = Pki.NameConstraints([Gn.Email("example.com")]);
        X509Extension excluded = Pki.NameConstraints(null, [Gn.Email("bad.example")]);
        string local64 = new('a', 64);
        string local65 = new('a', 65);
        foreach (string name in new[]
        {
            "invalid@address@example.com", "user", "user@", "@example.com", ".user@example.com", "us..er@example.com", "user.@example.com",
            "\"unterminated@example.com", "\"quoted\"x@example.com", "us er@example.com", "user@ex ample.com", "user@1.2.3.4",
            "user@*.example.com", "user@example.com.", local65 + "@example.com", "us\u0001er@example.com", "user@[1",
            // a Quoted-string's octets: a control octet or DEL inside it; octets after its closing
            // quote and no "@" at all (the rest read as a domain would be one); an address-literal
            // empty, or without its "]"
            "\"us\u0001er\"@example.com", "\"us\u007Fer\"@example.com", "\"quoted\"xexample.com", "user@[]", "user@[192.0.2.1",
            // a Quoted-string that ends on a backslash; one that ends the name
            "\"a\\", "\"quoted\"",
        })
        {
            (int, int, int) underPermitted = Constrained(permitted, "CN=leaf", Pki.SubjectAltName(Gn.Email(name)));
            Assert.True((-1, NameError, 0) == underPermitted, $"permitted, \"{name}\": {underPermitted}");
            (int, int, int) underExcluded = Constrained(excluded, "CN=leaf", Pki.SubjectAltName(Gn.Email(name)));
            Assert.True((-1, NameError, 0) == underExcluded, $"excluded, \"{name}\": {underExcluded}");
        }

        // a local part's octets past ASCII, every one of them, in a Dot-string and in a
        // Quoted-string: RFC 5321's Mailbox is ASCII (an internationalized mailbox is an otherName,
        // SmtpUTF8Mailbox, which rfc822Name constraints govern and the library does not compare:
        // NAME_FORM). They never reach the Mailbox rule: an IA5String is ASCII, and the readers
        // refuse one that is not - a subjectAltName's (httpasm_certificate_extensions) and a
        // subject's emailAddress (httpasm_certificate_read) alike: MALFORMED, the certificate's
        using Cert root = Pki.Root("CN=Mailbox Root");
        using Cert ca = root.IssueCa("CN=Mailbox CA", excluded);
        for (int octet = 0x80; octet <= 0xFF; octet++)
        {
            byte[] dot = [(byte)'u', (byte)octet, (byte)'r', .. "@example.com"u8];
            byte[] quoted = [(byte)'"', (byte)'u', (byte)octet, (byte)'"', .. "@example.com"u8];
            using (Cert sanLeaf = ca.Issue("CN=leaf", [Pki.SubjectAltName(new Gn(1, dot))]))
            {
                (int, int, int) read = Short(Pki.Validate(root, sanLeaf, ca));
                Assert.True((-1, 1, 0) == read, $"subjectAltName, octet {octet:X2}: {read}");
            }

            foreach (byte[] name in new[] { dot, quoted })
            {
                var subject = new X500DistinguishedName(Pki.Der(w =>
                {
                    w.PushSequence();
                    w.PushSetOf();
                    w.PushSequence();
                    w.WriteObjectIdentifier("1.2.840.113549.1.9.1");     // emailAddress
                    // an IA5String of the octets as they are (AsnWriter checks an IA5String's
                    // characters, so its TLV is written whole: tag 22, a short length)
                    w.WriteEncodedValue([0x16, (byte)name.Length, .. name]);
                    w.PopSequence();
                    w.PopSetOf();
                    w.PopSequence();
                }));
                using Cert leaf = ca.Issue("CN=unused", [], subjectName: subject);
                (int, int, int) verdict = Short(Pki.Validate(root, leaf, ca));
                Assert.True((-1, 1, 0) == verdict, $"emailAddress, octet {octet:X2}: {verdict}");
            }
        }

        foreach (string name in new[] { "user@example.com", "first.last+tag@example.com", "\"quoted@at\"@example.com", "\"a\\\"b\"@example.com", local64 + "@example.com" })
        {
            Assert.True((0, None, -1) == Constrained(permitted, "CN=leaf", Pki.SubjectAltName(Gn.Email(name))), $"permitted, \"{name}\"");
        }

        Assert.Equal((-1, NameError, 0), Constrained(permitted, "CN=leaf", Pki.SubjectAltName(Gn.Email("user@[192.0.2.1]"))));
        Assert.Equal((0, None, -1), Constrained(excluded, "CN=leaf", Pki.SubjectAltName(Gn.Email("user@[192.0.2.1]"))));
        Assert.Equal((-1, NameError, 0), Constrained(permitted, "CN=leaf, E=invalid@address@example.com"));
        Assert.Equal((0, None, -1), Constrained(permitted, "CN=leaf, E=user@example.com"));

        // no octets: in a subjectAltName the reader's refusal (no empty GeneralName, 4.2.1.6:
        // MALFORMED); as a subject's emailAddress, an IA5String of no characters, no mailbox: NAME
        Assert.Equal((-1, 1, 0), Constrained(permitted, "CN=leaf", Pki.SubjectAltName(Gn.Email(""))));
        var emptyMail = new X500DistinguishedName(Pki.Der(w =>
        {
            w.PushSequence();
            w.PushSetOf();
            w.PushSequence();
            w.WriteObjectIdentifier("1.2.840.113549.1.9.1");             // emailAddress
            w.WriteEncodedValue([0x16, 0x00]);                          // an IA5String of no octets
            w.PopSequence();
            w.PopSetOf();
            w.PopSequence();
        }));
        using (Cert mailRoot = Pki.Root("CN=Mailbox Root"))
        using (Cert mailCa = mailRoot.IssueCa("CN=Mailbox CA", excluded))
        using (Cert emptyLeaf = mailCa.Issue("CN=unused", [], subjectName: emptyMail))
        {
            (int, int, int) verdict = Short(Pki.Validate(mailRoot, emptyLeaf, mailCa));
            Assert.True((-1, NameError, 0) == verdict, $"an empty emailAddress: {verdict}");
        }
    }

    // ---- the work under name constraints ---------------------------------------------------------------

    /// <summary>
    /// The walk under name constraints is charged before it runs (6g; OpenSSL's NAME_CONSTRAINTS_check
    /// rule): a certificate's names - its subject, each of the subject's attributes, each
    /// subjectAltName entry - times a CA's subtrees, permitted and excluded, summed over the path, at
    /// most 2^20, else HTTPASM_PATH_ERROR_WORK at once, before any comparison. A leaf of 1,022
    /// dNSNames ("CN=leaf": 1,024 names in all) under a CA of one dNSName base among 1,023 URI ones
    /// (1,024 subtrees) is exactly 2^20 pairs and validates - though only 1,022 comparisons are made,
    /// each name walks every subtree, which 6c's count of comparisons alone never bounded; one URI
    /// subtree more is WORK, named by the leaf, and so is that count of subtrees in the excluded
    /// list (both lists count, every form, as OpenSSL counts them). And the charges add up over
    /// the CAs above a certificate: two CAs of 600 subtrees each, under 2^20 alone with the leaf's
    /// 1,024 names, pass it together.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1-p14")]
    public void ChargesTheNameWalkBeforeItRuns()
    {
        Platform.RequireLinuxX64();
        Gn[] Uris(int count) => [.. Enumerable.Range(0, count).Select(i => Gn.Uri($"u{i}.example.org"))];
        Gn[] names = [.. Enumerable.Range(0, 1022).Select(i => Gn.Dns($"h{i}.example.com"))];
        using Cert root = Pki.Root("CN=Walk Root");
        using (Cert ca = root.IssueCa("CN=Walk CA", Pki.NameConstraints([.. Uris(1023), Gn.Dns("example.com")])))
        using (Cert leaf = ca.Issue("CN=leaf", [Pki.SubjectAltName(names)]))
        {
            Assert.Equal((0, None, -1), Short(Pki.Validate(root, leaf, ca)));
        }

        using (Cert ca = root.IssueCa("CN=Walk CA", Pki.NameConstraints([.. Uris(1024), Gn.Dns("example.com")])))
        using (Cert leaf = ca.Issue("CN=leaf", [Pki.SubjectAltName(names)]))
        {
            Assert.Equal((-1, WorkError, 0), Short(Pki.Validate(root, leaf, ca)));
        }

        // the excluded subtrees count as the permitted ones do (OpenSSL's count: both lists, every
        // form) - though no dNSName here would walk the URI ones
        using (Cert ca = root.IssueCa("CN=Walk CA", Pki.NameConstraints([Gn.Dns("example.com")], Uris(1024))))
        using (Cert leaf = ca.Issue("CN=leaf", [Pki.SubjectAltName(names)]))
        {
            Assert.Equal((-1, WorkError, 0), Short(Pki.Validate(root, leaf, ca)));
        }

        // the charges add up: under one CA of 600 subtrees, 1,024 x 600 = 614,400 pairs; under two
        // such CAs, 1,228,800 (and the lower CA's own two names under the upper's 600)
        X509Extension six = Pki.NameConstraints([.. Uris(599), Gn.Dns("example.com")]);
        using (Cert alone = root.IssueCa("CN=Lower CA", six))
        using (Cert leaf = alone.Issue("CN=leaf", [Pki.SubjectAltName(names)]))
        {
            Assert.Equal((0, None, -1), Short(Pki.Validate(root, leaf, alone)));
        }

        using Cert upper = root.IssueCa("CN=Upper CA", six);
        using Cert lower = upper.IssueCa("CN=Lower CA", six);
        using Cert under = lower.Issue("CN=leaf", [Pki.SubjectAltName(names)]);
        Assert.Equal((-1, WorkError, 0), Short(Pki.Validate(root, under, lower, upper)));
    }

    // ---- HTTPASM_PATH_DEPTH ---------------------------------------------------------------------------

    /// <summary>
    /// HTTPASM_PATH_DEPTH bounds the logical intermediates (OpenSSL's verify depth; x509-limbo's
    /// max_chain_depth): a path of one intermediate is HTTPASM_PATH_ERROR_LENGTH (index -1, the path)
    /// under a depth of 0 and valid under 1; of two, LENGTH under 1 and valid under 2; a
    /// self-issued certificate - a key rollover's, the CA's name over a new key - counts none, so a
    /// path of the CA and its rollover is valid under 1 (x509-limbo's max-chain-depth-1-self-issued);
    /// the depth is read only with the flag. Path building keeps to it: from [leaf, CA] with only
    /// the root trusted, depth 0 answers LENGTH (the one path refused); with the CA trusted too,
    /// depth 0 finds the path [leaf] to the CA - the search goes on past a path the bound refuses.
    /// </summary>
    [Fact]
    public void BoundsTheIntermediates()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Depth Root");
        using Cert ca = root.IssueCa("CN=Depth CA");
        using Cert lower = ca.IssueCa("CN=Depth Lower CA");
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        using Cert deep = lower.IssueLeaf("CN=deep leaf");
        Assert.Equal((-1, LengthError, -1), Short(Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: Depth, depth: 0)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: Depth, depth: 1)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [leaf.Der, ca.Der], depth: 0)));
        Assert.Equal((-1, LengthError, -1), Short(Pki.Validate(root.Der, [deep.Der, lower.Der, ca.Der], flags: Depth, depth: 1)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [deep.Der, lower.Der, ca.Der], flags: Depth, depth: 2)));
        using Cert rollover = ca.Issue("CN=Depth CA", Pki.CaExtensions());       // self-issued: the CA's name, a new key
        using Cert rolled = rollover.IssueLeaf("CN=rolled leaf");
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [rolled.Der, rollover.Der, ca.Der], flags: Depth, depth: 1)));
        Assert.Equal((-1, LengthError, -1), Short(Pki.Validate(root.Der, [rolled.Der, rollover.Der, ca.Der], flags: Depth, depth: 0)));

        Built far = Pki.Build([root.Der], [leaf.Der, ca.Der], flags: Depth, depth: 0);
        Assert.Equal((-1, LengthError), (far.Status, far.Error));
        Built near = Pki.Build([root.Der, ca.Der], [leaf.Der, ca.Der], flags: Depth, depth: 0);
        Assert.Equal((0, "0", 1), (near.Status, near.Path, near.Anchor));
        Built open = Pki.Build([root.Der], [leaf.Der, ca.Der], flags: Depth, depth: 1);
        Assert.Equal((0, "0 1"), (open.Status, open.Path));
    }
}
