using System.Formats.Asn1;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M3 step 4b: a certificate's extensions (RFC 5280 4.2; asn1/x509ext.asm) - every extension
/// the profile defines, read and checked, the readers of the structures inside them, RFC 9608's
/// noRevAvail rules and RFC 9925's unsigned certificates. Certificates come from .NET's own
/// builder (what a real CA library writes) and from <see cref="CertificateFactory"/> (any
/// extension value, malformed ones and twins included, signed by .NET), and the machine's trust
/// store is read whole and held to .NET's decoding of the same certificates.
/// </summary>
public sealed unsafe class CertificateExtensionsTests
{
    // ---- the identifiers ---------------------------------------------------------------------

    private const string Aki = "2.5.29.35", Ski = "2.5.29.14", Ku = "2.5.29.15", Policies = "2.5.29.32", Mappings = "2.5.29.33";
    private const string San = "2.5.29.17", Ian = "2.5.29.18", Sda = "2.5.29.9", Bc = "2.5.29.19", Nc = "2.5.29.30";
    private const string Pc = "2.5.29.36", Eku = "2.5.29.37", CrlDp = "2.5.29.31", Iap = "2.5.29.54", Freshest = "2.5.29.46";
    private const string NoRevAvail = "2.5.29.56", Aia = "1.3.6.1.5.5.7.1.1", Sia = "1.3.6.1.5.5.7.1.11";
    private const string Sct = "1.3.6.1.4.1.11129.2.4.2", Delegation = "1.3.6.1.4.1.44363.44", NoCheck = "1.3.6.1.5.5.7.48.1.5";
    private const string AnyPolicy = "2.5.29.32.0", Cps = "1.3.6.1.5.5.7.2.1", UserNotice = "1.3.6.1.5.5.7.2.2";
    private const string Ocsp = "1.3.6.1.5.5.7.48.1", CaIssuers = "1.3.6.1.5.5.7.48.2", SmtpUtf8 = "1.3.6.1.5.5.7.8.9";

    /// <summary>The HTTPASM_EXT_* bits (httpasm.h).</summary>
    private const uint ExtAki = 1u << 0, ExtSki = 1u << 1, ExtKu = 1u << 2, ExtPolicies = 1u << 3, ExtMappings = 1u << 4, ExtSan = 1u << 5,
        ExtIan = 1u << 6, ExtSda = 1u << 7, ExtBc = 1u << 8, ExtNc = 1u << 9, ExtPc = 1u << 10, ExtEku = 1u << 11, ExtCrlDp = 1u << 12,
        ExtIap = 1u << 13, ExtFreshest = 1u << 14, ExtAia = 1u << 15, ExtSia = 1u << 16, ExtSct = 1u << 17, ExtNoRevAvail = 1u << 18,
        ExtDelegation = 1u << 19, ExtNoCheck = 1u << 20;

    /// <summary>The HTTPASM_EKU_* bits.</summary>
    private const uint EkuAny = 1u << 0, EkuServer = 1u << 1, EkuClient = 1u << 2, EkuCode = 1u << 3, EkuEmail = 1u << 4,
        EkuTime = 1u << 5, EkuOcsp = 1u << 6, EkuOther = 1u << 31;

    /// <summary>
    /// The structs' sizes are the library's (ids 47 to 52). The size table's end moved on with step
    /// 4c's structs (ids 53 to 56): <see cref="CrlTests.StructuresMatchTheLibrary"/> checks it now.
    /// </summary>
    [Fact]
    public void StructuresMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((uint)Unsafe.SizeOf<X509Extensions>(), Native.StructSize(47));
        Assert.Equal(320u, Native.StructSize(47));
        Assert.Equal((uint)Unsafe.SizeOf<GeneralName>(), Native.StructSize(48));
        Assert.Equal((uint)Unsafe.SizeOf<PolicyInformation>(), Native.StructSize(49));
        Assert.Equal((uint)Unsafe.SizeOf<PolicyMapping>(), Native.StructSize(50));
        Assert.Equal((uint)Unsafe.SizeOf<DistributionPoint>(), Native.StructSize(51));
        Assert.Equal((uint)Unsafe.SizeOf<AccessDescription>(), Native.StructSize(52));
        Assert.Equal(144u, Native.StructSize(53));                  // the next id: step 4c's first struct
    }

    /// <summary>
    /// What .NET's CertificateRequest writes - a CA with basicConstraints (cA, pathLen 3,
    /// critical), keyUsage and a subject key identifier; a leaf it issues with the authority key
    /// identifier, keyUsage, extKeyUsage (serverAuth, clientAuth and a private purpose) and a
    /// subjectAltName of every form .NET's builder makes (DNS names, IPv4 and IPv6 addresses, an
    /// email address, a URI, a UPN otherName) - reads to the values .NET itself decodes.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2-p4", "RFC5280-4.2-p5", "RFC5280-4.2.1.1-p7#1", "RFC5280-4.2.1.9-p7", "RFC5280-4.2.1.6-p5#1",
        "RFC5280-4.2.1.6-p5#2", "RFC5280-4.2.1.6-p5#3", "RFC5280-4.2.1.6-p1#1", "RFC5280-4.2.1.6-p10")]
    public void ReadsWhatDotNetWrites()
    {
        Platform.RequireLinuxX64();
        using ECDsa caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest("CN=Extensions Root, O=HttpAsm", caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 3, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
        using X509Certificate2 ca = caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        var leafRequest = new CertificateRequest("CN=leaf.example", leafKey, HashAlgorithmName.SHA256);
        leafRequest.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
        leafRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyAgreement, true));
        leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2"), new Oid("1.3.6.1.4.1.99999.1")], false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("leaf.example");
        names.AddDnsName("*.leaf.example");
        names.AddIpAddress(IPAddress.Parse("192.0.2.7"));
        names.AddIpAddress(IPAddress.Parse("2001:db8::7"));
        names.AddEmailAddress("ops@leaf.example");
        names.AddUri(new Uri("https://leaf.example/id"));
        names.AddUserPrincipalName("ops@leaf.example");
        leafRequest.CertificateExtensions.Add(names.Build(false));
        using X509Certificate2 leaf = leafRequest.Create(ca, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(10), [4, 5, 6]);

        (int caResult, X509Extensions caX) = Read(ca.RawData);
        Assert.Equal(0, caResult);
        Assert.Equal(ExtBc | ExtKu | ExtSki, caX.Present);
        Assert.Equal(ExtBc | ExtKu, caX.Critical);
        Assert.Equal((1u, 3), (caX.Ca, caX.PathLength));
        Assert.Equal(1u << 5 | 1u << 6, caX.KeyUsage);              // keyCertSign (5), cRLSign (6)
        var caSki = (X509SubjectKeyIdentifierExtension)ca.Extensions[Ski]!;
        Assert.Equal(Convert.FromHexString(caSki.SubjectKeyIdentifier!), Bytes(caX.SubjectKeyId, caX.SubjectKeyIdLength));
        Assert.Equal((0u, 0u), (caX.Unknown, caX.UnknownCritical));
        Assert.Equal((-1, -1, -1), (caX.RequireExplicitPolicy, caX.InhibitPolicyMapping, caX.InhibitAnyPolicy));

        (int leafResult, X509Extensions x) = Read(leaf.RawData);
        Assert.Equal(0, leafResult);
        Assert.Equal(ExtAki | ExtKu | ExtEku | ExtSan, x.Present);
        Assert.Equal((0u, -1), (x.Ca, x.PathLength));
        Assert.Equal(1u << 0 | 1u << 4, x.KeyUsage);                // digitalSignature (0), keyAgreement (4)
        Assert.Equal(EkuServer | EkuClient | EkuOther, x.ExtKeyUsage);
        Assert.Equal(Convert.FromHexString(caSki.SubjectKeyIdentifier!), Bytes(x.AuthorityKeyId, x.AuthorityKeyIdLength));
        Assert.True(x.AuthorityCertIssuer == null && x.AuthorityCertSerial == null);
        List<(uint Kind, byte[] Value, byte[]? Other)> read = GeneralNames(x.SubjectAltNames, x.SubjectAltNamesLength);
        var expected = new List<(uint Kind, byte[] Value, byte[]? Other)>
        {
            (2u, "leaf.example"u8.ToArray(), null), (2u, "*.leaf.example"u8.ToArray(), null), (7u, [192, 0, 2, 7], null),
            (7u, IPAddress.Parse("2001:db8::7").GetAddressBytes(), null), (1u, "ops@leaf.example"u8.ToArray(), null),
            (6u, "https://leaf.example/id"u8.ToArray(), null),
        };
        Assert.Equal(expected, read.Where(n => n.Kind != 0).Select(n => (n.Kind, n.Value, (byte[]?)null)).ToList(), new NameComparer());
        (uint _, byte[] upnValue, byte[]? upnType) = read.Single(n => n.Kind == 0);
        Assert.Equal(Oid("1.3.6.1.4.1.311.20.2.3"), upnType);       // the UPN's type-id
        Assert.Equal("ops@leaf.example", new AsnReader(upnValue, AsnEncodingRules.DER).ReadCharacterString(UniversalTagNumber.UTF8String));
    }

    /// <summary>
    /// Each extension's content read into its fields: authorityKeyIdentifier with issuer and serial;
    /// basicConstraints without cA, with a pathLen past 2^31 (kept at 2^31 - 1); keyUsage's ninth
    /// bit (decipherOnly) and a BIT STRING of trailing zeros; certificatePolicies with a CPS
    /// pointer and user notices of every DisplayText and a notice reference, an explicitText past
    /// 200 characters, an unknown qualifier when not critical, anyPolicy with the two qualifiers it
    /// may carry; policyMappings; nameConstraints of every name form (iPAddress as address and
    /// mask); policyConstraints of either field alone or both; inhibitAnyPolicy; extKeyUsage's every
    /// known purpose; cRLDistributionPoints and freshestCRL of every shape (a full name, a name
    /// relative to the CRL issuer, reasons, a cRLIssuer); authorityInfoAccess and
    /// subjectInfoAccess; the SCT list's TLS framing; subjectDirectoryAttributes; noRevAvail,
    /// DelegationUsage and ocsp-nocheck as NULLs.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.1-p7#2", "RFC5280-4.2.1.1-p7#3", "RFC5280-4.2.1.4-p12", "RFC5280-4.2.1.4-p16",
        "RFC5280-4.2.1.4-p24#1", "RFC5280-4.2.1.4-p24#2", "RFC5280-4.2.1.6-p19", "RFC5280-4.2.1.7-p1", "RFC5280-4.2.1.10-p12#1",
        "RFC5280-4.2.1.10-p12#2", "RFC5280-4.2.1.10-p12#3", "RFC5280-4.2.1.10-p16#1", "RFC5280-4.2.1.10-p16#2",
        "RFC5280-4.2.1.10-p17", "RFC5280-4.2.1.11-p8#1", "RFC5280-4.2.1.11-p8#2", "RFC5280-4.2.1.13-p11#1",
        "RFC5280-4.2.1.13-p11#2", "RFC5280-4.2.1.13-p11#3", "RFC5280-4.2.1.1-p1", "RFC5280-4.2.1.4-p1#1", "RFC5280-A.2-p10#1",
        "RFC5280-A.2-p10#2", "RFC5280-A.2-p10#3", "RFC5280-A.2-p24", "RFC5280-A.2-p31#1", "RFC5280-A.2-p31#2", "RFC5280-A.2-p51",
        "RFC5280-A.2-p59#1", "RFC5280-A.2-p59#2", "RFC5280-A.2-p64#1", "RFC5280-A.2-p64#2", "RFC5280-A.2-p64#3")]
    public void ReadsEveryExtensionsContent()
    {
        Platform.RequireLinuxX64();
        byte[] issuerName = CertificateFactory.Name("CN=AKI Issuer");
        byte[] aki = Der(w =>
        {
            w.PushSequence();
            w.WriteOctetString([1, 2, 3, 4], Context(0));
            w.PushSequence(Context(1));
            DirectoryName(w, issuerName);
            w.PopSequence(Context(1));
            w.WriteInteger(4242, Context(2));
            w.PopSequence();
        });
        (int r, X509Extensions x) = Read(CertificateFactory.Make([new(Aki, false, aki)]));
        Assert.Equal(0, r);
        Assert.Equal([1, 2, 3, 4], Bytes(x.AuthorityKeyId, x.AuthorityKeyIdLength));
        Assert.Equal([0x10, 0x92], Bytes(x.AuthorityCertSerial, x.AuthorityCertSerialLength));
        AssertName(4u, issuerName, OneName(x.AuthorityCertIssuer, x.AuthorityCertIssuerLength));

        X509Extensions endEntity = ReadOk(Bc, Der(w => { w.PushSequence(); w.PopSequence(); }));
        Assert.Equal((0u, -1), (endEntity.Ca, endEntity.PathLength));
        Assert.Equal(int.MaxValue, ReadOk(Bc, Der(w => { w.PushSequence(); w.WriteBoolean(true); w.WriteInteger(1L << 40); w.PopSequence(); })).PathLength);
        Assert.Equal(0, ReadOk(Bc, Der(w => { w.PushSequence(); w.WriteBoolean(true); w.WriteInteger(0); w.PopSequence(); })).PathLength);
        Assert.Equal(1u << 8 | 1u, ReadOk(Ku, [0x03, 0x03, 0x07, 0x80, 0x80]).KeyUsage);           // digitalSignature, decipherOnly
        Assert.Equal(1u << 2, ReadOk(Ku, [0x03, 0x03, 0x00, 0x20, 0x00]).KeyUsage);                // a trailing zero octet: taken

        // certificatePolicies: a CPS pointer; user notices of every DisplayText, a notice
        // reference, more than 200 characters; anyPolicy with both qualifiers it may carry; an
        // unknown qualifier on a policy, not critical
        byte[] policies = Der(w =>
        {
            w.PushSequence();
            Policy(w, "1.2.3.4", q => { Qualifier(q, Cps, v => v.WriteCharacterString(UniversalTagNumber.IA5String, "https://ca.example/cps")); });
            Policy(w, "1.2.3.5", q =>
            {
                foreach (UniversalTagNumber kind in new[] { UniversalTagNumber.IA5String, UniversalTagNumber.VisibleString, UniversalTagNumber.BMPString, UniversalTagNumber.UTF8String })
                {
                    Qualifier(q, UserNotice, v => { v.PushSequence(); v.WriteCharacterString(kind, "Notice"); v.PopSequence(); });
                }

                Qualifier(q, UserNotice, v =>
                {
                    v.PushSequence();
                    v.PushSequence();
                    v.WriteCharacterString(UniversalTagNumber.UTF8String, "Org");
                    v.PushSequence();
                    v.WriteInteger(1);
                    v.WriteInteger(2);
                    v.PopSequence();
                    v.PopSequence();
                    v.WriteCharacterString(UniversalTagNumber.UTF8String, new string('x', 300));
                    v.PopSequence();
                });
                Qualifier(q, "1.2.3.99", v => v.WriteNull());
            });
            Policy(w, AnyPolicy, q =>
            {
                Qualifier(q, Cps, v => v.WriteCharacterString(UniversalTagNumber.IA5String, "https://ca.example/any"));
                Qualifier(q, UserNotice, v => { v.PushSequence(); v.PopSequence(); });
            });
            w.PopSequence();
        });
        X509Extensions px = ReadOk(Policies, policies);
        List<PolicyInformation> read = ReadPolicies(px);
        Assert.Equal(3, read.Count);
        Assert.Equal((0u, 0u), (read[0].UnknownQualifiers, read[0].AnyPolicy));
        Assert.Equal(1u, read[1].UnknownQualifiers);
        Assert.Equal((0u, 1u), (read[2].UnknownQualifiers, read[2].AnyPolicy));
        Assert.Equal(Oid("1.2.3.4"), Bytes(read[0].Id, read[0].IdLength));

        byte[] mappings = Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.WriteObjectIdentifier("1.2.3.4");
            w.WriteObjectIdentifier("1.2.3.5");
            w.PopSequence();
            w.PopSequence();
        });
        X509Extensions mx = ReadOk(Mappings, mappings);
        PolicyMapping mapping;
        Assert.True(Native.PolicyMappingRead(&mapping, mx.PolicyMappings, mx.PolicyMappingsLength) > 0);
        Assert.Equal(Oid("1.2.3.4"), Bytes(mapping.IssuerDomain, mapping.IssuerDomainLength));
        Assert.Equal(Oid("1.2.3.5"), Bytes(mapping.SubjectDomain, mapping.SubjectDomainLength));

        // nameConstraints: every form in the permitted subtrees, an address and mask of each
        // family excluded
        byte[] nc = Der(w =>
        {
            w.PushSequence();
            w.PushSequence(Context(0));
            foreach (Action<AsnWriter> name in EveryForm(subtree: true))
            {
                w.PushSequence();
                name(w);
                w.PopSequence();
            }

            w.PopSequence(Context(0));
            w.PushSequence(Context(1));
            w.PushSequence();
            w.WriteOctetString([10, 0, 0, 0, 255, 0, 0, 0], Context(7));
            w.PopSequence();
            w.PushSequence();
            w.WriteOctetString(new byte[32], Context(7));
            w.PopSequence();
            w.PopSequence(Context(1));
            w.PopSequence();
        });
        X509Extensions ncx = ReadOk(Nc, nc);
        Assert.Equal(EveryForm(subtree: true).Count, Subtrees(ncx.PermittedSubtrees, ncx.PermittedSubtreesLength).Count);
        Assert.Equal([7u, 7u], Subtrees(ncx.ExcludedSubtrees, ncx.ExcludedSubtreesLength).Select(n => n.Kind));

        X509Extensions p1 = ReadOk(Pc, Der(w => { w.PushSequence(); w.WriteInteger(3, Context(0)); w.PopSequence(); }));
        Assert.Equal((3, -1), (p1.RequireExplicitPolicy, p1.InhibitPolicyMapping));
        X509Extensions p2 = ReadOk(Pc, Der(w => { w.PushSequence(); w.WriteInteger(0, Context(1)); w.PopSequence(); }));
        Assert.Equal((-1, 0), (p2.RequireExplicitPolicy, p2.InhibitPolicyMapping));
        X509Extensions p3 = ReadOk(Pc, Der(w => { w.PushSequence(); w.WriteInteger(1, Context(0)); w.WriteInteger(2, Context(1)); w.PopSequence(); }));
        Assert.Equal((1, 2), (p3.RequireExplicitPolicy, p3.InhibitPolicyMapping));
        Assert.Equal(5, ReadOk(Iap, Der(w => w.WriteInteger(5))).InhibitAnyPolicy);

        byte[] ekus = Der(w =>
        {
            w.PushSequence();
            foreach (string oid in new[] { "2.5.29.37.0", "1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.4", "1.3.6.1.5.5.7.3.8", "1.3.6.1.5.5.7.3.9", "1.3.6.1.5.5.7.3.5" })
            {
                w.WriteObjectIdentifier(oid);
            }

            w.PopSequence();
        });
        Assert.Equal(EkuAny | EkuServer | EkuClient | EkuCode | EkuEmail | EkuTime | EkuOcsp | EkuOther, ReadOk(Eku, ekus).ExtKeyUsage);

        // distribution points: a full name with reasons; a name relative to the CRL issuer with a
        // cRLIssuer of one directoryName; a cRLIssuer alone
        byte[] points = Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.PushSequence(Context(0));
            w.PushSequence(Context(0));
            w.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example/ca.crl", Context(6));
            w.PopSequence(Context(0));
            w.PopSequence(Context(0));
            w.WriteBitString([0x60], 5, Context(1));                // keyCompromise (1), cACompromise (2)
            w.PopSequence();
            w.PushSequence();
            w.PushSequence(Context(0));
            w.PushSetOf(Context(1));
            w.PushSequence();
            w.WriteObjectIdentifier("2.5.4.3");
            w.WriteCharacterString(UniversalTagNumber.UTF8String, "CRL1");
            w.PopSequence();
            w.PopSetOf(Context(1));
            w.PopSequence(Context(0));
            w.PushSequence(Context(2));
            DirectoryName(w, issuerName);
            w.PopSequence(Context(2));
            w.PopSequence();
            w.PushSequence();
            w.PushSequence(Context(2));
            DirectoryName(w, issuerName);
            w.PopSequence(Context(2));
            w.PopSequence();
            w.PopSequence();
        });
        X509Extensions dx = ReadOk(CrlDp, points);
        List<DistributionPoint> dps = Points(dx.CrlDistributionPoints, dx.CrlDistributionPointsLength);
        Assert.Equal([1u, 2u, 0u], dps.Select(d => d.NameKind));
        Assert.Equal((1u, 1u << 1 | 1u << 2), (dps[0].ReasonsPresent, dps[0].Reasons));
        Assert.Equal((0u, 0x1FFu), (dps[1].ReasonsPresent, dps[1].Reasons));
        Assert.Equal([0u, 1u, 1u], dps.Select(d => d.CrlIssuerNames));
        X509Extensions fx = ReadOk(Freshest, points);
        Assert.Equal(3, Points(fx.FreshestCrl, fx.FreshestCrlLength).Count);

        // a name relative to the certificate's own issuer: no cRLIssuer (4.2.1.13: the fragment
        // extends the certificate issuer's name)
        byte[] relative = Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.PushSequence(Context(0));
            w.PushSetOf(Context(1));
            w.PushSequence();
            w.WriteObjectIdentifier("2.5.4.3");
            w.WriteCharacterString(UniversalTagNumber.UTF8String, "CRL2");
            w.PopSequence();
            w.PopSetOf(Context(1));
            w.PopSequence(Context(0));
            w.PopSequence();
            w.PopSequence();
        });
        X509Extensions rx = ReadOk(CrlDp, relative);
        DistributionPoint alone = Points(rx.CrlDistributionPoints, rx.CrlDistributionPointsLength).Single();
        Assert.Equal((2u, 0u), (alone.NameKind, alone.CrlIssuerNames));
        Assert.True(alone.CrlIssuer == null);

        byte[] access = Der(w =>
        {
            w.PushSequence();
            foreach ((string method, string uri) in new[] { (Ocsp, "http://ocsp.example"), (CaIssuers, "http://ca.example/ca.cer") })
            {
                w.PushSequence();
                w.WriteObjectIdentifier(method);
                w.WriteCharacterString(UniversalTagNumber.IA5String, uri, Context(6));
                w.PopSequence();
            }

            w.PopSequence();
        });
        X509Extensions ax = ReadOk(Aia, access);
        List<AccessDescription> descriptions = Descriptions(ax.AuthorityInfoAccess, ax.AuthorityInfoAccessLength);
        Assert.Equal([Oid(Ocsp), Oid(CaIssuers)], descriptions.Select(d => Bytes(d.Method, d.MethodLength)));
        Assert.Equal("http://ocsp.example"u8.ToArray(), Bytes(descriptions[0].Location.Value, descriptions[0].Location.ValueLength));
        Assert.Equal(2, Descriptions(ReadOk(Sia, access).SubjectInfoAccess, ReadOk(Sia, access).SubjectInfoAccessLength).Count);

        byte[] sctList = [0x00, 0x09, 0x00, 0x03, 1, 2, 3, 0x00, 0x02, 4, 5];  // two SCTs of 3 and 2 octets
        X509Extensions sx = ReadOk(Sct, Der(w => w.WriteOctetString(sctList)));
        Assert.Equal(sctList, Bytes(sx.SctList, sx.SctListLength));

        byte[] sda = Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.WriteObjectIdentifier("1.3.6.1.5.5.7.9.1");          // dateOfBirth
            w.PushSetOf();
            w.WriteGeneralizedTime(new DateTimeOffset(2000, 1, 2, 0, 0, 0, TimeSpan.Zero));
            w.PopSetOf();
            w.PopSequence();
            w.PopSequence();
        });
        Assert.Equal(ExtSda, ReadOk(Sda, sda).Present);
        Assert.Equal(ExtNoRevAvail | ExtDelegation | ExtNoCheck,
            ReadOk([new(NoRevAvail, false, [0x05, 0x00]), new(Delegation, false, [0x05, 0x00]), new(NoCheck, false, [0x05, 0x00])]).Present);
        Assert.Equal(ExtIan, ReadOk(Ian, Der(w => { w.PushSequence(); w.WriteCharacterString(UniversalTagNumber.IA5String, "ca.example", Context(2)); w.PopSequence(); })).Present);
    }

    /// <summary>
    /// What the profile refuses, each in an otherwise good certificate (-1): an extension whose
    /// value is not its syntax or leaves octets after it; an empty SEQUENCE OF where the profile
    /// sizes 1..MAX (subjectAltName, policies, mappings, extKeyUsage, distribution points, access
    /// descriptions, a name constraint's subtrees, subject directory attributes and an attribute's
    /// values); authorityKeyIdentifier's issuer without its serial (and the other way), its fields
    /// out of order; basicConstraints' FALSE written out (DER's DEFAULT) and a negative pathLen;
    /// keyUsage of no bit set; a policy twice, anyPolicy with another qualifier, a critical
    /// policies extension with one the library cannot interpret; a mapping from or to anyPolicy;
    /// nameConstraints empty, with a minimum or a maximum, with an iPAddress of 4 or 16 octets;
    /// policyConstraints empty or negative, inhibitAnyPolicy negative; a distribution point of
    /// reasons alone, or relative to a cRLIssuer of two directoryNames or of none; the SCT list's
    /// lengths wrong or an SCT empty; the NULL extensions with contents; keyUsage of only a bit the
    /// profile does not name; an extension's critical FALSE written out.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.3-p17", "RFC5280-4.2.1.4-p1#2", "RFC5280-4.2.1.4-p3#1", "RFC5280-4.2.1.4-p3#2",
        "RFC5280-4.2.1.4-p4", "RFC5280-4.2.1.5-p3#2", "RFC5280-4.2.1.6-p12#1", "RFC5280-4.2.1.9-p3", "RFC5280-4.2.1.10-p3#3",
        "RFC5280-4.2.1.10-p3#4", "RFC5280-4.2.1.10-p5#1", "RFC5280-4.2.1.10-p5#2", "RFC5280-4.2.1.10-p5#3",
        "RFC5280-4.2.1.11-p5#1", "RFC5280-4.2.1.11-p5#2", "RFC5280-4.2.1.13-p2#1", "RFC5280-4.2.1.13-p2#2",
        "RFC5280-4.2.1.13-p6#2", "RFC5280-A.2-p10#4", "RFC5280-B-p21")]
    public void RefusesWhatTheProfileRefuses()
    {
        Platform.RequireLinuxX64();
        byte[] dn = CertificateFactory.Name("CN=X");
        byte[] emptySequence = [0x30, 0x00];
        (string Oid, bool Critical, byte[] Value)[] refused =
        [
            (San, false, emptySequence), (Policies, false, emptySequence), (Mappings, false, emptySequence), (Eku, false, emptySequence),
            (CrlDp, false, emptySequence), (Freshest, false, emptySequence), (Aia, false, emptySequence), (Sia, false, emptySequence),
            (Sda, false, emptySequence), (Nc, true, emptySequence), (Pc, true, emptySequence),
            (San, false, [0x30, 0x02, 0x82, 0x00]),                                   // an empty dNSName
            (San, false, [0x30, 0x03, 0x82, 0x01, 0x20]),                             // a dNSName of " "
            (San, false, [0x30, 0x06, 0x87, 0x04, 1, 2, 3, 4, 0x00]),                 // octets after the names' SEQUENCE
            (San, false, [0x30, 0x05, 0x87, 0x03, 1, 2, 3]),                          // an address of 3 octets
            (San, false, [0x30, 0x0A, 0x87, 0x08, 1, 2, 3, 4, 5, 6, 7, 8]),           // a constraint's form outside one
            (San, false, [0x30, 0x03, 0x89, 0x01, 0x00]),                             // [9]: no alternative
            (San, false, [0x30, 0x03, 0x16, 0x01, 0x61]),                             // a universal tag
            (San, false, [0x30, 0x03, 0xA2, 0x01, 0x61]),                             // a dNSName constructed
            (San, false, [0x30, 0x03, 0x81, 0x01, 0x80]),                             // an rfc822Name past ASCII
            (Aki, false, Der(w => { w.PushSequence(); w.PushSequence(Context(1)); DirectoryName(w, dn); w.PopSequence(Context(1)); w.PopSequence(); })),
            (Aki, false, Der(w => { w.PushSequence(); w.WriteInteger(1, Context(2)); w.PopSequence(); })),
            (Aki, false, Der(w => { w.PushSequence(); w.WriteInteger(1, Context(2)); w.WriteOctetString([1], Context(0)); w.PopSequence(); })),
            (Bc, true, [0x30, 0x03, 0x01, 0x01, 0x00]),                               // cA FALSE written out
            (Bc, true, [0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0xFF]),             // pathLen -1
            (Ku, true, [0x03, 0x02, 0x00, 0x00]),                                     // no bit set
            (Ku, true, [0x03, 0x01, 0x00]),                                           // no bit at all
            (Policies, false, Der(w => { w.PushSequence(); Policy(w, "1.2.3", null); Policy(w, "1.2.3", null); w.PopSequence(); })),
            (Policies, false, Der(w => { w.PushSequence(); Policy(w, AnyPolicy, q => Qualifier(q, "1.2.3.99", v => v.WriteNull())); w.PopSequence(); })),
            (Policies, true, Der(w => { w.PushSequence(); Policy(w, "1.2.3", q => Qualifier(q, "1.2.3.99", v => v.WriteNull())); w.PopSequence(); })),
            (Policies, false, Der(w => { w.PushSequence(); Policy(w, "1.2.3", q => Qualifier(q, Cps, v => v.WriteCharacterString(UniversalTagNumber.UTF8String, "x"))); w.PopSequence(); })),
            (Policies, false, Der(w => { w.PushSequence(); Policy(w, "1.2.3", q => Qualifier(q, UserNotice, v => { v.PushSequence(); v.WriteCharacterString(UniversalTagNumber.UTF8String, ""); v.PopSequence(); })); w.PopSequence(); })),
            (Mappings, true, Der(w => { w.PushSequence(); w.PushSequence(); w.WriteObjectIdentifier(AnyPolicy); w.WriteObjectIdentifier("1.2.3"); w.PopSequence(); w.PopSequence(); })),
            (Mappings, true, Der(w => { w.PushSequence(); w.PushSequence(); w.WriteObjectIdentifier("1.2.3"); w.WriteObjectIdentifier(AnyPolicy); w.PopSequence(); w.PopSequence(); })),
            (Nc, true, Der(w => { w.PushSequence(); w.PushSequence(Context(0)); w.PushSequence(); w.WriteCharacterString(UniversalTagNumber.IA5String, "x.example", Context(2)); w.WriteInteger(1, Context(0)); w.PopSequence(); w.PopSequence(Context(0)); w.PopSequence(); })),
            (Nc, true, Der(w => { w.PushSequence(); w.PushSequence(Context(0)); w.PushSequence(); w.WriteCharacterString(UniversalTagNumber.IA5String, "x.example", Context(2)); w.WriteInteger(2, Context(1)); w.PopSequence(); w.PopSequence(Context(0)); w.PopSequence(); })),
            (Nc, true, Der(w => { w.PushSequence(); w.PushSequence(Context(0)); w.PushSequence(); w.WriteOctetString([10, 0, 0, 1], Context(7)); w.PopSequence(); w.PopSequence(Context(0)); w.PopSequence(); })),
            (Nc, true, Der(w => { w.PushSequence(); w.PushSequence(Context(0)); w.PopSequence(Context(0)); w.PopSequence(); })),
            (Pc, true, Der(w => { w.PushSequence(); w.WriteInteger(-1, Context(0)); w.PopSequence(); })),
            (Iap, true, Der(w => w.WriteInteger(-1))),
            (CrlDp, false, Der(w => { w.PushSequence(); w.PushSequence(); w.WriteBitString([0x40], 6, Context(1)); w.PopSequence(); w.PopSequence(); })),
            (CrlDp, false, Der(w =>
            {
                w.PushSequence();
                w.PushSequence();
                w.PushSequence(Context(0));
                w.PushSetOf(Context(1));
                w.PushSequence();
                w.WriteObjectIdentifier("2.5.4.3");
                w.WriteCharacterString(UniversalTagNumber.UTF8String, "CRL1");
                w.PopSequence();
                w.PopSetOf(Context(1));
                w.PopSequence(Context(0));
                w.PushSequence(Context(2));
                DirectoryName(w, dn);
                DirectoryName(w, CertificateFactory.Name("CN=Y"));
                w.PopSequence(Context(2));
                w.PopSequence();
                w.PopSequence();
            })),
            (CrlDp, false, Der(w =>                                                               // relative to a cRLIssuer of no DN
            {
                w.PushSequence();
                w.PushSequence();
                w.PushSequence(Context(0));
                w.PushSetOf(Context(1));
                w.PushSequence();
                w.WriteObjectIdentifier("2.5.4.3");
                w.WriteCharacterString(UniversalTagNumber.UTF8String, "CRL1");
                w.PopSequence();
                w.PopSetOf(Context(1));
                w.PopSequence(Context(0));
                w.PushSequence(Context(2));
                w.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example/", Context(6));
                w.PopSequence(Context(2));
                w.PopSequence();
                w.PopSequence();
            })),
            (Sct, false, Der(w => w.WriteOctetString([0x00, 0x06, 0x00, 0x03, 1, 2, 3]))),          // the list's length past its octets
            (Sct, false, Der(w => w.WriteOctetString([0x00, 0x04, 0x00, 0x03, 1, 2, 3]))),          // and short of them
            (Sct, false, Der(w => w.WriteOctetString([0x00, 0x05, 0x00, 0x04, 1, 2, 3]))),          // an SCT past the list
            (Sct, false, Der(w => w.WriteOctetString([0x00, 0x02, 0x00, 0x00]))),                 // an empty SCT
            (Sct, false, Der(w => w.WriteOctetString([0x00, 0x00]))),                             // an empty list
            (NoRevAvail, false, [0x05, 0x01, 0x00]), (Delegation, false, [0x04, 0x00]),
            (Iap, false, [0x02, 0x01, 0x05, 0x00]),                                               // octets after the value
            (Ku, true, [0x03, 0x03, 0x06, 0x00, 0x40]),                                           // only bit 9: no named bit
        ];
        foreach ((string oid, bool critical, byte[] value) in refused)
        {
            (int r, _) = Read(CertificateFactory.Make([new(oid, critical, value)]));
            Assert.True(r == -1, $"{oid} {Convert.ToHexString(value)}: read {r}");
        }

        // an extension's critical FALSE written out (DER leaves the DEFAULT out): the certificate
        // itself does not read (httpasm_certificate_read's own rule)
        Assert.Equal(-2, Read(CertificateFactory.Make([new(Ski, false, [0x04, 0x01, 0x07])], criticalFalse: true)).Result);
    }

    /// <summary>
    /// httpasm_certificate_extensions takes its certificate as untrusted too: a struct whose
    /// extensions field names octets no httpasm_certificate_read would leave - not a SEQUENCE, an
    /// empty one (Extensions SIZE (1..MAX)), octets after it inside the field, an Extension that is
    /// no SEQUENCE, an extnID that is no OBJECT IDENTIFIER, critical FALSE written out, an extnValue
    /// that is no OCTET STRING, octets after it, an element cut short (the first extension, or a
    /// later one after a good one) - is refused (-1), as a certificate without the field reads to
    /// nothing.
    /// </summary>
    [Fact]
    public void RefusesExtensionsNoReaderLeft()
    {
        Platform.RequireLinuxX64();
        byte[] good = [0x30, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x03, 0x04, 0x01, 0x07];   // Extensions: one SKI
        byte[][] refused =
        [
            [0x31, 0x00], [0x30, 0x02, 0x31, 0x00], [0x30, 0x07, 0x30, 0x05, 0x02, 0x01, 0x00, 0x04, 0x00],
            [0x30, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x01, 0x01, 0x00, 0x04, 0x01, 0x00],
            [0x30, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x05, 0x01, 0x00],
            [0x30, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x04, 0x01, 0x00, 0x05, 0x00],
            [0x30, 0x05, 0x30, 0x03, 0x06, 0x05, 0x55], [0x30, 0x03, 0x30, 0x05, 0x06],
            [.. good[..1], (byte)(good[1] + 3), .. good[2..], 0x30, 0x01, 0x06],           // a later extension cut short
            [0x30, 0x02, 0x30, 0x00],                                                      // an Extension without its extnID
            [0x30, 0x07, 0x30, 0x05, 0x06, 0x03, 0x55, 0x1D, 0x0E],                       // nor its value
            [0x30, 0x00],                                                                  // no extension at all
            [.. good, 0x00],                                                               // an octet after the SEQUENCE
            [0x30, 0x05],                                                                  // the SEQUENCE cut short
            [0x30, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x01, 0x01, 0xFF],     // critical, then no value
            [0x30, 0x09, 0x30, 0x07, 0x06, 0x03, 0x55, 0x1D, 0x0E, 0x05, 0x00],           // a value that is no OCTET STRING
        ];
        foreach (byte[] bad in refused)
        {
            Assert.True(HandMade(bad) == -1, Convert.ToHexString(bad));
        }

        Assert.Equal(0, HandMade(good));
    }

    /// <summary>httpasm_certificate_extensions of a hand-made certificate struct whose extensions field
    /// names the given octets (everything else zero).</summary>
    /// <param name="extensions">The octets.</param>
    /// <returns>Its answer.</returns>
    private static int HandMade(byte[] extensions)
    {
        byte[] kept = Keep(extensions);
        Certificate c = default;
        X509Extensions x;
        fixed (byte* p = kept)
        {
            c.Extensions = p;
            c.ExtensionsLength = (nuint)kept.Length;
            c.Version = 3;
            return Native.CertificateExtensions(&x, &c);
        }
    }

    /// <summary>
    /// The certificate's extensions taken together: one the library does not know is counted, and
    /// counted apart when critical (RFC 5280 4.2 has a certificate-using system reject it: the
    /// caller's decision); any extension twice - one it knows, one it does not - is refused (4.2's
    /// MUST NOT); a v3 certificate without extensions reads to nothing at all.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2-p1#1", "RFC5280-4.2-p1#2", "RFC5280-4.2-p2")]
    public void CountsWhatItDoesNotKnowAndRefusesTwins()
    {
        Platform.RequireLinuxX64();
        (int r, X509Extensions x) = Read(CertificateFactory.Make([new("1.2.3.4.5", false, [0x05, 0x00]), new("1.2.3.4.6", true, [0x05, 0x00]),
            new("1.2.3.4.7", true, [0x04, 0x00]), new(Ski, false, [0x04, 0x01, 0x07])]));
        Assert.Equal(0, r);
        Assert.Equal((3u, 2u, ExtSki), (x.Unknown, x.UnknownCritical, x.Present));
        Assert.Equal(-1, Read(CertificateFactory.Make([new(Ski, false, [0x04, 0x01, 0x07]), new(Ski, false, [0x04, 0x01, 0x08])])).Result);
        Assert.Equal(-1, Read(CertificateFactory.Make([new("1.2.3.4.5", false, [0x05, 0x00]), new(Ski, false, [0x04, 0x00]),
            new("1.2.3.4.5", false, [0x05, 0x00])])).Result);
        (int none, X509Extensions empty) = Read(CertificateFactory.Make([]));
        Assert.Equal(0, none);
        Assert.Equal((0u, 0u, 0u, -1, -1), (empty.Present, empty.Unknown, empty.KeyUsage, empty.PathLength, empty.InhibitAnyPolicy));
    }

    /// <summary>
    /// The bounds that keep a hostile certificate's work linear (httpasm.h's
    /// HTTPASM_EXT_UNKNOWN_MAX, HTTPASM_POLICIES_MAX: twins are found by holding each identifier
    /// seen, never by reading the list again): 64 unknown extensions read and a 65th refuses the
    /// certificate, with a twin found at the bound's far end (the 64th the 1st again) and beside
    /// known ones; 64 policies read, a 65th is refused, a twin found as the 64th; and a certificate
    /// of 2,000 extensions of one unknown identifier each - the shape a pairwise search would take
    /// quadratic time on - is refused at the 65th, at once.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2-p2", "RFC5280-4.2.1.4-p1#2")]
    public void BoundsTheWorkOnHostileCertificates()
    {
        Platform.RequireLinuxX64();
        static CertificateFactory.Extension Unknown(int n) => new($"1.2.3.4.{n}", false, [0x05, 0x00]);
        CertificateFactory.Extension[] many = [.. Enumerable.Range(1, 64).Select(Unknown)];
        X509Extensions x = ReadOk(many);
        Assert.Equal((64u, 0u), (x.Unknown, x.UnknownCritical));
        Assert.Equal(-1, Read(CertificateFactory.Make([.. many, Unknown(65)])).Result);
        Assert.Equal(-1, Read(CertificateFactory.Make([.. many[..63], Unknown(1)])).Result);
        Assert.Equal(0, Read(CertificateFactory.Make([.. many, new(Ski, false, [0x04, 0x01, 0x07]), new(Ku, true, [0x03, 0x02, 0x07, 0x80])])).Result);
        Assert.Equal(-1, Read(CertificateFactory.Make([.. many[..10], new(Ski, false, [0x04, 0x00]), .. many[10..20], new(Ski, false, [0x04, 0x00])])).Result);

        byte[] PolicyList(int count, int last) => Der(w =>
        {
            w.PushSequence();
            for (int i = 1; i < count; i++)
            {
                Policy(w, $"1.2.3.{i}", null);
            }

            Policy(w, $"1.2.3.{last}", null);
            w.PopSequence();
        });
        Assert.Equal(64, ReadPolicies(ReadOk(Policies, PolicyList(64, 64))).Count);
        Assert.Equal(-1, Read(CertificateFactory.Make([new(Policies, false, PolicyList(65, 65))])).Result);
        Assert.Equal(-1, Read(CertificateFactory.Make([new(Policies, false, PolicyList(64, 1))])).Result);

        CertificateFactory.Extension[] flood = [.. Enumerable.Range(1, 2000).Select(Unknown)];
        Assert.Equal(-1, Read(CertificateFactory.Make(flood)).Result);
    }

    /// <summary>
    /// Each structure reader refuses each malformed part of its structure (-1), every case one part
    /// away from a structure that reads: PolicyInformation (its identifier, its qualifiers, a
    /// qualifier's identifier and value, a user notice's reference - organization, numbers - and
    /// explicit text), PolicyMapping, GeneralSubtree, DistributionPoint (each field's tag, form and
    /// order, a cRLIssuer or a full name of no name, a relative name's RDN in each malformed way),
    /// AccessDescription, and GeneralName's otherName, ediPartyName and registeredID forms.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.4-p1#2", "RFC5280-4.2.1.13-p2#1", "RFC5280-4.2.1.6-p12#2")]
    public void ReadersRefuseEveryMalformedPart()
    {
        Platform.RequireLinuxX64();
        const UniversalTagNumber Ia5 = UniversalTagNumber.IA5String, Utf8 = UniversalTagNumber.UTF8String;
        static Action<AsnWriter> Notice(Action<AsnWriter> body) => q => Qualifier(q, UserNotice, v => { v.PushSequence(); body(v); v.PopSequence(); });
        static byte[] PolicyOf(Action<AsnWriter> qualifiers) => Der(w => Policy(w, "1.2.3", qualifiers));
        (string Reader, byte[] Input, string Why)[] refused =
        [
            ("policy", [0x31, 0x00], "not a SEQUENCE"),
            ("policy", [0x30, 0x00], "no identifier"),
            ("policy", Der(w => { w.PushSequence(); w.WriteInteger(1); w.PopSequence(); }), "an identifier that is no OBJECT IDENTIFIER"),
            ("policy", Der(w => { w.PushSequence(); w.WriteObjectIdentifier("1.2.3"); w.PushSetOf(); w.PopSetOf(); w.PopSequence(); }), "qualifiers that are no SEQUENCE"),
            ("policy", Der(w => { w.PushSequence(); w.WriteObjectIdentifier("1.2.3"); w.PushSequence(); Qualifier(w, Cps, v => v.WriteCharacterString(Ia5, "x")); w.PopSequence(); w.WriteNull(); w.PopSequence(); }), "octets after the qualifiers"),
            ("policy", PolicyOf(_ => { }), "qualifiers of none (SIZE (1..MAX))"),
            ("policy", PolicyOf(q => q.WriteNull()), "a qualifier that is no SEQUENCE"),
            ("policy", PolicyOf(q => { q.PushSequence(); q.WriteInteger(1); q.WriteNull(); q.PopSequence(); }), "a qualifier's identifier that is no OBJECT IDENTIFIER"),
            ("policy", PolicyOf(q => { q.PushSequence(); q.WriteObjectIdentifier(Cps); q.PopSequence(); }), "a qualifier without its value"),
            ("policy", PolicyOf(q => { q.PushSequence(); q.WriteObjectIdentifier(Cps); q.WriteCharacterString(Ia5, "x"); q.WriteNull(); q.PopSequence(); }), "a qualifier of two values"),
            ("policy", PolicyOf(q => Qualifier(q, UserNotice, v => v.WriteNull())), "a user notice that is no SEQUENCE"),
            ("policy", PolicyOf(Notice(v => { v.PushSequence(); v.PopSequence(); })), "a notice reference without its organization"),
            ("policy", PolicyOf(Notice(v => { v.PushSequence(); v.WriteInteger(1); v.PushSequence(); v.PopSequence(); v.PopSequence(); })), "an organization that is no DisplayText"),
            ("policy", PolicyOf(Notice(v => { v.PushSequence(); v.WriteCharacterString(Utf8, "Org"); v.PopSequence(); })), "a notice reference without its numbers"),
            ("policy", PolicyOf(Notice(v => { v.PushSequence(); v.WriteCharacterString(Utf8, "Org"); v.PushSetOf(); v.PopSetOf(); v.PopSequence(); })), "numbers that are no SEQUENCE"),
            ("policy", PolicyOf(Notice(v => { v.PushSequence(); v.WriteCharacterString(Utf8, "Org"); v.PushSequence(); v.PopSequence(); v.WriteNull(); v.PopSequence(); })), "octets after the numbers"),
            ("policy", PolicyOf(Notice(v => { v.PushSequence(); v.WriteCharacterString(Utf8, "Org"); v.PushSequence(); v.WriteNull(); v.PopSequence(); v.PopSequence(); })), "a number that is no INTEGER"),
            ("policy", PolicyOf(Notice(v => v.WriteCharacterString(UniversalTagNumber.PrintableString, "x"))), "an explicit text of a type DisplayText is not"),
            ("policy", PolicyOf(Notice(v => { v.PushSequence(); v.WriteCharacterString(Utf8, "Org"); v.PushSequence(); v.PopSequence(); v.PopSequence(); v.WriteNull(); })), "after a notice reference, an explicit text that is no DisplayText"),
            ("policy", PolicyOf(Notice(v => { v.WriteCharacterString(Utf8, "x"); v.WriteNull(); })), "octets after the explicit text"),
            ("mapping", [0x31, 0x00], "not a SEQUENCE"),
            ("mapping", [0x30, 0x00], "no issuerDomainPolicy"),
            ("mapping", Der(w => { w.PushSequence(); w.WriteInteger(1); w.PopSequence(); }), "an issuerDomainPolicy that is no OBJECT IDENTIFIER"),
            ("mapping", Der(w => { w.PushSequence(); w.WriteObjectIdentifier("1.2.3"); w.PopSequence(); }), "no subjectDomainPolicy"),
            ("mapping", Der(w => { w.PushSequence(); w.WriteObjectIdentifier("1.2.3"); w.WriteInteger(1); w.PopSequence(); }), "a subjectDomainPolicy that is no OBJECT IDENTIFIER"),
            ("mapping", Der(w => { w.PushSequence(); w.WriteObjectIdentifier("1.2.3"); w.WriteObjectIdentifier("1.2.4"); w.WriteNull(); w.PopSequence(); }), "octets after the two"),
            ("subtree", [0x31, 0x00], "not a SEQUENCE"),
            ("subtree", [0x30, 0x00], "no base"),
            ("subtree", [0x30, 0x02, 0x05, 0x00], "a base that is no GeneralName"),
            ("subtree", [0x30, 0x06, 0x87, 0x04, 10, 0, 0, 1], "an address without its mask"),
            ("point", [0x31, 0x00], "not a SEQUENCE"),
            ("point", [0x30, 0x00], "neither a name nor an issuer"),
            ("point", [0x30, 0x02, 0x83, 0x00], "a field [3]"),
            ("point", [0x30, 0x02, 0x05, 0x00], "a universal field"),
            ("point", Der(w => { w.PushSequence(); w.PushSequence(Context(2)); DirectoryName(w, CertificateFactory.Name("CN=I")); w.PopSequence(Context(2)); w.PushSequence(Context(0)); w.PushSequence(Context(0)); w.WriteCharacterString(Ia5, "http://c.example/", Context(6)); w.PopSequence(Context(0)); w.PopSequence(Context(0)); w.PopSequence(); }), "the name after the issuer"),
            ("point", Der(w => { w.PushSequence(); w.WriteBitString([0x40], 6, Context(1)); w.WriteBitString([0x40], 6, Context(1)); w.PopSequence(); }), "reasons twice"),
            ("point", [0x30, 0x02, 0x82, 0x00], "a cRLIssuer primitive"),
            ("point", [0x30, 0x02, 0xA2, 0x00], "a cRLIssuer of no name"),
            ("point", [0x30, 0x02, 0xA1, 0x00], "reasons constructed"),
            ("point", [0x30, 0x04, 0x81, 0x02, 0x08, 0x00], "reasons of eight unused bits"),
            ("point", [0x30, 0x02, 0x80, 0x00], "a distributionPoint primitive"),
            ("point", [0x30, 0x02, 0xA0, 0x00], "a distributionPoint of nothing"),
            ("point", [0x30, 0x0C, 0xA0, 0x0A, 0xA0, 0x03, 0x86, 0x01, 0x61, 0xA0, 0x03, 0x86, 0x01, 0x62], "a distributionPoint of two names, the first good"),
            ("point", [0x30, 0x04, 0xA0, 0x02, 0xA2, 0x00], "a distributionPoint name [2]"),
            ("point", [0x30, 0x04, 0xA0, 0x02, 0x80, 0x00], "a fullName primitive"),
            ("point", [0x30, 0x04, 0xA0, 0x02, 0xA0, 0x00], "a fullName of no name"),
            ("point", [0x30, 0x04, 0xA0, 0x02, 0xA1, 0x00], "a relative name of no attribute"),
            ("point", [0x30, 0x18, 0xA0, 0x16, 0xA1, 0x14, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x42,
                       0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x41], "a relative name out of DER's SET OF order"),
            ("point", [0x30, 0x06, 0xA0, 0x04, 0xA1, 0x02, 0x05, 0x00], "a relative name's attribute that is no SEQUENCE"),
            ("point", [0x30, 0x0C, 0xA0, 0x0A, 0xA1, 0x08, 0x30, 0x06, 0x02, 0x01, 0x01, 0x0C, 0x01, 0x41], "an attribute type that is no OBJECT IDENTIFIER"),
            ("point", [0x30, 0x0B, 0xA0, 0x09, 0xA1, 0x07, 0x30, 0x05, 0x06, 0x03, 0x55, 0x04, 0x03], "an attribute without its value"),
            ("point", [0x30, 0x11, 0xA0, 0x0F, 0xA1, 0x0D, 0x30, 0x0B, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x41, 0x0C, 0x01, 0x42], "an attribute of two values"),
            ("access", [0x31, 0x00], "not a SEQUENCE"),
            ("access", [0x30, 0x00], "no method"),
            ("access", Der(w => { w.PushSequence(); w.WriteInteger(1); w.WriteCharacterString(Ia5, "http://o.example", Context(6)); w.PopSequence(); }), "a method that is no OBJECT IDENTIFIER"),
            ("access", Der(w => { w.PushSequence(); w.WriteObjectIdentifier(Ocsp); w.PopSequence(); }), "no location"),
            ("access", Der(w => { w.PushSequence(); w.WriteObjectIdentifier(Ocsp); w.WriteCharacterString(Ia5, "", Context(6)); w.PopSequence(); }), "an empty location"),
            ("access", Der(w => { w.PushSequence(); w.WriteObjectIdentifier(Ocsp); w.WriteCharacterString(Ia5, "http://o.example", Context(6)); w.WriteNull(); w.PopSequence(); }), "octets after the location"),
            ("name", [0x88, 0x01, 0x80], "a registeredID that is no OBJECT IDENTIFIER's DER"),
            ("name", Der(w => { w.PushSequence(Context(0)); w.WriteInteger(1); w.PushSequence(Context(0)); w.WriteNull(); w.PopSequence(Context(0)); w.PopSequence(Context(0)); }), "an otherName's type that is no OBJECT IDENTIFIER"),
            ("name", Der(w => { w.PushSequence(Context(0)); w.WriteObjectIdentifier("1.2.3"); w.PushSequence(Context(1)); w.WriteNull(); w.PopSequence(Context(1)); w.PopSequence(Context(0)); }), "an otherName's value under [1]"),
            ("name", Der(w => { w.PushSequence(Context(0)); w.WriteObjectIdentifier("1.2.3"); w.PushSequence(Context(0)); w.WriteNull(); w.PopSequence(Context(0)); w.WriteNull(); w.PopSequence(Context(0)); }), "octets after an otherName's value"),
            ("name", Der(w => { w.PushSequence(Context(0)); w.WriteObjectIdentifier("1.2.3"); w.PushSequence(Context(0)); w.PopSequence(Context(0)); w.PopSequence(Context(0)); }), "an otherName of no value"),
            ("name", [0xA5, 0x00], "an ediPartyName of nothing"),
            ("name", Der(w => { w.PushSequence(Context(5)); w.PushSequence(Context(1)); w.PopSequence(Context(1)); w.PopSequence(Context(5)); }), "a party of no string"),
            ("name", Der(w => { w.PushSequence(Context(5)); w.PushSequence(Context(1)); w.WriteCharacterString(Utf8, "A"); w.WriteCharacterString(Utf8, "B"); w.PopSequence(Context(1)); w.PopSequence(Context(5)); }), "a party of two strings"),
            ("name", Der(w => { w.PushSequence(Context(5)); w.PushSequence(Context(1)); w.PushSequence(); w.WriteNull(); w.PopSequence(); w.PopSequence(Context(1)); w.PopSequence(Context(5)); }), "a party that is no string"),
            ("name", Der(w => { w.PushSequence(Context(5)); w.PushSequence(Context(1)); w.WriteCharacterString(Utf8, "P"); w.PopSequence(Context(1)); w.WriteNull(); w.PopSequence(Context(5)); }), "octets after the party"),
            ("name", Der(w => { w.PushSequence(Context(5)); w.PushSequence(Context(0)); w.WriteCharacterString(Ia5, "A"); w.PopSequence(Context(0)); w.PushSequence(Context(1)); w.WriteCharacterString(Utf8, "P"); w.PopSequence(Context(1)); w.PopSequence(Context(5)); }), "an assigner of a type DirectoryString is not"),
        ];
        foreach ((string reader, byte[] input, string why) in refused)
        {
            Assert.True(ReadWith(reader, input) == -1, $"{reader}: {why} ({Convert.ToHexString(input)})");
        }

        // one part away from each refusal above, the structures read whole
        (string Reader, byte[] Input)[] read =
        [
            ("policy", PolicyOf(Notice(v => { v.PushSequence(); v.WriteCharacterString(Utf8, "Org"); v.PushSequence(); v.WriteInteger(1); v.PopSequence(); v.PopSequence(); v.WriteCharacterString(Utf8, "x"); }))),
            ("mapping", Der(w => { w.PushSequence(); w.WriteObjectIdentifier("1.2.3"); w.WriteObjectIdentifier("1.2.4"); w.PopSequence(); })),
            ("subtree", [0x30, 0x0A, 0x87, 0x08, 10, 0, 0, 0, 255, 0, 0, 0]),
            ("point", [0x30, 0x0E, 0xA0, 0x0C, 0xA1, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x41]),
            ("access", Der(w => { w.PushSequence(); w.WriteObjectIdentifier("1.2.3.4"); w.WriteCharacterString(Ia5, "http://o.example", Context(6)); w.PopSequence(); })),
            ("name", Der(w => { w.PushSequence(Context(0)); w.WriteObjectIdentifier("1.2.3"); w.PushSequence(Context(0)); w.WriteNull(); w.PopSequence(Context(0)); w.PopSequence(Context(0)); })),
        ];
        foreach ((string reader, byte[] input) in read)
        {
            Assert.True(ReadWith(reader, input) == input.Length, $"{reader}: {Convert.ToHexString(input)}");
        }
    }

    /// <summary>
    /// Each extension's parser refuses a value that is not its syntax in each way the syntax can be
    /// broken - the outer type, each field's tag, form and order, an element of the wrong type in a
    /// SEQUENCE OF, octets after the value, an INTEGER not in DER - and the extensions the library does
    /// not know are recognized by their whole identifier (a three-octet one outside id-ce, id-ce's
    /// past 63, id-ce's it does not know: counted, not read); an 8-octet purpose outside id-kp is
    /// another purpose; an access method of another length is no OCSP responder; a certificate whose
    /// algorithm identifier holds no OBJECT IDENTIFIER, or another, reads unflagged.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2-p1#2", "RFC5280-4.2.1.9-p3", "RFC5280-4.2.1.10-p3#4", "RFC5280-4.2.1.11-p5#1")]
    public void ExtensionsRefuseEveryMalformedValue()
    {
        Platform.RequireLinuxX64();
        byte[] dn = CertificateFactory.Name("CN=X");
        (string Oid, bool Critical, byte[] Value, string Why)[] refused =
        [
            (Aki, false, [0x04, 0x00], "authorityKeyIdentifier: not a SEQUENCE"),
            (Aki, false, [0x30, 0x02, 0x83, 0x00], "authorityKeyIdentifier: a field [3]"),
            (Aki, false, [0x30, 0x02, 0xA0, 0x00], "authorityKeyIdentifier: keyIdentifier constructed"),
            (Aki, false, [0x30, 0x02, 0x81, 0x00], "authorityKeyIdentifier: authorityCertIssuer primitive"),
            (Aki, false, [0x30, 0x02, 0xA1, 0x00], "authorityKeyIdentifier: authorityCertIssuer of no name"),
            (Aki, false, Der(w => { w.PushSequence(); w.PushSequence(Context(1)); DirectoryName(w, dn); w.PopSequence(Context(1)); w.WriteEncodedValue([0xA2, 0x00]); w.PopSequence(); }), "authorityKeyIdentifier: the serial constructed"),
            (Aki, false, Der(w => { w.PushSequence(); w.PushSequence(Context(1)); DirectoryName(w, dn); w.PopSequence(Context(1)); w.WriteEncodedValue([0x82, 0x02, 0x00, 0x01]); w.PopSequence(); }), "authorityKeyIdentifier: the serial not in DER"),
            (Ski, false, [0x05, 0x00], "subjectKeyIdentifier: not an OCTET STRING"),
            (Ku, true, [0x04, 0x00], "keyUsage: not a BIT STRING"),
            (Policies, false, [0x31, 0x00], "certificatePolicies: not a SEQUENCE"),
            (Policies, false, [0x30, 0x02, 0x05, 0x00], "certificatePolicies: a policy that is no PolicyInformation"),
            (Mappings, true, [0x31, 0x00], "policyMappings: not a SEQUENCE"),
            (Mappings, true, Der(w => { w.PushSequence(); w.PushSequence(); w.WriteObjectIdentifier("1.2.3"); w.PopSequence(); w.PopSequence(); }), "policyMappings: a mapping without its subject domain"),
            (San, false, [0x31, 0x00], "subjectAltName: not a SEQUENCE"),
            (Sda, false, [0x31, 0x00], "subjectDirectoryAttributes: not a SEQUENCE"),
            (Sda, false, [0x30, 0x02, 0x05, 0x00], "subjectDirectoryAttributes: an attribute that is no SEQUENCE"),
            (Sda, false, Der(w => { w.PushSequence(); w.PushSequence(); w.WriteInteger(1); w.PushSetOf(); w.WriteNull(); w.PopSetOf(); w.PopSequence(); w.PopSequence(); }), "subjectDirectoryAttributes: a type that is no OBJECT IDENTIFIER"),
            (Sda, false, Der(w => { w.PushSequence(); w.PushSequence(); w.WriteObjectIdentifier("2.5.4.3"); w.PopSequence(); w.PopSequence(); }), "subjectDirectoryAttributes: no values"),
            (Sda, false, Der(w => { w.PushSequence(); w.PushSequence(); w.WriteObjectIdentifier("2.5.4.3"); w.PushSequence(); w.WriteNull(); w.PopSequence(); w.PopSequence(); w.PopSequence(); }), "subjectDirectoryAttributes: values that are no SET"),
            (Sda, false, Der(w => { w.PushSequence(); w.PushSequence(); w.WriteObjectIdentifier("2.5.4.3"); w.PushSetOf(); w.WriteNull(); w.PopSetOf(); w.WriteNull(); w.PopSequence(); w.PopSequence(); }), "subjectDirectoryAttributes: octets after the values"),
            (Sda, false, Der(w => { w.PushSequence(); w.PushSequence(); w.WriteObjectIdentifier("2.5.4.3"); w.PushSetOf(); w.PopSetOf(); w.PopSequence(); w.PopSequence(); }), "subjectDirectoryAttributes: no value"),
            (Sda, false, [0x30, 0x0F, 0x30, 0x0D, 0x06, 0x03, 0x55, 0x04, 0x03, 0x31, 0x06, 0x0C, 0x01, 0x42, 0x0C, 0x01, 0x41], "subjectDirectoryAttributes: values out of DER's SET OF order"),
            (Bc, true, [0x31, 0x00], "basicConstraints: not a SEQUENCE"),
            (Bc, true, Der(w => { w.PushSequence(); w.WriteBoolean(true); w.WriteNull(); w.PopSequence(); }), "basicConstraints: a pathLenConstraint that is no INTEGER"),
            (Bc, true, Der(w => { w.PushSequence(); w.WriteNull(); w.PopSequence(); }), "basicConstraints: neither cA nor pathLenConstraint"),
            (Bc, true, Der(w => { w.PushSequence(); w.WriteBoolean(true); w.WriteInteger(1); w.WriteNull(); w.PopSequence(); }), "basicConstraints: octets after pathLenConstraint"),
            (Nc, true, [0x31, 0x00], "nameConstraints: not a SEQUENCE"),
            (Nc, true, [0x30, 0x07, 0xA2, 0x05, 0x30, 0x03, 0x82, 0x01, 0x61], "nameConstraints: a field [2]"),
            (Nc, true, [0x30, 0x02, 0x80, 0x00], "nameConstraints: permittedSubtrees primitive"),
            (Nc, true, [0x30, 0x0E, 0xA1, 0x05, 0x30, 0x03, 0x82, 0x01, 0x61, 0xA0, 0x05, 0x30, 0x03, 0x82, 0x01, 0x61], "nameConstraints: excluded before permitted"),
            (Nc, true, [0x30, 0x0E, 0xA0, 0x05, 0x30, 0x03, 0x82, 0x01, 0x61, 0xA0, 0x05, 0x30, 0x03, 0x82, 0x01, 0x61], "nameConstraints: permitted twice"),
            (Pc, true, [0x31, 0x00], "policyConstraints: not a SEQUENCE"),
            (Pc, true, [0x30, 0x03, 0x82, 0x01, 0x01], "policyConstraints: a field [2]"),
            (Pc, true, [0x30, 0x02, 0xA0, 0x00], "policyConstraints: requireExplicitPolicy constructed"),
            (Pc, true, [0x30, 0x06, 0x81, 0x01, 0x01, 0x80, 0x01, 0x01], "policyConstraints: out of order"),
            (Pc, true, [0x30, 0x06, 0x80, 0x01, 0x01, 0x80, 0x01, 0x01], "policyConstraints: requireExplicitPolicy twice"),
            (Pc, true, [0x30, 0x04, 0x80, 0x02, 0x00, 0x01], "policyConstraints: a SkipCerts not in DER"),
            (Eku, false, [0x31, 0x00], "extKeyUsage: not a SEQUENCE"),
            (Eku, false, [0x30, 0x02, 0x05, 0x00], "extKeyUsage: a purpose that is no OBJECT IDENTIFIER"),
            (CrlDp, false, [0x31, 0x00], "cRLDistributionPoints: not a SEQUENCE"),
            (CrlDp, false, [0x30, 0x02, 0x05, 0x00], "cRLDistributionPoints: a point that is no DistributionPoint"),
            (Iap, true, [0x05, 0x00], "inhibitAnyPolicy: not an INTEGER"),
            (Aia, false, [0x31, 0x00], "authorityInfoAccess: not a SEQUENCE"),
            (Aia, false, [0x30, 0x02, 0x05, 0x00], "authorityInfoAccess: a description that is no AccessDescription"),
            (Sct, false, [0x05, 0x00], "the SCT list: not an OCTET STRING"),
            (Sct, false, [0x04, 0x01, 0x00], "the SCT list: shorter than its length"),
            (Sct, false, [0x04, 0x03, 0x00, 0x01, 0x00], "the SCT list: no room for an SCT's length"),
            (NoCheck, false, [0x05, 0x00, 0x05, 0x00], "ocsp-nocheck: octets after its NULL"),
        ];
        foreach ((string oid, bool critical, byte[] value, string why) in refused)
        {
            (int r, _) = Read(CertificateFactory.Make([new(oid, critical, value)]));
            Assert.True(r == -1, $"{why} ({Convert.ToHexString(value)}): read {r}");
        }

        // the identifiers the library does not know, of every shape its lookup takes apart
        X509Extensions unknown = ReadOk([new("2.5.30.1", false, [0x05, 0x00]), new("2.5.29.99", true, [0x05, 0x00]), new("2.5.29.16", false, [0x05, 0x00])]);
        Assert.Equal((0u, 3u, 1u), (unknown.Present, unknown.Unknown, unknown.UnknownCritical));

        // an 8-octet purpose outside id-kp (id-ad-ocsp's identifier) is another purpose
        Assert.Equal(EkuOther, ReadOk(Eku, Der(w => { w.PushSequence(); w.WriteObjectIdentifier(Ocsp); w.PopSequence(); })).ExtKeyUsage);

        // an access method of another length is no OCSP responder: noRevAvail stands beside it
        byte[] other = Der(w => { w.PushSequence(); w.PushSequence(); w.WriteObjectIdentifier("1.2.3.4"); w.WriteCharacterString(UniversalTagNumber.IA5String, "http://x.example", Context(6)); w.PopSequence(); w.PopSequence(); });
        Assert.Equal(ExtNoRevAvail | ExtAia, ReadOk([new(NoRevAvail, false, [0x05, 0x00]), new(Aia, false, other)]).Present);

        // algorithm identifiers that hold no OBJECT IDENTIFIER, or another one: read, not unsigned
        foreach (byte[] algorithm in new byte[][] { [0x30, 0x00], [0x30, 0x02, 0x05, 0x00], [0x30, 0x05, 0x06, 0x03, 0x2A, 0x03, 0x04] })
        {
            byte[] der = CertificateFactory.Make([], signatureAlgorithm: algorithm, signatureValue: []);
            Certificate c;
            fixed (byte* p = der)
            {
                Assert.Equal(0, Native.CertificateRead(&c, p, (nuint)der.Length));
            }

            Assert.Equal(0u, c.Flags);
        }
    }

    /// <summary>One structure reader on its input, by name: "name" (httpasm_general_name_read, flags 0),
    /// "subtree", "policy", "mapping", "point", "access".</summary>
    /// <param name="reader">The reader's name.</param>
    /// <param name="input">Its input, read whole.</param>
    /// <returns>The reader's answer: the element's length, or -1.</returns>
    /// <exception cref="ArgumentOutOfRangeException">A name no reader has.</exception>
    private static long ReadWith(string reader, byte[] input)
    {
        byte[] kept = Keep(input);
        fixed (byte* p = kept)
        {
            nuint n = (nuint)kept.Length;
            GeneralName name;
            PolicyInformation policy;
            PolicyMapping mapping;
            DistributionPoint point;
            AccessDescription description;
            return reader switch
            {
                "name" => Native.GeneralNameRead(&name, p, n, 0),
                "subtree" => Native.GeneralSubtreeRead(&name, p, n),
                "policy" => Native.PolicyRead(&policy, p, n),
                "mapping" => Native.PolicyMappingRead(&mapping, p, n),
                "point" => Native.DistributionPointRead(&point, p, n),
                "access" => Native.AccessDescriptionRead(&description, p, n),
                _ => throw new ArgumentOutOfRangeException(nameof(reader), reader, "no such reader"),
            };
        }
    }

    /// <summary>
    /// GeneralName's every form read by httpasm_general_name_read, alone and from a following
    /// name's octets: rfc822Name, dNSName and URI as their characters, iPAddress of 4 and 16 octets
    /// (8 and 32 only as a subtree's base), a directoryName's Name, a registeredID's arcs, an
    /// otherName's type and value (RFC 9598's SmtpUTF8Mailbox a UTF8String, refused as another
    /// string or empty), an ediPartyName with and without its assigner, an x400Address of the
    /// ORAddress's every shape; a subtree's base of an empty IA5 form (every name of its form) or a
    /// dNSName " ", both refused outside a subtree; refused: a directoryName that is no Name, an
    /// otherName without its [0] or with two values, an ediPartyName without its party, of a
    /// foreign string type or of an empty string, an x400Address of another shape, a truncated
    /// name, a flag of no meaning.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.6-p5#2", "RFC5280-4.2.1.6-p5#3", "RFC5280-4.2.1.6-p6#3", "RFC5280-4.2.1.6-p12#2", "RFC5280-4.2.1.6-p19",
        "RFC9598-3-3")]
    public void ReadsEveryGeneralNameForm()
    {
        Platform.RequireLinuxX64();
        foreach (bool subtree in new[] { false, true })
        {
            foreach (Action<AsnWriter> form in EveryForm(subtree))
            {
                byte[] one = Der(form);
                byte[] two = [.. one, .. one];
                GeneralName name;
                fixed (byte* p = two)
                {
                    Assert.Equal(one.Length, Native.GeneralNameRead(&name, p, (nuint)two.Length, subtree ? 1u : 0u));
                }
            }
        }

        // the values
        AssertName(2u, "a.example"u8.ToArray(), ReadName(Der(w => w.WriteCharacterString(UniversalTagNumber.IA5String, "a.example", Context(2)))));
        AssertName(8u, Oid("1.2.840.113549"), ReadName(Der(w => w.WriteObjectIdentifier("1.2.840.113549", Context(8)))));
        byte[] dn = CertificateFactory.Name("CN=Directory");
        AssertName(4u, dn, ReadName(Der(w => DirectoryName(w, dn))));
        GeneralName smtp;
        byte[] mailbox = Der(w => OtherName(w, SmtpUtf8, v => v.WriteCharacterString(UniversalTagNumber.UTF8String, "\u00FCser@example.com")));
        fixed (byte* p = mailbox)
        {
            Assert.Equal(mailbox.Length, Native.GeneralNameRead(&smtp, p, (nuint)mailbox.Length, 0));
        }

        Assert.Equal(Oid(SmtpUtf8), Bytes(smtp.OtherType, smtp.OtherTypeLength));
        Assert.Equal(Der(w => w.WriteCharacterString(UniversalTagNumber.UTF8String, "\u00FCser@example.com")), Bytes(smtp.Value, smtp.ValueLength));

        byte[][] refused =
        [
            Der(w => OtherName(w, SmtpUtf8, v => v.WriteCharacterString(UniversalTagNumber.IA5String, "user@example.com"))),
            Der(w => { w.PushSequence(Context(0)); w.WriteObjectIdentifier("1.2.3"); w.PopSequence(Context(0)); }),
            Der(w => { w.PushSequence(Context(0)); w.WriteObjectIdentifier("1.2.3"); w.PushSequence(Context(0)); w.WriteNull(); w.WriteNull(); w.PopSequence(Context(0)); w.PopSequence(Context(0)); }),
            Der(w => { w.PushSequence(Context(4)); w.WriteNull(); w.PopSequence(Context(4)); }),
            Der(w => { w.PushSequence(Context(5)); w.PushSequence(Context(0)); w.WriteCharacterString(UniversalTagNumber.UTF8String, "A"); w.PopSequence(Context(0)); w.PopSequence(Context(5)); }),
            Der(w => { w.PushSequence(Context(5)); w.PushSequence(Context(1)); w.WriteCharacterString(UniversalTagNumber.IA5String, "P"); w.PopSequence(Context(1)); w.PopSequence(Context(5)); }),
            [0x82, 0x05, 0x61],
            Der(w => OtherName(w, SmtpUtf8, v => v.WriteCharacterString(UniversalTagNumber.UTF8String, ""))),       // SIZE (1..MAX)
            Der(w => { w.PushSequence(Context(5)); w.PushSequence(Context(1)); w.WriteCharacterString(UniversalTagNumber.UTF8String, ""); w.PopSequence(Context(1)); w.PopSequence(Context(5)); }),
            Der(w => { w.PushSequence(Context(5)); w.PushSequence(Context(0)); w.WriteCharacterString(UniversalTagNumber.PrintableString, ""); w.PopSequence(Context(0)); w.PushSequence(Context(1)); w.WriteCharacterString(UniversalTagNumber.UTF8String, "P"); w.PopSequence(Context(1)); w.PopSequence(Context(5)); }),
            [0xA3, 0x00],                                                                  // an ORAddress of nothing
            [0xA3, 0x02, 0x31, 0x00],                                                      // its first part a SET
            [0xA3, 0x06, 0x30, 0x00, 0x31, 0x00, 0x30, 0x00],                              // a SEQUENCE after the SET
            [0xA3, 0x08, 0x30, 0x00, 0x30, 0x00, 0x31, 0x00, 0x31, 0x00],                  // a fourth part
            [0x82, 0x00], [0x81, 0x00], [0x86, 0x00], [0x82, 0x01, 0x20],                  // empty, and " ", outside a subtree
        ];
        foreach (byte[] bad in refused)
        {
            GeneralName name;
            fixed (byte* p = bad)
            {
                Assert.True(Native.GeneralNameRead(&name, p, (nuint)bad.Length, 0) == -1, Convert.ToHexString(bad));
            }
        }

        // an ORAddress of each shape X.411 allows; a subtree's base of an empty IA5 form, or " "
        byte[][] x400 = [[0xA3, 0x02, 0x30, 0x00], [0xA3, 0x04, 0x30, 0x00, 0x30, 0x00], [0xA3, 0x04, 0x30, 0x00, 0x31, 0x00], [0xA3, 0x06, 0x30, 0x00, 0x30, 0x00, 0x31, 0x00]];
        foreach (byte[] address in x400)
        {
            AssertName(3u, address[2..], ReadName(address));
        }

        foreach (byte[] constraint in new byte[][] { [0x82, 0x00], [0x81, 0x00], [0x86, 0x00], [0x82, 0x01, 0x20] })
        {
            GeneralName name;
            fixed (byte* p = constraint)
            {
                Assert.Equal(constraint.Length, Native.GeneralNameRead(&name, p, (nuint)constraint.Length, 1));
                Assert.Equal((uint)(constraint[0] & 0x1F), name.Kind);
            }
        }

        // a flag of no meaning, on a name that reads under 0 and 1
        byte[] dns = [0x82, 0x01, 0x61];
        fixed (byte* p = dns)
        {
            GeneralName name;
            Assert.Equal(-1, Native.GeneralNameRead(&name, p, 3, 2));
            Assert.Equal(-1, Native.GeneralNameRead(&name, p, 3, 0x80000001));
            Assert.Equal(3, Native.GeneralNameRead(&name, p, 3, 1));
        }
    }

    /// <summary>
    /// RFC 9608: noRevAvail is the certificate's own (an end entity's, nothing pointing at
    /// revocation): with cA, CRL distribution points, the freshest CRL or an OCSP responder in
    /// authorityInfoAccess the certificate is invalid (-1); with caIssuers alone it reads.
    /// </summary>
    [Fact]
    [Requirement("RFC9608-3-3", "RFC9608-3-1#1", "RFC9608-3-1#2", "RFC9608-3-2.1.1", "RFC9608-3-2.2.1", "RFC9608-3-2.3.1",
        "RFC9608-3-2.4.1", "RFC9608-2-2")]
    public void HoldsRfc9608sRules()
    {
        Platform.RequireLinuxX64();
        CertificateFactory.Extension noRev = new(NoRevAvail, false, [0x05, 0x00]);
        byte[] ca = Der(w => { w.PushSequence(); w.WriteBoolean(true); w.PopSequence(); });
        byte[] point = Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.PushSequence(Context(0));
            w.PushSequence(Context(0));
            w.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example/x.crl", Context(6));
            w.PopSequence(Context(0));
            w.PopSequence(Context(0));
            w.PopSequence();
            w.PopSequence();
        });
        byte[] Access(string method) => Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.WriteObjectIdentifier(method);
            w.WriteCharacterString(UniversalTagNumber.IA5String, "http://x.example", Context(6));
            w.PopSequence();
            w.PopSequence();
        });
        Assert.Equal(0, Read(CertificateFactory.Make([noRev])).Result);
        Assert.Equal(0, Read(CertificateFactory.Make([noRev, new(Aia, false, Access(CaIssuers))])).Result);
        Assert.Equal(-1, Read(CertificateFactory.Make([noRev, new(Bc, true, ca)])).Result);
        Assert.Equal(-1, Read(CertificateFactory.Make([noRev, new(CrlDp, false, point)])).Result);
        Assert.Equal(-1, Read(CertificateFactory.Make([noRev, new(Freshest, false, point)])).Result);
        Assert.Equal(-1, Read(CertificateFactory.Make([noRev, new(Aia, false, Access(Ocsp))])).Result);
    }

    /// <summary>
    /// RFC 9925's unsigned certificates: id-alg-unsigned, parameters omitted, in both algorithm
    /// fields and a signature BIT STRING of no bits, read (httpasm_certificate_read flags it
    /// HTTPASM_CERTIFICATE_UNSIGNED: a validator must not take it in a path, 9925 4); with
    /// parameters, or with a signature, refused. Any certificate with an empty issuer is refused
    /// (RFC 5280 4.1.2.4: the issuer MUST be a non-empty DN; 9925's placeholder is one).
    /// </summary>
    [Fact]
    [Requirement("RFC9925-3.1-1", "RFC9925-3.1-3#1", "RFC9925-3.1-3#2", "RFC9925-4-2.1.1", "RFC5280-4.1.2.4-p1")]
    public void ReadsRfc9925sUnsignedCertificates()
    {
        Platform.RequireLinuxX64();
        byte[] unsigned = Der(w => { w.PushSequence(); w.WriteObjectIdentifier("1.3.6.1.5.5.7.6.36"); w.PopSequence(); });
        byte[] withNull = Der(w => { w.PushSequence(); w.WriteObjectIdentifier("1.3.6.1.5.5.7.6.36"); w.WriteNull(); w.PopSequence(); });
        byte[] placeholder = Der(w =>
        {
            w.PushSequence();
            w.PushSetOf();
            w.PushSequence();
            w.WriteObjectIdentifier("1.3.6.1.5.5.7.25.1");
            w.WriteCharacterString(UniversalTagNumber.UTF8String, "");
            w.PopSequence();
            w.PopSetOf();
            w.PopSequence();
        });
        Certificate c;
        byte[] good = CertificateFactory.Make([], issuer: placeholder, signatureAlgorithm: unsigned, signatureValue: []);
        fixed (byte* p = good)
        {
            Assert.Equal(0, Native.CertificateRead(&c, p, (nuint)good.Length));
        }

        Assert.Equal(1u, c.Flags);                                  // HTTPASM_CERTIFICATE_UNSIGNED
        Assert.Equal(0u, c.SignatureLength);
        foreach (byte[] bad in new[]
                 {
                     CertificateFactory.Make([], signatureAlgorithm: withNull, signatureValue: []),
                     CertificateFactory.Make([], signatureAlgorithm: unsigned, signatureValue: [1, 2, 3]),
                     CertificateFactory.Make([], issuer: [0x30, 0x00]),
                 })
        {
            fixed (byte* p = bad)
            {
                Assert.Equal(-1, Native.CertificateRead(&c, p, (nuint)bad.Length));
            }
        }

        byte[] signedOne = CertificateFactory.Make([]);
        fixed (byte* p = signedOne)
        {
            Assert.Equal(0, Native.CertificateRead(&c, p, (nuint)signedOne.Length));
        }

        Assert.Equal(0u, c.Flags);
    }

    /// <summary>
    /// The machine's trust store, every certificate of it (Ubuntu's and CI's
    /// /etc/ssl/certs/ca-certificates.crt: some 140 roots of every era): each reads, its extensions
    /// read, and what they say agrees with .NET's own decoding - basicConstraints (cA and its path
    /// length), keyUsage's bits, the subject key identifier, extKeyUsage's purposes.
    /// </summary>
    [Fact]
    public void ReadsTheSystemsTrustStore()
    {
        Platform.RequireLinuxX64();
        const string bundle = "/etc/ssl/certs/ca-certificates.crt";
        if (!File.Exists(bundle))
        {
            string reason = $"{bundle} is not here (a container without ca-certificates)";
            if (Environment.GetEnvironmentVariable("HTTPASM_REQUIRE_VECTORS") == "1")
            {
                Assert.Fail(reason);
            }

            Assert.Skip(reason);
        }

        var store = new X509Certificate2Collection();
        store.ImportFromPemFile(bundle);
        Assert.True(store.Count > 50, $"only {store.Count} certificates in {bundle}");
        foreach (X509Certificate2 root in store)
        {
            (int r, X509Extensions x) = Read(root.RawData);
            Assert.True(r == 0, $"{root.Subject}: {r}");
            if (root.Extensions.OfType<X509BasicConstraintsExtension>().FirstOrDefault() is { } bc)
            {
                Assert.Equal(bc.CertificateAuthority ? 1u : 0u, x.Ca);
                Assert.Equal(bc.HasPathLengthConstraint ? bc.PathLengthConstraint : -1, x.PathLength);
            }

            if (root.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault() is { } ku)
            {
                Assert.Equal(KeyUsageBits(ku.KeyUsages), x.KeyUsage);
            }

            if (root.Extensions.OfType<X509SubjectKeyIdentifierExtension>().FirstOrDefault() is { SubjectKeyIdentifier: { } id })
            {
                Assert.Equal(Convert.FromHexString(id), Bytes(x.SubjectKeyId, x.SubjectKeyIdLength));
            }

            if (root.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault() is { } eku)
            {
                Assert.Equal(eku.EnhancedKeyUsages.Count > 0, x.ExtKeyUsage != 0);
            }
        }
    }

    // ---- reading -------------------------------------------------------------------------------

    /// <summary>httpasm_certificate_read then httpasm_certificate_extensions of a certificate.</summary>
    /// <param name="der">The certificate.</param>
    /// <returns>The extensions' answer (-2 when the certificate itself did not read) and what they gave.
    /// The struct's pointers are into a pinned copy kept alive for the test's run.</returns>
    private static (int Result, X509Extensions Extensions) Read(byte[] der)
    {
        byte[] kept = Keep(der);
        Certificate c;
        X509Extensions x;
        fixed (byte* p = kept)
        {
            if (Native.CertificateRead(&c, p, (nuint)kept.Length) != 0)
            {
                return (-2, default);
            }

            return (Native.CertificateExtensions(&x, &c), x);
        }
    }

    /// <summary>A certificate carrying one extension (not critical), which must read.</summary>
    /// <param name="oid">The extension.</param>
    /// <param name="value">Its value's DER.</param>
    /// <returns>What was read.</returns>
    private static X509Extensions ReadOk(string oid, byte[] value) => ReadOk([new(oid, false, value)]);

    /// <summary>A certificate carrying these extensions, which must read.</summary>
    /// <param name="extensions">The extensions.</param>
    /// <returns>What was read.</returns>
    private static X509Extensions ReadOk(CertificateFactory.Extension[] extensions)
    {
        (int r, X509Extensions x) = Read(CertificateFactory.Make(extensions));
        Assert.True(r == 0, $"{string.Join(", ", extensions.Select(e => e.Oid))}: read {r}");
        return x;
    }

    /// <summary>The pinned copies the read structs point into, alive for the process (a test's
    /// handful of certificates).</summary>
    private static readonly List<byte[]> Kept = [];

    /// <summary>A copy of octets pinned for the process, so the pointers a struct holds stay valid
    /// after the read returns.</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>The pinned copy.</returns>
    private static byte[] Keep(byte[] octets)
    {
        byte[] pinned = GC.AllocateArray<byte>(octets.Length, pinned: true);
        octets.CopyTo(pinned, 0);
        lock (Kept)
        {
            Kept.Add(pinned);
        }

        return pinned;
    }

    /// <summary>The octets at a pointer.</summary>
    /// <param name="p">The first octet (null with 0 for none).</param>
    /// <param name="length">The count.</param>
    /// <returns>A copy.</returns>
    private static byte[] Bytes(byte* p, nuint length) => new ReadOnlySpan<byte>(p, (int)length).ToArray();

    /// <summary>Every GeneralName of a GeneralNames' contents, by httpasm_general_name_read.</summary>
    /// <param name="p">The contents.</param>
    /// <param name="length">Their count.</param>
    /// <returns>Each name's kind, value and otherName type.</returns>
    private static List<(uint Kind, byte[] Value, byte[]? Other)> GeneralNames(byte* p, nuint length)
    {
        var names = new List<(uint, byte[], byte[]?)>();
        for (nuint at = 0; at < length;)
        {
            GeneralName name;
            long n = Native.GeneralNameRead(&name, p + at, length - at, 0);
            Assert.True(n > 0);
            names.Add((name.Kind, Bytes(name.Value, name.ValueLength), name.OtherType == null ? null : Bytes(name.OtherType, name.OtherTypeLength)));
            at += (nuint)n;
        }

        return names;
    }

    /// <summary>The one name of a GeneralNames' contents.</summary>
    /// <param name="p">The contents.</param>
    /// <param name="length">Their count.</param>
    /// <returns>Its kind and value.</returns>
    private static (uint, byte[]) OneName(byte* p, nuint length)
    {
        (uint kind, byte[] value, byte[]? _) = GeneralNames(p, length).Single();
        return (kind, value);
    }

    /// <summary>Asserts a (kind, value) read: the kind, then the value's octets (a tuple's Equals
    /// compares arrays by reference, so the two are held apart).</summary>
    /// <param name="kind">The expected HTTPASM_GN_* kind.</param>
    /// <param name="value">The expected octets.</param>
    /// <param name="actual">What was read.</param>
    private static void AssertName(uint kind, byte[] value, (uint Kind, byte[] Value) actual)
    {
        Assert.Equal(kind, actual.Kind);
        Assert.Equal(value, actual.Value);
    }

    /// <summary>One GeneralName's encoding read alone.</summary>
    /// <param name="der">Its DER.</param>
    /// <returns>Its kind and value.</returns>
    private static (uint, byte[]) ReadName(byte[] der)
    {
        GeneralName name;
        fixed (byte* p = der)
        {
            Assert.Equal(der.Length, Native.GeneralNameRead(&name, p, (nuint)der.Length, 0));
            return (name.Kind, Bytes(name.Value, name.ValueLength));
        }
    }

    /// <summary>Every PolicyInformation of the extensions' policies.</summary>
    /// <param name="x">What was read.</param>
    /// <returns>The policies.</returns>
    private static List<PolicyInformation> ReadPolicies(X509Extensions x)
    {
        var list = new List<PolicyInformation>();
        for (nuint at = 0; at < x.PoliciesLength;)
        {
            PolicyInformation p;
            long n = Native.PolicyRead(&p, x.Policies + at, x.PoliciesLength - at);
            Assert.True(n > 0);
            list.Add(p);
            at += (nuint)n;
        }

        return list;
    }

    /// <summary>Every GeneralSubtree's base of subtrees' contents.</summary>
    /// <param name="p">The contents.</param>
    /// <param name="length">Their count.</param>
    /// <returns>The bases.</returns>
    private static List<GeneralName> Subtrees(byte* p, nuint length)
    {
        var list = new List<GeneralName>();
        for (nuint at = 0; at < length;)
        {
            GeneralName name;
            long n = Native.GeneralSubtreeRead(&name, p + at, length - at);
            Assert.True(n > 0);
            list.Add(name);
            at += (nuint)n;
        }

        return list;
    }

    /// <summary>Every DistributionPoint of a list's contents.</summary>
    /// <param name="p">The contents.</param>
    /// <param name="length">Their count.</param>
    /// <returns>The points.</returns>
    private static List<DistributionPoint> Points(byte* p, nuint length)
    {
        var list = new List<DistributionPoint>();
        for (nuint at = 0; at < length;)
        {
            DistributionPoint point;
            long n = Native.DistributionPointRead(&point, p + at, length - at);
            Assert.True(n > 0);
            list.Add(point);
            at += (nuint)n;
        }

        return list;
    }

    /// <summary>Every AccessDescription of a list's contents.</summary>
    /// <param name="p">The contents.</param>
    /// <param name="length">Their count.</param>
    /// <returns>The descriptions.</returns>
    private static List<AccessDescription> Descriptions(byte* p, nuint length)
    {
        var list = new List<AccessDescription>();
        for (nuint at = 0; at < length;)
        {
            AccessDescription description;
            long n = Native.AccessDescriptionRead(&description, p + at, length - at);
            Assert.True(n > 0);
            list.Add(description);
            at += (nuint)n;
        }

        return list;
    }

    /// <summary>.NET's key usage flags as the library's bits (bit n of the BIT STRING as 1 &lt;&lt; n).</summary>
    /// <param name="flags">.NET's flags.</param>
    /// <returns>The bits.</returns>
    private static uint KeyUsageBits(X509KeyUsageFlags flags)
    {
        (X509KeyUsageFlags Flag, int Bit)[] map =
        [
            (X509KeyUsageFlags.DigitalSignature, 0), (X509KeyUsageFlags.NonRepudiation, 1), (X509KeyUsageFlags.KeyEncipherment, 2),
            (X509KeyUsageFlags.DataEncipherment, 3), (X509KeyUsageFlags.KeyAgreement, 4), (X509KeyUsageFlags.KeyCertSign, 5),
            (X509KeyUsageFlags.CrlSign, 6), (X509KeyUsageFlags.EncipherOnly, 7), (X509KeyUsageFlags.DecipherOnly, 8),
        ];
        return map.Where(m => flags.HasFlag(m.Flag)).Aggregate(0u, (bits, m) => bits | 1u << m.Bit);
    }

    // ---- writing ---------------------------------------------------------------------------------

    /// <summary>A context-specific tag.</summary>
    /// <param name="n">Its number.</param>
    /// <returns>The tag.</returns>
    private static Asn1Tag Context(int n) => new(TagClass.ContextSpecific, n);

    /// <summary>The DER of what a step writes.</summary>
    /// <param name="write">The writes.</param>
    /// <returns>The encoding.</returns>
    private static byte[] Der(Action<AsnWriter> write)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        write(w);
        return w.Encode();
    }

    /// <summary>An OBJECT IDENTIFIER's contents octets.</summary>
    /// <param name="oid">Its dotted form.</param>
    /// <returns>The contents.</returns>
    private static byte[] Oid(string oid) => Der(w => w.WriteObjectIdentifier(oid))[2..];

    /// <summary>directoryName [4] EXPLICIT Name.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="name">The Name's DER.</param>
    private static void DirectoryName(AsnWriter w, byte[] name)
    {
        w.PushSequence(Context(4));
        w.WriteEncodedValue(name);
        w.PopSequence(Context(4));
    }

    /// <summary>otherName [0] { type-id, [0] EXPLICIT value }.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="type">The type-id.</param>
    /// <param name="value">Writes the value.</param>
    private static void OtherName(AsnWriter w, string type, Action<AsnWriter> value)
    {
        w.PushSequence(Context(0));
        w.WriteObjectIdentifier(type);
        w.PushSequence(Context(0));
        value(w);
        w.PopSequence(Context(0));
        w.PopSequence(Context(0));
    }

    /// <summary>A PolicyInformation: its identifier and, when given, its qualifiers' writes.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="id">The policy.</param>
    /// <param name="qualifiers">Writes the qualifiers, or null for none.</param>
    private static void Policy(AsnWriter w, string id, Action<AsnWriter>? qualifiers)
    {
        w.PushSequence();
        w.WriteObjectIdentifier(id);
        if (qualifiers is not null)
        {
            w.PushSequence();
            qualifiers(w);
            w.PopSequence();
        }

        w.PopSequence();
    }

    /// <summary>A PolicyQualifierInfo.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="id">The qualifier's identifier.</param>
    /// <param name="value">Writes the qualifier.</param>
    private static void Qualifier(AsnWriter w, string id, Action<AsnWriter> value)
    {
        w.PushSequence();
        w.WriteObjectIdentifier(id);
        value(w);
        w.PopSequence();
    }

    /// <summary>A writer for each GeneralName form (a subtree's base: iPAddress as address and mask).</summary>
    /// <param name="subtree">Whether for a name constraint.</param>
    /// <returns>The writers.</returns>
    private static List<Action<AsnWriter>> EveryForm(bool subtree) =>
    [
        w => OtherName(w, "1.3.6.1.4.1.311.20.2.3", v => v.WriteCharacterString(UniversalTagNumber.UTF8String, "upn@example.com")),
        w => OtherName(w, SmtpUtf8, v => v.WriteCharacterString(UniversalTagNumber.UTF8String, "\u00FC@example.com")),
        w => w.WriteCharacterString(UniversalTagNumber.IA5String, "user@example.com", Context(1)),
        w => w.WriteCharacterString(UniversalTagNumber.IA5String, "host.example", Context(2)),
        w => { w.PushSequence(Context(3)); w.PushSequence(); w.PopSequence(); w.PopSequence(Context(3)); },
        w => DirectoryName(w, CertificateFactory.Name("CN=Dir, O=Example")),
        w =>
        {
            w.PushSequence(Context(5));
            w.PushSequence(Context(0));
            w.WriteCharacterString(UniversalTagNumber.PrintableString, "Assigner");
            w.PopSequence(Context(0));
            w.PushSequence(Context(1));
            w.WriteCharacterString(UniversalTagNumber.UTF8String, "Party");
            w.PopSequence(Context(1));
            w.PopSequence(Context(5));
        },
        w => { w.PushSequence(Context(5)); w.PushSequence(Context(1)); w.WriteCharacterString(UniversalTagNumber.BMPString, "Party"); w.PopSequence(Context(1)); w.PopSequence(Context(5)); },
        w => w.WriteCharacterString(UniversalTagNumber.IA5String, "https://example.com/x", Context(6)),
        w => w.WriteOctetString(subtree ? [192, 0, 2, 0, 255, 255, 255, 0] : [192, 0, 2, 1], Context(7)),
        w => w.WriteOctetString(new byte[subtree ? 32 : 16], Context(7)),
        w => w.WriteObjectIdentifier("1.2.3.4", Context(8)),
    ];

    /// <summary>Compares (kind, value, type) triples by content.</summary>
    private sealed class NameComparer : IEqualityComparer<(uint Kind, byte[] Value, byte[]? Other)>
    {
        /// <summary>Whether two triples hold the same kind and octets.</summary>
        /// <param name="x">One.</param>
        /// <param name="y">The other.</param>
        /// <returns>Whether they are equal.</returns>
        public bool Equals((uint Kind, byte[] Value, byte[]? Other) x, (uint Kind, byte[] Value, byte[]? Other) y) =>
            x.Kind == y.Kind && x.Value.AsSpan().SequenceEqual(y.Value) && (x.Other ?? []).AsSpan().SequenceEqual(y.Other ?? []);

        /// <summary>A hash of the kind and the value's length.</summary>
        /// <param name="obj">The triple.</param>
        /// <returns>The hash.</returns>
        public int GetHashCode((uint Kind, byte[] Value, byte[]? Other) obj) => HashCode.Combine(obj.Kind, obj.Value.Length);
    }
}

/// <summary>
/// Certificates made to order for the step-4 tests: an X.509 v3 certificate (or v1 with no
/// extensions given as null) whose extensions are any (identifier, critical, value) - malformed
/// values and twins included, which .NET's CertificateRequest refuses to write - signed by an
/// ECDSA P-256 key over its TBSCertificate (so a verifier takes it), or unsigned (RFC 9925).
/// </summary>
internal static class CertificateFactory
{
    /// <summary>One extension as the certificate carries it.</summary>
    /// <param name="Oid">Its identifier.</param>
    /// <param name="Critical">Whether marked critical.</param>
    /// <param name="Value">Its value's DER (the OCTET STRING's contents): any octets.</param>
    internal sealed record Extension(string Oid, bool Critical, byte[] Value);

    /// <summary>The signing key, shared by every certificate made (the tests read; signatures are checked
    /// in step 6).</summary>
    private static readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    /// <summary>ecdsa-with-SHA256's AlgorithmIdentifier (parameters absent: RFC 5758 3.2).</summary>
    private static readonly byte[] EcdsaSha256 = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

    /// <summary>A Name from its string form, as .NET writes one.</summary>
    /// <param name="text">The distinguished name ("CN=x, O=y").</param>
    /// <returns>Its DER.</returns>
    public static byte[] Name(string text) => new X500DistinguishedName(text).RawData;

    /// <summary>Makes a certificate.</summary>
    /// <param name="extensions">Its extensions (an empty list writes none and no [3]).</param>
    /// <param name="issuer">The issuer's DER (a default name when null).</param>
    /// <param name="subject">The subject's DER (a default name when null).</param>
    /// <param name="signatureAlgorithm">Both algorithm fields' DER (ECDSA with SHA-256 when null).</param>
    /// <param name="signatureValue">The signature's octets (the ECDSA signature when null).</param>
    /// <param name="criticalFalse">Write each extension's critical field even when FALSE (DER forbids it).</param>
    /// <returns>The certificate's DER.</returns>
    public static byte[] Make(IReadOnlyList<Extension> extensions, byte[]? issuer = null, byte[]? subject = null,
        byte[]? signatureAlgorithm = null, byte[]? signatureValue = null, bool criticalFalse = false)
    {
        byte[] algorithm = signatureAlgorithm ?? EcdsaSha256;
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        tbs.PushSequence();
        tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
        tbs.WriteInteger(2);                                        // v3
        tbs.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
        tbs.WriteInteger(RandomNumberGenerator.GetInt32(1, int.MaxValue));
        tbs.WriteEncodedValue(algorithm);
        tbs.WriteEncodedValue(issuer ?? Name("CN=Factory Issuer"));
        tbs.PushSequence();
        tbs.WriteUtcTime(DateTimeOffset.UtcNow.AddDays(-1));
        tbs.WriteUtcTime(DateTimeOffset.UtcNow.AddDays(30));
        tbs.PopSequence();
        tbs.WriteEncodedValue(subject ?? Name("CN=Factory Subject"));
        tbs.WriteEncodedValue(Key.ExportSubjectPublicKeyInfo());
        if (extensions.Count > 0)
        {
            tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3));
            tbs.PushSequence();
            foreach (Extension e in extensions)
            {
                tbs.PushSequence();
                tbs.WriteObjectIdentifier(e.Oid);
                if (e.Critical || criticalFalse)
                {
                    tbs.WriteBoolean(e.Critical);
                }

                tbs.WriteOctetString(e.Value);
                tbs.PopSequence();
            }

            tbs.PopSequence();
            tbs.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 3));
        }

        tbs.PopSequence();
        byte[] tbsDer = tbs.Encode();
        byte[] signature = signatureValue ?? Key.SignData(tbsDer, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var certificate = new AsnWriter(AsnEncodingRules.DER);
        certificate.PushSequence();
        certificate.WriteEncodedValue(tbsDer);
        certificate.WriteEncodedValue(algorithm);
        certificate.WriteBitString(signature);
        certificate.PopSequence();
        return certificate.Encode();
    }
}
