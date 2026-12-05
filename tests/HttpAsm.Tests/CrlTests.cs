using System.Formats.Asn1;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Ext = HttpAsm.Tests.CertificateFactory.Extension;

namespace HttpAsm.Tests;

/// <summary>
/// M3 step 4c: certificate revocation lists (RFC 5280 5; asn1/crl.asm, and the CRL extensions in
/// asn1/x509ext.asm) - the list read and checked whole, its entries walked by a cursor that carries
/// an indirect CRL's certificate issuer, the entry and CRL extensions read. CRLs come from .NET's own
/// CertificateRevocationListBuilder (what a real CA library writes) and from <see cref="CrlFactory"/>
/// (any shape, malformed ones included, signed by .NET).
/// </summary>
public sealed unsafe class CrlTests
{
    // ---- the identifiers ---------------------------------------------------------------------

    private const string Aki = "2.5.29.35", Ian = "2.5.29.18", CrlNumber = "2.5.29.20", Delta = "2.5.29.27", Idp = "2.5.29.28";
    private const string Freshest = "2.5.29.46", Aia = "1.3.6.1.5.5.7.1.1", Reason = "2.5.29.21", Invalidity = "2.5.29.24";
    private const string CertificateIssuer = "2.5.29.29", Ocsp = "1.3.6.1.5.5.7.48.1", CaIssuers = "1.3.6.1.5.5.7.48.2";

    /// <summary>The HTTPASM_CRL_EXT_* bits (httpasm.h).</summary>
    private const uint ExtAki = 1u << 0, ExtIan = 1u << 1, ExtNumber = 1u << 2, ExtDelta = 1u << 3, ExtIdp = 1u << 4, ExtFreshest = 1u << 5,
        ExtAia = 1u << 6;

    /// <summary>The HTTPASM_CRL_ENTRY_* bits.</summary>
    private const uint EntryReason = 1, EntryInvalidity = 2, EntryIssuer = 4;

    /// <summary>The HTTPASM_IDP_* bits.</summary>
    private const uint IdpUser = 1, IdpCa = 2, IdpIndirect = 4, IdpAttribute = 8;

    /// <summary>The structs' sizes are the library's (ids 53 to 56; the table's end is Pkcs12Tests', past id 57).</summary>
    [Fact]
    public void StructuresMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((uint)Unsafe.SizeOf<Crl>(), Native.StructSize(53));
        Assert.Equal(144u, Native.StructSize(53));
        Assert.Equal((uint)Unsafe.SizeOf<CrlEntry>(), Native.StructSize(54));
        Assert.Equal(72u, Native.StructSize(54));
        Assert.Equal((uint)Unsafe.SizeOf<CrlCursor>(), Native.StructSize(55));
        Assert.Equal((uint)Unsafe.SizeOf<X509CrlExtensions>(), Native.StructSize(56));
        Assert.Equal(176u, Native.StructSize(56));
    }

    /// <summary>
    /// What .NET's CertificateRevocationListBuilder writes - a v2 CRL of an ECDSA CA with its
    /// authority key identifier and CRL number, thisUpdate and nextUpdate, and entries of every
    /// reason .NET writes - reads to what was built: the issuer is the CA's subject, the times and
    /// every entry's serial, date and reason through the cursor, the CRL number and key identifier.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.1-p3#1", "RFC5280-5.1-p3#2", "RFC5280-5.1.2.1-p1#1", "RFC5280-5.1.2.3-p1#1", "RFC5280-5.1.2.4-p2#3",
        "RFC5280-5.1.2.5-p3#3", "RFC5280-5.2.3-p4#1", "RFC5280-A.1-p78#1", "RFC5280-A.1-p78#2")]
    public void ReadsWhatDotNetBuilds()
    {
        Platform.RequireLinuxX64();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=CRL Root, O=HttpAsm", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        using X509Certificate2 ca = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(60));

        var revoked = new (byte[] Serial, DateTimeOffset When, X509RevocationReason? Reason)[]
        {
            ([0x01, 0x02, 0x03], new DateTimeOffset(2026, 1, 2, 3, 4, 5, TimeSpan.Zero), X509RevocationReason.KeyCompromise),
            ([0x7F, 0xFF], new DateTimeOffset(2026, 2, 3, 4, 5, 6, TimeSpan.Zero), X509RevocationReason.Superseded),
            ([0x0A], new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero), null),
            ([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16], new DateTimeOffset(2026, 4, 5, 6, 7, 8, TimeSpan.Zero),
                X509RevocationReason.AffiliationChanged),
            ([0x42], new DateTimeOffset(2026, 5, 6, 7, 8, 9, TimeSpan.Zero), X509RevocationReason.CertificateHold),
        };
        var builder = new CertificateRevocationListBuilder();
        foreach ((byte[] serial, DateTimeOffset when, X509RevocationReason? reason) in revoked)
        {
            builder.AddEntry(serial, when, reason);
        }

        DateTimeOffset thisUpdate = new(2026, 6, 1, 0, 0, 0, TimeSpan.Zero), nextUpdate = new(2026, 6, 8, 0, 0, 0, TimeSpan.Zero);
        byte[] der = builder.Build(ca, new BigInteger(5), nextUpdate, HashAlgorithmName.SHA256, null, thisUpdate);

        (int r, Crl crl, X509CrlExtensions x, List<CrlEntry> entries) = ReadAll(der);
        Assert.Equal(0, r);
        Assert.Equal((2u, 1u), (crl.Version, crl.Flags));
        Assert.Equal(ca.SubjectName.RawData, Bytes(crl.Issuer, crl.IssuerLength));
        Assert.Equal((thisUpdate.ToUnixTimeSeconds(), nextUpdate.ToUnixTimeSeconds()), (crl.ThisUpdate, crl.NextUpdate));
        Assert.Equal((ulong)revoked.Length, crl.Entries);
        Assert.Equal(revoked.Length, entries.Count);
        for (int i = 0; i < revoked.Length; i++)
        {
            Assert.Equal(revoked[i].Serial, Bytes(entries[i].Serial, entries[i].SerialLength));
            Assert.Equal(revoked[i].When.ToUnixTimeSeconds(), entries[i].RevocationDate);
            Assert.Equal(revoked[i].Reason is null ? 0u : EntryReason, entries[i].Present);
            Assert.Equal(revoked[i].Reason is { } reason ? (uint)reason : 0u, entries[i].Reason);
            Assert.True(entries[i].CertificateIssuer == null);
        }

        Assert.Equal(ExtAki | ExtNumber, x.Present);
        Assert.Equal([5], Bytes(x.CrlNumber, x.CrlNumberLength));
        var ski = (X509SubjectKeyIdentifierExtension)ca.Extensions["2.5.29.14"]!;
        Assert.Equal(Convert.FromHexString(ski.SubjectKeyIdentifier!), Bytes(x.AuthorityKeyId, x.AuthorityKeyIdLength));
        Assert.Equal((0x1FFu, 0u, 0u), (x.IdpReasons, x.IdpFlags, x.Unknown));
    }

    /// <summary>
    /// Every shape the profile allows: a v1 CRL (no version, entries without extensions); a CRL of
    /// no entries (revokedCertificates absent: the cursor ends at once); one without nextUpdate;
    /// times in 2050 and after as GeneralizedTime; entries carrying reasonCode, invalidityDate (a
    /// GeneralizedTime) and extensions of other identifiers, critical and not, counted per entry
    /// and in all; every CRLReason the profile names; a 21-octet CRL number (20 octets of value
    /// past a sign octet) and 0; serials of any sign.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.1-p3#3", "RFC5280-5.1-p3#4", "RFC5280-5.1-p3#6", "RFC5280-5.1-p3#7", "RFC5280-5.1.2.4-p3#1",
        "RFC5280-5.1.2.4-p3#2", "RFC5280-5.1.2.5-p4#1", "RFC5280-5.1.2.5-p4#2", "RFC5280-5.1.2.6-p1#2", "RFC5280-5.3.2-p2#1",
        "RFC5280-5.3.2-p2#2", "RFC5280-5.2-p1", "RFC5280-5.3-p1", "RFC5280-A.1-p78#3", "RFC5280-A.1-p78#4", "RFC5280-A.1-p78#6",
        "RFC5280-A.1-p78#7")]
    public void ReadsEveryShape()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset when = new(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);
        (int r1, Crl v1, _, List<CrlEntry> v1Entries) = ReadAll(CrlFactory.Make(new CrlShape
        {
            Version = null,
            Entries = [new([0x01], when), new([0x02], when.AddDays(1))],
        }));
        Assert.Equal(0, r1);
        Assert.Equal((1u, 2ul), (v1.Version, v1.Entries));
        Assert.Equal([when.ToUnixTimeSeconds(), when.AddDays(1).ToUnixTimeSeconds()], v1Entries.Select(e => e.RevocationDate));

        (int r2, Crl empty, _, List<CrlEntry> none) = ReadAll(CrlFactory.Make(new CrlShape { Entries = null, NextUpdate = null }));
        Assert.Equal(0, r2);
        Assert.Equal((0ul, 0u, 0L), (empty.Entries, empty.Flags, empty.NextUpdate));
        Assert.True(empty.Revoked == null);
        Assert.Empty(none);

        DateTimeOffset late = new(2050, 1, 1, 0, 0, 0, TimeSpan.Zero), later = new(2061, 2, 3, 4, 5, 6, TimeSpan.Zero);
        (int r3, Crl future, _, _) = ReadAll(CrlFactory.Make(new CrlShape { ThisUpdate = late, NextUpdate = later }));
        Assert.Equal(0, r3);
        Assert.Equal((late.ToUnixTimeSeconds(), later.ToUnixTimeSeconds(), 1u), (future.ThisUpdate, future.NextUpdate, future.Flags));

        DateTimeOffset invalid = new(2025, 12, 24, 1, 2, 3, TimeSpan.Zero);
        byte[] reasonOf(int n) => Der(w => w.WriteEnumeratedValue((ReasonCode)n));
        var entries = new List<CrlEntrySpec>();
        foreach (int n in new[] { 0, 1, 2, 3, 4, 5, 6, 8, 9, 10 })
        {
            entries.Add(new([(byte)(0x10 + n)], when, [new(Reason, false, reasonOf(n))]));
        }

        entries.Add(new([0x30], when, [new(Invalidity, false, Der(w => w.WriteGeneralizedTime(invalid))), new("1.2.3.4", true, [0x05, 0x00]),
            new("1.2.3.5", false, [0x05, 0x00])]));
        entries.Add(new([0x80], when));                                 // a negative serial: taken
        entries.Add(new([0x00], when));                                 // and zero
        (int r4, Crl crl, X509CrlExtensions x, List<CrlEntry> read) = ReadAll(CrlFactory.Make(new CrlShape
        {
            Entries = entries,
            Extensions = [new(CrlNumber, false, Der(w => w.WriteInteger(BigInteger.Pow(2, 160) - 1)))],
        }));
        Assert.Equal(0, r4);
        Assert.Equal((2u, 1u), (crl.EntryUnknown, crl.EntryUnknownCritical));
        Assert.Equal([0u, 1u, 2u, 3u, 4u, 5u, 6u, 8u, 9u, 10u], read.Take(10).Select(e => e.Reason));
        Assert.All(read.Take(10), e => Assert.Equal(EntryReason, e.Present));
        CrlEntry dated = read[10];
        Assert.Equal((EntryInvalidity, invalid.ToUnixTimeSeconds(), 2u, 1u), (dated.Present, dated.InvalidityDate, dated.Unknown, dated.UnknownCritical));
        Assert.Equal(21, (int)x.CrlNumberLength);
        Assert.Equal([0x80], Bytes(read[11].Serial, read[11].SerialLength));
        Assert.Equal(0, ReadAll(CrlFactory.Make(new CrlShape { Extensions = [new(CrlNumber, false, [0x02, 0x01, 0x00])] })).Result);
    }

    /// <summary>
    /// What the profile refuses in a CRL's structure (httpasm_crl_read, -1): a version other than
    /// v2 written out (v1 is DER's default, absent); the inner signature algorithm not the outer's
    /// octets; an empty issuer, or one that is no Name; thisUpdate that is no Time, a
    /// GeneralizedTime with a fraction; revokedCertificates empty (5.1.2.6: absent instead);
    /// extensions or entry extensions in a v1 CRL; an empty Extensions SEQUENCE, critical FALSE
    /// written out, two SEQUENCEs in [0]; an entry with no date, a serial that is no INTEGER, a field
    /// after its extensions; reasonCode 7 (not used), 11, negative, an INTEGER rather than an
    /// ENUMERATED; invalidityDate as UTCTime; a known entry extension twice, an unknown one twice,
    /// more than 16 unknown in an entry; octets after the CRL; a signature of unused bits.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.1-p3#5", "RFC5280-5.1-p3#8", "RFC5280-5.1.1.2-p2", "RFC5280-5.1.2.1-p1#2", "RFC5280-5.1.2.2-p2",
        "RFC5280-5.1.2.3-p1#1", "RFC5280-5.1.2.3-p1#2", "RFC5280-5.1.2.6-p1#1", "RFC5280-A.1-p78#5", "RFC5280-A.1-p78#8")]
    public void RefusesWhatTheProfileRefuses()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset when = new(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);
        CrlEntrySpec plain = new([0x01], when);
        CrlEntrySpec Entry(params CertificateFactory.Extension[] extensions) => new([0x05], when, extensions);
        byte[] enumerated(int n) => Der(w => w.WriteEnumeratedValue((ReasonCode)n));
        CertificateFactory.Extension[] manyUnknown = [.. Enumerable.Range(1, 17).Select(i => new CertificateFactory.Extension($"1.2.3.{i}", false, [0x05, 0x00]))];
        (CrlShape Shape, string Why)[] refused =
        [
            (new CrlShape { Version = 0 }, "v1 written out"),
            (new CrlShape { Version = 2 }, "a version past v2"),
            (new CrlShape { InnerAlgorithm = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03] }, "the inner algorithm another"),
            (new CrlShape { Issuer = [0x30, 0x00] }, "an empty issuer"),
            (new CrlShape { Issuer = [0x30, 0x02, 0x05, 0x00] }, "an issuer that is no Name"),
            (new CrlShape { RawThisUpdate = [0x05, 0x00] }, "thisUpdate that is no Time"),
            (new CrlShape { RawThisUpdate = Der(w => w.WriteEncodedValue("181132303236303130313030303030302E355A".ToBytes())) }, "a fraction"),
            (new CrlShape { Entries = [] }, "an empty revokedCertificates"),
            (new CrlShape { Version = null, Extensions = [new(CrlNumber, false, [0x02, 0x01, 0x01])] }, "extensions in v1"),
            (new CrlShape { Version = null, Entries = [Entry(new Ext(Reason, false, enumerated(1)))] }, "entry extensions in v1"),
            (new CrlShape { RawExtensions = [0xA0, 0x02, 0x30, 0x00] }, "an empty Extensions SEQUENCE"),
            (new CrlShape { RawExtensions = [0xA0, 0x04, 0x30, 0x00, 0x30, 0x00] }, "two SEQUENCEs in [0]"),
            (new CrlShape { Extensions = [new(CrlNumber, false, [0x02, 0x01, 0x01])], CriticalFalse = true }, "critical FALSE written out"),
            (new CrlShape { RawEntries = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01] }, "an entry with no date"),
            (new CrlShape { RawEntries = [0x30, 0x14, 0x30, 0x12, 0x04, 0x01, 0x01, 0x17, 0x0D, .. "260101000000Z"u8] }, "a serial that is no INTEGER"),
            (new CrlShape { RawEntries = [0x30, 0x16, 0x30, 0x14, 0x02, 0x01, 0x01, 0x17, 0x0D, .. "260101000000Z"u8, 0x05, 0x00] }, "a field that is no Extensions"),
            (new CrlShape { Entries = [Entry(new Ext(Reason, false, enumerated(7)))] }, "reasonCode 7"),
            (new CrlShape { Entries = [Entry(new Ext(Reason, false, enumerated(11)))] }, "reasonCode 11"),
            (new CrlShape { Entries = [Entry(new Ext(Reason, false, [0x0A, 0x01, 0xFF]))] }, "a negative reasonCode"),
            (new CrlShape { Entries = [Entry(new Ext(Reason, false, [0x02, 0x01, 0x01]))] }, "a reasonCode that is an INTEGER"),
            (new CrlShape { Entries = [Entry(new Ext(Invalidity, false, Der(w => w.WriteUtcTime(when))))] }, "invalidityDate as UTCTime"),
            (new CrlShape { Entries = [Entry(new Ext(Reason, false, enumerated(1)), new Ext(Reason, false, enumerated(2)))] }, "reasonCode twice"),
            (new CrlShape { Entries = [Entry(new Ext("1.2.3", false, [0x05, 0x00]), new Ext("1.2.3", false, [0x05, 0x00]))] }, "an unknown entry extension twice"),
            (new CrlShape { Entries = [Entry(manyUnknown)] }, "17 unknown entry extensions"),
            (new CrlShape { Entries = [Entry(new Ext(Reason, false, [0x0A, 0x01, 0x01, 0x05, 0x00]))] }, "octets after the reason"),
            (new CrlShape { Entries = [Entry(new Ext(CertificateIssuer, true, [0x30, 0x00]))] }, "a certificateIssuer of no name"),
            (new CrlShape { Entries = [Entry(new Ext(Reason, false, enumerated(1)))], CriticalFalseEntries = true }, "an entry extension's critical FALSE"),
            (new CrlShape { Signature = [], SignatureUnusedBits = 1 }, "a signature of unused bits"),
        ];
        foreach ((CrlShape shape, string why) in refused)
        {
            Assert.True(Read(CrlFactory.Make(shape)) == -1, why);
        }

        byte[] good = CrlFactory.Make(new CrlShape { Entries = [plain] });
        Assert.Equal(0, Read(good));
        Assert.Equal(-1, Read([.. good, 0x00]));                         // octets after the CRL
        Assert.Equal(-1, Read(good[..^1]));                              // cut short
    }

    /// <summary>
    /// The CRL's extensions (httpasm_crl_extensions): every extension the profile defines read -
    /// the authority key identifier with issuer and serial, issuerAltName, the CRL number, the delta
    /// indicator's base, the issuing distribution point of each BOOLEAN, its reasons and its name
    /// (full or relative), freshestCRL, authorityInfoAccess of caIssuers; others counted, critical
    /// ones apart; and refused (-1): a negative number or base; an issuing distribution point empty,
    /// with FALSE written out, out of order, with two scopes; freshestCRL with reasons or a cRLIssuer,
    /// or in a delta CRL; authorityInfoAccess with an OCSP responder; an extension twice; entries
    /// naming a certificate issuer in a CRL that is not indirect. Extensions the reader does not know
    /// are bounded as a certificate's are: HTTPASM_EXT_UNKNOWN_MAX (64) read and counted, the 65th
    /// refused (the twin search holds each identifier seen: a resource limit, documented).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.2-p1", "RFC5280-5.2.5-p9#1", "RFC5280-5.2.5-p9#2", "RFC5280-5.2.5-p11#1", "RFC5280-5.2.5-p11#2",
        "RFC5280-5.2.6-p1#2", "RFC5280-5.2.6-p2", "RFC5280-5.2.7-p3#1", "RFC5280-5.2.7-p3#2", "RFC5280-A.2-p91#1",
        "RFC5280-A.2-p91#2")]
    public void ReadsAndChecksTheCrlsExtensions()
    {
        Platform.RequireLinuxX64();
        byte[] dn = CertificateFactory.Name("CN=AKI Issuer");
        byte[] aki = Der(w =>
        {
            w.PushSequence();
            w.WriteOctetString([9, 8, 7], Context(0));
            w.PushSequence(Context(1));
            DirectoryName(w, dn);
            w.PopSequence(Context(1));
            w.WriteInteger(77, Context(2));
            w.PopSequence();
        });
        byte[] uriPoint = Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.PushSequence(Context(0));
            w.PushSequence(Context(0));
            w.WriteCharacterString(UniversalTagNumber.IA5String, "http://delta.example/d.crl", Context(6));
            w.PopSequence(Context(0));
            w.PopSequence(Context(0));
            w.PopSequence();
            w.PopSequence();
        });
        byte[] caIssuers = Access(CaIssuers);
        X509CrlExtensions x = ExtensionsOk([
            new(Aki, false, aki), new(Ian, false, Der(w => { w.PushSequence(); w.WriteCharacterString(UniversalTagNumber.IA5String, "crl.example", Context(2)); w.PopSequence(); })),
            new(CrlNumber, false, Der(w => w.WriteInteger(4096))), new(Freshest, false, uriPoint), new(Aia, false, caIssuers),
            new("1.2.3.4", true, [0x05, 0x00]), new("1.2.3.5", false, [0x05, 0x00]),
        ]);
        Assert.Equal(ExtAki | ExtIan | ExtNumber | ExtFreshest | ExtAia, x.Present);
        Assert.Equal((2u, 1u), (x.Unknown, x.UnknownCritical));
        Assert.Equal([9, 8, 7], Bytes(x.AuthorityKeyId, x.AuthorityKeyIdLength));
        Assert.Equal([0x4D], Bytes(x.AuthorityCertSerial, x.AuthorityCertSerialLength));
        Assert.Equal([0x10, 0x00], Bytes(x.CrlNumber, x.CrlNumberLength));
        Assert.True(x.AuthorityCertIssuer != null && x.FreshestCrl != null && x.AuthorityInfoAccess != null && x.IssuerAltNames != null);

        // a delta CRL: its base
        X509CrlExtensions delta = ExtensionsOk([new(CrlNumber, false, Der(w => w.WriteInteger(9))), new(Delta, true, Der(w => w.WriteInteger(7)))]);
        Assert.Equal((ExtNumber | ExtDelta, ExtDelta), (delta.Present, delta.Critical));
        Assert.Equal([7], Bytes(delta.BaseCrlNumber, delta.BaseCrlNumberLength));

        // the issuing distribution point: each BOOLEAN alone, the reasons, a full and a relative name
        foreach ((int field, uint flag) in new[] { (1, IdpUser), (2, IdpCa), (4, IdpIndirect), (5, IdpAttribute) })
        {
            X509CrlExtensions one = ExtensionsOk([new(Idp, true, Der(w => { w.PushSequence(); w.WriteBoolean(true, Context(field)); w.PopSequence(); }))]);
            Assert.Equal((flag, 0x1FFu, 0u), (one.IdpFlags, one.IdpReasons, one.IdpNameKind));
        }

        X509CrlExtensions reasons = ExtensionsOk([new(Idp, true, Der(w => { w.PushSequence(); w.WriteBitString([0x60], 5, Context(3)); w.WriteBoolean(true, Context(4)); w.PopSequence(); }))]);
        Assert.Equal((1u << 1 | 1u << 2, IdpIndirect), (reasons.IdpReasons, reasons.IdpFlags));
        X509CrlExtensions full = ExtensionsOk([new(Idp, true, Der(w =>
        {
            w.PushSequence();
            w.PushSequence(Context(0));
            w.PushSequence(Context(0));
            w.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example/a.crl", Context(6));
            w.PopSequence(Context(0));
            w.PopSequence(Context(0));
            w.WriteBoolean(true, Context(1));
            w.PopSequence();
        }))]);
        Assert.Equal((1u, IdpUser), (full.IdpNameKind, full.IdpFlags));
        Assert.Equal(Der(w => w.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example/a.crl", Context(6))), Bytes(full.IdpName, full.IdpNameLength));
        X509CrlExtensions relative = ExtensionsOk([new(Idp, true, [0x30, 0x0E, 0xA0, 0x0C, 0xA1, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x01, 0x41])]);
        Assert.Equal(2u, relative.IdpNameKind);

        (CertificateFactory.Extension[] Extensions, string Why)[] refused =
        [
            ([new(CrlNumber, false, Der(w => w.WriteInteger(-1)))], "a negative CRL number"),
            ([new(CrlNumber, false, [0x04, 0x00])], "a CRL number that is no INTEGER"),
            ([new(CrlNumber, false, Der(w => w.WriteInteger(1))), new(Delta, true, Der(w => w.WriteInteger(-5)))], "a negative base"),
            ([new(Idp, true, [0x30, 0x00])], "an empty issuing distribution point"),
            ([new(Idp, true, [0x30, 0x03, 0x81, 0x01, 0x00])], "onlyContainsUserCerts FALSE written out"),
            ([new(Idp, true, [0x30, 0x06, 0x82, 0x01, 0xFF, 0x81, 0x01, 0xFF])], "out of order"),
            ([new(Idp, true, [0x30, 0x06, 0x84, 0x01, 0xFF, 0x84, 0x01, 0xFF])], "indirectCRL twice"),
            ([new(Idp, true, [0x30, 0x06, 0x81, 0x01, 0xFF, 0x82, 0x01, 0xFF])], "user and CA certificates both"),
            ([new(Idp, true, [0x30, 0x06, 0x81, 0x01, 0xFF, 0x85, 0x01, 0xFF])], "user and attribute certificates both"),
            ([new(Idp, true, [0x30, 0x03, 0x86, 0x01, 0xFF])], "a field [6]"),
            ([new(Idp, true, [0x30, 0x02, 0xA1, 0x00])], "a BOOLEAN constructed"),
            ([new(Idp, true, [0x30, 0x02, 0xA3, 0x00])], "reasons constructed"),
            ([new(Idp, true, [0x30, 0x04, 0x83, 0x02, 0x08, 0x00])], "reasons of eight unused bits"),
            ([new(Idp, true, [0x30, 0x04, 0xA0, 0x02, 0xA2, 0x00])], "a name of no CHOICE"),
            ([new(Idp, true, [0x30, 0x03, 0x81, 0x01, 0x01])], "a BOOLEAN not in DER"),
            ([new(Freshest, false, Der(w => { w.PushSequence(); w.PushSequence(); w.PushSequence(Context(2)); DirectoryName(w, dn); w.PopSequence(Context(2)); w.PopSequence(); w.PopSequence(); }))], "freshestCRL with a cRLIssuer"),
            ([new(Freshest, false, Der(w =>
            {
                w.PushSequence();
                w.PushSequence();
                w.PushSequence(Context(0));
                w.PushSequence(Context(0));
                w.WriteCharacterString(UniversalTagNumber.IA5String, "http://d.example/", Context(6));
                w.PopSequence(Context(0));
                w.PopSequence(Context(0));
                w.WriteBitString([0x40], 6, Context(1));
                w.PopSequence();
                w.PopSequence();
            }))], "freshestCRL with reasons"),
            ([new(CrlNumber, false, [0x02, 0x01, 0x02]), new(Delta, true, [0x02, 0x01, 0x01]), new(Freshest, false, uriPoint)], "freshestCRL in a delta CRL"),
            ([new(Aia, false, Access(Ocsp))], "an OCSP responder in the CRL's AIA"),
            ([new(Aia, false, Access("1.2.3.4"))], "another access method"),
            ([new(CrlNumber, false, [0x02, 0x01, 0x01]), new(CrlNumber, false, [0x02, 0x01, 0x02])], "the CRL number twice"),
            ([new("1.2.3.4", false, [0x05, 0x00]), new(CrlNumber, false, [0x02, 0x01, 0x01]), new("1.2.3.4", false, [0x05, 0x00])], "an unknown one twice"),
            ([new(Aki, false, [0x30, 0x02, 0xA1, 0x00])], "an authority key identifier of no issuer name"),
        ];
        foreach ((CertificateFactory.Extension[] extensions, string why) in refused)
        {
            (int r, Crl _, X509CrlExtensions _, List<CrlEntry> _) = ReadAll(CrlFactory.Make(new CrlShape { Extensions = extensions }));
            Assert.True(r == -2, $"{why}: {r}");
        }

        // 64 unknown extensions (1.2.3.1 to 1.2.3.64) read and counted; a 65th refused
        Ext[] unknown = [.. Enumerable.Range(1, 65).Select(n => new Ext($"1.2.3.{n}", false, [0x05, 0x00]))];
        Assert.Equal(64u, ExtensionsOk(unknown[..64]).Unknown);
        (int bounded, Crl _, X509CrlExtensions _, List<CrlEntry> _) = ReadAll(CrlFactory.Make(new CrlShape { Extensions = unknown }));
        Assert.Equal(-2, bounded);
    }

    /// <summary>
    /// An indirect CRL's entries (5.3.3): the cursor gives each entry its certificate issuer - its
    /// own certificateIssuer, else the last one an earlier entry named, else none (the CRL's
    /// issuer) - in order; the same entries in a CRL that is not indirect are refused (5.2.5); a
    /// cursor over octets no CRL read answers -1 and then nothing more.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.2.5-p7#2", "RFC5280-5.3.3-p4#1", "RFC5280-5.3.3-p5")]
    public void CarriesAnIndirectCrlsCertificateIssuer()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset when = new(2026, 8, 1, 0, 0, 0, TimeSpan.Zero);
        byte[] issuerA = Der(w => { w.PushSequence(); DirectoryName(w, CertificateFactory.Name("CN=Issuer A")); w.PopSequence(); });
        byte[] issuerB = Der(w => { w.PushSequence(); DirectoryName(w, CertificateFactory.Name("CN=Issuer B")); w.PopSequence(); });
        CrlEntrySpec[] entries =
        [
            new([0x01], when), new([0x02], when, [new(CertificateIssuer, true, issuerA)]), new([0x03], when),
            new([0x04], when, [new(CertificateIssuer, true, issuerB), new(Reason, false, [0x0A, 0x01, 0x01])]), new([0x05], when),
        ];
        CertificateFactory.Extension indirect = new(Idp, true, [0x30, 0x03, 0x84, 0x01, 0xFF]);
        (int r, Crl crl, X509CrlExtensions x, List<CrlEntry> read) = ReadAll(CrlFactory.Make(new CrlShape { Entries = entries, Extensions = [indirect] }));
        Assert.Equal(0, r);
        Assert.Equal(2u, crl.EntryIssuers);
        Assert.Equal(IdpIndirect, x.IdpFlags);
        byte[]? IssuerOf(CrlEntry e) => e.CertificateIssuer == null ? null : Bytes(e.CertificateIssuer, e.CertificateIssuerLength);
        Assert.Null(IssuerOf(read[0]));
        Assert.Equal(issuerA[2..], IssuerOf(read[1]));
        Assert.Equal(issuerA[2..], IssuerOf(read[2]));
        Assert.Equal(issuerB[2..], IssuerOf(read[3]));
        Assert.Equal(issuerB[2..], IssuerOf(read[4]));
        Assert.Equal([0u, EntryIssuer, 0u, EntryIssuer | EntryReason, 0u], read.Select(e => e.Present));
        Assert.Equal(EntryIssuer, read[1].Critical);

        // the same entries without an indirect scope: the CRL reads, its extensions do not
        Assert.Equal(-2, ReadAll(CrlFactory.Make(new CrlShape { Entries = entries })).Result);
        Assert.Equal(-2, ReadAll(CrlFactory.Make(new CrlShape { Entries = entries, Extensions = [new(Idp, true, [0x30, 0x03, 0x81, 0x01, 0xFF])] })).Result);

        // a cursor over octets that are no entry
        byte[] junk = Keep([0x30, 0x03, 0x02, 0x01]);
        fixed (byte* p = junk)
        {
            CrlCursor cursor = new() { Next = p, End = p + junk.Length };
            CrlEntry entry;
            Assert.Equal(-1, Native.CrlNext(&cursor, &entry));
        }
    }

    /// <summary>
    /// httpasm_crl_next writes every field of the entry it is given, whatever the struct held: a
    /// struct filled with 0xA5 before each call (a caller reusing one struct across CRLs, or never
    /// clearing it) comes back with exactly the entry's own fields - absent dates, reason and
    /// counts zero, the certificate issuer the entry's own, the carried one, or NULL. A field the
    /// entry does not set and the library left alone would keep the junk (and a stale issuer
    /// pointer would read as the entry's own: carried into every entry after it). Walks a direct
    /// CRL whose entries alternate between none and all of the extensions, and an indirect CRL
    /// whose first entry has no issuer (NULL: the CRL's own) before one names one.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.3.3-p4#1", "RFC5280-5.3.3-p5")]
    public void FillsEveryFieldOfTheEntryWhateverTheStructHeld()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset when = new(2026, 8, 1, 0, 0, 0, TimeSpan.Zero);
        DateTimeOffset invalid = new(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);
        byte[] issuerA = Der(w => { w.PushSequence(); DirectoryName(w, CertificateFactory.Name("CN=Issuer A")); w.PopSequence(); });
        Ext[] all = [new(Reason, false, [0x0A, 0x01, 0x01]), new(Invalidity, false, Der(w => w.WriteGeneralizedTime(invalid))), new("1.2.3.4", true, [0x05, 0x00])];
        CrlEntrySpec[] direct = [new([0x01], when), new([0x02], when, all), new([0x03], when), new([0x04], when, all), new([0x05], when)];
        CrlEntrySpec[] indirect = [new([0x01], when), new([0x02], when, [new(CertificateIssuer, true, issuerA)]), new([0x03], when)];
        Ext indirectScope = new(Idp, true, [0x30, 0x03, 0x84, 0x01, 0xFF]);

        // every entry walked into a struct of 0xA5 octets
        List<CrlEntry> WalkFromJunk(byte[] der)
        {
            byte[] kept = Keep(der);
            var walked = new List<CrlEntry>();
            fixed (byte* p = kept)
            {
                Crl crl;
                Assert.Equal(0, Native.CrlRead(&crl, p, (nuint)kept.Length));
                CrlCursor cursor;
                Native.CrlCursorInit(&cursor, &crl);
                while (true)
                {
                    CrlEntry entry;
                    new Span<byte>(&entry, sizeof(CrlEntry)).Fill(0xA5);
                    int n = Native.CrlNext(&cursor, &entry);
                    Assert.True(n is 0 or 1, $"crl_next answered {n}");
                    if (n == 0)
                    {
                        return walked;
                    }

                    walked.Add(entry);
                }
            }
        }

        List<CrlEntry> read = WalkFromJunk(CrlFactory.Make(new CrlShape { Entries = direct }));
        Assert.Equal(5, read.Count);
        for (int i = 0; i < read.Count; i++)
        {
            CrlEntry e = read[i];
            bool full = i % 2 == 1;
            Assert.Equal(direct[i].Serial, Bytes(e.Serial, e.SerialLength));
            Assert.True(e.CertificateIssuer == null && e.CertificateIssuerLength == 0, $"entry {i}: an issuer in a direct CRL");
            Assert.Equal(when.ToUnixTimeSeconds(), e.RevocationDate);
            Assert.Equal(full ? invalid.ToUnixTimeSeconds() : 0, e.InvalidityDate);
            Assert.Equal(full ? 1u : 0u, e.Reason);
            Assert.Equal(full ? EntryReason | EntryInvalidity : 0u, e.Present);
            Assert.Equal(0u, e.Critical);
            Assert.Equal(full ? 1u : 0u, e.Unknown);
            Assert.Equal(full ? 1u : 0u, e.UnknownCritical);
            Assert.Equal(0u, e.Reserved);
        }

        read = WalkFromJunk(CrlFactory.Make(new CrlShape { Entries = indirect, Extensions = [indirectScope] }));
        Assert.Equal(3, read.Count);
        Assert.True(read[0].CertificateIssuer == null && read[0].CertificateIssuerLength == 0, "the first entry: the CRL's issuer (NULL)");
        Assert.Equal(issuerA[2..], Bytes(read[1].CertificateIssuer, read[1].CertificateIssuerLength));
        Assert.Equal(issuerA[2..], Bytes(read[2].CertificateIssuer, read[2].CertificateIssuerLength));
        Assert.Equal([0u, EntryIssuer, 0u], read.Select(e => e.Present));
        Assert.Equal([0L, 0L, 0L], read.Select(e => e.InvalidityDate));
    }

    /// <summary>
    /// A large CRL - 20,000 entries, every tenth with a reason - reads whole and walks to every
    /// entry in order, each serial the one written; httpasm_crl_extensions takes a CRL struct no
    /// reader filled as untrusted (its extensions field malformed: refused).
    /// </summary>
    [Fact]
    public void WalksALargeCrlAndTakesItsStructAsUntrusted()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset when = new(2026, 9, 1, 0, 0, 0, TimeSpan.Zero);
        var entries = new List<CrlEntrySpec>(20000);
        for (int i = 0; i < 20000; i++)
        {
            byte[] serial = BitConverter.GetBytes(i + 1).Reverse().SkipWhile(b => b == 0).ToArray();
            if ((serial[0] & 0x80) != 0)
            {
                serial = [0x00, .. serial];
            }

            entries.Add(i % 10 == 0 ? new(serial, when.AddSeconds(i), [new(Reason, false, [0x0A, 0x01, 0x04])]) : new(serial, when.AddSeconds(i)));
        }

        (int r, Crl crl, _, List<CrlEntry> read) = ReadAll(CrlFactory.Make(new CrlShape { Entries = entries }));
        Assert.Equal(0, r);
        Assert.Equal(20000ul, crl.Entries);
        Assert.Equal(20000, read.Count);
        for (int i = 0; i < 20000; i += 997)
        {
            Assert.Equal(entries[i].Serial, Bytes(read[i].Serial, read[i].SerialLength));
            Assert.Equal(when.AddSeconds(i).ToUnixTimeSeconds(), read[i].RevocationDate);
            Assert.Equal(i % 10 == 0 ? 4u : 0u, read[i].Reason);
        }

        byte[][] fields = [[0x31, 0x00], [0x30, 0x00], [0x30, 0x05], [0x30, 0x02, 0x31, 0x00], [0x30, 0x0A, 0x30, 0x08, 0x06, 0x03, 0x55, 0x1D, 0x14, 0x01, 0x01, 0xFF]];
        foreach (byte[] field in fields)
        {
            byte[] kept = Keep(field);
            fixed (byte* p = kept)
            {
                Crl c = default;
                c.Extensions = p;
                c.ExtensionsLength = (nuint)kept.Length;
                X509CrlExtensions x;
                Assert.True(Native.CrlExtensions(&x, &c) == -1, Convert.ToHexString(field));
            }
        }
    }

    /// <summary>The object identifiers the sweep swaps in for each one a CRL holds: every extension the
    /// reader knows (the entries' and the CRL's), the access methods, the signature algorithm, and two it
    /// knows nothing of.</summary>
    private static readonly string[] CrlOids =
    [
        Aki, Ian, CrlNumber, Delta, Idp, Freshest, Aia, Reason, Invalidity, CertificateIssuer, Ocsp, CaIssuers,
        "1.2.840.10045.4.3.2", "2.5.4.3", "1.2.3.4", "2.999.1",
    ];

    /// <summary>
    /// Every element of a CRL mutated (<see cref="DerMutations"/>: dropped, doubled, followed by a
    /// NULL, retagged, its contents cut, grown or emptied, an INTEGER or ENUMERATED at its edges, a time
    /// an impossible date, an identifier swapped for each other one the reader knows - inside the
    /// extensions' values too) and read whole: the CRL, its extensions, its entries walked. Three
    /// CRLs: a v2 CRL with every CRL extension of a base CRL (authority key identifier, issuer name,
    /// CRL number, issuing distribution point, freshest CRL, authority information access, and two the
    /// reader does not know) and an entry of three extensions (reasonCode, invalidityDate, and one the
    /// reader does not know); an indirect CRL whose entry names its certificate issuer, and a delta
    /// CRL; and a v1 CRL (a nextUpdate past 2049, so a GeneralizedTime; entries; no extensions). Each
    /// mutant answers 0, or -1 from httpasm_crl_read, or -1 from
    /// httpasm_crl_extensions - never a walk that fails after the read took the CRL (the read checks
    /// every entry: 5.1's lookup must not answer from a list whose later entries are malformed) - and
    /// nothing is read past the input (each mutant before a guard page when it fits one). Then every
    /// element of the first CRL's extensions handed to httpasm_crl_extensions directly, through a
    /// struct whose extensions field points at them (the function takes its struct as untrusted): 0
    /// or -1.
    /// </summary>
    [Fact]
    public void RefusesEveryMalformedElement()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset when = new(2026, 7, 1, 12, 0, 0, TimeSpan.Zero);
        byte[] dn = CertificateFactory.Name("CN=Sweep Issuer");
        byte[] aki = Der(w =>
        {
            w.PushSequence();
            w.WriteOctetString([9, 8, 7], Context(0));
            w.PushSequence(Context(1));
            DirectoryName(w, dn);
            w.PopSequence(Context(1));
            w.WriteInteger(77, Context(2));
            w.PopSequence();
        });
        byte[] point = Der(w =>
        {
            w.PushSequence();
            w.PushSequence();
            w.PushSequence(Context(0));
            w.PushSequence(Context(0));
            w.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example/d.crl", Context(6));
            w.PopSequence(Context(0));
            w.PopSequence(Context(0));
            w.PopSequence();
            w.PopSequence();
        });
        byte[] idp = Der(w =>
        {
            w.PushSequence();
            w.PushSequence(Context(0));
            w.PushSequence(Context(0));
            w.WriteCharacterString(UniversalTagNumber.IA5String, "http://crl.example/a.crl", Context(6));
            w.PopSequence(Context(0));
            w.PopSequence(Context(0));
            w.WriteBoolean(true, Context(1));
            w.WriteBitString([0x60], 5, Context(3));
            w.PopSequence();
        });
        byte[] ian = Der(w => { w.PushSequence(); w.WriteCharacterString(UniversalTagNumber.IA5String, "crl.example", Context(2)); w.PopSequence(); });
        byte[] invalidity = Der(w => w.WriteGeneralizedTime(when.AddDays(-3), omitFractionalSeconds: true));
        byte[] issuer = Der(w => { w.PushSequence(); DirectoryName(w, CertificateFactory.Name("CN=Entry Issuer")); w.PopSequence(); });
        CrlShape full = new()
        {
            Entries =
            [
                new([0x01], when, [new(Reason, false, [0x0A, 0x01, 0x01]), new(Invalidity, false, invalidity), new("1.2.3.4", false, [0x05, 0x00])]),
                new([0x02], when),
            ],
            // (two extensions the reader does not know, of identifiers of different lengths: the twin
            // search compares each new one with those before it)
            Extensions = [new(Aki, false, aki), new(Ian, false, ian), new(CrlNumber, false, Der(w => w.WriteInteger(4096))), new(Idp, true, idp),
                new(Freshest, false, point), new(Aia, false, Access(CaIssuers)), new("1.2.3.4", false, [0x05, 0x00]),
                new("1.2.840.113549.1.9.21", false, [0x05, 0x00])],
        };
        CrlShape indirect = new()
        {
            Entries = [new([0x03], when, [new(CertificateIssuer, true, issuer), new(Reason, false, [0x0A, 0x01, 0x04])]), new([0x04], when)],
            Extensions = [new(CrlNumber, false, Der(w => w.WriteInteger(5))), new(Delta, true, Der(w => w.WriteInteger(4))),
                new(Idp, true, Der(w => { w.PushSequence(); w.WriteBoolean(true, Context(4)); w.PopSequence(); }))],
        };
        // (nextUpdate in 2051: a GeneralizedTime, whose sweep's fraction the reader takes and the profile's
        // time code refuses, 4.1.2.5.2)
        CrlShape v1 = new()
        {
            Version = null, NextUpdate = new DateTimeOffset(2051, 1, 1, 0, 0, 0, TimeSpan.Zero), Entries = [new([0x05], when), new([0x06], when.AddDays(1))],
        };

        var failures = new List<string>();
        int mutants = 0;
        foreach ((string name, CrlShape shape) in new[] { ("v2", full), ("indirect delta", indirect), ("v1", v1) })
        {
            byte[] good = CrlFactory.Make(shape);
            Assert.True(ReadAllGuarded(good) == 0, $"{name}: the CRL itself does not read");
            foreach ((string what, byte[] der) in DerMutations.Of(good, CrlOids))
            {
                mutants++;
                int r = ReadAllGuarded(der);
                if (r is not (0 or -1 or -2))
                {
                    failures.Add($"{name}, {what}: {r}");
                }
            }
        }

        // httpasm_crl_extensions over any octets in its struct's extensions field: the [0]'s Extensions SEQUENCE mutated
        byte[] extensions = Der(w =>
        {
            w.PushSequence();
            foreach (Ext e in full.Extensions!)
            {
                w.PushSequence();
                w.WriteObjectIdentifier(e.Oid);
                if (e.Critical)
                {
                    w.WriteBoolean(true);
                }

                w.WriteOctetString(e.Value);
                w.PopSequence();
            }

            w.PopSequence();
        });
        foreach ((string what, byte[] der) in DerMutations.Of(extensions, CrlOids))
        {
            mutants++;
            using var guard = new GuardedBuffer();
            byte[] spill = GC.AllocateArray<byte>(Math.Max(der.Length, 1), pinned: true);
            der.CopyTo(spill, 0);
            fixed (byte* s = spill)
            {
                Crl c = default;
                c.Extensions = der.Length <= GuardedBuffer.PageSize ? guard.AtPageEnd(der) : s;
                c.ExtensionsLength = (nuint)der.Length;
                X509CrlExtensions x;
                int r = Native.CrlExtensions(&x, &c);
                if (r is not (0 or -1))
                {
                    failures.Add($"the extensions field, {what}: {r}");
                }
            }
        }

        Assert.True(mutants > 5_000, $"{mutants} mutants");
        Assert.True(failures.Count == 0, $"{failures.Count} of {mutants}: " + string.Join("; ", failures.Take(20)));
    }

    /// <summary>
    /// Every year the profile's times can name, 0000 to 9999, read to the second as .NET's
    /// proleptic Gregorian calendar counts it - the proof of the time code's reciprocal
    /// multiplications (asn1/x509.asm: floor((y-1)/100) as (x * 5243) &gt;&gt; 19, floor((y-1)/400) as
    /// &gt;&gt; 21, this year's century by the same reciprocal), exact over the whole domain or wrong here.
    /// Each year gives January's 1st (the leap days of the years before), March's 1st (this year's
    /// February 29th counted or not), December's 31st at 23:59:59, and February's 29th at noon in
    /// leap years; every date is an entry's invalidityDate (a GeneralizedTime in any year), and from
    /// 1950 its revocationDate too (UTCTime through 2049, GeneralizedTime after: both of
    /// ha_x509_time's paths). Year 0, which .NET cannot hold, is year 400's date less one 400-year
    /// cycle (146,097 days: both years leap, the cycle repeats the calendar exactly).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.1.2.6-p1#2", "RFC5280-5.3.2-p2#1", "RFC5280-4.1.2.5.1-p3", "RFC5280-4.1.2.5.1-p4")]
    public void ReadsTheDatesOfEveryYear()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset fixedDate = new(2025, 12, 1, 0, 0, 0, TimeSpan.Zero);
        var entries = new List<CrlEntrySpec>(32500);
        var expected = new List<(long Invalidity, long Revoked, string Date)>(32500);
        for (int year = 0; year <= 9999; year++)
        {
            bool leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            (int Month, int Day, int Hour, int Minute, int Second)[] dates = leap
                ? [(1, 1, 0, 0, 0), (2, 29, 12, 0, 0), (3, 1, 0, 0, 0), (12, 31, 23, 59, 59)]
                : [(1, 1, 0, 0, 0), (3, 1, 0, 0, 0), (12, 31, 23, 59, 59)];
            foreach ((int month, int day, int hour, int minute, int second) in dates)
            {
                // .NET's DateTimeOffset starts at year 1: year 0 is year 400 a cycle earlier
                DateTimeOffset date = new(year == 0 ? 400 : year, month, day, hour, minute, second, TimeSpan.Zero);
                long seconds = date.ToUnixTimeSeconds() - (year == 0 ? 146097L * 86400 : 0);
                string text = $"{year:D4}{month:D2}{day:D2}{hour:D2}{minute:D2}{second:D2}Z";

                // the serial numbers the entries in order (DER's fewest octets, positive)
                byte[] serial = BitConverter.GetBytes(entries.Count + 1).Reverse().SkipWhile(b => b == 0).ToArray();
                if ((serial[0] & 0x80) != 0)
                {
                    serial = [0x00, .. serial];
                }

                byte[] generalized = [0x18, 0x0F, .. Encoding.ASCII.GetBytes(text)];
                DateTimeOffset revoked = year >= 1950 ? date : fixedDate;
                entries.Add(new(serial, revoked, [new(Invalidity, false, generalized)]));
                expected.Add((seconds, revoked.ToUnixTimeSeconds(), text));
            }
        }

        (int r, Crl crl, _, List<CrlEntry> read) = ReadAll(CrlFactory.Make(new CrlShape { Entries = entries }));
        Assert.Equal(0, r);
        Assert.Equal((ulong)entries.Count, crl.Entries);
        Assert.Equal(entries.Count, read.Count);
        for (int i = 0; i < read.Count; i++)
        {
            // one message names the date, so a failure says which year the code got wrong
            Assert.True(
                read[i].Present == EntryInvalidity && read[i].InvalidityDate == expected[i].Invalidity && read[i].RevocationDate == expected[i].Revoked,
                $"{expected[i].Date}: invalidity {read[i].InvalidityDate} (expected {expected[i].Invalidity}), revocation {read[i].RevocationDate} (expected {expected[i].Revoked})");
        }
    }

    // ---- reading -----------------------------------------------------------------------------

    /// <summary>The CRLReason values as .NET's AsnWriter writes an ENUMERATED (its own enum type).</summary>
    private enum ReasonCode
    {
        /// <summary>A placeholder: the values are written by number.</summary>
        Unspecified = 0,
    }

    /// <summary>httpasm_crl_read of a CRL.</summary>
    /// <param name="der">The CRL.</param>
    /// <returns>Its answer.</returns>
    private static int Read(byte[] der)
    {
        byte[] kept = Keep(der);
        fixed (byte* p = kept)
        {
            Crl crl;
            return Native.CrlRead(&crl, p, (nuint)kept.Length);
        }
    }

    /// <summary>A CRL read, its extensions read and its entries walked.</summary>
    /// <param name="der">The CRL.</param>
    /// <returns>0 when all three succeeded; -1 when the CRL does not read; -2 when its extensions do not;
    /// -3 when the walk fails. The structs' pointers are into a pinned copy kept for the process.</returns>
    private static (int Result, Crl Crl, X509CrlExtensions Extensions, List<CrlEntry> Entries) ReadAll(byte[] der)
    {
        byte[] kept = Keep(der);
        var entries = new List<CrlEntry>();
        fixed (byte* p = kept)
        {
            Crl crl;
            X509CrlExtensions x;
            if (Native.CrlRead(&crl, p, (nuint)kept.Length) != 0)
            {
                return (-1, default, default, entries);
            }

            if (Native.CrlExtensions(&x, &crl) != 0)
            {
                return (-2, crl, default, entries);
            }

            CrlCursor cursor;
            Native.CrlCursorInit(&cursor, &crl);
            while (true)
            {
                CrlEntry entry;
                int n = Native.CrlNext(&cursor, &entry);
                if (n == 0)
                {
                    break;
                }

                if (n != 1)
                {
                    return (-3, crl, x, entries);
                }

                entries.Add(entry);
            }

            return (0, crl, x, entries);
        }
    }

    /// <summary>
    /// A CRL read, its extensions read and its entries walked, from a copy whose last octet sits before
    /// a guard page (any read past the input faults and ends the process; a copy over a page goes to a
    /// pinned array instead): only the outcome, so a sweep of thousands keeps nothing alive.
    /// </summary>
    /// <param name="der">The CRL.</param>
    /// <returns>0 when all three succeeded; -1 when the CRL does not read; -2 when its extensions do not;
    /// -3 when the walk fails after the read took the CRL (which must never happen); -4 or -5 when the
    /// read or the extensions answer anything but 0 and -1 (undocumented).</returns>
    private static int ReadAllGuarded(byte[] der)
    {
        using var guard = new GuardedBuffer();
        byte[] spill = GC.AllocateArray<byte>(Math.Max(der.Length, 1), pinned: true);
        der.CopyTo(spill, 0);
        fixed (byte* s = spill)
        {
            byte* p = der.Length <= GuardedBuffer.PageSize ? guard.AtPageEnd(der) : s;
            Crl crl;
            int read = Native.CrlRead(&crl, p, (nuint)der.Length);
            if (read != 0)
            {
                return read == -1 ? -1 : -4;
            }

            X509CrlExtensions x;
            int extensions = Native.CrlExtensions(&x, &crl);
            if (extensions != 0)
            {
                return extensions == -1 ? -2 : -5;
            }

            CrlCursor cursor;
            Native.CrlCursorInit(&cursor, &crl);
            while (true)
            {
                CrlEntry entry;
                int n = Native.CrlNext(&cursor, &entry);
                if (n == 0)
                {
                    return 0;
                }

                if (n != 1)
                {
                    return -3;
                }
            }
        }
    }

    /// <summary>A CRL of these extensions (and one plain entry), whose extensions must read.</summary>
    /// <param name="extensions">The CRL extensions.</param>
    /// <returns>What was read.</returns>
    private static X509CrlExtensions ExtensionsOk(CertificateFactory.Extension[] extensions)
    {
        (int r, _, X509CrlExtensions x, _) = ReadAll(CrlFactory.Make(new CrlShape { Extensions = extensions }));
        Assert.True(r == 0, $"{string.Join(", ", extensions.Select(e => e.Oid))}: {r}");
        return x;
    }

    /// <summary>The pinned copies the read structs point into, alive for the process.</summary>
    private static readonly List<byte[]> Kept = [];

    /// <summary>A copy of octets pinned for the process.</summary>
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
    /// <param name="p">The first octet.</param>
    /// <param name="length">The count.</param>
    /// <returns>A copy.</returns>
    private static byte[] Bytes(byte* p, nuint length) => new ReadOnlySpan<byte>(p, (int)length).ToArray();

    // ---- writing -----------------------------------------------------------------------------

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

    /// <summary>directoryName [4] EXPLICIT Name.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="name">The Name's DER.</param>
    private static void DirectoryName(AsnWriter w, byte[] name)
    {
        w.PushSequence(Context(4));
        w.WriteEncodedValue(name);
        w.PopSequence(Context(4));
    }

    /// <summary>An authorityInfoAccess value of one description of the method, a URI.</summary>
    /// <param name="method">The accessMethod.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Access(string method) => Der(w =>
    {
        w.PushSequence();
        w.PushSequence();
        w.WriteObjectIdentifier(method);
        w.WriteCharacterString(UniversalTagNumber.IA5String, "http://ca.example/ca.cer", Context(6));
        w.PopSequence();
        w.PopSequence();
    });
}

/// <summary>One entry a <see cref="CrlFactory"/> CRL lists.</summary>
/// <param name="Serial">The serial's INTEGER contents.</param>
/// <param name="Revoked">The revocation date.</param>
/// <param name="Extensions">The entry's extensions, or null for none.</param>
internal sealed record CrlEntrySpec(byte[] Serial, DateTimeOffset Revoked, IReadOnlyList<CertificateFactory.Extension>? Extensions = null);

/// <summary>A CRL's shape for <see cref="CrlFactory.Make"/>: every field the profile has, and the raw
/// overrides the tests break it with.</summary>
internal sealed record CrlShape
{
    /// <summary>The version INTEGER written (1: v2), or null for none (v1).</summary>
    public int? Version { get; init; } = 1;

    /// <summary>The issuer's DER (a default name when null).</summary>
    public byte[]? Issuer { get; init; }

    /// <summary>thisUpdate (UTCTime through 2049, GeneralizedTime after: RFC 5280 5.1.2.4).</summary>
    public DateTimeOffset ThisUpdate { get; init; } = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>thisUpdate's DER as given, instead.</summary>
    public byte[]? RawThisUpdate { get; init; }

    /// <summary>nextUpdate, or null for none.</summary>
    public DateTimeOffset? NextUpdate { get; init; } = new(2026, 1, 8, 0, 0, 0, TimeSpan.Zero);

    /// <summary>The entries: null for revokedCertificates absent, empty for an empty SEQUENCE.</summary>
    public IReadOnlyList<CrlEntrySpec>? Entries { get; init; } = [new([0x01], new(2025, 12, 1, 0, 0, 0, TimeSpan.Zero))];

    /// <summary>revokedCertificates' contents as given, instead of <see cref="Entries"/>.</summary>
    public byte[]? RawEntries { get; init; }

    /// <summary>The CRL extensions, or null for none.</summary>
    public IReadOnlyList<CertificateFactory.Extension>? Extensions { get; init; }

    /// <summary>The whole [0] element as given, instead of <see cref="Extensions"/>.</summary>
    public byte[]? RawExtensions { get; init; }

    /// <summary>Write the CRL extensions' critical even when FALSE.</summary>
    public bool CriticalFalse { get; init; }

    /// <summary>Write the entry extensions' critical even when FALSE.</summary>
    public bool CriticalFalseEntries { get; init; }

    /// <summary>The outer algorithm's DER (ECDSA with SHA-256 when null).</summary>
    public byte[]? Algorithm { get; init; }

    /// <summary>The inner algorithm's DER (the outer's when null).</summary>
    public byte[]? InnerAlgorithm { get; init; }

    /// <summary>The signature's octets (the ECDSA signature when null).</summary>
    public byte[]? Signature { get; init; }

    /// <summary>The signature BIT STRING's unused bits.</summary>
    public int SignatureUnusedBits { get; init; }

    /// <summary>(M3 step 7a) The key that signs it - the CRL issuer's - or null for the factory's own (a CRL whose
    /// signature no CA of a test PKI made).</summary>
    public ECDsa? Key { get; init; }

    /// <summary>(M3 step 7a) The hash the signature is made over (SHA-256 when null); the algorithm written stays
    /// <see cref="Algorithm"/>'s, so a SHA-1 signature needs both.</summary>
    public HashAlgorithmName? Hash { get; init; }
}

/// <summary>
/// CRLs made to order for the step-4c tests: a CertificateList of any <see cref="CrlShape"/> - the
/// profile's every shape and malformed ones .NET's CertificateRevocationListBuilder refuses to write
/// - signed by an ECDSA P-256 key over its TBSCertList.
/// </summary>
internal static class CrlFactory
{
    /// <summary>The signing key, shared by every CRL made (the tests read; signatures are step 7's).</summary>
    private static readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    /// <summary>ecdsa-with-SHA256's AlgorithmIdentifier.</summary>
    private static readonly byte[] EcdsaSha256 = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

    /// <summary>Makes a CRL: <see cref="Tbs"/>'s TBSCertList, signed.</summary>
    /// <param name="shape">Its shape.</param>
    /// <returns>The CRL's DER.</returns>
    public static byte[] Make(CrlShape shape)
    {
        byte[] algorithm = shape.Algorithm ?? EcdsaSha256;
        byte[] tbsDer = Tbs(shape);
        byte[] signature = shape.Signature ??
            (shape.Key ?? Key).SignData(tbsDer, shape.Hash ?? HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var crl = new AsnWriter(AsnEncodingRules.DER);
        crl.PushSequence();
        crl.WriteEncodedValue(tbsDer);
        crl.WriteEncodedValue(algorithm);
        if (shape.SignatureUnusedBits != 0)
        {
            crl.WriteEncodedValue([0x03, (byte)(signature.Length + 2), (byte)shape.SignatureUnusedBits, .. signature, 0x00]);
        }
        else
        {
            crl.WriteBitString(signature);
        }

        crl.PopSequence();
        return crl.Encode();
    }

    /// <summary>
    /// A CRL's TBSCertList alone (M3 step 7a: tests/fuzz/revocation.c's seeds, which the harness signs with its own
    /// key): the shape's every field, the signature field its InnerAlgorithm (else Algorithm, else ecdsa-with-SHA256).
    /// </summary>
    /// <param name="shape">Its shape (Key, Hash, Signature and SignatureUnusedBits unused: nothing is signed).</param>
    /// <returns>The TBSCertList's DER.</returns>
    public static byte[] Tbs(CrlShape shape)
    {
        byte[] algorithm = shape.Algorithm ?? EcdsaSha256;
        var tbs = new AsnWriter(AsnEncodingRules.DER);
        tbs.PushSequence();
        if (shape.Version is { } version)
        {
            tbs.WriteInteger(version);
        }

        tbs.WriteEncodedValue(shape.InnerAlgorithm ?? algorithm);
        tbs.WriteEncodedValue(shape.Issuer ?? CertificateFactory.Name("CN=Factory CRL Issuer"));
        if (shape.RawThisUpdate is { } rawThis)
        {
            tbs.WriteEncodedValue(rawThis);
        }
        else
        {
            WriteTime(tbs, shape.ThisUpdate);
        }

        if (shape.NextUpdate is { } next)
        {
            WriteTime(tbs, next);
        }

        if (shape.RawEntries is { } rawEntries)
        {
            tbs.WriteEncodedValue(rawEntries);
        }
        else if (shape.Entries is { } entries)
        {
            tbs.PushSequence();
            foreach (CrlEntrySpec e in entries)
            {
                tbs.PushSequence();
                tbs.WriteInteger(e.Serial);                   // the contents as given: any sign, DER's fewest octets
                WriteTime(tbs, e.Revoked);
                if (e.Extensions is { } extensions)
                {
                    WriteExtensions(tbs, extensions, shape.CriticalFalseEntries);
                }

                tbs.PopSequence();
            }

            tbs.PopSequence();
        }

        if (shape.RawExtensions is { } rawExtensions)
        {
            tbs.WriteEncodedValue(rawExtensions);
        }
        else if (shape.Extensions is { } crlExtensions)
        {
            tbs.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            WriteExtensions(tbs, crlExtensions, shape.CriticalFalse);
            tbs.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
        }

        tbs.PopSequence();
        return tbs.Encode();
    }

    /// <summary>A Time as RFC 5280 5.1.2.4 has it: UTCTime through 2049, GeneralizedTime from 2050.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="time">The time.</param>
    private static void WriteTime(AsnWriter w, DateTimeOffset time)
    {
        if (time.Year < 2050)
        {
            w.WriteUtcTime(time);
        }
        else
        {
            w.WriteGeneralizedTime(time, omitFractionalSeconds: true);
        }
    }

    /// <summary>An Extensions SEQUENCE.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="extensions">The extensions (identifier, critical, value's DER).</param>
    /// <param name="criticalFalse">Write critical even when FALSE (DER forbids it).</param>
    private static void WriteExtensions(AsnWriter w, IReadOnlyList<CertificateFactory.Extension> extensions, bool criticalFalse)
    {
        w.PushSequence();
        foreach (CertificateFactory.Extension e in extensions)
        {
            w.PushSequence();
            w.WriteObjectIdentifier(e.Oid);
            if (e.Critical || criticalFalse)
            {
                w.WriteBoolean(e.Critical);
            }

            w.WriteOctetString(e.Value);
            w.PopSequence();
        }

        w.PopSequence();
    }
}

/// <summary>Hex strings as octets, for the tests' literal encodings.</summary>
internal static class HexExtensions
{
    /// <summary>The octets a hex string spells.</summary>
    /// <param name="hex">Pairs of hex digits.</param>
    /// <returns>The octets.</returns>
    public static byte[] ToBytes(this string hex) => Convert.FromHexString(hex);
}
