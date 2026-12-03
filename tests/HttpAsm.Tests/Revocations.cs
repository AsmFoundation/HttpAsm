using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// What a validation's revocation is judged by, for the tests (M3 step 7a): the CRLs' DER, added to a
/// <see cref="NativeCrlStore"/> in this order (the store walks an issuer's CRLs newest added first), and
/// httpasm_revocation's flags.
/// </summary>
/// <param name="Crls">The CRLs' DER; a CRL the store refuses stays out (its add's answer is kept).</param>
/// <param name="Flags">HTTPASM_REVOCATION_* (<see cref="Revocations.EndEntity"/>, <see cref="Revocations.Soft"/>).</param>
/// <param name="NoStore">Point the revocation block at no store at all (its crls NULL): every status undetermined.</param>
/// <param name="Tamper">A test's hook, run on the store once its CRLs are in and before the validation: it writes what a
/// caller must not (a record's digest) to show what the library reads. Null: nothing.</param>
/// <param name="Ocsp">(M3 step 7b) OCSPResponses' DER for the block's ocsp array, in this order (copied to native
/// memory for the validation), or null: none (ocsp NULL, count 0).</param>
/// <param name="Block">(M3 step 7b) A test's hook on the revocation block itself, run once it is filled and before the
/// validation: it writes what a caller must not (a count without its arrays) to show what the library refuses. Null:
/// nothing.</param>
internal sealed record RevocationSpec(byte[][] Crls, uint Flags = 0, bool NoStore = false, Action<NativeCrlStore>? Tamper = null,
    byte[][]? Ocsp = null, BlockTamper? Block = null);

/// <summary>Edits a revocation block in place (<see cref="RevocationSpec.Block"/>): the tests' way to break its
/// arguments.</summary>
/// <param name="block">The block a validation is about to read.</param>
internal delegate void BlockTamper(ref Revocation block);

/// <summary>
/// OCSP responses in native memory for a validation's revocation block (M3 step 7b): each response's DER copied to an
/// allocation of its own (so a read past one's end touches no other's octets), the pointer and length arrays the block
/// points at.
/// </summary>
/// <remarks>Footgun: the block keeps the arrays by pointer - a validation must finish before this is disposed.</remarks>
internal sealed unsafe class NativeOcsp : IDisposable
{
    /// <summary>The responses' copies.</summary>
    private readonly byte*[] copies;

    /// <summary>The array of pointers the block's ocsp points at (native).</summary>
    public byte** Pointers { get; }

    /// <summary>The array of lengths the block's ocsp_lengths points at (native).</summary>
    public nuint* Lengths { get; }

    /// <summary>The responses' count (the block's ocsp_count).</summary>
    public ulong Count { get; }

    /// <summary>Copies the responses.</summary>
    /// <param name="responses">The OCSPResponses' DER, in the block's order.</param>
    public NativeOcsp(IReadOnlyList<byte[]> responses)
    {
        copies = new byte*[responses.Count];
        Pointers = (byte**)NativeMemory.Alloc((nuint)Math.Max(1, responses.Count), (nuint)sizeof(byte*));
        Lengths = (nuint*)NativeMemory.Alloc((nuint)Math.Max(1, responses.Count), (nuint)sizeof(nuint));
        for (int i = 0; i < responses.Count; i++)
        {
            copies[i] = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, responses[i].Length));
            responses[i].CopyTo(new Span<byte>(copies[i], responses[i].Length));
            Pointers[i] = copies[i];
            Lengths[i] = (nuint)responses[i].Length;
        }

        Count = (ulong)responses.Count;
    }

    /// <summary>Sets the revocation block's three OCSP fields to these responses.</summary>
    /// <param name="block">The block a validation reads.</param>
    public void Fill(ref Revocation block)
    {
        block.Ocsp = Pointers;
        block.OcspLengths = Lengths;
        block.OcspCount = Count;
    }

    /// <summary>Frees the copies and the arrays.</summary>
    public void Dispose()
    {
        foreach (byte* copy in copies)
        {
            NativeMemory.Free(copy);
        }

        NativeMemory.Free(Pointers);
        NativeMemory.Free(Lengths);
    }
}

/// <summary>
/// A CRL store in native memory (M3 step 7a): a room of httpasm_crl_store_room's size for exactly these CRLs (their
/// entries counted by httpasm_crl_read; a CRL that does not read counts none), each CRL added in turn and its add's
/// answer kept in <see cref="Added"/>.
/// </summary>
/// <remarks>Footgun: the store's records point into its room - a validation must finish before the store is
/// disposed.</remarks>
internal sealed unsafe class NativeCrlStore : IDisposable
{
    /// <summary>The room (the store's fields first, then the room httpasm_crl_store_init was given).</summary>
    private readonly void* memory;

    /// <summary>Makes the store and adds the CRLs.</summary>
    /// <param name="crls">The CRLs' DER, added in this order.</param>
    /// <param name="capacity">The room's octets, or null for httpasm_crl_store_room's.</param>
    /// <exception cref="InvalidOperationException">httpasm_crl_store_init refused the room.</exception>
    public NativeCrlStore(IReadOnlyList<byte[]> crls, nuint? capacity = null)
    {
        nuint entries = 0;
        nuint octets = 0;
        foreach (byte[] der in crls)
        {
            octets += (nuint)der.Length;
            Crl crl;
            fixed (byte* p = der)
            {
                if (Native.CrlRead(&crl, p, (nuint)der.Length) == 0)
                {
                    entries += (nuint)crl.Entries;
                }
            }
        }

        nuint room = capacity ?? Native.CrlStoreRoom((nuint)crls.Count, entries, octets);
        memory = NativeMemory.AllocZeroed((nuint)sizeof(CrlStore) + room);
        Store = (CrlStore*)memory;
        if (Native.CrlStoreInit(Store, (byte*)memory + sizeof(CrlStore), room) != 0)
        {
            NativeMemory.Free(memory);
            throw new InvalidOperationException("httpasm_crl_store_init refused the room");
        }

        Added = new int[crls.Count];
        for (int i = 0; i < crls.Count; i++)
        {
            fixed (byte* p = crls[i])
            {
                Added[i] = Native.CrlStoreAdd(Store, p, (nuint)crls[i].Length);
            }
        }
    }

    /// <summary>The store.</summary>
    public CrlStore* Store { get; }

    /// <summary>Each CRL's add's answer: 1 added, 0 held, -1 does not read, -3 unusable, -2 no room.</summary>
    public int[] Added { get; }

    /// <summary>Frees the room.</summary>
    public void Dispose() => NativeMemory.Free(memory);
}

/// <summary>
/// CRLs and revocation extensions for the step-7a tests: complete and delta CRLs signed by a test PKI's CA (<see
/// cref="CrlFactory"/> writes them), the CRL extensions RFC 5280 5.2 defines, the entry extensions of 5.3, and the
/// certificate extensions revocation reads (cRLDistributionPoints, noRevAvail, ocsp-nocheck).
/// </summary>
internal static class Revocations
{
    /// <summary>HTTPASM_REVOCATION_END_ENTITY: the end entity alone is judged.</summary>
    internal const uint EndEntity = 1;

    /// <summary>HTTPASM_REVOCATION_SOFT: an undetermined status passes.</summary>
    internal const uint Soft = 2;

    /// <summary>HTTPASM_PATH_ERROR_REVOKED.</summary>
    internal const int Revoked = 22;

    /// <summary>HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN.</summary>
    internal const int Unknown = 23;

    /// <summary>HTTPASM_REVOCATION_WHY_NONE: no CRL of the issuer.</summary>
    internal const uint WhyNone = 0;

    /// <summary>HTTPASM_REVOCATION_WHY_SCOPE: the issuer's CRLs do not cover the certificate for every reason.</summary>
    internal const uint WhyScope = 1;

    /// <summary>HTTPASM_REVOCATION_WHY_ISSUER: an indirect CRL's issuer is no CA of the path nor the anchor.</summary>
    internal const uint WhyIssuer = 2;

    /// <summary>HTTPASM_REVOCATION_WHY_STALE: past nextUpdate.</summary>
    internal const uint WhyStale = 3;

    /// <summary>HTTPASM_REVOCATION_WHY_NOT_YET_VALID: thisUpdate after the time.</summary>
    internal const uint WhyNotYetValid = 4;

    /// <summary>HTTPASM_REVOCATION_WHY_PROFILE: (STRICT) RFC 5280 5's profile broken.</summary>
    internal const uint WhyProfile = 5;

    /// <summary>HTTPASM_REVOCATION_WHY_KEY_USAGE: the issuer's v3 certificate without cRLSign (RFC 10007).</summary>
    internal const uint WhyKeyUsage = 6;

    /// <summary>HTTPASM_REVOCATION_WHY_ALGORITHM: an algorithm the library does not verify.</summary>
    internal const uint WhyAlgorithm = 7;

    /// <summary>HTTPASM_REVOCATION_WHY_SIGNATURE: the issuer's key did not make the signature.</summary>
    internal const uint WhySignature = 8;

    /// <summary>ReasonFlags' bits (RFC 5280 4.2.1.13), as bit n of a mask: keyCompromise 1 &lt;&lt; 1 ... aACompromise
    /// 1 &lt;&lt; 8.</summary>
    internal const int KeyCompromise = 1 << 1, CaCompromise = 1 << 2, AffiliationChanged = 1 << 3, Superseded = 1 << 4,
        CessationOfOperation = 1 << 5, CertificateHold = 1 << 6, PrivilegeWithdrawn = 1 << 7, AaCompromise = 1 << 8;

    /// <summary>Every reason (ReasonFlags bits 1-8).</summary>
    internal const int AllReasons = 0x1FE;

    /// <summary>The start of a default CRL's validity: the test PKI's own <see cref="Pki.From"/>.</summary>
    internal static readonly DateTimeOffset ThisUpdate = Pki.From;

    /// <summary>Its next update: the test PKI's <see cref="Pki.To"/> - <see cref="Pki.Now"/> lies between.</summary>
    internal static readonly DateTimeOffset NextUpdate = Pki.To;

    /// <summary>The date a default entry was revoked on.</summary>
    internal static readonly DateTimeOffset RevokedOn = new(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// A complete CRL (or, with <see cref="Delta"/> among its extensions, a delta) issued by a CA of a test PKI: its
    /// issuer the CA's name, signed by its key under ecdsa-with-SHA256, with an authorityKeyIdentifier of the key's
    /// identifier and a cRLNumber unless told otherwise, then the extensions given.
    /// </summary>
    /// <param name="issuer">The CRL's issuer (its name and key).</param>
    /// <param name="entries">The certificates listed (none: revokedCertificates absent).</param>
    /// <param name="number">The cRLNumber (null: none - a CRL the store refuses).</param>
    /// <param name="thisUpdate">thisUpdate (default <see cref="ThisUpdate"/>).</param>
    /// <param name="nextUpdate">nextUpdate (default <see cref="NextUpdate"/>).</param>
    /// <param name="extensions">More CRL extensions, after the authority key identifier and the number.</param>
    /// <param name="aki">Whether to write the authorityKeyIdentifier.</param>
    /// <param name="key">The signing key instead of the issuer's (a CRL its issuer did not sign).</param>
    /// <param name="issuerName">The issuer Name's DER instead of the CA's (an indirect CRL's issuer is the CA's own).</param>
    /// <returns>The CRL's DER.</returns>
    internal static byte[] Crl(Cert issuer, IReadOnlyList<CrlEntrySpec>? entries = null, long? number = 1,
        DateTimeOffset? thisUpdate = null, DateTimeOffset? nextUpdate = null,
        IReadOnlyList<CertificateFactory.Extension>? extensions = null, bool aki = true, ECDsa? key = null,
        byte[]? issuerName = null)
    {
        var all = new List<CertificateFactory.Extension>();
        if (aki)
        {
            all.Add(AuthorityKeyId(KeyId(issuer)));
        }

        if (number is { } n)
        {
            all.Add(CrlNumber(n));
        }

        if (extensions is not null)
        {
            all.AddRange(extensions);
        }

        return CrlFactory.Make(new CrlShape
        {
            Issuer = issuerName ?? issuer.Name.RawData,
            ThisUpdate = thisUpdate ?? ThisUpdate,
            NextUpdate = nextUpdate ?? NextUpdate,
            Entries = entries is { Count: > 0 } ? entries : null,
            Extensions = all.Count > 0 ? all : null,
            Key = key ?? issuer.Key,
        });
    }

    /// <summary>One entry listing a certificate (its serial read from its DER).</summary>
    /// <param name="certificate">The certificate revoked.</param>
    /// <param name="reason">Its CRLReason, or null for no reasonCode (unspecified).</param>
    /// <param name="extensions">More entry extensions (certificateIssuer, invalidityDate, unknown ones).</param>
    /// <param name="on">The revocationDate (default <see cref="RevokedOn"/>).</param>
    /// <returns>The entry.</returns>
    internal static CrlEntrySpec Entry(Cert certificate, int? reason = null,
        IReadOnlyList<CertificateFactory.Extension>? extensions = null, DateTimeOffset? on = null) =>
        Entry(SerialOf(certificate.Der), reason, extensions, on);

    /// <summary>One entry listing a serial.</summary>
    /// <param name="serial">The serial's INTEGER contents.</param>
    /// <param name="reason">Its CRLReason, or null for no reasonCode.</param>
    /// <param name="extensions">More entry extensions.</param>
    /// <param name="on">The revocationDate (default <see cref="RevokedOn"/>).</param>
    /// <returns>The entry.</returns>
    internal static CrlEntrySpec Entry(byte[] serial, int? reason = null,
        IReadOnlyList<CertificateFactory.Extension>? extensions = null, DateTimeOffset? on = null)
    {
        var all = new List<CertificateFactory.Extension>();
        if (reason is { } r)
        {
            all.Add(ReasonCode(r));
        }

        if (extensions is not null)
        {
            all.AddRange(extensions);
        }

        return new CrlEntrySpec(serial, on ?? RevokedOn, all.Count > 0 ? all : null);
    }

    /// <summary>A certificate's serialNumber, its INTEGER's contents as written.</summary>
    /// <param name="der">The certificate.</param>
    /// <returns>The contents.</returns>
    internal static byte[] SerialOf(byte[] der)
    {
        AsnReader tbs = new AsnReader(der, AsnEncodingRules.DER).ReadSequence().ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            tbs.ReadEncodedValue();                                 // version [0]
        }

        return tbs.ReadIntegerBytes().ToArray();
    }

    /// <summary>A key's identifier: the SHA-1 of its subjectPublicKey (RFC 5280 4.2.1.2's first method).</summary>
    /// <param name="certificate">The certificate whose key it is.</param>
    /// <returns>Twenty octets.</returns>
    internal static byte[] KeyId(Cert certificate) =>
        new X509SubjectKeyIdentifierExtension(new System.Security.Cryptography.X509Certificates.PublicKey(certificate.Key), false)
            .SubjectKeyIdentifierBytes.ToArray();

    /// <summary>cRLNumber (2.5.29.20), not critical unless asked.</summary>
    /// <param name="number">The number.</param>
    /// <param name="critical">Mark it critical (a CRL the store refuses).</param>
    /// <returns>The extension.</returns>
    internal static CertificateFactory.Extension CrlNumber(System.Numerics.BigInteger number, bool critical = false) =>
        new("2.5.29.20", critical, Pki.Der(w => w.WriteInteger(number)));

    /// <summary>deltaCRLIndicator (2.5.29.27), critical unless asked: the CRL is a delta of that base.</summary>
    /// <param name="baseNumber">BaseCRLNumber.</param>
    /// <param name="critical">Its criticality (5.2.4: critical).</param>
    /// <returns>The extension.</returns>
    internal static CertificateFactory.Extension Delta(System.Numerics.BigInteger baseNumber, bool critical = true) =>
        new("2.5.29.27", critical, Pki.Der(w => w.WriteInteger(baseNumber)));

    /// <summary>authorityKeyIdentifier (2.5.29.35) of a keyIdentifier alone, not critical unless asked.</summary>
    /// <param name="keyId">The identifier.</param>
    /// <param name="critical">Its criticality.</param>
    /// <returns>The extension.</returns>
    internal static CertificateFactory.Extension AuthorityKeyId(byte[] keyId, bool critical = false) =>
        new("2.5.29.35", critical, Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteOctetString(keyId, new Asn1Tag(TagClass.ContextSpecific, 0));
            w.PopSequence();
        }));

    /// <summary>
    /// issuingDistributionPoint (2.5.29.28), critical unless asked: the CRL's scope (RFC 5280 5.2.5).
    /// </summary>
    /// <param name="fullName">distributionPoint's fullName, or null.</param>
    /// <param name="relative">distributionPoint's nameRelativeToCRLIssuer (an RDN's text, "CN=..."), or null.</param>
    /// <param name="onlyUser">onlyContainsUserCerts.</param>
    /// <param name="onlyCa">onlyContainsCACerts.</param>
    /// <param name="reasons">onlySomeReasons (a ReasonFlags mask), or null.</param>
    /// <param name="indirect">indirectCRL.</param>
    /// <param name="onlyAttribute">onlyContainsAttributeCerts (a CRL the store refuses).</param>
    /// <param name="critical">Its criticality.</param>
    /// <returns>The extension.</returns>
    internal static CertificateFactory.Extension Idp(Gn[]? fullName = null, string? relative = null, bool onlyUser = false,
        bool onlyCa = false, int? reasons = null, bool indirect = false, bool onlyAttribute = false, bool critical = true) =>
        new("2.5.29.28", critical, Pki.Der(w =>
        {
            w.PushSequence();
            PointName(w, fullName, relative);
            if (onlyUser)
            {
                w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 1));
            }

            if (onlyCa)
            {
                w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 2));
            }

            if (reasons is { } r)
            {
                ReasonFlags(w, r, new Asn1Tag(TagClass.ContextSpecific, 3));
            }

            if (indirect)
            {
                w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 4));
            }

            if (onlyAttribute)
            {
                w.WriteBoolean(true, new Asn1Tag(TagClass.ContextSpecific, 5));
            }

            w.PopSequence();
        }));

    /// <summary>reasonCode (2.5.29.21), an entry's CRLReason, not critical unless asked.</summary>
    /// <param name="reason">The reason (0 unspecified ... 10 aACompromise).</param>
    /// <param name="critical">Its criticality (5.3.1: not critical).</param>
    /// <returns>The entry extension.</returns>
    internal static CertificateFactory.Extension ReasonCode(int reason, bool critical = false) =>
        new("2.5.29.21", critical, [0x0A, 0x01, (byte)reason]);

    /// <summary>certificateIssuer (2.5.29.29), critical unless asked: whose certificates an indirect CRL's entries list
    /// from this one on (5.3.3).</summary>
    /// <param name="names">The issuer's names.</param>
    /// <param name="critical">Its criticality (5.3.3: critical).</param>
    /// <returns>The entry extension.</returns>
    internal static CertificateFactory.Extension CertificateIssuer(Gn[] names, bool critical = true) =>
        new("2.5.29.29", critical, Pki.Der(w =>
        {
            w.PushSequence();
            foreach (Gn name in names)
            {
                name.Write(w);
            }

            w.PopSequence();
        }));

    /// <summary>One DistributionPoint of a certificate's cRLDistributionPoints.</summary>
    /// <param name="FullName">distributionPoint's fullName, or null.</param>
    /// <param name="Relative">distributionPoint's nameRelativeToCRLIssuer (an RDN's text), or null.</param>
    /// <param name="Reasons">reasons (a ReasonFlags mask), or null.</param>
    /// <param name="CrlIssuer">cRLIssuer, or null.</param>
    internal sealed record Point(Gn[]? FullName = null, string? Relative = null, int? Reasons = null, Gn[]? CrlIssuer = null);

    /// <summary>cRLDistributionPoints (2.5.29.31), not critical.</summary>
    /// <param name="points">The points.</param>
    /// <returns>The certificate extension.</returns>
    internal static X509Extension DistributionPoints(params Point[] points) =>
        new("2.5.29.31", Pki.Der(w =>
        {
            w.PushSequence();
            foreach (Point point in points)
            {
                w.PushSequence();
                PointName(w, point.FullName, point.Relative);
                if (point.Reasons is { } r)
                {
                    ReasonFlags(w, r, new Asn1Tag(TagClass.ContextSpecific, 1));
                }

                if (point.CrlIssuer is { } issuer)
                {
                    var tag = new Asn1Tag(TagClass.ContextSpecific, 2, isConstructed: true);
                    w.PushSequence(tag);
                    foreach (Gn name in issuer)
                    {
                        name.Write(w);
                    }

                    w.PopSequence(tag);
                }

                w.PopSequence();
            }

            w.PopSequence();
        }), false);

    /// <summary>authorityInfoAccess (1.3.6.1.5.5.7.1.1, RFC 5280 4.2.2.1), not critical: id-ad-ocsp descriptions for the
    /// OCSP responders, then id-ad-caIssuers ones, each location a uniformResourceIdentifier - what the online
    /// verification (M3 step 7d) asks and fetches.</summary>
    /// <param name="ocsp">The responders' URIs, in order.</param>
    /// <param name="caIssuers">The caIssuers' URIs, in order.</param>
    /// <returns>The certificate extension.</returns>
    internal static X509Extension AuthorityInfoAccess(IReadOnlyList<string> ocsp, IReadOnlyList<string> caIssuers) =>
        new("1.3.6.1.5.5.7.1.1", Pki.Der(w =>
        {
            w.PushSequence();
            foreach ((string method, IReadOnlyList<string> uris) in new[] { ("1.3.6.1.5.5.7.48.1", ocsp), ("1.3.6.1.5.5.7.48.2", caIssuers) })
            {
                foreach (string uri in uris)
                {
                    w.PushSequence();
                    w.WriteObjectIdentifier(method);
                    Gn.Uri(uri).Write(w);
                    w.PopSequence();
                }
            }

            w.PopSequence();
        }), false);

    /// <summary>noRevAvail (2.5.29.56, RFC 9608): no revocation information is published for the certificate.</summary>
    /// <returns>The certificate extension (NULL, not critical).</returns>
    internal static X509Extension NoRevAvail() => new("2.5.29.56", [0x05, 0x00], false);

    /// <summary>id-pkix-ocsp-nocheck (1.3.6.1.5.5.7.48.1.5, RFC 6960 4.2.2.2.1): an OCSP responder's certificate.</summary>
    /// <returns>The certificate extension (NULL, not critical).</returns>
    internal static X509Extension OcspNoCheck() => new("1.3.6.1.5.5.7.48.1.5", [0x05, 0x00], false);

    /// <summary>A distributionPoint [0] DistributionPointName: fullName [0] GeneralNames or nameRelativeToCRLIssuer [1]
    /// RelativeDistinguishedName; nothing when both are null.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="fullName">fullName, or null.</param>
    /// <param name="relative">An RDN's text ("CN=x"), or null.</param>
    private static void PointName(AsnWriter w, Gn[]? fullName, string? relative)
    {
        if (fullName is null && relative is null)
        {
            return;
        }

        var outer = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
        w.PushSequence(outer);
        if (fullName is not null)
        {
            var tag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
            w.PushSequence(tag);
            foreach (Gn name in fullName)
            {
                name.Write(w);
            }

            w.PopSequence(tag);
        }
        else
        {
            // the RDN's SET OF contents, under [1] IMPLICIT: a one-RDN Name's only SET, re-tagged
            AsnReader rdn = new AsnReader(new X500DistinguishedName(relative!).RawData, AsnEncodingRules.DER)
                .ReadSequence().ReadSetOf();
            var tag = new Asn1Tag(TagClass.ContextSpecific, 1, isConstructed: true);
            w.PushSetOf(tag);
            while (rdn.HasData)
            {
                w.WriteEncodedValue(rdn.ReadEncodedValue().Span);
            }

            w.PopSetOf(tag);
        }

        w.PopSequence(outer);
    }

    /// <summary>A ReasonFlags BIT STRING (a named bit list: DER drops trailing zero bits) under a context tag.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="mask">Bit n as 1 &lt;&lt; n.</param>
    /// <param name="tag">The IMPLICIT tag.</param>
    private static void ReasonFlags(AsnWriter w, int mask, Asn1Tag tag)
    {
        if (mask == 0)
        {
            w.WriteBitString([], 0, tag);
            return;
        }

        int last = 31 - int.LeadingZeroCount(mask);                 // the highest bit set
        byte[] octets = new byte[(last / 8) + 1];
        for (int bit = 0; bit <= last; bit++)
        {
            if ((mask & (1 << bit)) != 0)
            {
                octets[bit / 8] |= (byte)(0x80 >> (bit % 8));
            }
        }

        w.WriteBitString(octets, 7 - (last % 8), tag);
    }
}
