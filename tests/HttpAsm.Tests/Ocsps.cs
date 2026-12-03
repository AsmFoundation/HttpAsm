using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// One SingleResponse for <see cref="OcspFactory"/> to write (M3 step 7b): a CertID of a hash over the issuer's Name and
/// key bits, a status, the two times, extensions - and the raw overrides the tests break it with.
/// </summary>
internal sealed record OcspSingleSpec
{
    /// <summary>CertID's serialNumber: the INTEGER's contents as written (any sign).</summary>
    public required byte[] Serial { get; init; }

    /// <summary>The Name the issuerNameHash hashes: the certificate's issuer field, its DER as the certificate holds it
    /// (RFC 6960 4.1.1).</summary>
    public required byte[] IssuerName { get; init; }

    /// <summary>The bits the issuerKeyHash hashes: the issuer key's subjectPublicKey, past the BIT STRING's
    /// unused-bits octet.</summary>
    public required byte[] IssuerKeyBits { get; init; }

    /// <summary>CertID's hash (SHA-1, SHA-256, SHA-384, SHA-512): its OID written, the two hashes made with it.</summary>
    public HashAlgorithmName Hash { get; init; } = HashAlgorithmName.SHA256;

    /// <summary>Write the hash's parameters as NULL (OpenSSL's and Go's form), or leave them out (RFC 5754's).</summary>
    public bool HashNull { get; init; } = true;

    /// <summary>The hashAlgorithm's whole DER as given instead (another OID, broken parameters).</summary>
    public byte[]? RawHashAlgorithm { get; init; }

    /// <summary>issuerNameHash's octets as given instead of the hash made.</summary>
    public byte[]? NameHash { get; init; }

    /// <summary>issuerKeyHash's octets as given instead of the hash made.</summary>
    public byte[]? KeyHash { get; init; }

    /// <summary>CertStatus: 0 good, 1 revoked, 2 unknown (<see cref="Ocsps.StatusGood"/> ...).</summary>
    public int Status { get; init; }

    /// <summary>revoked: revocationTime.</summary>
    public DateTimeOffset RevocationTime { get; init; } = Revocations.RevokedOn;

    /// <summary>revoked: revocationReason (a CRLReason), or null for none.</summary>
    public int? Reason { get; init; }

    /// <summary>certStatus's whole element as given instead.</summary>
    public byte[]? RawStatus { get; init; }

    /// <summary>thisUpdate.</summary>
    public DateTimeOffset ThisUpdate { get; init; } = Revocations.ThisUpdate;

    /// <summary>thisUpdate's whole element as given instead (a UTCTime, a fraction).</summary>
    public byte[]? RawThisUpdate { get; init; }

    /// <summary>nextUpdate, or null for none.</summary>
    public DateTimeOffset? NextUpdate { get; init; } = Revocations.NextUpdate;

    /// <summary>nextUpdate's whole [0] element as given instead.</summary>
    public byte[]? RawNextUpdate { get; init; }

    /// <summary>singleExtensions, or null for none (an empty list writes an empty SEQUENCE).</summary>
    public IReadOnlyList<CertificateFactory.Extension>? Extensions { get; init; }

    /// <summary>Octets written inside the SingleResponse after its fields (a break), or null.</summary>
    public byte[]? Trailing { get; init; }
}

/// <summary>
/// An OCSPResponse for <see cref="OcspFactory"/> to write (M3 step 7b): every field RFC 6960 4.2.1 has, a signature by a
/// key of the test PKI, and the raw overrides the tests break it with - the shapes .NET (which writes no OCSP) and
/// OpenSSL's tools would not write.
/// </summary>
internal sealed record OcspShape
{
    /// <summary>responseStatus (0 successful ... 6 unauthorized; anything for the refusals).</summary>
    public int Status { get; init; }

    /// <summary>responseStatus's whole element as given instead.</summary>
    public byte[]? RawStatus { get; init; }

    /// <summary>Write responseBytes: null for the rule (a successful status alone), true or false to force.</summary>
    public bool? Bytes { get; init; }

    /// <summary>responseType's OID (id-pkix-ocsp-basic by default).</summary>
    public string ResponseType { get; init; } = Ocsps.BasicOid;

    /// <summary>ResponderID's choice: byKey (true) or byName (false).</summary>
    public bool ByKey { get; init; } = true;

    /// <summary>byKey's KeyHash octets, or byName's Name DER (required unless <see cref="RawResponder"/>).</summary>
    public byte[]? Responder { get; init; }

    /// <summary>ResponderID's whole element as given instead.</summary>
    public byte[]? RawResponder { get; init; }

    /// <summary>version [0]'s INTEGER written out (DER leaves v1 out), or null for none.</summary>
    public int? Version { get; init; }

    /// <summary>producedAt.</summary>
    public DateTimeOffset ProducedAt { get; init; } = Revocations.ThisUpdate;

    /// <summary>producedAt's whole element as given instead.</summary>
    public byte[]? RawProducedAt { get; init; }

    /// <summary>The single responses.</summary>
    public IReadOnlyList<OcspSingleSpec> Singles { get; init; } = [];

    /// <summary>responses' whole element as given instead.</summary>
    public byte[]? RawResponses { get; init; }

    /// <summary>A nonce extension's Nonce octets (written first among responseExtensions), or null.</summary>
    public byte[]? Nonce { get; init; }

    /// <summary>responseExtensions after the nonce, or null (none, and no nonce: no [1]; an empty list with no nonce
    /// writes an empty SEQUENCE).</summary>
    public IReadOnlyList<CertificateFactory.Extension>? Extensions { get; init; }

    /// <summary>The [1] element of responseExtensions as given instead.</summary>
    public byte[]? RawExtensions { get; init; }

    /// <summary>Write every extension's critical, FALSE too (DER forbids the DEFAULT written out).</summary>
    public bool CriticalFalse { get; init; }

    /// <summary>Octets written inside ResponseData after its fields (a break), or null.</summary>
    public byte[]? TrailingData { get; init; }

    /// <summary>certs' certificates (null: certs absent; empty: an empty SEQUENCE OF).</summary>
    public IReadOnlyList<byte[]>? Certs { get; init; }

    /// <summary>certs' whole [0] element as given instead.</summary>
    public byte[]? RawCerts { get; init; }

    /// <summary>signatureAlgorithm's DER (ecdsa-with-SHA256 when null).</summary>
    public byte[]? Algorithm { get; init; }

    /// <summary>The hash the ECDSA signature is made over (SHA-256 when null); the algorithm written stays
    /// <see cref="Algorithm"/>'s.</summary>
    public HashAlgorithmName? SignHash { get; init; }

    /// <summary>The signing key (required unless <see cref="Signature"/>).</summary>
    public ECDsa? Key { get; init; }

    /// <summary>The signature's octets as given instead.</summary>
    public byte[]? Signature { get; init; }

    /// <summary>The signature BIT STRING's unused bits.</summary>
    public int SignatureUnusedBits { get; init; }

    /// <summary>Octets written inside BasicOCSPResponse after its fields (a break), or null.</summary>
    public byte[]? TrailingBasic { get; init; }

    /// <summary>Octets written inside the response OCTET STRING after the BasicOCSPResponse, or null.</summary>
    public byte[]? TrailingOctets { get; init; }

    /// <summary>Octets written inside OCSPResponse after its fields, or null.</summary>
    public byte[]? TrailingOuter { get; init; }
}

/// <summary>
/// OCSP responses made to order for the step-7b tests (RFC 6960 4.2.1's syntax): an <see cref="OcspShape"/> written with
/// .NET's AsnWriter and signed over its ResponseData, as a responder signs one.
/// </summary>
internal static class OcspFactory
{
    /// <summary>ecdsa-with-SHA256's AlgorithmIdentifier (parameters absent: RFC 5758 3.2).</summary>
    internal static readonly byte[] EcdsaSha256 = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];

    /// <summary>ecdsa-with-SHA384's.</summary>
    internal static readonly byte[] EcdsaSha384 = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];

    /// <summary>ecdsa-with-SHA512's.</summary>
    internal static readonly byte[] EcdsaSha512 = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];

    /// <summary>ecdsa-with-SHA1's (RFC 3279: what the library refuses, as everywhere).</summary>
    internal static readonly byte[] EcdsaSha1 = [0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];

    /// <summary>Makes a response: its ResponseData (<see cref="Tbs"/>), signed, wrapped.</summary>
    /// <param name="shape">Its shape.</param>
    /// <returns>The OCSPResponse's DER.</returns>
    /// <exception cref="ArgumentException">A successful shape with neither a key nor a signature.</exception>
    public static byte[] Make(OcspShape shape)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.PushSequence();                                           // OCSPResponse
        if (shape.RawStatus is { } rawStatus)
        {
            w.WriteEncodedValue(rawStatus);
        }
        else
        {
            w.WriteEnumeratedValue((OcspStatusCode)shape.Status);
        }

        if (shape.Bytes ?? shape.Status == 0)
        {
            w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0));  // responseBytes [0] EXPLICIT
            w.PushSequence();                                       // ResponseBytes
            w.WriteObjectIdentifier(shape.ResponseType);
            w.WriteOctetString([.. Basic(shape), .. shape.TrailingOctets ?? []]);
            w.PopSequence();
            w.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
        }

        if (shape.TrailingOuter is { } trailing)
        {
            w.WriteEncodedValue(trailing);
        }

        w.PopSequence();
        return w.Encode();
    }

    /// <summary>A BasicOCSPResponse: the ResponseData, the algorithm, the signature over the ResponseData's DER, the
    /// certificates.</summary>
    /// <param name="shape">Its shape.</param>
    /// <returns>The BasicOCSPResponse's DER.</returns>
    /// <exception cref="ArgumentException">Neither a key nor a signature.</exception>
    public static byte[] Basic(OcspShape shape)
    {
        byte[] tbs = Tbs(shape);
        byte[] signature = shape.Signature
            ?? (shape.Key ?? throw new ArgumentException("a response needs a key or a signature", nameof(shape)))
                .SignData(tbs, shape.SignHash ?? HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.PushSequence();
        w.WriteEncodedValue(tbs);
        w.WriteEncodedValue(shape.Algorithm ?? EcdsaSha256);
        if (shape.SignatureUnusedBits != 0)
        {
            w.WriteEncodedValue([0x03, (byte)(signature.Length + 2), (byte)shape.SignatureUnusedBits, .. signature, 0x00]);
        }
        else
        {
            w.WriteBitString(signature);
        }

        if (shape.RawCerts is { } rawCerts)
        {
            w.WriteEncodedValue(rawCerts);
        }
        else if (shape.Certs is { } certs)
        {
            w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            w.PushSequence();
            foreach (byte[] certificate in certs)
            {
                w.WriteEncodedValue(certificate);
            }

            w.PopSequence();
            w.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
        }

        if (shape.TrailingBasic is { } trailing)
        {
            w.WriteEncodedValue(trailing);
        }

        w.PopSequence();
        return w.Encode();
    }

    /// <summary>A ResponseData alone (what the signature covers; tests/fuzz/ocsp.c's seeds are signed by the harness's
    /// own key): version, responderID, producedAt, responses, responseExtensions.</summary>
    /// <param name="shape">Its shape (the signature's fields unused).</param>
    /// <returns>The ResponseData's DER.</returns>
    /// <exception cref="ArgumentException">No responder given.</exception>
    public static byte[] Tbs(OcspShape shape)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.PushSequence();
        if (shape.Version is { } version)
        {
            w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            w.WriteInteger(version);
            w.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
        }

        if (shape.RawResponder is { } rawResponder)
        {
            w.WriteEncodedValue(rawResponder);
        }
        else
        {
            byte[] responder = shape.Responder ?? throw new ArgumentException("a response needs a responder", nameof(shape));
            var tag = new Asn1Tag(TagClass.ContextSpecific, shape.ByKey ? 2 : 1);
            w.PushSequence(tag);                                    // [1] / [2] EXPLICIT
            if (shape.ByKey)
            {
                w.WriteOctetString(responder);
            }
            else
            {
                w.WriteEncodedValue(responder);
            }

            w.PopSequence(tag);
        }

        if (shape.RawProducedAt is { } rawProduced)
        {
            w.WriteEncodedValue(rawProduced);
        }
        else
        {
            w.WriteGeneralizedTime(shape.ProducedAt, omitFractionalSeconds: true);
        }

        if (shape.RawResponses is { } rawResponses)
        {
            w.WriteEncodedValue(rawResponses);
        }
        else
        {
            w.PushSequence();
            foreach (OcspSingleSpec single in shape.Singles)
            {
                WriteSingle(w, single, shape.CriticalFalse);
            }

            w.PopSequence();
        }

        if (shape.RawExtensions is { } rawExtensions)
        {
            w.WriteEncodedValue(rawExtensions);
        }
        else if (shape.Nonce is not null || shape.Extensions is not null)
        {
            var all = new List<CertificateFactory.Extension>();
            if (shape.Nonce is { } nonce)
            {
                all.Add(Ocsps.NonceExtension(nonce));
            }

            all.AddRange(shape.Extensions ?? []);
            w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1));
            WriteExtensions(w, all, shape.CriticalFalse);
            w.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 1));
        }

        if (shape.TrailingData is { } trailing)
        {
            w.WriteEncodedValue(trailing);
        }

        w.PopSequence();
        return w.Encode();
    }

    /// <summary>Writes one SingleResponse.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="s">Its shape.</param>
    /// <param name="criticalFalse">Write critical FALSE out.</param>
    private static void WriteSingle(AsnWriter w, OcspSingleSpec s, bool criticalFalse)
    {
        w.PushSequence();
        w.PushSequence();                                           // CertID
        if (s.RawHashAlgorithm is { } rawHash)
        {
            w.WriteEncodedValue(rawHash);
        }
        else
        {
            w.PushSequence();
            w.WriteObjectIdentifier(Ocsps.HashOid(s.Hash));
            if (s.HashNull)
            {
                w.WriteNull();
            }

            w.PopSequence();
        }

        w.WriteOctetString(s.NameHash ?? Ocsps.Digest(s.Hash, s.IssuerName));
        w.WriteOctetString(s.KeyHash ?? Ocsps.Digest(s.Hash, s.IssuerKeyBits));
        w.WriteInteger(s.Serial);                                   // the contents as given: any sign, DER's fewest octets
        w.PopSequence();
        if (s.RawStatus is { } rawStatus)
        {
            w.WriteEncodedValue(rawStatus);
        }
        else if (s.Status == Ocsps.StatusRevoked)
        {
            w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1));  // revoked [1] IMPLICIT RevokedInfo
            w.WriteGeneralizedTime(s.RevocationTime, omitFractionalSeconds: true);
            if (s.Reason is { } reason)
            {
                w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
                w.WriteEnumeratedValue((CrlReasonCode)reason);
                w.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            }

            w.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 1));
        }
        else
        {
            w.WriteNull(new Asn1Tag(TagClass.ContextSpecific, s.Status));     // good [0], unknown [2] IMPLICIT NULL
        }

        if (s.RawThisUpdate is { } rawThis)
        {
            w.WriteEncodedValue(rawThis);
        }
        else
        {
            w.WriteGeneralizedTime(s.ThisUpdate, omitFractionalSeconds: true);
        }

        if (s.RawNextUpdate is { } rawNext)
        {
            w.WriteEncodedValue(rawNext);
        }
        else if (s.NextUpdate is { } next)
        {
            w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
            w.WriteGeneralizedTime(next, omitFractionalSeconds: true);
            w.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 0));
        }

        if (s.Extensions is { } extensions)
        {
            w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1));
            WriteExtensions(w, extensions, criticalFalse);
            w.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 1));
        }

        if (s.Trailing is { } trailing)
        {
            w.WriteEncodedValue(trailing);
        }

        w.PopSequence();
    }

    /// <summary>Writes an Extensions SEQUENCE.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="extensions">The extensions, in order.</param>
    /// <param name="criticalFalse">Write critical FALSE out.</param>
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

    /// <summary>OCSPResponseStatus' values, for AsnWriter's enumerated writer (any value written).</summary>
    private enum OcspStatusCode
    {
        /// <summary>successful (0).</summary>
        Successful = 0,
    }

    /// <summary>CRLReason's values, for AsnWriter's enumerated writer (any value written).</summary>
    private enum CrlReasonCode
    {
        /// <summary>unspecified (0).</summary>
        Unspecified = 0,
    }
}

/// <summary>
/// The OCSP vocabulary of the step-7b tests (M3 step 7b): the constants, the CertID's pieces from certificates, single
/// responses and responses of a test PKI's certificates, and delegated responders' certificates.
/// </summary>
internal static class Ocsps
{
    /// <summary>id-pkix-ocsp-basic.</summary>
    internal const string BasicOid = "1.3.6.1.5.5.7.48.1.1";

    /// <summary>id-pkix-ocsp-nonce.</summary>
    internal const string NonceOid = "1.3.6.1.5.5.7.48.1.2";

    /// <summary>id-pkix-ocsp-nocheck (a responder certificate's extension).</summary>
    internal const string NoCheckOid = "1.3.6.1.5.5.7.48.1.5";

    /// <summary>id-pkix-ocsp-archive-cutoff (a singleExtension: counted, changes nothing).</summary>
    internal const string ArchiveCutoffOid = "1.3.6.1.5.5.7.48.1.6";

    /// <summary>id-pkix-ocsp-extended-revoke (a responseExtension: counted, changes nothing).</summary>
    internal const string ExtendedRevokeOid = "1.3.6.1.5.5.7.48.1.9";

    /// <summary>id-kp-OCSPSigning.</summary>
    internal const string OcspSigningOid = "1.3.6.1.5.5.7.3.9";

    /// <summary>CertStatus good (HTTPASM_OCSP_GOOD).</summary>
    internal const int StatusGood = 0;

    /// <summary>CertStatus revoked (HTTPASM_OCSP_REVOKED).</summary>
    internal const int StatusRevoked = 1;

    /// <summary>CertStatus unknown (HTTPASM_OCSP_UNKNOWN).</summary>
    internal const int StatusUnknown = 2;

    /// <summary>HTTPASM_REVOCATION_WHY_UNKNOWN: an authorized, current response says unknown.</summary>
    internal const uint WhyUnknown = 9;

    /// <summary>HTTPASM_HASH_* codes the library names a CertID's hash with.</summary>
    internal const uint HashSha1 = 1, HashSha256 = 3, HashSha384 = 4, HashSha512 = 5;

    /// <summary>A hash's OID.</summary>
    /// <param name="hash">SHA-1, SHA-256, SHA-384, SHA-512.</param>
    /// <returns>The OID, dotted.</returns>
    /// <exception cref="ArgumentException">Another hash.</exception>
    internal static string HashOid(HashAlgorithmName hash) =>
        hash == HashAlgorithmName.SHA1 ? "1.3.14.3.2.26"
        : hash == HashAlgorithmName.SHA256 ? "2.16.840.1.101.3.4.2.1"
        : hash == HashAlgorithmName.SHA384 ? "2.16.840.1.101.3.4.2.2"
        : hash == HashAlgorithmName.SHA512 ? "2.16.840.1.101.3.4.2.3"
        : throw new ArgumentException($"no CertID hash: {hash}", nameof(hash));

    /// <summary>A hash of octets.</summary>
    /// <param name="hash">SHA-1, SHA-256, SHA-384, SHA-512.</param>
    /// <param name="data">The octets.</param>
    /// <returns>The digest.</returns>
    /// <exception cref="ArgumentException">Another hash.</exception>
    internal static byte[] Digest(HashAlgorithmName hash, byte[] data) =>
        hash == HashAlgorithmName.SHA1 ? SHA1.HashData(data)
        : hash == HashAlgorithmName.SHA256 ? SHA256.HashData(data)
        : hash == HashAlgorithmName.SHA384 ? SHA384.HashData(data)
        : hash == HashAlgorithmName.SHA512 ? SHA512.HashData(data)
        : throw new ArgumentException($"no CertID hash: {hash}", nameof(hash));

    /// <summary>A certificate's issuer field, its whole DER as the certificate holds it (what issuerNameHash hashes).</summary>
    /// <param name="der">The certificate.</param>
    /// <returns>The Name's DER.</returns>
    internal static byte[] IssuerField(byte[] der) => TbsField(der, 2);

    /// <summary>A certificate's subject field, its whole DER.</summary>
    /// <param name="der">The certificate.</param>
    /// <returns>The Name's DER.</returns>
    internal static byte[] SubjectField(byte[] der) => TbsField(der, 4);

    /// <summary>A certificate's subjectPublicKey bits: the BIT STRING's contents past its unused-bits octet (what
    /// issuerKeyHash and byKey's KeyHash hash).</summary>
    /// <param name="der">The certificate.</param>
    /// <returns>The bits.</returns>
    internal static byte[] KeyBits(byte[] der)
    {
        AsnReader spki = new AsnReader(TbsField(der, 5), AsnEncodingRules.DER).ReadSequence();
        spki.ReadEncodedValue();                                    // algorithm
        return spki.ReadBitString(out _);
    }

    /// <summary>byKey's KeyHash of a certificate's key: SHA-1 of its subjectPublicKey bits (RFC 6960 4.2.1).</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>Twenty octets.</returns>
    internal static byte[] KeyHash(Cert certificate) => SHA1.HashData(KeyBits(certificate.Der));

    /// <summary>The n-th field of a certificate's TBSCertificate counted after the version (0 serialNumber, 1
    /// signature, 2 issuer, 3 validity, 4 subject, 5 subjectPublicKeyInfo), whole.</summary>
    /// <param name="der">The certificate.</param>
    /// <param name="field">The field's index.</param>
    /// <returns>Its whole DER.</returns>
    private static byte[] TbsField(byte[] der, int field)
    {
        AsnReader tbs = new AsnReader(der, AsnEncodingRules.DER).ReadSequence().ReadSequence();
        if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            tbs.ReadEncodedValue();                                 // version [0]
        }

        for (int i = 0; i < field; i++)
        {
            tbs.ReadEncodedValue();
        }

        return tbs.ReadEncodedValue().ToArray();
    }

    /// <summary>A single response about a certificate of a test PKI: its CertID under the hash (the certificate's
    /// issuer field and serial, the issuer's key bits), good unless told otherwise, current at <see cref="Pki.Now"/>.</summary>
    /// <param name="certificate">The certificate whose status it states.</param>
    /// <param name="issuer">Its issuer (whose key bits the CertID hashes).</param>
    /// <param name="status">StatusGood, StatusRevoked, StatusUnknown.</param>
    /// <param name="reason">revoked: the CRLReason, or null for none.</param>
    /// <param name="hash">The CertID's hash.</param>
    /// <returns>The single response's shape (a record: <c>with</c> changes it).</returns>
    internal static OcspSingleSpec Single(Cert certificate, Cert issuer, int status = StatusGood, int? reason = null,
        HashAlgorithmName? hash = null) => new()
    {
        Serial = Revocations.SerialOf(certificate.Der),
        IssuerName = IssuerField(certificate.Der),
        IssuerKeyBits = KeyBits(issuer.Der),
        Status = status,
        Reason = reason,
        Hash = hash ?? HashAlgorithmName.SHA256,
    };

    /// <summary>A response signed by a certificate's key, its responderID that certificate's (byKey by default),
    /// produced at <see cref="Revocations.ThisUpdate"/>.</summary>
    /// <param name="signer">The responder: the issuer itself, or a delegated responder.</param>
    /// <param name="singles">Its single responses.</param>
    /// <returns>The response's shape (a record: <c>with</c> adds certificates, a nonce, ...).</returns>
    internal static OcspShape Shape(Cert signer, params OcspSingleSpec[] singles) => new()
    {
        Key = signer.Key,
        Responder = KeyHash(signer),
        Singles = singles,
    };

    /// <summary>A response signed by a certificate's key (<see cref="Shape"/>), written.</summary>
    /// <param name="signer">The responder.</param>
    /// <param name="singles">Its single responses.</param>
    /// <returns>The OCSPResponse's DER.</returns>
    internal static byte[] Response(Cert signer, params OcspSingleSpec[] singles) => OcspFactory.Make(Shape(signer, singles));

    /// <summary>
    /// A delegated responder's certificate (RFC 6960 4.2.2.2): issued by the CA, extKeyUsage id-kp-OCSPSigning,
    /// keyUsage digitalSignature (critical), id-pkix-ocsp-nocheck - each switchable - and the extensions given.
    /// </summary>
    /// <param name="ca">The CA that delegates (its key signs the certificate).</param>
    /// <param name="subject">The responder's name.</param>
    /// <param name="signing">Write extKeyUsage with id-kp-OCSPSigning (else none).</param>
    /// <param name="noCheck">Write id-pkix-ocsp-nocheck.</param>
    /// <param name="keyUsage">keyUsage's bits, or null for none.</param>
    /// <param name="from">notBefore (default <see cref="Pki.From"/>).</param>
    /// <param name="to">notAfter (default <see cref="Pki.To"/>).</param>
    /// <param name="more">More extensions.</param>
    /// <returns>The certificate, with its key.</returns>
    internal static Cert Responder(Cert ca, string subject = "CN=OCSP Responder", bool signing = true,
        bool noCheck = true, X509KeyUsageFlags? keyUsage = X509KeyUsageFlags.DigitalSignature, DateTimeOffset? from = null,
        DateTimeOffset? to = null, params X509Extension[] more)
    {
        var extensions = new List<X509Extension>();
        if (keyUsage is { } usage)
        {
            extensions.Add(new X509KeyUsageExtension(usage, true));
        }

        if (signing)
        {
            extensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(OcspSigningOid) }, false));
        }

        if (noCheck)
        {
            extensions.Add(new X509Extension(NoCheckOid, [0x05, 0x00], false));
        }

        extensions.AddRange(more);
        return ca.Issue(subject, extensions, from, to);
    }

    /// <summary>The nonce responseExtension (RFC 9654 2.1): extnValue an OCTET STRING of the nonce's octets.</summary>
    /// <param name="nonce">The nonce.</param>
    /// <param name="critical">Its criticality.</param>
    /// <returns>The extension.</returns>
    internal static CertificateFactory.Extension NonceExtension(byte[] nonce, bool critical = false) =>
        new(NonceOid, critical, Pki.Der(w => w.WriteOctetString(nonce)));
}
