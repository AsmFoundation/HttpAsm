using System.Formats.Asn1;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;
using static HttpAsm.Tests.Ocsps;

namespace HttpAsm.Tests;

/// <summary>
/// OCSP's messages (M3 step 7b: asn1/ocsp.asm - RFC 6960 with RFC 9654's nonce and RFC 9919's profile): a response read
/// and checked whole (every field, every refusal and the level it happens at), its single responses walked by a cursor,
/// and a request written - byte for byte what an independent writer makes of RFC 9919 3.1's profile.
/// </summary>
public sealed unsafe class OcspTests
{
    /// <summary>The responder of the reader's tests: a root whose key signs the responses (the reader verifies nothing:
    /// the signature is path validation's).</summary>
    private static readonly Cert Signer = Pki.Root("CN=OCSP Reader Signer");

    /// <summary>A certificate the reader's single responses name.</summary>
    private static readonly Cert Subject = Signer.IssueLeaf("CN=OCSP Reader Subject");

    /// <summary>One single response read, its pointed-at octets copied out of native memory.</summary>
    /// <param name="Raw">The struct as written.</param>
    /// <param name="NameHash">issuerNameHash's octets.</param>
    /// <param name="KeyHash">issuerKeyHash's octets.</param>
    /// <param name="Serial">serialNumber's contents.</param>
    private sealed record ReadSingle(OcspSingle Raw, byte[] NameHash, byte[] KeyHash, byte[] Serial);

    /// <summary>A response read, its pointed-at octets copied out (the DER lived in native memory for the read).</summary>
    /// <param name="Result">httpasm_ocsp_response_read's answer.</param>
    /// <param name="Raw">The struct as written.</param>
    /// <param name="Tbs">tbsResponseData's octets.</param>
    /// <param name="Responder">The responder's octets.</param>
    /// <param name="SignatureAlgorithm">signatureAlgorithm's octets.</param>
    /// <param name="Signature">The signature's octets.</param>
    /// <param name="Certs">certs' contents, or null when the pointer is null.</param>
    /// <param name="Nonce">The nonce, or null when the pointer is null.</param>
    /// <param name="Singles">The single responses the cursor walked (read responses only).</param>
    /// <param name="WalkEnd">httpasm_ocsp_next's answer that ended the walk (0 at the end).</param>
    private sealed record Read(int Result, OcspResponse Raw, byte[] Tbs, byte[] Responder, byte[] SignatureAlgorithm, byte[] Signature,
        byte[]? Certs, byte[]? Nonce, IReadOnlyList<ReadSingle> Singles, int WalkEnd);

    /// <summary>Copies octets out of native memory.</summary>
    /// <param name="p">Their first octet, or null.</param>
    /// <param name="n">Their count.</param>
    /// <returns>A copy (empty for null).</returns>
    private static byte[] Copy(byte* p, nuint n) => p == null ? [] : new ReadOnlySpan<byte>(p, (int)n).ToArray();

    /// <summary>Reads a response from a native copy of its DER (a read past its end touches no managed octet), then
    /// walks its single responses when it read.</summary>
    /// <param name="der">The OCSPResponse's DER.</param>
    /// <returns>What was read.</returns>
    private static Read ReadResponse(byte[] der)
    {
        byte* p = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, der.Length));
        try
        {
            der.CopyTo(new Span<byte>(p, der.Length));
            OcspResponse r;
            int result = Native.OcspResponseRead(&r, p, (nuint)der.Length);
            var singles = new List<ReadSingle>();
            int end = 0;
            if (result == 0)
            {
                OcspCursor c;
                Native.OcspCursorInit(&c, &r);
                OcspSingle s;
                while ((end = Native.OcspNext(&c, &s)) == 1)
                {
                    singles.Add(new ReadSingle(s, Copy(s.NameHash, s.NameHashLength), Copy(s.KeyHash, s.KeyHashLength),
                        Copy(s.Serial, s.SerialLength)));
                }
            }

            return new Read(result, r, Copy(r.Tbs, r.TbsLength), Copy(r.Responder, r.ResponderLength),
                Copy(r.SignatureAlgorithm, r.SignatureAlgorithmLength), Copy(r.Signature, r.SignatureLength),
                r.Certs == null ? null : Copy(r.Certs, r.CertsLength), r.Nonce == null ? null : Copy(r.Nonce, r.NonceLength),
                singles, end);
        }
        finally
        {
            NativeMemory.Free(p);
        }
    }

    /// <summary>The default response of the reader's tests: one good single response about <see cref="Subject"/>, signed
    /// by <see cref="Signer"/>, byKey.</summary>
    /// <returns>Its shape.</returns>
    private static OcspShape Base() => Shape(Signer, Single(Subject, Signer));

    /// <summary>Reads a shape's response and asserts the answer.</summary>
    /// <param name="shape">The shape.</param>
    /// <param name="expected">0 or -1.</param>
    /// <returns>What was read.</returns>
    private static Read Expect(OcspShape shape, int expected)
    {
        Read r = ReadResponse(OcspFactory.Make(shape));
        Assert.Equal(expected, r.Result);
        return r;
    }

    /// <summary>A GeneralizedTime element of the text given (a form .NET's writer would not make).</summary>
    /// <param name="text">The time's characters.</param>
    /// <returns>Its DER.</returns>
    private static byte[] GeneralizedTime(string text) => [0x18, (byte)text.Length, .. System.Text.Encoding.ASCII.GetBytes(text)];

    /// <summary>A UTCTime element of the text given.</summary>
    /// <param name="text">The time's characters.</param>
    /// <returns>Its DER.</returns>
    private static byte[] UtcTime(string text) => [0x17, (byte)text.Length, .. System.Text.Encoding.ASCII.GetBytes(text)];

    // ---- the structures ------------------------------------------------------------------------------

    /// <summary>The three structures are the sizes the header gives them, in .NET's copies too (httpasm_struct_size
    /// 69-71; the table goes on with step 7d's httpasm_url, whose class checks it and the table's end).</summary>
    [Fact]
    public void SizesItsStructuresAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(160u, Native.StructSize(69));
        Assert.Equal((uint)Unsafe.SizeOf<OcspResponse>(), Native.StructSize(69));
        Assert.Equal(112u, Native.StructSize(70));                          // (8a: the SCT list's two fields)
        Assert.Equal((uint)Unsafe.SizeOf<OcspSingle>(), Native.StructSize(70));
        Assert.Equal(16u, Native.StructSize(71));
        Assert.Equal((uint)Unsafe.SizeOf<OcspCursor>(), Native.StructSize(71));
    }

    // ---- a response read whole -----------------------------------------------------------------------

    /// <summary>
    /// Every field of a full response: the status, byKey's 20 octets, tbsResponseData whole (what the signature covers:
    /// .NET verifies the signature read over it), the algorithm, the certificates, the nonce, an unknown non-critical
    /// extension counted, producedAt, and three single responses - good, revoked with a reason, unknown - each CertID,
    /// status and time as written.
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.2.1-p2", "RFC6960-4.2.1-p8#2", "RFC6960-4.2.1-p9", "RFC6960-4.2.1-p10", "RFC6960-4.2.1-p12",
        "RFC6960-4.2.1-p15#1", "RFC6960-4.2.1-p17", "RFC6960-B.1-p12", "RFC6960-B.1-p15", "RFC6960-B.1-p16", "RFC6960-B.1-p18#1",
        "RFC6960-B.1-p20", "RFC9919-3.2.1-3", "RFC9919-3.2.1-5#2", "RFC6960-B.2-p21")]
    public void ReadsAResponseWhole()
    {
        Platform.RequireLinuxX64();
        using Cert responder = Responder(Signer);
        byte[] nonce = RandomNumberGenerator.GetBytes(32);
        var produced = new DateTimeOffset(2026, 5, 31, 12, 30, 15, TimeSpan.Zero);
        OcspShape shape = Shape(Signer,
            Single(Subject, Signer),
            Single(Subject, Signer, StatusRevoked, reason: 1) with { RevocationTime = new(2026, 4, 2, 3, 4, 5, TimeSpan.Zero) },
            Single(Subject, Signer, StatusUnknown, hash: HashAlgorithmName.SHA1) with { NextUpdate = null }) with
        {
            ProducedAt = produced,
            Certs = [responder.Der],
            Nonce = nonce,
            Extensions = [new(ExtendedRevokeOid, false, [0x05, 0x00])],
        };
        Read r = Expect(shape, 0);
        Assert.Equal(0u, r.Raw.Status);
        Assert.Equal(2u, r.Raw.ResponderKind);
        Assert.Equal(KeyHash(Signer), r.Responder);
        Assert.Equal(OcspFactory.Tbs(shape), r.Tbs);
        Assert.Equal(OcspFactory.EcdsaSha256, r.SignatureAlgorithm);
        Assert.True(Signer.Key.VerifyData(r.Tbs, r.Signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        Assert.Equal(responder.Der, r.Certs);
        Assert.Equal(1u, r.Raw.Certificates);
        Assert.Equal(nonce, r.Nonce);
        Assert.Equal(1u, r.Raw.Flags);
        Assert.Equal(1u, r.Raw.Unknown);
        Assert.Equal(0u, r.Raw.UnknownCritical);
        Assert.Equal(0u, r.Raw.SingleUnknownCritical);
        Assert.Equal(produced.ToUnixTimeSeconds(), r.Raw.ProducedAt);
        Assert.Equal(3ul, r.Raw.SingleResponses);
        Assert.Equal(0u, r.Raw.Reserved);
        Assert.Equal(3, r.Singles.Count);
        Assert.Equal(0, r.WalkEnd);

        ReadSingle good = r.Singles[0];
        Assert.Equal(HashSha256, good.Raw.Hash);
        Assert.Equal(SHA256.HashData(IssuerField(Subject.Der)), good.NameHash);
        Assert.Equal(SHA256.HashData(KeyBits(Signer.Der)), good.KeyHash);
        Assert.Equal(Revocations.SerialOf(Subject.Der), good.Serial);
        Assert.Equal((uint)StatusGood, good.Raw.Status);
        Assert.Equal(1u, good.Raw.Flags);                           // HTTPASM_OCSP_NEXT_UPDATE
        Assert.Equal(Revocations.ThisUpdate.ToUnixTimeSeconds(), good.Raw.ThisUpdate);
        Assert.Equal(Revocations.NextUpdate.ToUnixTimeSeconds(), good.Raw.NextUpdate);
        Assert.Equal(0L, good.Raw.RevocationTime);
        Assert.Equal(0u, good.Raw.Reason);

        ReadSingle revoked = r.Singles[1];
        Assert.Equal((uint)StatusRevoked, revoked.Raw.Status);
        Assert.Equal(1u, revoked.Raw.Reason);
        Assert.Equal(3u, revoked.Raw.Flags);                        // NEXT_UPDATE | REASON
        Assert.Equal(new DateTimeOffset(2026, 4, 2, 3, 4, 5, TimeSpan.Zero).ToUnixTimeSeconds(), revoked.Raw.RevocationTime);

        ReadSingle unknown = r.Singles[2];
        Assert.Equal((uint)StatusUnknown, unknown.Raw.Status);
        Assert.Equal(HashSha1, unknown.Raw.Hash);
        Assert.Equal(SHA1.HashData(IssuerField(Subject.Der)), unknown.NameHash);
        Assert.Equal(0u, unknown.Raw.Flags);                        // no nextUpdate
        Assert.Equal(0L, unknown.Raw.NextUpdate);
    }

    /// <summary>byName: the responder is the Name's whole encoding (responder_kind 1), as the response holds it.</summary>
    [Fact]
    [Requirement("RFC9919-3.2.2-4#1", "RFC9919-3.2.2-4#2")]
    public void ReadsBothResponderIds()
    {
        Platform.RequireLinuxX64();
        Read byName = Expect(Base() with { ByKey = false, Responder = SubjectField(Signer.Der) }, 0);
        Assert.Equal(1u, byName.Raw.ResponderKind);
        Assert.Equal(SubjectField(Signer.Der), byName.Responder);
        Read byKey = Expect(Base(), 0);
        Assert.Equal(2u, byKey.Raw.ResponderKind);
        Assert.Equal(20, byKey.Responder.Length);
    }

    /// <summary>A ResponderID of another shape is refused, by case: 0 a KeyHash of 19 octets, 1 of 21 (byKey is SHA-1's
    /// 20), 2 byKey's [2] holding an INTEGER, 3 holding two elements, 4 [2] IMPLICIT (primitive), 5 another tag ([3]), 6
    /// byName's [1] holding a NULL, 7 holding two Names, 8 holding a SET (no Name), 9 a Name whose attribute holds no
    /// value (asn1/x500.asm's rules).</summary>
    /// <param name="shape">The case.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [InlineData(9)]
    public void RefusesAResponderIdOfAnotherShape(int shape)
    {
        Platform.RequireLinuxX64();
        byte[] responder = shape switch
        {
            0 => [0xA2, 0x15, 0x04, 0x13, .. new byte[19]],
            1 => [0xA2, 0x17, 0x04, 0x15, .. new byte[21]],
            2 => [0xA2, 0x03, 0x02, 0x01, 0x01],
            3 => [0xA2, 0x18, 0x04, 0x14, .. new byte[20], 0x05, 0x00],
            4 => [0x82, 0x14, .. new byte[20]],
            5 => [0xA3, 0x02, 0x05, 0x00],
            6 => [0xA1, 0x02, 0x05, 0x00],
            7 => [0xA1, 0x04, 0x30, 0x00, 0x30, 0x00],
            8 => [0xA1, 0x07, 0x31, 0x05, 0x30, 0x03, 0x06, 0x01, 0x0A],
            _ => [0xA1, 0x09, 0x30, 0x07, 0x31, 0x05, 0x30, 0x03, 0x06, 0x01, 0x2A],
        };
        Expect(Base() with { RawResponder = responder }, -1);
        // the same response with a ResponderID of the right shape reads: each case fails on its own break
        Expect(Base() with { RawResponder = [0xA2, 0x16, 0x04, 0x14, .. new byte[20]] }, 0);
    }

    /// <summary>The error statuses read alone - their responseBytes absent, every other field zero - and each with
    /// responseBytes is refused (6960 4.2.1: the error conditions set none); a success without them is refused.</summary>
    /// <param name="status">malformedRequest 1 ... unauthorized 6.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(6)]
    [Requirement("RFC6960-4.2.1-p2", "RFC6960-B.2-p15")]
    public void ReadsTheErrorStatusesAlone(int status)
    {
        Platform.RequireLinuxX64();
        Read r = Expect(Base() with { Status = status }, 0);
        Assert.Equal((uint)status, r.Raw.Status);
        Assert.Equal(0u, r.Raw.ResponderKind);
        Assert.True(r.Raw.Tbs == null && r.Raw.Responses == null && r.Raw.Certs == null && r.Raw.SingleResponses == 0);
        Assert.Empty(r.Singles);                                    // the cursor of no responses: none
        Expect(Base() with { Status = status, Bytes = true }, -1);
        Expect(Base() with { Bytes = false }, -1);                  // successful, without responseBytes
    }

    /// <summary>responseStatus out of OCSPResponseStatus is refused: 4 (not used), 7, a negative one, an INTEGER, two
    /// octets not DER's fewest (the reader's refusal), 256 (two octets, DER's fewest: out of range), none; and an
    /// OCSPResponse that is no SEQUENCE.</summary>
    /// <param name="raw">responseStatus's whole DER, as hex.</param>
    [Theory]
    [InlineData("0A0104")]
    [InlineData("0A0107")]
    [InlineData("0A01FF")]
    [InlineData("020100")]
    [InlineData("0A020000")]
    [InlineData("0A020100")]
    [InlineData("0A00")]
    public void RefusesAStatusOutOfRange(string raw)
    {
        Platform.RequireLinuxX64();
        Expect(Base() with { RawStatus = Convert.FromHexString(raw), Bytes = false }, -1);
        Assert.Equal(-1, ReadResponse([0x31, 0x03, 0x0A, 0x01, 0x00]).Result);     // a SET, not the SEQUENCE
        Assert.Equal(-1, ReadResponse([0x05, 0x00]).Result);
    }

    /// <summary>A responseType other than id-pkix-ocsp-basic is refused (the one type 6960 4.2.1 has clients process;
    /// the library reads no other) - id-pkix-ocsp-crl's arc, another arc of the same length, an unrelated OID of the same
    /// length, a shorter one.</summary>
    /// <param name="type">The responseType.</param>
    [Theory]
    [InlineData("1.3.6.1.5.5.7.48.1.3")]
    [InlineData("1.3.6.1.5.5.7.48.2.1")]
    [InlineData("1.2.840.113549.1.1.1")]
    [InlineData("1.2.3")]
    [Requirement("RFC6960-4.2.1-p8#2", "RFC6960-4.4.3-p4#2")]
    public void RefusesAnotherResponseType(string type)
    {
        Platform.RequireLinuxX64();
        Expect(Base() with { ResponseType = type }, -1);
    }

    /// <summary>Anything after a structure's last field is refused, at every level: OCSPResponse, the response OCTET
    /// STRING (one BasicOCSPResponse exactly: 6960 4.2.1's "the DER encoding of"), BasicOCSPResponse, ResponseData, a
    /// SingleResponse; and an input longer or shorter than its one element.</summary>
    [Fact]
    [Requirement("RFC6960-4.2.1-p9")]
    public void RefusesOctetsPastAnyStructure()
    {
        Platform.RequireLinuxX64();
        byte[] extra = [0x05, 0x00];
        Expect(Base() with { TrailingOuter = extra }, -1);
        Expect(Base() with { TrailingOctets = extra }, -1);
        Expect(Base() with { TrailingBasic = extra }, -1);
        Expect(Base() with { TrailingData = extra }, -1);
        Expect(Base() with { Singles = [Single(Subject, Signer) with { Trailing = extra }] }, -1);
        byte[] der = OcspFactory.Make(Base());
        Assert.Equal(-1, ReadResponse([.. der, 0x00]).Result);
        Assert.Equal(-1, ReadResponse(der[..^1]).Result);
        Assert.Equal(-1, ReadResponse([]).Result);
    }

    /// <summary>version written out is refused - v1 (0) is the DEFAULT, which DER leaves out, and the only version there
    /// is (6960 4.2.2.3).</summary>
    /// <param name="version">The version written.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [Requirement("RFC6960-4.2.2.3-p2")]
    public void RefusesAVersionWrittenOut(int version)
    {
        Platform.RequireLinuxX64();
        Expect(Base() with { Version = version }, -1);
    }

    /// <summary>
    /// The times are GeneralizedTimes in RFC 9919 3.2.4's form - Zulu, with seconds, no fraction: a UTCTime, a fraction,
    /// a time without seconds or zone are refused, in producedAt, thisUpdate, nextUpdate and revocationTime alike.
    /// </summary>
    [Fact]
    [Requirement("RFC9919-3.2.4-4#1", "RFC9919-3.2.4-4#2", "RFC9919-3.2.4-4#3")]
    public void TakesZuluGeneralizedTimesWithSecondsAlone()
    {
        Platform.RequireLinuxX64();
        byte[][] bad =
        [
            UtcTime("260101000000Z"), GeneralizedTime("20260101000000.5Z"), GeneralizedTime("202601010000Z"),
            GeneralizedTime("20260101000000"),
        ];
        Expect(Base() with { RawProducedAt = GeneralizedTime("20260101000000Z") }, 0);
        foreach (byte[] time in bad)
        {
            Expect(Base() with { RawProducedAt = time }, -1);
            Expect(Base() with { Singles = [Single(Subject, Signer) with { RawThisUpdate = time }] }, -1);
            Expect(Base() with { Singles = [Single(Subject, Signer) with { RawNextUpdate = [0xA0, (byte)time.Length, .. time] }] }, -1);
            byte[] revoked = [0xA1, (byte)time.Length, .. time];
            Expect(Base() with { Singles = [Single(Subject, Signer) with { RawStatus = revoked }] }, -1);
        }
    }

    /// <summary>signature a BIT STRING of whole octets (unused bits refused), signatureAlgorithm a SEQUENCE kept whole and
    /// unjudged (an algorithm the library does not verify reads: verification is path validation's).</summary>
    [Fact]
    public void ReadsTheSignatureAndItsAlgorithm()
    {
        Platform.RequireLinuxX64();
        Expect(Base() with { SignatureUnusedBits = 1 }, -1);
        Expect(Base() with { Algorithm = [0x05, 0x00] }, -1);
        Read sha1 = Expect(Base() with { Algorithm = OcspFactory.EcdsaSha1 }, 0);
        Assert.Equal(OcspFactory.EcdsaSha1, sha1.SignatureAlgorithm);
    }

    // ---- the certificates ----------------------------------------------------------------------------

    /// <summary>certs: absent (NULL, none), an empty SEQUENCE OF (its contents, none: 6960 4.2.1's SHOULD be absent is
    /// the responder's), two certificates counted - each read whole: an element that is no certificate, or [0] holding
    /// two SEQUENCEs, is refused.</summary>
    [Fact]
    [Requirement("RFC6960-4.2.1-p11#2", "RFC6960-4.2.1-p11#3", "RFC6960-B.2-p20")]
    public void ReadsTheCertificates()
    {
        Platform.RequireLinuxX64();
        using Cert responder = Responder(Signer);
        Read absent = Expect(Base(), 0);
        Assert.Null(absent.Certs);
        Assert.Equal(0u, absent.Raw.Certificates);
        Read empty = Expect(Base() with { Certs = [] }, 0);
        Assert.NotNull(empty.Certs);
        Assert.Empty(empty.Certs);
        Assert.True(empty.Raw.Certs != null);
        Assert.Equal(0u, empty.Raw.Certificates);
        Read two = Expect(Base() with { Certs = [responder.Der, Signer.Der] }, 0);
        Assert.NotNull(two.Certs);
        Assert.Equal([.. responder.Der, .. Signer.Der], two.Certs);
        Assert.Equal(2u, two.Raw.Certificates);
        Expect(Base() with { Certs = [responder.Der, [0x30, 0x03, 0x02, 0x01, 0x01]] }, -1);
        Expect(Base() with { RawCerts = [0xA0, 0x04, 0x30, 0x00, 0x30, 0x00] }, -1);
        Expect(Base() with { RawCerts = [0xA0, 0x02, 0x05, 0x00] }, -1);
        Expect(Base() with { RawCerts = [0xA1, 0x02, 0x30, 0x00] }, -1);
    }

    // ---- the extensions ------------------------------------------------------------------------------

    /// <summary>
    /// The nonce (RFC 9654 2.1): 1, 32 and 128 octets read (32 a requester's MUST; a reader takes the range); 0 and 129
    /// refused, as an extnValue that is no OCTET STRING or holds more than one element, and the nonce twice. Marked
    /// critical it is understood (read, not counted).
    /// </summary>
    /// <param name="length">The nonce's octets.</param>
    /// <param name="reads">Whether the response reads.</param>
    [Theory]
    [InlineData(1, true)]
    [InlineData(32, true)]
    [InlineData(128, true)]
    [InlineData(0, false)]
    [InlineData(129, false)]
    [Requirement("RFC9654-2.1-1")]
    public void ReadsANonceOfOneTo128Octets(int length, bool reads)
    {
        Platform.RequireLinuxX64();
        byte[] nonce = RandomNumberGenerator.GetBytes(length);
        Read r = Expect(Base() with { Nonce = nonce }, reads ? 0 : -1);
        if (reads)
        {
            Assert.Equal(nonce, r.Nonce);
            Assert.Equal(1u, r.Raw.Flags);
            Assert.Equal(0u, r.Raw.Unknown);
        }
    }

    /// <summary>A nonce's extnValue of another shape, a nonce twice, and a critical nonce (understood: read). The raw
    /// octets case is the ambiguity RFC 6066 8 settles (7c): the nonce is a DER OCTET STRING inside the extnValue's
    /// OCTET STRING, so a nonce written bare, as some RFC 2560 implementations wrote it, is no nonce.</summary>
    [Fact]
    [Requirement("RFC9654-2.1-1", "RFC6066-8-p9")]
    public void RefusesANonceOfAnotherShape()
    {
        Platform.RequireLinuxX64();
        Expect(Base() with { Extensions = [new(NonceOid, false, [0x02, 0x01, 0x01])] }, -1);            // an INTEGER
        Expect(Base() with { Extensions = [new(NonceOid, false, [0x04, 0x01, 0x01, 0x05, 0x00])] }, -1); // two elements
        Expect(Base() with { Extensions = [new(NonceOid, false, [0x01, 0x02, 0x03])] }, -1);            // raw octets
        Expect(Base() with { Nonce = [1], Extensions = [NonceExtension([2])] }, -1);                     // twice
        Read critical = Expect(Base() with { Extensions = [NonceExtension([7, 7], critical: true)] }, 0);
        Assert.Equal(new byte[] { 7, 7 }, critical.Nonce);
        Assert.Equal(0u, critical.Raw.UnknownCritical);
    }

    /// <summary>
    /// responseExtensions of other identifiers are counted - their critical ones apart (6960 4.1.2: a critical one not
    /// understood makes the response unusable; RFC 9919 3.2.1: non-critical ones ignored) - up to 16; the 17th, a twin,
    /// an empty Extensions, critical FALSE written out, and [1] holding two SEQUENCEs are refused.
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.1.2-p2#4", "RFC9919-3.2.1-6#2")]
    public void CountsOtherResponseExtensions()
    {
        Platform.RequireLinuxX64();
        static CertificateFactory.Extension Other(int i, bool critical = false) => new($"1.2.3.4.{i}", critical, [0x05, 0x00]);
        // (challengePassword, 1.2.840.113549.1.9.7: nine octets as the nonce's identifier, another arc)
        Read counted = Expect(Base() with { Extensions = [Other(1), Other(2, critical: true), new(ExtendedRevokeOid, false, [0x05, 0x00]),
            new("1.2.840.113549.1.9.7", false, [0x05, 0x00])] }, 0);
        Assert.Equal(4u, counted.Raw.Unknown);
        Assert.Equal(1u, counted.Raw.UnknownCritical);
        Expect(Base() with { Extensions = [.. Enumerable.Range(0, 16).Select(i => Other(i))] }, 0);
        Expect(Base() with { Extensions = [.. Enumerable.Range(0, 17).Select(i => Other(i))] }, -1);
        Expect(Base() with { Extensions = [Other(1), Other(2), Other(1)] }, -1);
        Expect(Base() with { Extensions = [] }, -1);
        Expect(Base() with { Extensions = [Other(1)], CriticalFalse = true }, -1);
        Expect(Base() with { RawExtensions = [0xA1, 0x04, 0x30, 0x00, 0x30, 0x00] }, -1);
        Expect(Base() with { RawExtensions = [0xA1, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01] }, -1);   // no Extension
    }

    /// <summary>
    /// singleExtensions: every identifier counted - the archive cutoff, CRL references, CRL entry extensions 6960 4.4
    /// lets a responder add, and other ones, critical apart (the response's sum too) - with the reader's rules: no twin, not
    /// empty, no FALSE written out, the last field.
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.2.1-p15#2", "RFC6960-B.1-p18#2", "RFC6960-B.2-p24#2")]
    public void CountsSingleExtensions()
    {
        Platform.RequireLinuxX64();
        OcspSingleSpec single = Single(Subject, Signer) with
        {
            Extensions =
            [
                new(ArchiveCutoffOid, false, GeneralizedTime("20250101000000Z")),
                new("2.5.29.21", false, [0x0A, 0x01, 0x01]),
                new("1.2.3.4.5", true, [0x05, 0x00]),
            ],
        };
        Read r = Expect(Base() with { Singles = [single, single with { Extensions = [new("1.2.3.4.6", true, [])] }] }, 0);
        Assert.Equal(3u, r.Singles[0].Raw.Unknown);
        Assert.Equal(1u, r.Singles[0].Raw.UnknownCritical);
        Assert.Equal(2u, r.Raw.SingleUnknownCritical);
        Expect(Base() with { Singles = [single with { Extensions = [] }] }, -1);
        Expect(Base() with { Singles = [single with { Extensions = [new("1.2.3", false, []), new("1.2.3", false, [])] }] }, -1);
        Expect(Base() with { Singles = [single], CriticalFalse = true }, -1);
        Expect(Base() with { Singles = [single with { Trailing = [0xA1, 0x02, 0x30, 0x00] }] }, -1);
    }

    // ---- a single response ---------------------------------------------------------------------------

    /// <summary>
    /// CertID's hashAlgorithm: SHA-1, SHA-256, SHA-384, SHA-512 named (parameters NULL or absent: RFC 4055 2.1's reader
    /// takes both), each CertID's two hashes as written; SHA-224 and MD5 named 0 (no certificate the library hashes).
    /// </summary>
    /// <param name="hash">The hash's name.</param>
    /// <param name="code">HTTPASM_HASH_*.</param>
    [Theory]
    [InlineData("SHA1", 1u)]
    [InlineData("SHA256", 3u)]
    [InlineData("SHA384", 4u)]
    [InlineData("SHA512", 5u)]
    [Requirement("RFC9919-3.1.1-4", "RFC9919-3.2.1-5#5")]
    public void ReadsEachCertIdHash(string hash, uint code)
    {
        Platform.RequireLinuxX64();
        var name = new HashAlgorithmName(hash);
        foreach (bool withNull in new[] { true, false })
        {
            Read r = Expect(Base() with { Singles = [Single(Subject, Signer, hash: name) with { HashNull = withNull }] }, 0);
            Assert.Equal(code, r.Singles[0].Raw.Hash);
            Assert.Equal(Digest(name, IssuerField(Subject.Der)), r.Singles[0].NameHash);
            Assert.Equal(Digest(name, KeyBits(Signer.Der)), r.Singles[0].KeyHash);
        }
    }

    /// <summary>A CertID's hashAlgorithm the library does not make reads as 0 (SHA-224, MD5); one that is no
    /// AlgorithmIdentifier of a hash's shape is refused - in the data's order: SHA-224, MD5, an OCTET STRING as
    /// parameters, NULL twice, a NULL alone, an empty SEQUENCE.</summary>
    /// <param name="algorithm">The hashAlgorithm's DER, as hex.</param>
    /// <param name="reads">Whether the response reads (then with hash 0).</param>
    [Theory]
    [InlineData("300D06096086480165030402040500", true)]
    [InlineData("300C06082A864886F70D02050500", true)]
    [InlineData("300D06096086480165030402010400", false)]
    [InlineData("300F060960864801650304020105000500", false)]
    [InlineData("0500", false)]
    [InlineData("3000", false)]
    public void ReadsAnotherCertIdHashAsNone(string algorithm, bool reads)
    {
        Platform.RequireLinuxX64();
        Read r = Expect(Base() with { Singles = [Single(Subject, Signer) with { RawHashAlgorithm = Convert.FromHexString(algorithm) }] },
            reads ? 0 : -1);
        if (reads)
        {
            Assert.Equal(0u, r.Singles[0].Raw.Hash);
        }
    }

    /// <summary>
    /// revocationReason: each CRLReason of 0 to 10 but 7 read with HTTPASM_OCSP_REASON; 7, 11, a negative one, an
    /// INTEGER, [0] holding two elements and anything after the reason refused; no reason: none, the flag clear.
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.2.1-p17", "RFC6960-B.2-p26")]
    public void ReadsTheRevocationReason()
    {
        Platform.RequireLinuxX64();
        foreach (int reason in new[] { 0, 1, 2, 3, 4, 5, 6, 8, 9, 10 })
        {
            Read r = Expect(Base() with { Singles = [Single(Subject, Signer, StatusRevoked, reason)] }, 0);
            Assert.Equal((uint)reason, r.Singles[0].Raw.Reason);
            Assert.Equal(3u, r.Singles[0].Raw.Flags);
        }

        Read none = Expect(Base() with { Singles = [Single(Subject, Signer, StatusRevoked)] }, 0);
        Assert.Equal(1u, none.Singles[0].Raw.Flags);
        Assert.Equal(0u, none.Singles[0].Raw.Reason);
        byte[] at = GeneralizedTime("20260301000000Z");
        foreach (string reason in new[] { "A0030A0107", "A0030A010B", "A0030A01FF", "A003020101", "A0060A01010A0101", "A0020500",
            "A0040A020100" })
        {
            byte[] r = Convert.FromHexString(reason);
            Expect(Base() with { Singles = [Single(Subject, Signer) with { RawStatus = [0xA1, (byte)(at.Length + r.Length), .. at, .. r] }] }, -1);
        }

        byte[] tail = [0x05, 0x00];
        byte[] ok = Convert.FromHexString("A0030A0101");
        Expect(Base() with { Singles = [Single(Subject, Signer) with { RawStatus = [0xA1, (byte)(at.Length + ok.Length + 2), .. at, .. ok, .. tail] }] }, -1);
        Expect(Base() with { Singles = [Single(Subject, Signer) with { RawStatus = [0xA1, 0x00] }] }, -1);   // no time
    }

    /// <summary>certStatus: good and unknown are [0] and [2] IMPLICIT NULLs - no contents, primitive; revoked [1] is
    /// constructed; another choice is refused - in the data's order: good with contents, unknown with contents, good
    /// constructed, unknown constructed, revoked primitive, [3], a universal NULL.</summary>
    /// <param name="status">certStatus's whole DER, as hex.</param>
    [Theory]
    [InlineData("800100")]
    [InlineData("820100")]
    [InlineData("A000")]
    [InlineData("A200")]
    [InlineData("8100")]
    [InlineData("8300")]
    [InlineData("0500")]
    public void RefusesACertStatusOfAnotherShape(string status)
    {
        Platform.RequireLinuxX64();
        Expect(Base() with { Singles = [Single(Subject, Signer) with { RawStatus = Convert.FromHexString(status) }] }, -1);
    }

    /// <summary>nextUpdate [0] EXPLICIT holds one GeneralizedTime exactly; its absence reads with the flag clear (RFC
    /// 9919 5 rejects such a response: path validation's).</summary>
    [Fact]
    [Requirement("RFC9919-3.2.4-2.4.1", "RFC6960-B.2-p24#1")]
    public void ReadsNextUpdate()
    {
        Platform.RequireLinuxX64();
        byte[] t = GeneralizedTime("20261231000000Z");
        Expect(Base() with { Singles = [Single(Subject, Signer) with { RawNextUpdate = [0xA0, (byte)(2 * t.Length), .. t, .. t] }] }, -1);
        Expect(Base() with { Singles = [Single(Subject, Signer) with { RawNextUpdate = [0x80, (byte)t.Length, .. t] }] }, -1);
        Expect(Base() with { Singles = [Single(Subject, Signer) with { RawNextUpdate = [0xA0, 0x00] }] }, -1);
        Read r = Expect(Base() with { Singles = [Single(Subject, Signer) with { NextUpdate = null }] }, 0);
        Assert.Equal(0u, r.Singles[0].Raw.Flags);
    }

    /// <summary>A CertID of another shape: issuerNameHash or issuerKeyHash not OCTET STRINGs, the serial no INTEGER,
    /// anything after the serial, a field missing - each refuses the response (every single response is read).</summary>
    [Fact]
    public void RefusesACertIdOfAnotherShape()
    {
        Platform.RequireLinuxX64();
        byte[] alg = Convert.FromHexString("300D06096086480165030402010500");
        byte[] hash = [0x04, 0x20, .. new byte[32]];
        byte[] serial = [0x02, 0x01, 0x05];
        byte[][] bad =
        [
            [.. alg, 0x03, 0x02, 0x00, 0x00, .. hash, .. serial],          // a BIT STRING
            [.. alg, .. hash, 0x05, 0x00, .. serial],                     // a NULL
            [.. alg, .. hash, .. hash, 0x04, 0x01, 0x05],                 // an OCTET STRING serial
            [.. alg, .. hash, .. hash, .. serial, 0x05, 0x00],            // after the serial
            [.. alg, .. hash, .. hash],                                   // no serial
        ];
        foreach (byte[] fields in bad)
        {
            byte[] certId = [0x30, (byte)fields.Length, .. fields];
            byte[] single = [0x30, (byte)(certId.Length + 2 + 17), .. certId, 0x80, 0x00, .. GeneralizedTime("20260101000000Z")];
            Expect(Base() with { RawResponses = [0x30, (byte)single.Length, .. single] }, -1);
        }

        // the same single response with a CertID of the right shape reads: the bad ones above fail on the field alone
        byte[] goodFields = [.. alg, .. hash, .. hash, .. serial];
        byte[] goodId = [0x30, (byte)goodFields.Length, .. goodFields];
        byte[] goodSingle = [0x30, (byte)(goodId.Length + 2 + 17), .. goodId, 0x80, 0x00, .. GeneralizedTime("20260101000000Z")];
        Read r = Expect(Base() with { RawResponses = [0x30, (byte)goodSingle.Length, .. goodSingle] }, 0);
        Assert.Equal(new byte[] { 0x05 }, r.Singles[0].Serial);
    }

    /// <summary>responses: none at all reads (it serves no certificate); a SingleResponse that is no SEQUENCE, or
    /// responses that are no SEQUENCE, refuse the response; a serial of any sign reads (5280 4.1.2.2: handled
    /// gracefully).</summary>
    [Fact]
    [Requirement("RFC6960-4.2.2.3-p16#2")]
    public void ReadsTheResponsesList()
    {
        Platform.RequireLinuxX64();
        Read none = Expect(Base() with { Singles = [] }, 0);
        Assert.Equal(0ul, none.Raw.SingleResponses);
        Assert.Empty(none.Singles);
        Expect(Base() with { RawResponses = [0x30, 0x02, 0x05, 0x00] }, -1);
        Expect(Base() with { RawResponses = [0x31, 0x00] }, -1);
        Read negative = Expect(Base() with { Singles = [Single(Subject, Signer) with { Serial = [0xFF, 0x01] }] }, 0);
        Assert.Equal(new byte[] { 0xFF, 0x01 }, negative.Singles[0].Serial);
    }

    // ---- every position broken ------------------------------------------------------------------------

    /// <summary>The structures of a response the reader parses, for <see cref="Variants"/>: what a node's children
    /// are, so that only what the reader reads is broken (a signatureAlgorithm, a certificate, an unknown extension's
    /// value are kept whole and judged elsewhere).</summary>
    private enum Part
    {
        /// <summary>Kept whole: not descended.</summary>
        Leaf,

        /// <summary>OCSPResponse.</summary>
        Response,

        /// <summary>responseBytes [0].</summary>
        Bytes,

        /// <summary>ResponseBytes.</summary>
        ResponseBytes,

        /// <summary>The response OCTET STRING's contents.</summary>
        Octets,

        /// <summary>BasicOCSPResponse.</summary>
        Basic,

        /// <summary>certs [0].</summary>
        Certs,

        /// <summary>certs' SEQUENCE OF Certificate.</summary>
        CertList,

        /// <summary>ResponseData.</summary>
        Data,

        /// <summary>responderID's [1] or [2].</summary>
        Responder,

        /// <summary>responses.</summary>
        Responses,

        /// <summary>SingleResponse.</summary>
        Single,

        /// <summary>CertID.</summary>
        CertId,

        /// <summary>CertID's hashAlgorithm.</summary>
        Hash,

        /// <summary>revoked [1]: RevokedInfo's fields.</summary>
        Revoked,

        /// <summary>revocationReason [0] or nextUpdate [0]: one element.</summary>
        Explicit,

        /// <summary>responseExtensions [1] or singleExtensions [1].</summary>
        ExtensionsTag,

        /// <summary>Extensions.</summary>
        Extensions,

        /// <summary>Extension.</summary>
        Extension,

        /// <summary>The nonce's extnValue: the Nonce OCTET STRING.</summary>
        NonceValue,
    }

    /// <summary>A DER element's tag octet, its contents' octets and its header's length (single-octet tags).</summary>
    /// <param name="e">The element.</param>
    /// <returns>The tag and the contents.</returns>
    private static (byte Tag, byte[] Contents) Split(byte[] e)
    {
        int length = e[1], at = 2;
        if ((e[1] & 0x80) != 0)
        {
            length = 0;
            for (int i = 0; i < (e[1] & 0x7F); i++)
            {
                length = (length << 8) | e[2 + i];
            }

            at = 2 + (e[1] & 0x7F);
        }

        return (e[0], e[at..(at + length)]);
    }

    /// <summary>An element of a tag around contents, its length DER's fewest octets.</summary>
    /// <param name="tag">The tag octet.</param>
    /// <param name="contents">The contents.</param>
    /// <returns>The element.</returns>
    private static byte[] Join(byte tag, IEnumerable<byte[]> contents)
    {
        byte[] body = [.. contents.SelectMany(c => c)];
        byte[] length = body.Length < 0x80 ? [(byte)body.Length]
            : body.Length < 0x100 ? [0x81, (byte)body.Length]
            : [0x82, (byte)(body.Length >> 8), (byte)body.Length];
        return [tag, .. length, .. body];
    }

    /// <summary>The DER elements one after another in octets.</summary>
    /// <param name="octets">The octets.</param>
    /// <returns>Each element whole.</returns>
    private static List<byte[]> Elements(byte[] octets)
    {
        var reader = new AsnReader(octets, AsnEncodingRules.DER);
        var all = new List<byte[]>();
        while (reader.HasData)
        {
            all.Add(reader.ReadEncodedValue().ToArray());
        }

        return all;
    }

    /// <summary>What a child of a node is, by the node's part, the child's index and its tag.</summary>
    /// <param name="parent">The node's part.</param>
    /// <param name="index">The child's index.</param>
    /// <param name="child">The child, whole.</param>
    /// <param name="siblings">The node's children.</param>
    /// <returns>The child's part (Leaf: kept whole).</returns>
    private static Part ChildPart(Part parent, int index, byte[] child, List<byte[]> siblings) => (parent, index, child[0]) switch
    {
        (Part.Response, 1, _) => Part.Bytes,
        (Part.Bytes, 0, _) => Part.ResponseBytes,
        (Part.ResponseBytes, 1, _) => Part.Octets,
        (Part.Octets, 0, _) => Part.Basic,
        (Part.Basic, 0, _) => Part.Data,
        (Part.Basic, 3, _) => Part.Certs,
        (Part.Certs, 0, _) => Part.CertList,
        (Part.Data, 0, _) => Part.Responder,
        (Part.Data, 2, _) => Part.Responses,
        (Part.Data, 3, _) => Part.ExtensionsTag,
        (Part.Responses, _, _) => Part.Single,
        (Part.Single, 0, _) => Part.CertId,
        (Part.Single, 1, 0xA1) => Part.Revoked,
        (Part.Single, 3, 0xA0) => Part.Explicit,
        (Part.Single, 3, 0xA1) or (Part.Single, 4, _) => Part.ExtensionsTag,
        (Part.CertId, 0, _) => Part.Hash,
        (Part.Revoked, 1, _) => Part.Explicit,
        (Part.ExtensionsTag, 0, _) => Part.Extensions,
        (Part.Extensions, _, _) => Part.Extension,
        (Part.Extension, _, 0x04) when new AsnReader(siblings[0], AsnEncodingRules.DER).ReadObjectIdentifier() == NonceOid => Part.NonceValue,
        _ => Part.Leaf,
    };

    /// <summary>
    /// Every broken form of an element the reader parses: for each of its children's positions i, the children from i
    /// on replaced by one octet (0x30: an element that does not read), and child i replaced by a NULL (an element of the
    /// wrong type; not where a NULL stands already), and every broken form of each child it descends into, in place.
    /// An OCTET STRING the reader parses (the response, the nonce's value) has its contents' elements as children.
    /// </summary>
    /// <param name="element">The element, whole.</param>
    /// <param name="part">What it is.</param>
    /// <returns>The broken forms, each whole.</returns>
    private static IEnumerable<byte[]> Variants(byte[] element, Part part)
    {
        (byte tag, byte[] contents) = Split(element);
        List<byte[]> children = Elements(contents);
        byte[] nil = [0x05, 0x00];
        for (int i = 0; i <= children.Count; i++)
        {
            yield return Join(tag, [.. children.Take(i), [0x30]]);
            if (i < children.Count && !children[i].SequenceEqual(nil))
            {
                yield return Join(tag, [.. children.Take(i), nil, .. children.Skip(i + 1)]);
            }
        }

        for (int i = 0; i < children.Count; i++)
        {
            Part child = ChildPart(part, i, children[i], children);
            if (child == Part.Leaf)
            {
                continue;
            }

            foreach (byte[] broken in Variants(children[i], child))
            {
                yield return Join(tag, [.. children.Take(i), broken, .. children.Skip(i + 1)]);
            }
        }
    }

    /// <summary>
    /// Every position of every structure the reader parses, broken - the elements from it on cut to one that does not
    /// read, or the element there of the wrong type - refuses the response: two full responses (byKey and byName; every
    /// optional field present: a revoked single response with its reason, nextUpdate and extensions, a good one, a
    /// nonce and another response extension, certificates), each read first as it is.
    /// </summary>
    [Fact]
    public void RefusesABreakAtEveryPosition()
    {
        Platform.RequireLinuxX64();
        using Cert responder = Responder(Signer);
        OcspSingleSpec revoked = Single(Subject, Signer, StatusRevoked, 4) with
        {
            Extensions = [new(ArchiveCutoffOid, false, GeneralizedTime("20250101000000Z")), new("1.2.3.4", false, [0x05, 0x00])],
        };
        OcspShape full = Shape(Signer, revoked, Single(Subject, Signer)) with
        {
            Nonce = [1, 2, 3, 4, 5, 6, 7, 8],
            Extensions = [new("1.2.3.5", true, [0x05, 0x00])],         // (critical: the element after it read too)
            Certs = [responder.Der],
        };
        int broken = 0;
        foreach (OcspShape shape in new[] { full, full with { ByKey = false, Responder = SubjectField(Signer.Der) } })
        {
            byte[] der = OcspFactory.Make(shape);
            Assert.Equal(0, ReadResponse(der).Result);
            foreach (byte[] variant in Variants(der, Part.Response))
            {
                Read r = ReadResponse(variant);
                Assert.True(r.Result == -1, $"read a broken response: {Convert.ToHexString(variant)}");
                broken++;
            }
        }

        Assert.True(broken > 200, $"only {broken} broken forms");
    }

    // ---- the cursor ----------------------------------------------------------------------------------

    /// <summary>
    /// The cursor walks every single response in order, answers 0 at the end - leaving the single untouched - and keeps
    /// answering 0; over octets that are no SingleResponse (no cursor of a read response) it answers -1.
    /// </summary>
    [Fact]
    public void WalksEverySingleResponseOnce()
    {
        Platform.RequireLinuxX64();
        byte[] der = OcspFactory.Make(Base() with { Singles = [Single(Subject, Signer), Single(Subject, Signer, StatusUnknown)] });
        byte* p = (byte*)NativeMemory.Alloc((nuint)der.Length);
        try
        {
            der.CopyTo(new Span<byte>(p, der.Length));
            OcspResponse r;
            Assert.Equal(0, Native.OcspResponseRead(&r, p, (nuint)der.Length));
            OcspCursor c;
            Native.OcspCursorInit(&c, &r);
            Assert.True(c.Next == r.Responses && c.End == r.Responses + r.ResponsesLength);
            OcspSingle s;
            Assert.Equal(1, Native.OcspNext(&c, &s));
            Assert.Equal((uint)StatusGood, s.Status);
            Assert.Equal(1, Native.OcspNext(&c, &s));
            Assert.Equal((uint)StatusUnknown, s.Status);
            OcspSingle untouched;
            new Span<byte>(&untouched, sizeof(OcspSingle)).Fill(0xA5);
            Assert.Equal(0, Native.OcspNext(&c, &untouched));
            Assert.Equal(0, Native.OcspNext(&c, &untouched));
            Assert.True(new Span<byte>(&untouched, sizeof(OcspSingle)).IndexOfAnyExcept((byte)0xA5) < 0);
            byte* junk = stackalloc byte[] { 0x05, 0x00, 0x05, 0x00 };
            var bad = new OcspCursor { Next = junk, End = junk + 4 };
            Assert.Equal(-1, Native.OcspNext(&bad, &s));
        }
        finally
        {
            NativeMemory.Free(p);
        }
    }

    // ---- the request ---------------------------------------------------------------------------------

    /// <summary>What a request of RFC 9919 3.1's profile is, written independently by .NET's AsnWriter: OCSPRequest {
    /// TBSRequest { requestList { Request { CertID } }, requestExtensions [2] { nonce } } } - no version, no
    /// requestorName, no signature, no singleRequestExtensions.</summary>
    /// <param name="certificate">The certificate asked about.</param>
    /// <param name="issuer">Its issuer.</param>
    /// <param name="hash">The CertID's hash.</param>
    /// <param name="nonce">The nonce, or null.</param>
    /// <returns>The request's DER.</returns>
    private static byte[] ExpectedRequest(Cert certificate, Cert issuer, HashAlgorithmName hash, byte[]? nonce)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.PushSequence();                                           // OCSPRequest
        w.PushSequence();                                           // TBSRequest
        w.PushSequence();                                           // requestList
        w.PushSequence();                                           // Request
        w.PushSequence();                                           // CertID
        w.PushSequence();
        w.WriteObjectIdentifier(HashOid(hash));
        w.WriteNull();
        w.PopSequence();
        w.WriteOctetString(Digest(hash, IssuerField(certificate.Der)));
        w.WriteOctetString(Digest(hash, KeyBits(issuer.Der)));
        w.WriteInteger(Revocations.SerialOf(certificate.Der));
        w.PopSequence();
        w.PopSequence();
        w.PopSequence();
        if (nonce is not null)
        {
            w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2));
            w.PushSequence();
            w.PushSequence();
            w.WriteObjectIdentifier(NonceOid);
            w.WriteOctetString(Pki.Der(n => n.WriteOctetString(nonce)));
            w.PopSequence();
            w.PopSequence();
            w.PopSequence(new Asn1Tag(TagClass.ContextSpecific, 2));
        }

        w.PopSequence();
        w.PopSequence();
        return w.Encode();
    }

    /// <summary>Runs httpasm_ocsp_request_write on read copies of two certificates.</summary>
    /// <param name="certificate">The certificate asked about.</param>
    /// <param name="issuer">Its issuer.</param>
    /// <param name="hash">HTTPASM_HASH_*.</param>
    /// <param name="nonce">The nonce, or null.</param>
    /// <param name="capacity">The output's octets.</param>
    /// <param name="nonceLength">The length passed instead of the nonce's own (a mismatch on purpose), or null.</param>
    /// <param name="spki">The issuer's spki octets instead of its own (no SubjectPublicKeyInfo on purpose), or null.</param>
    /// <returns>The answer and the output's first octets (as many as it answered, or the whole output).</returns>
    private static (long Answer, byte[] Output) WriteRequest(byte[] certificate, byte[] issuer, uint hash, byte[]? nonce, int capacity = 4096,
        nuint? nonceLength = null, byte[]? spki = null)
    {
        byte* c = (byte*)NativeMemory.Alloc((nuint)certificate.Length);
        byte* i = (byte*)NativeMemory.Alloc((nuint)issuer.Length);
        byte* o = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, capacity));
        byte* n = nonce is null ? null : (byte*)NativeMemory.Alloc((nuint)Math.Max(1, nonce.Length));
        byte* s = spki is null ? null : (byte*)NativeMemory.Alloc((nuint)Math.Max(1, spki.Length));
        try
        {
            certificate.CopyTo(new Span<byte>(c, certificate.Length));
            issuer.CopyTo(new Span<byte>(i, issuer.Length));
            nonce?.CopyTo(new Span<byte>(n, nonce.Length));
            Certificate cc, ic;
            Assert.Equal(0, Native.CertificateRead(&cc, c, (nuint)certificate.Length));
            Assert.Equal(0, Native.CertificateRead(&ic, i, (nuint)issuer.Length));
            if (spki is not null)
            {
                spki.CopyTo(new Span<byte>(s, spki.Length));
                ic.Spki = s;
                ic.SpkiLength = (nuint)spki.Length;
            }

            long answer = Native.OcspRequestWrite(o, (nuint)capacity, &cc, &ic, hash, n, nonceLength ?? (nuint)(nonce?.Length ?? 0));
            int shown = answer > 0 ? (int)answer : capacity;
            return (answer, new ReadOnlySpan<byte>(o, shown).ToArray());
        }
        finally
        {
            NativeMemory.Free(c);
            NativeMemory.Free(i);
            NativeMemory.Free(o);
            NativeMemory.Free(n);
            NativeMemory.Free(s);
        }
    }

    /// <summary>
    /// The request RFC 9919 3.1 profiles, octet for octet what an independent writer makes: under SHA-256 (9919
    /// 3.1.1's MUST) and SHA-1 (the transition it allows), without a nonce and with one of 1, 32 and 128 octets - one
    /// Request, no singleRequestExtensions, requestExtensions the nonce alone, unsigned, no requestorName.
    /// </summary>
    /// <param name="hash">The hash's name.</param>
    /// <param name="code">HTTPASM_HASH_*.</param>
    /// <param name="nonceLength">The nonce's octets (0: none).</param>
    [Theory]
    [InlineData("SHA256", 3u, 0)]
    [InlineData("SHA256", 3u, 32)]
    [InlineData("SHA256", 3u, 1)]
    [InlineData("SHA256", 3u, 128)]
    [InlineData("SHA1", 1u, 0)]
    [InlineData("SHA1", 1u, 32)]
    [Requirement("RFC9919-3.1.1-3", "RFC9919-3.1.1-4", "RFC9919-3.1.1-5", "RFC9919-3.1.1-6", "RFC9919-3.1.1-7#1", "RFC6066-8-p9",
        "RFC9919-3.1.1-7#2", "RFC9919-3.1.2-1#1", "RFC9919-3.1.2-2#2", "RFC9654-2.1-2", "RFC6960-4.1.1-p2", "RFC6960-4.1.1-p3#1",
        "RFC6960-4.1.1-p5", "RFC6960-B.1-p7", "RFC6960-B.1-p8#1", "RFC6960-B.1-p10", "RFC6960-4.4.3-p1#1", "RFC6960-4.4.7.1-p1",
        "RFC6960-4.4.7.1-p9#1", "RFC6960-4.4.7.1-p9#2", "RFC6960-5.1.1-p3#1", "RFC6960-5.1.1-p3#2", "RFC9919-3.1.2-2#1",
        "RFC6960-4.1.1-p3#2", "RFC6960-4.1.1-p3#3", "RFC6960-4.1.1-p12", "RFC6960-4.1.1-p14", "RFC6960-4.1.1-p17",
        "RFC6960-4.1.2-p2#1", "RFC6960-4.1.2-p2#2", "RFC6960-B.1-p8#2", "RFC6960-B.2-p9", "RFC6960-B.2-p10#1", "RFC6960-B.2-p10#2",
        "RFC6960-B.2-p13", "RFC8017-C-p29#2", "RFC8017-B.1-p12", "RFC4055-6-p22#2")]
    public void WritesTheRequestRfc9919Profiles(string hash, uint code, int nonceLength)
    {
        Platform.RequireLinuxX64();
        byte[]? nonce = nonceLength == 0 ? null : RandomNumberGenerator.GetBytes(nonceLength);
        byte[] expected = ExpectedRequest(Subject, Signer, new HashAlgorithmName(hash), nonce);
        (long answer, byte[] output) = WriteRequest(Subject.Der, Signer.Der, code, nonce);
        Assert.Equal(expected.Length, answer);
        Assert.Equal(expected, output);
        // deterministic: the same inputs, the same octets
        Assert.Equal(output, WriteRequest(Subject.Der, Signer.Der, code, nonce).Output);
    }

    /// <summary>The serial written as the certificate holds it: a negative one (5280 4.1.2.2) keeps its octets.</summary>
    [Fact]
    public void WritesTheSerialAsTheCertificateHoldsIt()
    {
        Platform.RequireLinuxX64();
        byte[] der = Subject.Der;
        byte* c = (byte*)NativeMemory.Alloc((nuint)der.Length);
        byte* o = (byte*)NativeMemory.Alloc(512);
        byte* serial = stackalloc byte[] { 0xFF, 0x01 };
        try
        {
            der.CopyTo(new Span<byte>(c, der.Length));
            Certificate cc;
            Assert.Equal(0, Native.CertificateRead(&cc, c, (nuint)der.Length));
            Certificate issuer = cc;                                // (a key the CertID hashes; any certificate's)
            cc.Serial = serial;
            cc.SerialLength = 2;
            long n = Native.OcspRequestWrite(o, 512, &cc, &issuer, HashSha256, null, 0);
            Assert.True(n > 0);
            byte[] request = new ReadOnlySpan<byte>(o, (int)n).ToArray();
            AsnReader certId = new AsnReader(request, AsnEncodingRules.DER).ReadSequence().ReadSequence().ReadSequence()
                .ReadSequence().ReadSequence();
            certId.ReadSequence();
            certId.ReadOctetString();
            certId.ReadOctetString();
            Assert.Equal(new byte[] { 0xFF, 0x01 }, certId.ReadIntegerBytes().ToArray());
        }
        finally
        {
            NativeMemory.Free(c);
            NativeMemory.Free(o);
        }
    }

    /// <summary>
    /// The arguments refused (-1, nothing promised written): a hash other than SHA-256 and SHA-1 (SHA-384, SHA-512,
    /// SHA-224, none), a nonce past 128 octets (RFC 9654 2.1), a length without octets, an issuer whose spki is no
    /// SubjectPublicKeyInfo.
    /// </summary>
    [Fact]
    public void RefusesTheArgumentsItCannotWrite()
    {
        Platform.RequireLinuxX64();
        foreach (uint hash in new uint[] { 0, 2, 4, 5, 6 })
        {
            Assert.Equal(-1, WriteRequest(Subject.Der, Signer.Der, hash, null).Answer);
        }

        Assert.Equal(-1, WriteRequest(Subject.Der, Signer.Der, HashSha256, new byte[129]).Answer);
        Assert.True(WriteRequest(Subject.Der, Signer.Der, HashSha256, new byte[128]).Answer > 0);
        Assert.Equal(-1, WriteRequest(Subject.Der, Signer.Der, HashSha256, null, nonceLength: 8).Answer);
        // an issuer's spki of every shape that holds no key's bits: no element, more than one, no SEQUENCE, an algorithm
        // that does not read or is no SEQUENCE, no key, a key that is no BIT STRING, anything after the key
        byte[][] spkis =
        [
            [0x30], [0x30, 0x00, 0x05, 0x00], [0x05, 0x00], [0x30, 0x01, 0x30], [0x30, 0x03, 0x02, 0x01, 0x00], [0x30, 0x02, 0x30, 0x00],
            [0x30, 0x05, 0x30, 0x00, 0x02, 0x01, 0x00], [0x30, 0x07, 0x30, 0x00, 0x03, 0x01, 0x00, 0x05, 0x00],
        ];
        foreach (byte[] spki in spkis)
        {
            Assert.Equal(-1, WriteRequest(Subject.Der, Signer.Der, HashSha256, null, spki: spki).Answer);
        }
    }

    /// <summary>A capacity short of the request by any amount answers -2; the exact one writes it whole.</summary>
    [Fact]
    public void RefusesARoomTooSmall()
    {
        Platform.RequireLinuxX64();
        byte[] nonce = RandomNumberGenerator.GetBytes(32);
        byte[] expected = ExpectedRequest(Subject, Signer, HashAlgorithmName.SHA256, nonce);
        for (int capacity = 0; capacity < expected.Length; capacity++)
        {
            Assert.Equal(-2, WriteRequest(Subject.Der, Signer.Der, HashSha256, nonce, capacity).Answer);
        }

        (long answer, byte[] output) = WriteRequest(Subject.Der, Signer.Der, HashSha256, nonce, expected.Length);
        Assert.Equal(expected.Length, answer);
        Assert.Equal(expected, output);
    }
}
