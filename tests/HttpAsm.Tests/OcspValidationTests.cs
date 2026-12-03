using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;
using static HttpAsm.Tests.Ocsps;
using static HttpAsm.Tests.Revocations;

namespace HttpAsm.Tests;

/// <summary>
/// OCSP in path validation (M3 step 7b: asn1/revocation.asm's rv_ocsp - RFC 6960 with RFC 9919's client rules): each
/// certificate judged by the responses a caller holds before the CRLs - a single response of its CertID, authorized by
/// its issuer (signed by the issuer's own key, or by a delegated responder the issuer's very key certified for
/// id-kp-OCSPSigning, current and not revoked), current (nextUpdate present, thisUpdate &lt;= time &lt;= nextUpdate) -
/// good, revoked, unknown; a permanent revocation authentic whatever its freshness, the newest current word otherwise,
/// in any order; and an authentic CRL's listing still revoking after a good.
/// </summary>
public sealed class OcspValidationTests
{
    /// <summary>A root, a CA under it, an end entity under the CA: the path [leaf, ca] under the root's anchor.</summary>
    private sealed class Hierarchy : IDisposable
    {
        /// <summary>Makes the three.</summary>
        /// <param name="leafExtensions">The leaf's extensions.</param>
        public Hierarchy(X509Extension[]? leafExtensions = null)
        {
            Root = Pki.Root("CN=OCSP Root");
            Ca = Root.IssueCa("CN=OCSP CA");
            Leaf = Ca.IssueLeaf("CN=OCSP Leaf", leafExtensions ?? []);
        }

        /// <summary>The root: the anchor.</summary>
        public Cert Root { get; }

        /// <summary>The CA the root issued.</summary>
        public Cert Ca { get; }

        /// <summary>The end entity the CA issued.</summary>
        public Cert Leaf { get; }

        /// <summary>The CA's own good response about the leaf.</summary>
        /// <returns>Its DER.</returns>
        public byte[] LeafGood() => Response(Ca, Single(Leaf, Ca));

        /// <summary>The root's own good response about the CA.</summary>
        /// <returns>Its DER.</returns>
        public byte[] CaGood() => Response(Root, Single(Ca, Root));

        /// <summary>Validates [leaf, ca] under the root with revocation judged by these responses and CRLs.</summary>
        /// <param name="ocsp">The OCSP responses.</param>
        /// <param name="crls">The CRLs, or null for no store at all.</param>
        /// <param name="flags">HTTPASM_REVOCATION_*.</param>
        /// <param name="time">The time (default <see cref="Pki.Now"/>).</param>
        /// <param name="pathFlags">HTTPASM_PATH_*.</param>
        /// <returns>The verdict.</returns>
        public Verdict Judge(byte[][] ocsp, byte[][]? crls = null, uint flags = 0, long? time = null, uint pathFlags = 0) =>
            Pki.Validate(Root.Der, [Leaf.Der, Ca.Der], time, pathFlags,
                revocation: new RevocationSpec(crls ?? [], flags, NoStore: crls is null, Ocsp: ocsp));

        /// <summary>Validates with the root's good response for the CA and the leaf's responses given: the leaf's
        /// verdict alone matters.</summary>
        /// <param name="leaf">The responses about the leaf.</param>
        /// <param name="crls">The CRLs, or null for no store.</param>
        /// <param name="flags">HTTPASM_REVOCATION_*.</param>
        /// <param name="time">The time.</param>
        /// <returns>The verdict.</returns>
        public Verdict JudgeLeaf(byte[][] leaf, byte[][]? crls = null, uint flags = 0, long? time = null) =>
            Judge([CaGood(), .. leaf], crls, flags, time);

        /// <summary>Disposes the keys.</summary>
        public void Dispose()
        {
            Leaf.Dispose();
            Ca.Dispose();
            Root.Dispose();
        }
    }

    /// <summary>A time past the default responses' nextUpdate (2027) - and the certificates' validity, so the stale
    /// tests ask at a nextUpdate moved instead.</summary>
    private static readonly DateTimeOffset Before = new(2026, 5, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>A time after <see cref="Pki.Now"/>: a thisUpdate not reached yet.</summary>
    private static readonly DateTimeOffset After = new(2026, 7, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Asserts a verdict valid.</summary>
    /// <param name="v">The verdict.</param>
    private static void Valid(Verdict v) => Assert.True(v.Status == 0, v.ToString());

    /// <summary>Asserts a verdict REVOKED at an index with a reason.</summary>
    /// <param name="v">The verdict.</param>
    /// <param name="index">The certificate's index.</param>
    /// <param name="reason">The CRLReason.</param>
    private static void IsRevoked(Verdict v, int index, uint reason) =>
        Assert.True(v.Status == -1 && v.Error == Revocations.Revoked && v.Index == index && v.Reason == reason, v.ToString());

    /// <summary>Asserts a verdict REVOCATION_UNKNOWN at an index with a reason.</summary>
    /// <param name="v">The verdict.</param>
    /// <param name="index">The certificate's index.</param>
    /// <param name="why">The WHY_*.</param>
    private static void IsUnknown(Verdict v, int index, uint why) =>
        Assert.True(v.Status == -1 && v.Error == Revocations.Unknown && v.Index == index && v.Reason == why, v.ToString());

    // ---- the issuer's own responses --------------------------------------------------------------------

    /// <summary>
    /// Good responses signed by each certificate's issuer - the root's about the CA, the CA's about the leaf - determine
    /// both UNREVOKED with no CRL at all, under the hard policy: the path is valid (RFC 6960 2.2: the key that signs is the
    /// CA's own; RFC 9919 3.2.2: the signature validated).
    /// </summary>
    [Fact]
    [Requirement("RFC6960-2.2-p1", "RFC6960-2.2-p2#1", "RFC6960-2.2-p2#2", "RFC6960-3.2-p1", "RFC6960-4.2.2.2-p1",
        "RFC9919-3.2.2-1", "RFC9919-8.2-1", "RFC9919-8.2-3", "RFC6960-4.2.1-p11#1")]
    public void ValidatesOnTheIssuersGoodResponses()
    {
        using var h = new Hierarchy();
        Valid(h.Judge([h.LeafGood(), h.CaGood()]));
        Valid(h.Judge([h.CaGood(), h.LeafGood()]));
        // without the CA's: its status undetermined (no CRL either) - at index 1, WHY_NONE
        IsUnknown(h.Judge([h.LeafGood()]), 1, WhyNone);
        // the end entity alone judged: the leaf's response suffices
        Valid(h.Judge([h.LeafGood()], flags: EndEntity));
    }

    /// <summary>A response revoking the leaf: REVOKED at index 0 with the revocationReason, unspecified (0) without one
    /// - the CA's too, at index 1.</summary>
    /// <param name="reason">The revocationReason, or null for none.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(10)]
    [InlineData(null)]
    [Requirement("RFC6960-2.2-p1", "RFC6960-4.2.1-p17")]
    public void RevokesOnTheIssuersRevokedResponse(int? reason)
    {
        using var h = new Hierarchy();
        IsRevoked(h.JudgeLeaf([Response(h.Ca, Single(h.Leaf, h.Ca, StatusRevoked, reason))]), 0, (uint)(reason ?? 0));
        IsRevoked(h.Judge([Response(h.Root, Single(h.Ca, h.Root, StatusRevoked, reason)), h.LeafGood()]), 1, (uint)(reason ?? 0));
    }

    /// <summary>
    /// A permanent revocation (any reason but certificateHold) revokes once authentic, current or not - stale, early,
    /// without nextUpdate: revocation is permanent, so a stale statement of it is what a fresh one would say, and an
    /// attacker who withholds newer responses cannot take it back (7a's rule for a CRL's listing).
    /// </summary>
    [Fact]
    public void RevokesOnAPermanentRevocationWhateverItsFreshness()
    {
        using var h = new Hierarchy();
        OcspSingleSpec revoked = Single(h.Leaf, h.Ca, StatusRevoked, 1);
        IsRevoked(h.JudgeLeaf([Response(h.Ca, revoked with { NextUpdate = Before })]), 0, 1);
        IsRevoked(h.JudgeLeaf([Response(h.Ca, revoked with { ThisUpdate = After })]), 0, 1);
        IsRevoked(h.JudgeLeaf([Response(h.Ca, revoked with { NextUpdate = null })]), 0, 1);
        IsRevoked(h.JudgeLeaf([Response(h.Ca, Single(h.Leaf, h.Ca, StatusRevoked) with { NextUpdate = Before })]), 0, 0);
    }

    /// <summary>
    /// certificateHold revokes while it is the newest current word (6: the result's reason) - a stale or early hold
    /// determines nothing (WHY_STALE, WHY_NOT_YET_VALID). RFC 6960 2.2's non-issued certificate (revoked, hold,
    /// 1970-01-01, the extended revoke extension) revokes as a hold.
    /// </summary>
    [Fact]
    [Requirement("RFC6960-2.2-p26", "RFC6960-2.2-p27", "RFC6960-2.2-p28", "RFC6960-4.4.8-p2#1")]
    public void RevokesOnACurrentHoldAlone()
    {
        using var h = new Hierarchy();
        OcspSingleSpec hold = Single(h.Leaf, h.Ca, StatusRevoked, 6);
        IsRevoked(h.JudgeLeaf([Response(h.Ca, hold)]), 0, 6);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, hold with { NextUpdate = Before })]), 0, WhyStale);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, hold with { ThisUpdate = After })]), 0, WhyNotYetValid);
        byte[] nonIssued = OcspFactory.Make(Shape(h.Ca, hold with { RevocationTime = DateTimeOffset.UnixEpoch }) with
        {
            Extensions = [new(ExtendedRevokeOid, false, [0x05, 0x00])],
        });
        IsRevoked(h.JudgeLeaf([nonIssued]), 0, 6);
    }

    /// <summary>
    /// Freshness (RFC 9919 5; 6960 4.2.2.1): a good response past its nextUpdate is stale (WHY_STALE), one whose
    /// thisUpdate is still ahead is not yet valid (WHY_NOT_YET_VALID), one without nextUpdate is rejected (WHY_STALE: 9919
    /// 5's MUST) - each undetermined, passing only under the soft policy; the bounds themselves are current, and a
    /// second past either is not (no tolerance: RFC 9919 5's MAY left to the caller's clock).
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.2.2.1-p2#1", "RFC6960-4.2.2.1-p2#2", "RFC9919-5-5#1", "RFC9919-5-5#2", "RFC9919-5-5#3",
        "RFC9919-5-6#1", "RFC9919-5-6#2", "RFC9919-8.1-1", "RFC9919-5-3#2", "RFC9919-8.5-1#3", "RFC9919-5-6#3")]
    public void TakesACurrentResponseAlone()
    {
        using var h = new Hierarchy();
        OcspSingleSpec good = Single(h.Leaf, h.Ca);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, good with { NextUpdate = Before })]), 0, WhyStale);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, good with { ThisUpdate = After })]), 0, WhyNotYetValid);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, good with { NextUpdate = null })]), 0, WhyStale);
        Valid(h.JudgeLeaf([Response(h.Ca, good with { NextUpdate = Before })], flags: Soft));
        long now = Pki.Now;
        Valid(h.JudgeLeaf([Response(h.Ca, good with { ThisUpdate = DateTimeOffset.FromUnixTimeSeconds(now) })]));
        Valid(h.JudgeLeaf([Response(h.Ca, good with { NextUpdate = DateTimeOffset.FromUnixTimeSeconds(now) })]));
        IsUnknown(h.JudgeLeaf([Response(h.Ca, good with { NextUpdate = DateTimeOffset.FromUnixTimeSeconds(now - 1) })]), 0, WhyStale);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, good with { ThisUpdate = DateTimeOffset.FromUnixTimeSeconds(now + 1) })]), 0, WhyNotYetValid);
    }

    /// <summary>
    /// nextUpdate absent is rejected on its own account (RFC 9919 5), not by its zero: at a time before 1970 - a PKI of
    /// 1955 to 1965, asked in 1960, where a nextUpdate of 0 would lie ahead - a response without one is still stale, and
    /// one with a nextUpdate after the time is current.
    /// </summary>
    [Fact]
    [Requirement("RFC9919-5-5#3")]
    public void RejectsAResponseWithoutNextUpdateBefore1970()
    {
        var from = new DateTimeOffset(1955, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var to = new DateTimeOffset(1965, 1, 1, 0, 0, 0, TimeSpan.Zero);
        using Cert root = Pki.SelfSigned("CN=OCSP 1955 Root", Pki.CaExtensions(), from, to);
        using Cert leaf = root.Issue("CN=OCSP 1955 Leaf", [], from, to);
        long time = new DateTimeOffset(1960, 6, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();
        Assert.True(time < 0);
        Verdict Judge(OcspSingleSpec single) => Pki.Validate(root.Der, [leaf.Der], time,
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [Response(root, single)]));
        OcspSingleSpec good = Single(leaf, root) with { ThisUpdate = from };
        IsUnknown(Judge(good with { NextUpdate = null }), 0, WhyStale);
        Valid(Judge(good with { NextUpdate = to }));
    }

    /// <summary>unknown (the responder knows nothing of it, 6960 2.2) determines nothing: WHY_UNKNOWN when nothing else
    /// does - and the CRLs still may: a current CRL of the CA covering it makes the path valid.</summary>
    [Fact]
    public void LeavesAnUnknownStatusToTheCrls()
    {
        using var h = new Hierarchy();
        byte[] unknown = Response(h.Ca, Single(h.Leaf, h.Ca, StatusUnknown));
        IsUnknown(h.JudgeLeaf([unknown]), 0, WhyUnknown);
        Valid(h.JudgeLeaf([unknown], [Crl(h.Ca)]));
        IsRevoked(h.JudgeLeaf([unknown], [Crl(h.Ca, [Entry(h.Leaf, 3)])]), 0, 3);
        Valid(h.JudgeLeaf([unknown], flags: Soft));
    }

    // ---- authority -------------------------------------------------------------------------------------

    /// <summary>
    /// The issuer's responderID - byKey (SHA-1 of its key's bits) or byName (its name as the certificate's issuer
    /// field, by RFC 5280 7.1) - with a signature its key did not make: WHY_SIGNATURE; a responderID naming no one the
    /// issuer authorized: WHY_ISSUER; a signature under SHA-1 (refused everywhere): WHY_ALGORITHM.
    /// </summary>
    [Fact]
    [Requirement("RFC9919-3.2.2-4#1", "RFC9919-3.2.2-4#2", "RFC6960-4.2.2.2-p8#3", "RFC6960-4.3-p1#1", "RFC6960-4.3-p1#3",
        "RFC6960-4.3-p1#2")]                                    // (4.3's SHOULD for SHA-1: refused - RFC 9155)
    public void TakesTheIssuersOwnSignatureAlone()
    {
        using var h = new Hierarchy();
        using var attacker = Pki.Root("CN=OCSP Attacker");
        OcspSingleSpec good = Single(h.Leaf, h.Ca);
        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, good) with { ByKey = false, Responder = SubjectField(h.Ca.Der) })]));
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, good) with { Key = attacker.Key })]), 0, WhySignature);
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, good) with { ByKey = false, Responder = SubjectField(h.Ca.Der),
            Key = attacker.Key })]), 0, WhySignature);
        IsUnknown(h.JudgeLeaf([Response(attacker, good)]), 0, WhyIssuer);
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, good) with { ByKey = false, Responder = SubjectField(attacker.Der) })]),
            0, WhyIssuer);
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, good) with { Algorithm = OcspFactory.EcdsaSha1, SignHash = HashAlgorithmName.SHA1 })]),
            0, WhyAlgorithm);
        // signed under SHA-384 and SHA-512 too
        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, good) with { Algorithm = OcspFactory.EcdsaSha384, SignHash = HashAlgorithmName.SHA384 })]));
        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, good) with { Algorithm = OcspFactory.EcdsaSha512, SignHash = HashAlgorithmName.SHA512 })]));
    }

    /// <summary>
    /// A delegated responder (6960 4.2.2.2): a certificate the issuer's very key issued, with id-kp-OCSPSigning and
    /// id-pkix-ocsp-nocheck, carried in the response's certs (9919 3.2.2) - its response is authoritative, named byKey
    /// or byName, whatever other certificates come first.
    /// </summary>
    [Fact]
    [Requirement("RFC6960-2.6-p1", "RFC6960-4.2.2.2-p4#1", "RFC6960-4.2.2.2-p4#2", "RFC6960-4.2.2.2-p5#2",
        "RFC6960-4.2.2.2-p8#1", "RFC9919-3.2.2-2", "RFC9919-3.2.2-3#1", "RFC6960-4.2.2.3-p9", "RFC6960-4.2.2.3-p10")]
    public void TakesADelegatedResponder()
    {
        using var h = new Hierarchy();
        using Cert responder = Responder(h.Ca);
        using Cert other = Responder(h.Root, "CN=Another Responder");
        OcspSingleSpec good = Single(h.Leaf, h.Ca);
        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(responder, good) with { Certs = [responder.Der] })]));
        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(responder, good) with { Certs = [other.Der, h.Ca.Der, responder.Der] })]));
        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(responder, good) with { ByKey = false, Responder = SubjectField(responder.Der),
            Certs = [responder.Der] })]));
        IsRevoked(h.JudgeLeaf([OcspFactory.Make(Shape(responder, Single(h.Leaf, h.Ca, StatusRevoked, 1)) with { Certs = [responder.Der] })]), 0, 1);
        // not carried: nothing to verify it by
        IsUnknown(h.JudgeLeaf([Response(responder, good)]), 0, WhyIssuer);
        // a responderID naming no certificate carried - byKey or byName - authorizes none of them, even an authorized
        // responder's: nothing is verified (WHY_ISSUER, not the signature's reason)
        using var stranger = Pki.Root("CN=OCSP Stranger");
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(stranger, good) with { Certs = [responder.Der] })]), 0, WhyIssuer);
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(stranger, good) with { ByKey = false, Responder = SubjectField(stranger.Der),
            Certs = [responder.Der] })]), 0, WhyIssuer);
    }

    /// <summary>
    /// A delegated responder the issuer did not authorize is refused (WHY_ISSUER): no extKeyUsage, anyExtendedKeyUsage
    /// alone (4.2.2.2: id-kp-OCSPSigning designates), issued by another CA, issued under the issuer's name by another key
    /// (4.2.2.2: "signed by the same key"), expired, not yet valid, a critical extension the library does not process;
    /// keyUsage without digitalSignature or nonRepudiation (5280 4.2.1.12): WHY_KEY_USAGE - nonRepudiation alone
    /// serves.
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.2.2.2-p4#1", "RFC6960-4.2.2.2-p4#2", "RFC6960-4.2.2.2-p5#2", "RFC6960-4.2.2.2-p8#1", "RFC6960-4.2.2.2-p8#3")]
    public void RefusesAResponderTheIssuerDidNotAuthorize()
    {
        using var h = new Hierarchy();
        OcspSingleSpec good = Single(h.Leaf, h.Ca);
        Verdict By(Cert responder) => h.JudgeLeaf([OcspFactory.Make(Shape(responder, good) with { Certs = [responder.Der] })]);
        using (Cert noEku = Responder(h.Ca, signing: false))
        {
            IsUnknown(By(noEku), 0, WhyIssuer);
        }

        using (Cert any = Responder(h.Ca, signing: false, more: new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("2.5.29.37.0") }, false)))
        {
            IsUnknown(By(any), 0, WhyIssuer);
        }

        using (Cert serverAuth = Responder(h.Ca, signing: false, more: new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false)))
        {
            IsUnknown(By(serverAuth), 0, WhyIssuer);
        }

        using (Cert byRoot = Responder(h.Root))
        {
            IsUnknown(By(byRoot), 0, WhyIssuer);
        }

        using (Cert elsewhere = h.Ca.Issue("CN=Elsewhere Responder", [new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(OcspSigningOid) }, false),
            new X509Extension(NoCheckOid, [0x05, 0x00], false)], issuerName: new X500DistinguishedName("CN=Elsewhere CA")))
        {
            IsUnknown(By(elsewhere), 0, WhyIssuer);                 // the CA's key, under another issuer name
        }

        using (var twin = Pki.Root("CN=OCSP CA"))
        using (Cert byTwin = Responder(twin))
        {
            IsUnknown(By(byTwin), 0, WhyIssuer);
        }

        using (Cert expired = Responder(h.Ca, from: Pki.From, to: Before))
        {
            IsUnknown(By(expired), 0, WhyIssuer);
        }

        using (Cert early = Responder(h.Ca, from: After, to: Pki.To))
        {
            IsUnknown(By(early), 0, WhyIssuer);
        }

        using (Cert critical = Responder(h.Ca, more: new X509Extension("1.2.3.4.5", [0x05, 0x00], true)))
        {
            IsUnknown(By(critical), 0, WhyIssuer);
        }

        using (Cert certSign = Responder(h.Ca, keyUsage: X509KeyUsageFlags.KeyCertSign))
        {
            IsUnknown(By(certSign), 0, WhyKeyUsage);
        }

        using (Cert nonRepudiation = Responder(h.Ca, keyUsage: X509KeyUsageFlags.NonRepudiation))
        {
            Valid(By(nonRepudiation));
        }

        using (Cert noKeyUsage = Responder(h.Ca, keyUsage: null))
        {
            Valid(By(noKeyUsage));
        }
    }

    /// <summary>
    /// A delegated responder's key made no signature the library verifies: a key it does not read (X25519's, no
    /// signing key) is WHY_ALGORITHM; another key than the response's signer's is WHY_SIGNATURE.
    /// </summary>
    [Fact]
    public void RefusesAResponderWhoseKeyDidNotSign()
    {
        using var h = new Hierarchy();
        OcspSingleSpec good = Single(h.Leaf, h.Ca);
        using Cert responder = Responder(h.Ca);
        using var stranger = Pki.Root("CN=Stranger");
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(responder, good) with { Certs = [responder.Der], Key = stranger.Key })]), 0, WhySignature);
        byte[] x25519 = X25519Responder(h.Ca);
        byte[] response = OcspFactory.Make(Shape(responder, good) with
        {
            Responder = SHA1.HashData(KeyBits(x25519)),
            Certs = [x25519],
        });
        IsUnknown(h.JudgeLeaf([response]), 0, WhyAlgorithm);
    }

    /// <summary>A delegated responder's certificate of an X25519 key (1.3.101.110: no signing key), signed by the CA
    /// with every authority a responder needs - written by hand, as no .NET key writes it.</summary>
    /// <param name="ca">The CA.</param>
    /// <returns>Its DER.</returns>
    private static byte[] X25519Responder(Cert ca) =>
        HandMadeResponder(ca, [0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6E, 0x03, 0x21, 0x00, .. RandomNumberGenerator.GetBytes(32)]);

    /// <summary>
    /// A delegated responder's certificate written by hand and signed by the CA: any subjectPublicKeyInfo octets (one
    /// no .NET key writes, or none at all: the certificate reader checks it a SEQUENCE alone), extKeyUsage
    /// id-kp-OCSPSigning and id-pkix-ocsp-nocheck, then the raw extensions given.
    /// </summary>
    /// <param name="ca">The CA (its name the issuer, its key the signer).</param>
    /// <param name="spki">The subjectPublicKeyInfo's whole DER.</param>
    /// <param name="subject">The subject.</param>
    /// <param name="more">More extensions, as written: (OID, critical, extnValue's contents).</param>
    /// <returns>Its DER.</returns>
    private static byte[] HandMadeResponder(Cert ca, byte[] spki, string subject = "CN=X25519 Responder",
        params (string Oid, bool Critical, byte[] Value)[] more)
    {
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        w.PushSequence();
        w.PushSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0));
        w.WriteInteger(2);
        w.PopSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0));
        w.WriteInteger(0x7A25519);
        w.WriteEncodedValue(OcspFactory.EcdsaSha256);
        w.WriteEncodedValue(ca.Name.RawData);
        w.PushSequence();
        w.WriteUtcTime(Pki.From);
        w.WriteUtcTime(Pki.To);
        w.PopSequence();
        w.WriteEncodedValue(new X500DistinguishedName(subject).RawData);
        w.WriteEncodedValue(spki);
        w.PushSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 3));
        w.PushSequence();
        w.PushSequence();
        w.WriteObjectIdentifier("2.5.29.37");
        w.WriteOctetString(Pki.Der(e =>
        {
            e.PushSequence();
            e.WriteObjectIdentifier(OcspSigningOid);
            e.PopSequence();
        }));
        w.PopSequence();
        w.PushSequence();
        w.WriteObjectIdentifier(NoCheckOid);
        w.WriteOctetString([0x05, 0x00]);
        w.PopSequence();
        foreach ((string oid, bool critical, byte[] value) in more)
        {
            w.PushSequence();
            w.WriteObjectIdentifier(oid);
            if (critical)
            {
                w.WriteBoolean(true);
            }

            w.WriteOctetString(value);
            w.PopSequence();
        }

        w.PopSequence();
        w.PopSequence(new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 3));
        w.PopSequence();
        byte[] tbs = w.Encode();
        var c = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        c.PushSequence();
        c.WriteEncodedValue(tbs);
        c.WriteEncodedValue(OcspFactory.EcdsaSha256);
        c.WriteBitString(ca.Key.SignData(tbs, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        c.PopSequence();
        return c.Encode();
    }

    /// <summary>
    /// The certificates of certs the responderID does not name, or cannot be judged, are passed over - byKey, one whose
    /// spki holds no key's bits (the certificate reader checks it a SEQUENCE alone); byName, ones of other subjects
    /// before the named one - and one named whose extensions do not read is refused (WHY_ISSUER).
    /// </summary>
    [Fact]
    public void PassesOverCertificatesTheResponderIdDoesNotName()
    {
        using var h = new Hierarchy();
        using Cert responder = Responder(h.Ca);
        OcspSingleSpec good = Single(h.Leaf, h.Ca);
        byte[] keyless = HandMadeResponder(h.Ca, [0x30, 0x03, 0x02, 0x01, 0x00], "CN=Keyless Responder");
        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(responder, good) with { Certs = [keyless, responder.Der] })]));
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(responder, good) with { Certs = [keyless] })]), 0, WhyIssuer);
        using Cert other = Responder(h.Ca, "CN=Another Responder");
        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(responder, good) with
        {
            ByKey = false,
            Responder = SubjectField(responder.Der),
            Certs = [other.Der, h.Ca.Der, responder.Der],
        })]));
        // named, its extensions unreadable (a keyUsage that is no BIT STRING): refused
        byte[] unreadable = HandMadeResponder(h.Ca, responder.Key.ExportSubjectPublicKeyInfo(), "CN=Unreadable Responder",
            ("2.5.29.15", true, [0x05, 0x00]));
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(responder, good) with
        {
            ByKey = false,
            Responder = new X500DistinguishedName("CN=Unreadable Responder").RawData,
            Certs = [unreadable],
        })]), 0, WhyIssuer);
    }

    /// <summary>
    /// The reason an undetermined status carries is the most specific any response was passed over for, whatever
    /// order they come in: a forged response's WHY_SIGNATURE outweighs a later stale, early, SHA-1-signed one's, a
    /// responder's refusal for keyUsage, for its key; a stale one's WHY_STALE outweighs a later unauthorized one's.
    /// </summary>
    [Fact]
    public void KeepsTheMostSpecificReason()
    {
        using var h = new Hierarchy();
        using var attacker = Pki.Root("CN=OCSP Reason Forger");
        OcspSingleSpec good = Single(h.Leaf, h.Ca);
        byte[] forged = OcspFactory.Make(Shape(h.Ca, good) with { Key = attacker.Key });
        byte[] stale = Response(h.Ca, good with { NextUpdate = Before });
        byte[] early = Response(h.Ca, good with { ThisUpdate = After });
        byte[] sha1 = OcspFactory.Make(Shape(h.Ca, good) with { Algorithm = OcspFactory.EcdsaSha1, SignHash = HashAlgorithmName.SHA1 });
        using Cert certSign = Responder(h.Ca, keyUsage: X509KeyUsageFlags.KeyCertSign);
        byte[] keyUsage = OcspFactory.Make(Shape(certSign, good) with { Certs = [certSign.Der] });
        byte[] x25519 = X25519Responder(h.Ca);
        byte[] algorithm = OcspFactory.Make(Shape(certSign, good) with { Responder = SHA1.HashData(KeyBits(x25519)), Certs = [x25519] });
        using Cert plain = Responder(h.Ca, signing: false);
        byte[] unauthorized = OcspFactory.Make(Shape(plain, good) with { Certs = [plain.Der] });
        foreach (byte[] second in new[] { stale, early, sha1, keyUsage, algorithm, unauthorized })
        {
            IsUnknown(h.JudgeLeaf([forged, second]), 0, WhySignature);
            IsUnknown(h.JudgeLeaf([second, forged]), 0, WhySignature);
        }

        IsUnknown(h.JudgeLeaf([stale, unauthorized]), 0, WhyStale);
        IsUnknown(h.JudgeLeaf([unauthorized, stale]), 0, WhyStale);
        IsUnknown(h.JudgeLeaf([sha1, keyUsage]), 0, WhyAlgorithm);
        IsUnknown(h.JudgeLeaf([keyUsage, sha1]), 0, WhyAlgorithm);
    }

    /// <summary>
    /// A response's authority is judged once and holds for all its single responses of the certificate: a good and a
    /// newer hold in one authentic response - the hold has the word; two permanent revocations in one forged response -
    /// neither counts (WHY_SIGNATURE).
    /// </summary>
    [Fact]
    public void JudgesAResponseOnceForAllItsSingles()
    {
        using var h = new Hierarchy();
        using var attacker = Pki.Root("CN=OCSP Twice Forger");
        var t1 = new DateTimeOffset(2026, 2, 1, 0, 0, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);
        OcspSingleSpec good = Single(h.Leaf, h.Ca) with { ThisUpdate = t1 };
        OcspSingleSpec hold = Single(h.Leaf, h.Ca, StatusRevoked, 6) with { ThisUpdate = t2 };
        IsRevoked(h.JudgeLeaf([Response(h.Ca, good, hold)]), 0, 6);
        OcspSingleSpec revoked = Single(h.Leaf, h.Ca, StatusRevoked, 1);
        IsUnknown(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, revoked, revoked with { Reason = 3 }) with { Key = attacker.Key })]), 0,
            WhySignature);
    }

    /// <summary>
    /// A responder's certificate carrying the issuer's name (a responderID byName naming the issuer) but its own key: the
    /// issuer's key fails the signature, and the response is still taken from the delegated responder - the library tries
    /// both.
    /// </summary>
    [Fact]
    public void TriesADelegatedResponderOfTheIssuersName()
    {
        using var h = new Hierarchy();
        using Cert namesake = Responder(h.Ca, subject: "CN=OCSP CA");
        byte[] response = OcspFactory.Make(Shape(namesake, Single(h.Leaf, h.Ca)) with
        {
            ByKey = false,
            Responder = SubjectField(h.Ca.Der),
            Certs = [namesake.Der],
        });
        Valid(h.JudgeLeaf([response]));
    }

    /// <summary>
    /// A delegated responder without id-pkix-ocsp-nocheck is judged by the store's CRLs as any certificate of its issuer
    /// (6960 4.2.2.2.1: the client's local policy). Its response revoking the leaf tells which way it went: unlisted on a
    /// current CRL of the CA, the response is taken (REVOKED); listed, refused - and the CA's CRL, which lists the
    /// responder alone, then decides the leaf (valid); no CRL of the CA, refused under the hard policy (WHY_ISSUER) and
    /// taken under the soft. With nocheck the listing is not even looked at (trusted for its lifetime).
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.2.2.2.1-p2#2")]
    public void JudgesAResponderWithoutNoCheckByTheCrls()
    {
        using var h = new Hierarchy();
        using Cert responder = Responder(h.Ca, noCheck: false);
        byte[] revokes = OcspFactory.Make(Shape(responder, Single(h.Leaf, h.Ca, StatusRevoked, 1)) with { Certs = [responder.Der] });
        IsRevoked(h.JudgeLeaf([revokes], [Crl(h.Ca)]), 0, 1);
        Valid(h.JudgeLeaf([revokes], [Crl(h.Ca, [Entry(responder, 1)])]));
        Valid(h.JudgeLeaf([revokes], [Crl(h.Ca, [Entry(responder, 1)])], flags: Soft));     // revoked: refused, soft or not
        IsUnknown(h.JudgeLeaf([revokes]), 0, WhyIssuer);
        IsRevoked(h.JudgeLeaf([revokes], flags: Soft), 0, 1);
        // a response about the responder itself, signed by it, is not what judges it: its own check takes the CRLs alone
        // (no OCSP nests in OCSP), so a responder cannot vouch for itself, nor revoke itself into a loop
        byte[] selfRevoked = OcspFactory.Make(Shape(responder, Single(responder, h.Ca, StatusRevoked, 1)) with { Certs = [responder.Der] });
        IsRevoked(h.JudgeLeaf([selfRevoked, revokes], [Crl(h.Ca)]), 0, 1);
        byte[] selfGood = OcspFactory.Make(Shape(responder, Single(responder, h.Ca)) with { Certs = [responder.Der] });
        IsUnknown(h.JudgeLeaf([selfGood, revokes]), 0, WhyIssuer);
        byte[] good = OcspFactory.Make(Shape(responder, Single(h.Leaf, h.Ca)) with { Certs = [responder.Der] });
        Valid(h.JudgeLeaf([good], [Crl(h.Ca)]));
        IsUnknown(h.JudgeLeaf([good]), 0, WhyIssuer);
        Valid(h.JudgeLeaf([good], flags: Soft));
        using Cert trusted = Responder(h.Ca, "CN=Trusted Responder");
        byte[] trustedRevokes = OcspFactory.Make(Shape(trusted, Single(h.Leaf, h.Ca, StatusRevoked, 1)) with { Certs = [trusted.Der] });
        IsRevoked(h.JudgeLeaf([trustedRevokes], [Crl(h.Ca, [Entry(trusted, 1)])]), 0, 1);
    }

    // ---- the CertID --------------------------------------------------------------------------------------

    /// <summary>A CertID under each hash the library makes - SHA-1, SHA-256, SHA-384, SHA-512 - names the certificate;
    /// SHA-224's names none (WHY_NONE).</summary>
    /// <param name="hash">The hash's name.</param>
    [Theory]
    [InlineData("SHA1")]
    [InlineData("SHA256")]
    [InlineData("SHA384")]
    [InlineData("SHA512")]
    [Requirement("RFC9919-3.2.1-5#5", "RFC6960-4.2.2.3-p16#1")]
    public void MatchesACertIdUnderEachHash(string hash)
    {
        using var h = new Hierarchy();
        Valid(h.JudgeLeaf([Response(h.Ca, Single(h.Leaf, h.Ca, hash: new HashAlgorithmName(hash)))]));
        byte[] sha224 = Response(h.Ca, Single(h.Leaf, h.Ca) with
        {
            RawHashAlgorithm = Convert.FromHexString("300D06096086480165030402040500"),
            NameHash = SHA256.HashData(IssuerField(h.Leaf.Der))[..28],
            KeyHash = SHA256.HashData(KeyBits(h.Ca.Der))[..28],
        });
        IsUnknown(h.JudgeLeaf([sha224]), 0, WhyNone);
    }

    /// <summary>
    /// A CertID of another certificate names nothing (WHY_NONE): another serial, the hash of another issuer name, of
    /// another key, hashes of the right octets but the length of another hash; a response of several single responses
    /// is searched through for the one of its CertID.
    /// </summary>
    [Fact]
    public void MatchesTheCertificatesOwnCertIdAlone()
    {
        using var h = new Hierarchy();
        OcspSingleSpec own = Single(h.Leaf, h.Ca);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, own with { Serial = [0x01] })]), 0, WhyNone);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, own with { IssuerName = SubjectField(h.Leaf.Der) })]), 0, WhyNone);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, own with { IssuerKeyBits = KeyBits(h.Root.Der) })]), 0, WhyNone);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, own with { NameHash = SHA256.HashData(IssuerField(h.Leaf.Der))[..20] })]), 0, WhyNone);
        IsUnknown(h.JudgeLeaf([Response(h.Ca, own with { KeyHash = [.. SHA256.HashData(KeyBits(h.Ca.Der)), 0] })]), 0, WhyNone);
        Valid(h.JudgeLeaf([Response(h.Ca, own with { Serial = [0x02] }, own with { IssuerName = SubjectField(h.Leaf.Der) }, own)]));
        IsRevoked(h.JudgeLeaf([Response(h.Ca, own with { Serial = [0x02] }, Single(h.Leaf, h.Ca, StatusRevoked, 2))]), 0, 2);
        // a serial of the same length, its last octet another; one octet longer, the certificate's serial its prefix
        byte[] serial = Revocations.SerialOf(h.Leaf.Der);
        byte[] flipped = [.. serial];
        flipped[^1] ^= 1;
        IsUnknown(h.JudgeLeaf([Response(h.Ca, own with { Serial = flipped })]), 0, WhyNone);
        byte[] longer = [.. serial, 0x00];
        IsUnknown(h.JudgeLeaf([Response(h.Ca, own with { Serial = longer })]), 0, WhyNone);
    }

    /// <summary>
    /// issuerNameHash hashes the issuer field as the certificate being checked holds it (6960 4.1.1) - and OpenSSL's and
    /// Go's clients hash the issuer certificate's subject instead: a leaf whose issuer field encodes the CA's name
    /// otherwise than the CA's subject (the same name by RFC 5280 7.1) is matched by either hash, and by no other name's.
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.1.1-p5")]
    public void HashesTheIssuerFieldAsTheCertificateHoldsIt()
    {
        using var root = Pki.Root("CN=OCSP Root");
        using Cert ca = root.IssueCa("CN=OCSP CA");
        // the CA's name in a UTF8String ("OCSP CA"), where .NET writes the CA's subject as a PrintableString
        byte[] utf8 = [0x30, 0x12, 0x31, 0x10, 0x30, 0x0E, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x07, .. "OCSP CA"u8];
        using Cert leaf = ca.Issue("CN=OCSP Leaf", [], issuerName: new X500DistinguishedName(utf8));
        Assert.NotEqual(SubjectField(ca.Der), IssuerField(leaf.Der));
        byte[] caGood = Response(root, Single(ca, root));
        Verdict Judge(byte[] response) => Pki.Validate(root.Der, [leaf.Der, ca.Der], revocation: new RevocationSpec([], NoStore: true, Ocsp: [caGood, response]));
        Valid(Judge(Response(ca, Single(leaf, ca))));
        Valid(Judge(Response(ca, Single(leaf, ca) with { IssuerName = SubjectField(ca.Der) })));
        IsRevoked(Judge(Response(ca, Single(leaf, ca, StatusRevoked, 1) with { IssuerName = SubjectField(ca.Der) })), 0, 1);
        IsUnknown(Judge(Response(ca, Single(leaf, ca) with { IssuerName = SubjectField(root.Der) })), 0, WhyNone);
        // an encoding of another length ("ocsp  ca": case and inner spaces RFC 4518 ignores)
        byte[] longer = [0x30, 0x13, 0x31, 0x11, 0x30, 0x0F, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x08, .. "ocsp  ca"u8];
        using Cert longLeaf = ca.Issue("CN=OCSP Long Leaf", [], issuerName: new X500DistinguishedName(longer));
        Verdict Long(byte[] response) => Pki.Validate(root.Der, [longLeaf.Der, ca.Der], revocation: new RevocationSpec([], NoStore: true, Ocsp: [caGood, response]));
        Valid(Long(Response(ca, Single(longLeaf, ca))));
        Valid(Long(Response(ca, Single(longLeaf, ca) with { IssuerName = SubjectField(ca.Der) })));
        // the same name in the same octets: one hash, and another name's matches nothing
        using Cert plainLeaf = ca.IssueLeaf("CN=OCSP Plain Leaf");
        Verdict Plain(byte[] response) => Pki.Validate(root.Der, [plainLeaf.Der, ca.Der], revocation: new RevocationSpec([], NoStore: true, Ocsp: [caGood, response]));
        Valid(Plain(Response(ca, Single(plainLeaf, ca))));
        IsUnknown(Plain(Response(ca, Single(plainLeaf, ca) with { IssuerName = utf8 })), 0, WhyNone);
    }

    /// <summary>
    /// The anchor's subject serves as the issuer's other encoding too: a CA whose issuer field writes the root's name
    /// otherwise than the root's own subject (a UTF8String for .NET's PrintableString) is matched by a CertID hashing the
    /// root's subject - OpenSSL's and Go's -, as by one hashing its own field; under HTTPASM_PATH_ANCHOR_AS_GIVEN alike
    /// (the anchor's certificate still holds the name it is given by).
    /// </summary>
    [Fact]
    public void MatchesTheAnchorsSubjectEncodingToo()
    {
        using var root = Pki.Root("CN=OCSP Anchor Root");
        byte[] utf8 = [0x30, 0x1B, 0x31, 0x19, 0x30, 0x17, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x10, .. "OCSP Anchor Root"u8];
        using Cert ca = root.Issue("CN=OCSP Anchor CA", Pki.CaExtensions(), issuerName: new X500DistinguishedName(utf8));
        using Cert leaf = ca.IssueLeaf("CN=OCSP Anchor Leaf");
        Assert.NotEqual(SubjectField(root.Der), IssuerField(ca.Der));
        byte[] leafGood = Response(ca, Single(leaf, ca));
        Verdict Judge(byte[] caResponse, uint pathFlags = 0) => Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: pathFlags,
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [caResponse, leafGood]));
        foreach (uint flags in new uint[] { 0, 8 })
        {
            Valid(Judge(Response(root, Single(ca, root)), flags));
            Valid(Judge(Response(root, Single(ca, root) with { IssuerName = SubjectField(root.Der) }), flags));
            IsRevoked(Judge(Response(root, Single(ca, root, StatusRevoked, 2) with { IssuerName = SubjectField(root.Der) }), flags), 1, 2);
        }
    }

    // ---- the newest word, in any order -----------------------------------------------------------------

    /// <summary>
    /// The answer never depends on the order the responses come in: an authentic permanent revocation outweighs a newer
    /// good; of current ones, the newest thisUpdate has the word (a newer good releases an older hold, a newer hold
    /// outweighs an older good); of one thisUpdate a hold before good before unknown; a forged newer one gives way to the
    /// authentic older one.
    /// </summary>
    [Fact]
    public void TakesTheNewestAuthenticWordInAnyOrder()
    {
        using var h = new Hierarchy();
        using var attacker = Pki.Root("CN=OCSP Forger");
        var t1 = new DateTimeOffset(2026, 2, 1, 0, 0, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);
        byte[] R(OcspSingleSpec s, ECDsa? key = null) => OcspFactory.Make(Shape(h.Ca, s) with { Key = key ?? h.Ca.Key });
        OcspSingleSpec good = Single(h.Leaf, h.Ca), hold = Single(h.Leaf, h.Ca, StatusRevoked, 6), unknown = Single(h.Leaf, h.Ca, StatusUnknown);
        OcspSingleSpec keyCompromise = Single(h.Leaf, h.Ca, StatusRevoked, 1);
        void Both(byte[] a, byte[] b, Action<Verdict> check)
        {
            check(h.JudgeLeaf([a, b]));
            check(h.JudgeLeaf([b, a]));
        }

        Both(R(keyCompromise with { ThisUpdate = t1 }), R(good with { ThisUpdate = t2 }), v => IsRevoked(v, 0, 1));
        Both(R(hold with { ThisUpdate = t1 }), R(good with { ThisUpdate = t2 }), Valid);
        Both(R(good with { ThisUpdate = t1 }), R(hold with { ThisUpdate = t2 }), v => IsRevoked(v, 0, 6));
        Both(R(good with { ThisUpdate = t2 }), R(hold with { ThisUpdate = t2 }), v => IsRevoked(v, 0, 6));
        Both(R(good with { ThisUpdate = t2 }), R(unknown with { ThisUpdate = t2 }), Valid);
        Both(R(unknown with { ThisUpdate = t2 }), R(good with { ThisUpdate = t1 }), v => IsUnknown(v, 0, WhyUnknown));
        Both(R(good with { ThisUpdate = t2 }, attacker.Key), R(hold with { ThisUpdate = t1 }), v => IsRevoked(v, 0, 6));
        Both(R(hold with { ThisUpdate = t2 }, attacker.Key), R(good with { ThisUpdate = t1 }), Valid);
        Both(R(keyCompromise, attacker.Key), R(good), Valid);
    }

    /// <summary>
    /// (M3 7c) The result names the response whose word the end entity's status took (httpasm_path_result.ocsp - what a TLS
    /// client holds a stapled response to: RFC 6066 8's "satisfactory"): the good, the hold, the authentic permanent
    /// revocation (though older than a good); of two current ones the newer wherever it stands, of one thisUpdate the
    /// higher rank's; the authentic one past a forgery and past one that does not read. -1 when it was judged and none
    /// took: an unknown left to the CRLs, a CRL's listing overruling a good, no response of its CertID (a CA's own never
    /// counts). -2 when it was not judged - no revocation asked, an exempt end entity (RFC 9608 4), the path failing at
    /// a revoked CA before it - which a TLS client takes as a staple nobody asked about. Path building carries its valid
    /// path's; -2 without one.
    /// </summary>
    [Fact]
    public void NamesTheResponseWhoseWordTheEndEntitysStatusTook()
    {
        using var h = new Hierarchy();
        using var attacker = Pki.Root("CN=OCSP Word Forger");
        var t1 = new DateTimeOffset(2026, 2, 1, 0, 0, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);
        byte[] R(OcspSingleSpec s, ECDsa? key = null) => OcspFactory.Make(Shape(h.Ca, s) with { Key = key ?? h.Ca.Key });
        OcspSingleSpec good = Single(h.Leaf, h.Ca), hold = Single(h.Leaf, h.Ca, StatusRevoked, 6);
        OcspSingleSpec unknown = Single(h.Leaf, h.Ca, StatusUnknown), keyCompromise = Single(h.Leaf, h.Ca, StatusRevoked, 1);
        void Took(Verdict v, int status, int ocsp) => Assert.True(v.Status == status && v.Ocsp == ocsp, v.ToString());

        // JudgeLeaf puts the root's good for the CA at 0: the leaf's responses follow it
        Took(h.JudgeLeaf([R(good)]), 0, 1);
        Took(h.JudgeLeaf([R(hold)]), -1, 1);
        Took(h.JudgeLeaf([R(good with { ThisUpdate = t2 }), R(keyCompromise with { ThisUpdate = t1 })]), -1, 2);
        Took(h.JudgeLeaf([R(good with { ThisUpdate = t1 }), R(good with { ThisUpdate = t2 })]), 0, 2);
        Took(h.JudgeLeaf([R(good with { ThisUpdate = t2 }), R(good with { ThisUpdate = t1 })]), 0, 1);
        Took(h.JudgeLeaf([R(good with { ThisUpdate = t2 }), R(hold with { ThisUpdate = t2 })]), -1, 2);
        Took(h.JudgeLeaf([R(good with { ThisUpdate = t2 }, attacker.Key), R(good with { ThisUpdate = t1 })]), 0, 2);
        Took(h.JudgeLeaf([[0x30, 0x03, 0x0A, 0x01, 0x00], R(good)]), 0, 2);
        // none took
        Took(h.JudgeLeaf([R(unknown)], [Crl(h.Ca)]), 0, -1);
        Verdict overruled = h.JudgeLeaf([R(good)], [Crl(h.Ca, [Entry(h.Leaf, 1)])]);
        Assert.True(overruled.Error == Revocations.Revoked && overruled.Ocsp == -1, overruled.ToString());
        Took(h.Judge([h.CaGood()], [Crl(h.Ca)]), 0, -1);
        Took(Pki.Validate(h.Root.Der, [h.Leaf.Der, h.Ca.Der]), 0, -2);
        Verdict atTheCa = h.Judge([Response(h.Root, Single(h.Ca, h.Root, StatusRevoked, 1)), R(good)]);
        Assert.True(atTheCa.Error == Revocations.Revoked && atTheCa.Index == 1 && atTheCa.Ocsp == -2, atTheCa.ToString());
        // the end entity alone judged: its response's index is its place among them all
        Took(h.Judge([R(good)], flags: EndEntity), 0, 0);
        // not judged (-2): an exempt end entity (RFC 9608 4: noRevAvail), whatever response names it
        using (var exempt = new Hierarchy([new X509Extension("2.5.29.56", [0x05, 0x00], false)]))
        {
            Took(exempt.JudgeLeaf([Response(exempt.Ca, Single(exempt.Leaf, exempt.Ca))]), 0, -2);
        }
        // path building
        Built built = Pki.Build([h.Root.Der], [h.Leaf.Der, h.Ca.Der], revocation: new RevocationSpec([], NoStore: true, Ocsp: [h.CaGood(), R(good)]));
        Assert.True(built.Status == 0 && built.Ocsp == 1, built.ToString());
        built = Pki.Build([h.Root.Der], [h.Leaf.Der, h.Ca.Der], revocation: new RevocationSpec([], NoStore: true, Ocsp: [h.CaGood(), R(keyCompromise)]));
        Assert.True(built.Status == -1 && built.Error == Revocations.Revoked && built.Ocsp == -2, built.ToString());
    }

    // ---- with the CRLs -----------------------------------------------------------------------------------

    /// <summary>
    /// After a good response, an authentic CRL's listing for good still revokes (7a's rule: a permanent revocation stated
    /// anywhere authentic wins; the responder's word may be older) - a hold listed, or no listing, leaves the good;
    /// a CRL that is stale, or covers nothing, changes nothing either: its coverage is not needed.
    /// </summary>
    [Fact]
    [Requirement("RFC9919-4.1-2#1")]
    public void LetsAnAuthenticListingRevokeAfterAGood()
    {
        using var h = new Hierarchy();
        byte[] good = Response(h.Ca, Single(h.Leaf, h.Ca));
        IsRevoked(h.JudgeLeaf([good], [Crl(h.Ca, [Entry(h.Leaf, 1)])]), 0, 1);
        Valid(h.JudgeLeaf([good], [Crl(h.Ca, [Entry(h.Leaf, 6)])]));
        Valid(h.JudgeLeaf([good], [Crl(h.Ca)]));
        Valid(h.JudgeLeaf([good], [Crl(h.Ca, nextUpdate: Before)]));
        Valid(h.JudgeLeaf([good], [Crl(h.Root)]));
        // a forged CRL's listing revokes nothing
        using var attacker = Pki.Root("CN=OCSP CRL Forger");
        Valid(h.JudgeLeaf([good], [Crl(h.Ca, [Entry(h.Leaf, 1)], key: attacker.Key)]));
    }

    /// <summary>
    /// A response the library cannot use is no response of any certificate - one that does not read, an error status
    /// (tryLater), a critical response extension it does not understand (6960 4.1.2), a single response's critical
    /// extension - and the CRLs decide as without it; a nonce in a response is ignored (RFC 9919 5: a client that sent
    /// none ignores it), as are non-critical extensions.
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.1.2-p2#4", "RFC9919-5-4", "RFC9919-3.2.1-8", "RFC9919-3.2.1-6#2")]
    public void PassesOverAResponseItCannotUse()
    {
        using var h = new Hierarchy();
        OcspSingleSpec good = Single(h.Leaf, h.Ca);
        byte[][] unusable =
        [
            [0x30, 0x03, 0x0A, 0x01, 0x00],
            OcspFactory.Make(Shape(h.Ca, good) with { Status = 3 }),
            OcspFactory.Make(Shape(h.Ca, good) with { Extensions = [new("1.2.3.4", true, [0x05, 0x00])] }),
            Response(h.Ca, good with { Extensions = [new("1.2.3.4", true, [0x05, 0x00])] }),
        ];
        foreach (byte[] response in unusable)
        {
            IsUnknown(h.JudgeLeaf([response]), 0, WhyNone);
            Valid(h.JudgeLeaf([response], [Crl(h.Ca)]));
        }

        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, good) with { Nonce = RandomNumberGenerator.GetBytes(32) })]));
        Valid(h.JudgeLeaf([OcspFactory.Make(Shape(h.Ca, good) with { Extensions = [new("1.2.3.4", false, [0x05, 0x00])] })]));
        Valid(h.JudgeLeaf([Response(h.Ca, good with { Extensions = [new(ArchiveCutoffOid, false, [0x18, 0x0F, .. "20250101000000Z"u8])] })]));
    }

    // ---- what is judged -----------------------------------------------------------------------------------

    /// <summary>
    /// A certificate exempt from revocation (RFC 9608 4: noRevAvail, ocsp-nocheck) is not judged even when a response
    /// revokes it; the anchor's own certificate neither; an anchor taken as given still serves its key bits for the CA's
    /// CertID; an expired certificate is refused for its validity before any status is asked (RFC 9919 4.2).
    /// </summary>
    [Fact]
    [Requirement("RFC9919-4.2-2#3", "RFC9919-4.2-2#1", "RFC9919-4.2-2#2")]
    public void JudgesWhatRevocationJudges()
    {
        using (var exempt = new Hierarchy([new X509Extension("2.5.29.56", [0x05, 0x00], false)]))
        {
            Valid(exempt.JudgeLeaf([Response(exempt.Ca, Single(exempt.Leaf, exempt.Ca, StatusRevoked, 1))]));
        }

        using var h = new Hierarchy();
        Valid(h.Judge([h.LeafGood(), h.CaGood()], pathFlags: 8));       // HTTPASM_PATH_ANCHOR_AS_GIVEN
        IsRevoked(h.Judge([h.LeafGood(), Response(h.Root, Single(h.Ca, h.Root, StatusRevoked, 2))], pathFlags: 8), 1, 2);
        // an expired certificate is refused for its validity before any status is asked of it (RFC 9919 4.2: no
        // OCSP check of an expired certificate), its revoking response never looked at
        using Cert expired = h.Ca.Issue("CN=OCSP Expired Leaf", [], from: Pki.From, to: Before);
        Verdict late = Pki.Validate(h.Root.Der, [expired.Der, h.Ca.Der],
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [h.CaGood(), Response(h.Ca, Single(expired, h.Ca, StatusRevoked, 1))]));
        Assert.True(late is { Status: -1, Error: 7, Index: 0, Reason: 0 }, late.ToString());   // HTTPASM_PATH_ERROR_EXPIRED
        // and a certificate whose signature the issuer's key did not make, for its signature (RFC 9919 4.2: the chain's
        // signatures validated before any status is asked)
        using var impostor = Pki.Root("CN=OCSP Impostor");
        using Cert forgedLeaf = impostor.Issue("CN=OCSP Forged Leaf", [], issuerName: h.Ca.Name);
        Verdict forged = Pki.Validate(h.Root.Der, [forgedLeaf.Der, h.Ca.Der],
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [h.CaGood(), Response(h.Ca, Single(forgedLeaf, h.Ca, StatusRevoked, 1))]));
        Assert.True(forged is { Status: -1, Error: 4, Index: 0, Reason: 0 }, forged.ToString());   // HTTPASM_PATH_ERROR_SIGNATURE
    }

    /// <summary>Path building (httpasm_chain_verify) judges each candidate path by the same responses: the path whose CA a
    /// response revokes is passed over for the one through its other certificate.</summary>
    [Fact]
    public void BuildsAPathPastARevokedCa()
    {
        using var root = Pki.Root("CN=OCSP Build Root");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert caOld = root.Issue("CN=OCSP Build CA", Pki.CaExtensions(), key: key);
        using Cert caNew = root.Issue("CN=OCSP Build CA", Pki.CaExtensions(), key: key);
        using Cert leaf = caNew.IssueLeaf("CN=OCSP Build Leaf");
        byte[] leafGood = Response(caNew, Single(leaf, caNew));
        byte[] oldRevoked = Response(root, Single(caOld, root, StatusRevoked, 1));
        byte[] newGood = Response(root, Single(caNew, root));
        Built built = Pki.Build([root.Der], [leaf.Der, caOld.Der, caNew.Der],
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [leafGood, oldRevoked, newGood]));
        Assert.True(built.Status == 0 && built.Path == "0 2", built.ToString());
        // both revoked: REVOKED, its reason carried through httpasm_chain_verify's answer
        byte[] newRevoked = Response(root, Single(caNew, root, StatusRevoked, 3));
        Built none = Pki.Build([root.Der], [leaf.Der, caOld.Der, caNew.Der],
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [leafGood, oldRevoked, newRevoked]));
        Assert.True(none is { Status: -1, Error: Revocations.Revoked }, none.ToString());
        Assert.True(none.Reason is 1 or 3, none.ToString());
    }

    // ---- the benchmarks' fixtures -------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes benchmarks/bench's OCSP fixtures into the folder HTTPASM_OCSP_FIXTURES names
    /// (tests/HttpAsm.Tests/data/ocsp) - run by name only (explicit). A P-256 root, CA and leaf as a web PKI's (subject
    /// and authority key identifiers; serverAuth and a DNS name on the leaf); leaf.ocsp, the CA's own response for the
    /// leaf (byKey, a SHA-256 CertID, good); ca.ocsp, the root's for the CA; delegated.ocsp, the leaf's from a delegated
    /// responder of the CA (id-kp-OCSPSigning, id-pkix-ocsp-nocheck) carried in its certs - each current from 2026 to
    /// 2126, as OpenSSL's rows judge them at the present time. The path is validated with them before they are written.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_OCSP_FIXTURES is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheBenchmarksOcsp()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_OCSP_FIXTURES")
            ?? throw new InvalidOperationException("HTTPASM_OCSP_FIXTURES: the fixtures' folder");
        Directory.CreateDirectory(folder);
        DateTimeOffset from = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero), to = new(2126, 1, 1, 0, 0, 0, TimeSpan.Zero);
        using var rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var leafKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // (X509Certificates.PublicKey written out: the tests' own PublicKey type shadows it here)
        byte[] rootId = new X509SubjectKeyIdentifierExtension(new System.Security.Cryptography.X509Certificates.PublicKey(rootKey), false)
            .SubjectKeyIdentifierBytes.ToArray();
        byte[] caId = new X509SubjectKeyIdentifierExtension(new System.Security.Cryptography.X509Certificates.PublicKey(caKey), false)
            .SubjectKeyIdentifierBytes.ToArray();
        X509Extension caUsage = new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true);
        // (each certificate owns its key too: a key disposed twice is a no-op)
        using Cert root = Pki.SelfSigned("CN=OCSP Bench Root, O=HttpAsm", [Pki.BasicConstraints(true), caUsage, Pki.SubjectKeyId(rootId)],
            from, to, rootKey);
        using Cert ca = root.Issue("CN=OCSP Bench CA, O=HttpAsm", [Pki.BasicConstraints(true, 0), caUsage, Pki.SubjectKeyId(caId),
            Pki.AuthorityKeyId(rootId)], from, to, caKey);
        using Cert leaf = ca.Issue("CN=www.example.com", [Pki.BasicConstraints(false), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature),
            Pki.ExtendedKeyUsage("1.3.6.1.5.5.7.3.1"), Pki.SubjectAltName(Gn.Dns("www.example.com")), Pki.AuthorityKeyId(caId)], from, to,
            leafKey);
        using Cert responder = Responder(ca, "CN=OCSP Bench Responder", from: from, to: to);
        OcspSingleSpec Current(OcspSingleSpec s) => s with { ThisUpdate = from, NextUpdate = to };
        byte[] leafOcsp = OcspFactory.Make(Shape(ca, Current(Single(leaf, ca))) with { ProducedAt = from });
        byte[] caOcsp = OcspFactory.Make(Shape(root, Current(Single(ca, root))) with { ProducedAt = from });
        byte[] delegated = OcspFactory.Make(Shape(responder, Current(Single(leaf, ca))) with { ProducedAt = from, Certs = [responder.Der] });
        long at = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();
        Valid(Pki.Validate(root.Der, [leaf.Der, ca.Der], at, purpose: 1u << 1, revocation: new RevocationSpec([], NoStore: true,
            Ocsp: [leafOcsp, caOcsp])));
        Valid(Pki.Validate(root.Der, [leaf.Der, ca.Der], at, purpose: 1u << 1, revocation: new RevocationSpec([], EndEntity, NoStore: true,
            Ocsp: [delegated])));
        File.WriteAllBytes(Path.Combine(folder, "root.der"), root.Der);
        File.WriteAllBytes(Path.Combine(folder, "ca.der"), ca.Der);
        File.WriteAllBytes(Path.Combine(folder, "leaf.der"), leaf.Der);
        File.WriteAllBytes(Path.Combine(folder, "leaf.ocsp"), leafOcsp);
        File.WriteAllBytes(Path.Combine(folder, "ca.ocsp"), caOcsp);
        File.WriteAllBytes(Path.Combine(folder, "delegated.ocsp"), delegated);
    }

    /// <summary>
    /// The benchmarks' committed OCSP fixtures (tests/HttpAsm.Tests/data/ocsp) still hold: the path validated with the
    /// two issuers' responses for every certificate, and with the delegated responder's for the end entity, at the rows'
    /// time - so the rows never time a refusal; the leaf's response alone leaves the CA undetermined.
    /// </summary>
    [Fact]
    public void HoldsTheBenchmarksFixtures()
    {
        Platform.RequireLinuxX64();
        string folder = Path.Combine(AppContext.BaseDirectory, "data", "ocsp");
        byte[] Read(string name) => File.ReadAllBytes(Path.Combine(folder, name));
        byte[] root = Read("root.der"), ca = Read("ca.der"), leaf = Read("leaf.der");
        long at = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();
        Valid(Pki.Validate(root, [leaf, ca], at, purpose: 1u << 1, revocation: new RevocationSpec([], NoStore: true,
            Ocsp: [Read("leaf.ocsp"), Read("ca.ocsp")])));
        Valid(Pki.Validate(root, [leaf, ca], at, purpose: 1u << 1, revocation: new RevocationSpec([], EndEntity, NoStore: true,
            Ocsp: [Read("delegated.ocsp")])));
        IsUnknown(Pki.Validate(root, [leaf, ca], at, purpose: 1u << 1, revocation: new RevocationSpec([], NoStore: true,
            Ocsp: [Read("leaf.ocsp")])), 1, WhyNone);
    }

    // ---- the fuzzers' seeds ----------------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes the seeds of tests/fuzz/ocsp.c and tests/fuzz/ocsp_path.c into HTTPASM_OCSP_SEEDS's ocsp/
    /// and ocsp_path/ - run by name only (explicit). ocsp.c's are responses of every shape the reader takes (statuses,
    /// both responder ids, CertIDs under each hash, revoked with and without a reason, nextUpdate absent, single and
    /// response extensions, a nonce, certificates in certs), their signature a fixed octet string (the reader verifies
    /// nothing). ocsp_path.c's are two options octets (bit 0 END_ENTITY, bit 1 SOFT, bit 2 ANCHOR_AS_GIVEN, bit 3
    /// STRICT, bits 4-7 the responses' count; then bits 0-3 the responders', bits 4-7 the CRLs'), then items (2 octets
    /// of length, then a TBSCertificate, a ResponseData or a TBSCertList): the anchor, the path, the responders, the
    /// responses, the CRLs - every certificate carrying the harness's fixed Ed25519 key (RFC 8032's seed 01 02 ...
    /// 20), which signs them all. The bytes are the same on every run: writing the seeds again changes no committed one.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_OCSP_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public unsafe void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_OCSP_SEEDS")
            ?? throw new InvalidOperationException("HTTPASM_OCSP_SEEDS: the seeds' root folder (tests/fuzz/seeds)");
        string reader = Path.Combine(folder, "ocsp"), path = Path.Combine(folder, "ocsp_path");
        Directory.CreateDirectory(reader);
        Directory.CreateDirectory(path);
        byte[] publicKey = new byte[32], seed = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
        fixed (byte* pub = publicKey, s = seed)
        {
            Native.Ed25519PublicKey(pub, s);
        }

        byte[] ed25519 = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
        byte[] Tbs(string subject, string issuer, params X509Extension[] extensions) => PathTests.FuzzTbs(publicKey, subject, issuer, extensions);
        byte[] Signed(byte[] tbs) => Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteEncodedValue(tbs);
            w.WriteEncodedValue(ed25519);
            w.WriteBitString(new byte[64]);
            w.PopSequence();
        });
        byte[] Serial(string subject, string issuer) =>
            Pki.Der(w => w.WriteInteger(BitConverter.ToInt32(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(subject + "|" + issuer))) & 0x7FFFFFFF))[2..];
        OcspSingleSpec About(string subject, string issuer, int status = StatusGood, int? reason = null) => new()
        {
            Serial = Serial(subject, issuer),
            IssuerName = new X500DistinguishedName(issuer).RawData,
            IssuerKeyBits = publicKey,
            Status = status,
            Reason = reason,
        };
        OcspShape Shaped(params OcspSingleSpec[] singles) => new()
        {
            Responder = SHA1.HashData(publicKey),
            Singles = singles,
            Algorithm = ed25519,
            Signature = new byte[64],
        };
        X509Extension[] ca = Pki.CaExtensions();
        X509Extension signing = new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(OcspSigningOid) }, false);
        X509Extension noCheck = new(NoCheckOid, [0x05, 0x00], false);

        // ---- ocsp.c: responses of every shape
        int r = 0;
        void Raw(byte[] der) => File.WriteAllBytes(Path.Combine(reader, $"seed-{r++:D3}"), der);
        OcspSingleSpec leaf = About("CN=leaf", "CN=Fuzz Root");
        byte[] responderCert = Signed(Tbs("CN=Fuzz Responder", "CN=Fuzz Root", signing, noCheck));
        Raw(OcspFactory.Make(Shaped(leaf)));
        Raw(OcspFactory.Make(Shaped(leaf with { Status = StatusRevoked, Reason = 1 }, leaf with { Status = StatusRevoked },
            leaf with { Status = StatusUnknown, NextUpdate = null })));
        Raw(OcspFactory.Make(Shaped(leaf) with { ByKey = false, Responder = new X500DistinguishedName("CN=Fuzz Responder").RawData,
            Certs = [responderCert, Signed(Tbs("CN=Fuzz Root", "CN=Fuzz Root", ca))] }));
        Raw(OcspFactory.Make(Shaped(leaf with { Hash = HashAlgorithmName.SHA1 }, leaf with { Hash = HashAlgorithmName.SHA384, HashNull = false },
            leaf with { Hash = HashAlgorithmName.SHA512 })));
        Raw(OcspFactory.Make(Shaped(leaf with
        {
            Extensions = [new(ArchiveCutoffOid, false, [0x18, 0x0F, .. "20250101000000Z"u8]), new("1.2.3.4", true, [0x05, 0x00])],
        }) with { Nonce = [.. Enumerable.Range(0, 32).Select(i => (byte)i)], Extensions = [new(ExtendedRevokeOid, false, [0x05, 0x00])] }));
        Raw(OcspFactory.Make(Shaped() with { Status = 3 }));
        Raw(OcspFactory.Make(Shaped()));
        Raw(OcspFactory.Make(Shaped(leaf with { Status = StatusRevoked, Reason = 6, RevocationTime = DateTimeOffset.UnixEpoch })));

        // ---- ocsp_path.c: signed paths and responses
        int p = 0;
        void Seed(int options, int responders, int crls, params byte[][] items) => File.WriteAllBytes(Path.Combine(path, $"seed-{p++:D3}"),
            [(byte)options, (byte)(responders | (crls << 4)), .. items.SelectMany(t => (byte[])[(byte)(t.Length >> 8), (byte)t.Length, .. t])]);
        byte[] ResponseTbs(OcspShape shape) => OcspFactory.Tbs(shape);
        int K(int responses) => responses << 4;
        byte[] root = Tbs("CN=Fuzz Root", "CN=Fuzz Root", ca);
        byte[] leafTbs = Tbs("CN=leaf", "CN=Fuzz Root");
        // the root's own responses: good, revoked, on hold, unknown, stale, without nextUpdate
        Seed(K(1), 0, 0, root, leafTbs, ResponseTbs(Shaped(leaf)));
        Seed(K(1), 0, 0, root, leafTbs, ResponseTbs(Shaped(leaf with { Status = StatusRevoked, Reason = 1 })));
        Seed(K(1), 0, 0, root, leafTbs, ResponseTbs(Shaped(leaf with { Status = StatusRevoked, Reason = 6 })));
        Seed(K(1), 0, 0, root, leafTbs, ResponseTbs(Shaped(leaf with { Status = StatusUnknown })));
        Seed(K(1) | 2, 0, 0, root, leafTbs, ResponseTbs(Shaped(leaf with { NextUpdate = new DateTimeOffset(2026, 2, 1, 0, 0, 0, TimeSpan.Zero) })));
        Seed(K(1), 0, 0, root, leafTbs, ResponseTbs(Shaped(leaf with { NextUpdate = null })));
        // a delegated responder byName: with nocheck, without it (a CRL of the root judging it), without the EKU
        byte[] responder = Tbs("CN=Fuzz Responder", "CN=Fuzz Root", signing, noCheck);
        byte[] checkedResponder = Tbs("CN=Fuzz Responder", "CN=Fuzz Root", signing);
        byte[] plainResponder = Tbs("CN=Fuzz Responder", "CN=Fuzz Root");
        OcspShape byName = Shaped(leaf) with { ByKey = false, Responder = new X500DistinguishedName("CN=Fuzz Responder").RawData };
        Seed(K(1), 1, 0, root, leafTbs, responder, ResponseTbs(byName));
        byte[] rootCrl = CrlFactory.Tbs(new CrlShape
        {
            Algorithm = ed25519,
            Issuer = new X500DistinguishedName("CN=Fuzz Root").RawData,
            ThisUpdate = Revocations.ThisUpdate,
            NextUpdate = Revocations.NextUpdate,
            Entries = null,
            Extensions = [Revocations.AuthorityKeyId([1, 2, 3, 4]), Revocations.CrlNumber(1)],
        });
        Seed(K(1), 1, 1, root, leafTbs, checkedResponder, ResponseTbs(byName), rootCrl);
        Seed(K(1), 1, 0, root, leafTbs, plainResponder, ResponseTbs(byName));
        // a CA between: the root's response for it, the CA's for the leaf
        byte[] caTbs = Tbs("CN=CA", "CN=Fuzz Root", ca);
        byte[] caLeaf = Tbs("CN=leaf", "CN=CA");
        Seed(K(2), 0, 0, root, caLeaf, caTbs, ResponseTbs(Shaped(About("CN=CA", "CN=Fuzz Root"))), ResponseTbs(Shaped(About("CN=leaf", "CN=CA"))));
        Seed(K(1) | 1, 0, 0, root, caLeaf, caTbs, ResponseTbs(Shaped(About("CN=leaf", "CN=CA", StatusRevoked, 4))));
        // two responses of one certificate: a newer good over an older hold, a permanent revocation over a newer good
        var t1 = new DateTimeOffset(2026, 2, 1, 0, 0, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);
        Seed(K(2), 0, 0, root, leafTbs, ResponseTbs(Shaped(leaf with { Status = StatusRevoked, Reason = 6, ThisUpdate = t1 })),
            ResponseTbs(Shaped(leaf with { ThisUpdate = t2 })));
        Seed(K(2), 0, 0, root, leafTbs, ResponseTbs(Shaped(leaf with { ThisUpdate = t2 })),
            ResponseTbs(Shaped(leaf with { Status = StatusRevoked, Reason = 1, ThisUpdate = t1 })));
        // a good, then a CRL listing the leaf for good
        byte[] listing = CrlFactory.Tbs(new CrlShape
        {
            Algorithm = ed25519,
            Issuer = new X500DistinguishedName("CN=Fuzz Root").RawData,
            ThisUpdate = Revocations.ThisUpdate,
            NextUpdate = Revocations.NextUpdate,
            Entries = [Revocations.Entry(Serial("CN=leaf", "CN=Fuzz Root"), 1)],
            Extensions = [Revocations.AuthorityKeyId([1, 2, 3, 4]), Revocations.CrlNumber(2)],
        });
        Seed(K(1), 0, 1, root, leafTbs, ResponseTbs(Shaped(leaf)), listing);
        // the anchor as given, STRICT
        Seed(K(1) | 4 | 8, 0, 0, root, leafTbs, ResponseTbs(Shaped(leaf)));
    }

    /// <summary>The block's OCSP arguments: more than HTTPASM_REVOCATION_OCSP_MAX (64) responses, or a count without its
    /// pointers' or its lengths' array, is an argument refused (-2, nothing read) - by validation and path building
    /// alike; 64 is taken, and arrays without a count are not read.</summary>
    [Fact]
    public unsafe void RefusesAnOcspBlockOfTooManyOrNoArrays()
    {
        using var h = new Hierarchy();
        byte[] good = h.LeafGood();
        Verdict many = h.Judge([.. Enumerable.Repeat(good, 65)]);
        Assert.True(many.Status == -2, many.ToString());
        Valid(h.Judge([h.CaGood(), .. Enumerable.Repeat(good, 63)]));
        Built built = Pki.Build([h.Root.Der], [h.Leaf.Der, h.Ca.Der],
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [.. Enumerable.Repeat(good, 65)]));
        Assert.True(built.Status == -2, built.ToString());
        Verdict Edited(BlockTamper edit) => Pki.Validate(h.Root.Der, [h.Leaf.Der, h.Ca.Der],
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [h.CaGood(), good], Block: edit));
        Verdict noPointers = Edited((ref Revocation b) => b.Ocsp = null);
        Assert.True(noPointers.Status == -2, noPointers.ToString());
        Verdict noLengths = Edited((ref Revocation b) => b.OcspLengths = null);
        Assert.True(noLengths.Status == -2, noLengths.ToString());
        Built noArrays = Pki.Build([h.Root.Der], [h.Leaf.Der, h.Ca.Der],
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [good], Block: (ref Revocation b) => b.Ocsp = null));
        Assert.True(noArrays.Status == -2, noArrays.ToString());
        // a count of 0: the arrays are not read, NULL or not - no response: the CA undetermined (WHY_NONE)
        IsUnknown(Edited((ref Revocation b) =>
        {
            b.Ocsp = null;
            b.OcspCount = 0;
        }), 1, WhyNone);
        IsUnknown(Edited((ref Revocation b) => b.OcspCount = 0), 1, WhyNone);
    }
}
