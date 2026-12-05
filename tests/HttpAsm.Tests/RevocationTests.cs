using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;
using static HttpAsm.Tests.Revocations;

namespace HttpAsm.Tests;

/// <summary>
/// Revocation in path validation (M3 step 7a): RFC 5280 6.3's CRL processing over a CRL store, for every certificate
/// of a path or the end entity alone, hard or soft - with RFC 10007's update of 6.3.3 (f) and RFC 9608 4's exemptions.
/// Each test builds a small PKI (<see cref="Pki"/>) and the CRLs its CAs sign (<see cref="Revocations"/>), then asks
/// httpasm_path_validate (or httpasm_chain_verify) with options.revocation, and holds the verdict, the index it
/// names and the reason (REVOKED's CRLReason, REVOCATION_UNKNOWN's WHY_*) to the RFC's.
/// </summary>
public sealed class RevocationTests
{
    /// <summary>A root, a CA under it and an end entity under the CA: the path [leaf, ca] under the root's anchor.</summary>
    private sealed class Hierarchy : IDisposable
    {
        /// <summary>Makes the three, the CA with <see cref="Pki.CaExtensions"/> (keyCertSign and cRLSign) and the
        /// extensions given, the leaf with its own.</summary>
        /// <param name="caExtensions">The CA's extensions instead of the default ones.</param>
        /// <param name="leafExtensions">The leaf's extensions.</param>
        public Hierarchy(X509Extension[]? caExtensions = null, X509Extension[]? leafExtensions = null)
        {
            Root = Pki.Root("CN=Revocation Root");
            Ca = Root.Issue("CN=Revocation CA", caExtensions ?? Pki.CaExtensions());
            Leaf = Ca.IssueLeaf("CN=Revocation Leaf", leafExtensions ?? []);
        }

        /// <summary>The root: the anchor.</summary>
        public Cert Root { get; }

        /// <summary>The CA the root issued.</summary>
        public Cert Ca { get; }

        /// <summary>The end entity the CA issued.</summary>
        public Cert Leaf { get; }

        /// <summary>Validates [leaf, ca] under the root with revocation judged by these CRLs.</summary>
        /// <param name="crls">The CRLs.</param>
        /// <param name="flags">HTTPASM_REVOCATION_*.</param>
        /// <param name="time">The time (default <see cref="Pki.Now"/>).</param>
        /// <param name="pathFlags">HTTPASM_PATH_*.</param>
        /// <returns>The verdict.</returns>
        public Verdict Judge(byte[][] crls, uint flags = 0, long? time = null, uint pathFlags = 0) =>
            Pki.Validate(Root.Der, [Leaf.Der, Ca.Der], time, pathFlags, revocation: new RevocationSpec(crls, flags));

        /// <summary>The root's CRL for the CA: empty, current, complete.</summary>
        /// <returns>Its DER.</returns>
        public byte[] RootCrl() => Crl(Root);

        /// <summary>Disposes the keys.</summary>
        public void Dispose()
        {
            Leaf.Dispose();
            Ca.Dispose();
            Root.Dispose();
        }
    }

    /// <summary>Without options.revocation nothing is judged: a listed certificate validates (6.1.3 (a)(3) left to the
    /// caller, as before step 7).</summary>
    [Fact]
    public void JudgesNothingWithoutRevocation()
    {
        using var h = new Hierarchy();
        byte[] crl = Crl(h.Ca, [Entry(h.Leaf, 1)]);
        Verdict v = Pki.Validate(h.Root.Der, [h.Leaf.Der, h.Ca.Der]);
        Assert.True(v.Status == 0, v.ToString());
        Assert.NotEmpty(crl);
    }

    /// <summary>Current complete CRLs from each certificate's issuer, listing neither: every reason covered, UNREVOKED
    /// for both - the path is valid (RFC 5280 6.3.3: reasons_mask all-reasons).</summary>
    [Fact]
    [Requirement("RFC5280-6.3-p1")]
    public void ValidatesWhenEveryIssuersCurrentCrlListsNone()
    {
        using var h = new Hierarchy();
        Verdict v = h.Judge([Crl(h.Ca), h.RootCrl()]);
        Assert.True(v.Status == 0, v.ToString());
        Assert.Equal(0u, v.Reason);
    }

    /// <summary>The end entity listed by its CA's CRL: REVOKED at index 0, its reasonCode the result's reason; without
    /// a reasonCode, unspecified (0).</summary>
    /// <param name="reason">The entry's CRLReason (1 keyCompromise, 4 superseded, 10 aACompromise), or null for none.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    [InlineData(10)]
    [InlineData(null)]
    [Requirement("RFC5280-6.3-p1", "RFC5280-5.1.1.3-p2#3")]
    public void RevokesTheListedEndEntity(int? reason)
    {
        using var h = new Hierarchy();
        Verdict v = h.Judge([Crl(h.Ca, [Entry(h.Leaf, reason)]), h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Revoked, Index: 0 }, v.ToString());
        Assert.Equal((uint)(reason ?? 0), v.Reason);
    }

    /// <summary>The CA listed by the root's CRL: REVOKED at index 1 when every certificate is judged; under
    /// HTTPASM_REVOCATION_END_ENTITY the CA is not judged and the path is valid (OpenSSL's CRL_CHECK).</summary>
    [Fact]
    public void JudgesTheCaUnlessTheEndEntityAlone()
    {
        using var h = new Hierarchy();
        byte[][] crls = [Crl(h.Ca), Crl(h.Root, [Entry(h.Ca, 2)])];
        Verdict all = h.Judge(crls);
        Assert.True(all is { Status: -1, Error: Revoked, Index: 1, Reason: 2 }, all.ToString());
        Verdict leafOnly = h.Judge(crls, EndEntity);
        Assert.True(leafOnly.Status == 0, leafOnly.ToString());
    }

    /// <summary>No CRL of the CA's issuer in the store: the CA's status is undetermined - REVOCATION_UNKNOWN at index
    /// 1, WHY_NONE - unless soft, or unless the end entity alone is judged.</summary>
    [Fact]
    public void RefusesAnUndeterminedStatusUnlessSoft()
    {
        using var h = new Hierarchy();
        byte[][] crls = [Crl(h.Ca)];
        Verdict hard = h.Judge(crls);
        Assert.True(hard is { Status: -1, Error: Unknown, Index: 1, Reason: WhyNone }, hard.ToString());
        Assert.True(h.Judge(crls, Soft).Status == 0);
        Assert.True(h.Judge(crls, EndEntity).Status == 0);
        // and no store at all: every status undetermined (the end entity's is judged first? no: the CA's, above it)
        Verdict none = Pki.Validate(h.Root.Der, [h.Leaf.Der, h.Ca.Der], revocation: new RevocationSpec([], 0, NoStore: true));
        Assert.True(none is { Status: -1, Error: Unknown, Index: 1, Reason: WhyNone }, none.ToString());
    }

    /// <summary>Freshness: a CRL past its nextUpdate, or before its thisUpdate, does not say UNREVOKED - WHY_STALE,
    /// WHY_NOT_YET_VALID - and soft passes it; but a stale CRL that lists the certificate revokes it (revocation is
    /// permanent).</summary>
    [Fact]
    public void JudgesFreshness()
    {
        using var h = new Hierarchy();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] stale = Crl(h.Ca, thisUpdate: now.AddDays(-30), nextUpdate: now.AddDays(-1));
        byte[] early = Crl(h.Ca, thisUpdate: now.AddDays(1), nextUpdate: now.AddDays(30));
        Verdict s = h.Judge([stale, h.RootCrl()]);
        Assert.True(s is { Status: -1, Error: Unknown, Index: 0, Reason: WhyStale }, s.ToString());
        Verdict e = h.Judge([early, h.RootCrl()]);
        Assert.True(e is { Status: -1, Error: Unknown, Index: 0, Reason: WhyNotYetValid }, e.ToString());
        Assert.True(h.Judge([stale, h.RootCrl()], Soft).Status == 0);
        byte[] staleListing = Crl(h.Ca, [Entry(h.Leaf, 1)], thisUpdate: now.AddDays(-30), nextUpdate: now.AddDays(-1));
        Verdict r = h.Judge([staleListing, h.RootCrl()], Soft);
        Assert.True(r is { Status: -1, Error: Revoked, Index: 0, Reason: 1 }, r.ToString());
        // the bounds are the CRL's own: at thisUpdate and at nextUpdate it is current
        byte[] exact = Crl(h.Ca, thisUpdate: now, nextUpdate: now);
        Assert.True(h.Judge([exact, h.RootCrl()]).Status == 0);
    }

    /// <summary>A CRL its issuer's key did not sign is passed over - WHY_SIGNATURE - and its listing revokes nothing
    /// (x509-limbo's crl-invalid-signature and crl-wrong-signing-key).</summary>
    [Fact]
    [Requirement("RFC5280-6.3.3-p25")]
    public void PassesOverACrlItsIssuerDidNotSign()
    {
        using var h = new Hierarchy();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Verdict v = h.Judge([Crl(h.Ca, [Entry(h.Leaf, 1)], key: other), h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhySignature }, v.ToString());
        Verdict soft = h.Judge([Crl(h.Ca, [Entry(h.Leaf, 1)], key: other), h.RootCrl()], Soft);
        Assert.True(soft.Status == 0, soft.ToString());
    }

    /// <summary>certificateHold revokes while a current CRL lists it (reason 6), and a stale CRL's hold says nothing (it
    /// may have been released); removeFromCRL in a complete CRL is no revocation.</summary>
    [Fact]
    public void JudgesHolds()
    {
        using var h = new Hierarchy();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        Verdict held = h.Judge([Crl(h.Ca, [Entry(h.Leaf, 6)]), h.RootCrl()]);
        Assert.True(held is { Status: -1, Error: Revoked, Index: 0, Reason: 6 }, held.ToString());
        byte[] staleHold = Crl(h.Ca, [Entry(h.Leaf, 6)], thisUpdate: now.AddDays(-30), nextUpdate: now.AddDays(-1));
        Verdict stale = h.Judge([staleHold, h.RootCrl()]);
        Assert.True(stale is { Status: -1, Error: Unknown, Reason: WhyStale }, stale.ToString());
        Verdict removed = h.Judge([Crl(h.Ca, [Entry(h.Leaf, 8)]), h.RootCrl()]);
        Assert.True(removed.Status == 0, removed.ToString());
    }

    /// <summary>RFC 10007's 6.3.3 (f): a v3 CRL issuer certificate certifies its key for CRLs only with keyUsage's
    /// cRLSign - a CA without keyUsage, or with keyUsage but no cRLSign, signs no CRL the library takes
    /// (WHY_KEY_USAGE), as x509-limbo's issuer-missing-crlsign expects.</summary>
    /// <param name="noKeyUsage">True: the CA has no keyUsage at all; false: keyUsage of keyCertSign alone.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC10007-4-5.1", "RFC5280-4.2.1.3-p15#1")]
    public void RefusesCrlsOfAKeyNotCertifiedForThem(bool noKeyUsage)
    {
        X509Extension[] ca = noKeyUsage
            ? [Pki.BasicConstraints(true)]
            : [Pki.BasicConstraints(true), Pki.KeyUsage(X509KeyUsageFlags.KeyCertSign)];
        using var h = new Hierarchy(ca);
        Verdict v = h.Judge([Crl(h.Ca), h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyKeyUsage }, v.ToString());
    }

    /// <summary>RFC 9608 4: a certificate with noRevAvail or ocsp-nocheck skips 6.1.3 (a)(3) - judged by no CRL, even
    /// with none in the store and the hard policy.</summary>
    /// <param name="ocspNoCheck">True: ocsp-nocheck; false: noRevAvail.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SkipsTheExemptCertificates(bool ocspNoCheck)
    {
        using var h = new Hierarchy(leafExtensions: [ocspNoCheck ? OcspNoCheck() : NoRevAvail()]);
        Verdict v = h.Judge([h.RootCrl()]);
        Assert.True(v.Status == 0, v.ToString());
    }

    /// <summary>The anchor's own certificate at the top of a path (a root put above its path) is not judged: an anchor
    /// is trusted as given, revoked by its removal - so even the root's own CRL listing the root (its own issuer: judged,
    /// the root would be REVOKED) revokes nothing, and the path validates.</summary>
    [Fact]
    public void NeverJudgesTheAnchorsOwnCertificate()
    {
        using var h = new Hierarchy();
        Verdict v = Pki.Validate(h.Root.Der, [h.Leaf.Der, h.Ca.Der, h.Root.Der],
            revocation: new RevocationSpec([Crl(h.Ca), Crl(h.Root, [Entry(h.Root, 1)])]));
        Assert.True(v.Status == 0, v.ToString());
    }

    // ---- scope: distribution points and issuing distribution points (6.3.3 (b), (d), (e)) ------------

    /// <summary>
    /// Partitioned CRLs: the leaf's two distribution points split the reasons, each CRL's issuing distribution point
    /// names its point and its onlySomeReasons - together every reason is covered (valid); one alone leaves reasons
    /// uncovered: undetermined, WHY_SCOPE (6.3.3 (d), (e), the mask short of all-reasons).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.2.5-p3#1", "RFC5280-5.2.5-p3#2")]
    public void CoversEveryReasonByPartitions()
    {
        int first = KeyCompromise | CaCompromise;
        int rest = AllReasons & ~first;
        X509Extension dps = DistributionPoints(
            new Point(FullName: [Gn.Uri("http://crl.example.com/keys.crl")], Reasons: first),
            new Point(FullName: [Gn.Uri("http://crl.example.com/rest.crl")], Reasons: rest));
        using var h = new Hierarchy(leafExtensions: [dps]);
        byte[] keys = Crl(h.Ca, extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/keys.crl")], reasons: first)]);
        byte[] others = Crl(h.Ca, number: 2, extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/rest.crl")], reasons: rest)]);
        Verdict both = h.Judge([keys, others, h.RootCrl()]);
        Assert.True(both.Status == 0, both.ToString());
        Verdict one = h.Judge([keys, h.RootCrl()]);
        Assert.True(one is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, one.ToString());
        // a listing on the partition revokes, whatever reason the entry gives
        byte[] listing = Crl(h.Ca, [Entry(h.Leaf, 4)], number: 3,
            extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/keys.crl")], reasons: first)]);
        Verdict r = h.Judge([listing, others, h.RootCrl()]);
        Assert.True(r is { Status: -1, Error: Revoked, Reason: 4 }, r.ToString());
    }

    /// <summary>
    /// The issuing distribution point's name must meet the point's (6.3.3 (b)(2)(i)) by RFC 5280 7's comparisons: a
    /// URI's scheme and host without regard to case (7.4), its path exactly; a directoryName by 7.1 (another string
    /// type, another case); a dNSName without regard to case; a mailbox's local part exactly and its host without
    /// regard to case (7.5); names of different forms never meet.
    /// </summary>
    /// <param name="point">The certificate's point name ("uri:...", "dn:...", "dns:...", "mail:...").</param>
    /// <param name="idp">The CRL's issuing distribution point name.</param>
    /// <param name="meets">Whether they meet (valid) or not (WHY_SCOPE).</param>
    [Theory]
    [InlineData("uri:http://crl.example.com/ca.crl", "uri:http://crl.example.com/ca.crl", true)]
    [InlineData("uri:http://crl.example.com/ca.crl", "uri:HTTP://CRL.Example.COM/ca.crl", true)]
    [InlineData("uri:http://crl.example.com/ca.crl", "uri:http://crl.example.com/CA.crl", false)]
    [InlineData("uri:http://user@crl.example.com:80/ca.crl", "uri:http://user@CRL.EXAMPLE.com:80/ca.crl", true)]
    [InlineData("uri:http://User@crl.example.com/ca.crl", "uri:http://user@crl.example.com/ca.crl", false)]
    [InlineData("uri:http://[2001:DB8::1]/ca.crl", "uri:http://[2001:db8::1]/ca.crl", true)]
    [InlineData("uri:ldap:cn=ca", "uri:LDAP:cn=ca", true)]
    [InlineData("uri:ldap:cn=ca", "uri:ldap:CN=ca", false)]
    [InlineData("uri:no-scheme", "uri:no-scheme", true)]
    [InlineData("uri:no-scheme", "uri:NO-SCHEME", false)]
    [InlineData("dn:CN=Partition 1, O=Revocation", "dn:cn=partition 1, o=REVOCATION", true)]
    [InlineData("dn:CN=Partition 1, O=Revocation", "dn:CN=Partition 2, O=Revocation", false)]
    [InlineData("dns:crl.example.com", "dns:CRL.EXAMPLE.COM", true)]
    [InlineData("dns:crl.example.com", "uri:crl.example.com", false)]
    [InlineData("mail:crl@Example.COM", "mail:crl@example.com", true)]
    [InlineData("mail:CRL@example.com", "mail:crl@example.com", false)]
    public void MeetsPointNamesByRfc5280Seven(string point, string idp, bool meets)
    {
        using var h = new Hierarchy(leafExtensions: [DistributionPoints(new Point(FullName: [Name(point)]))]);
        byte[] crl = Crl(h.Ca, extensions: [Idp(fullName: [Name(idp)])]);
        Verdict v = h.Judge([crl, h.RootCrl()]);
        if (meets)
        {
            Assert.True(v.Status == 0, v.ToString());
        }
        else
        {
            Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, v.ToString());
        }
    }

    /// <summary>
    /// onlyContainsUserCerts covers end entities only, onlyContainsCACerts CAs only (6.3.3 (b)(2)(ii), (iii)): the
    /// root's CA-only CRL covers the CA, its user-only CRL does not (WHY_SCOPE at the CA); the CA's user-only CRL
    /// covers the leaf, its CA-only CRL does not.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.2.5-p8#1", "RFC5280-5.2.5-p8#2")]
    public void HoldsTheUserAndCaScopes()
    {
        using var h = new Hierarchy();
        byte[] rootCa = Crl(h.Root, extensions: [Idp(onlyCa: true)]);
        byte[] rootUser = Crl(h.Root, extensions: [Idp(onlyUser: true)]);
        byte[] caUser = Crl(h.Ca, extensions: [Idp(onlyUser: true)]);
        byte[] caCa = Crl(h.Ca, extensions: [Idp(onlyCa: true)]);
        Assert.True(h.Judge([caUser, rootCa]).Status == 0);
        Verdict wrongForCa = h.Judge([caUser, rootUser]);
        Assert.True(wrongForCa is { Status: -1, Error: Unknown, Index: 1, Reason: WhyScope }, wrongForCa.ToString());
        Verdict wrongForLeaf = h.Judge([caCa, rootCa]);
        Assert.True(wrongForLeaf is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, wrongForLeaf.ToString());
    }

    /// <summary>
    /// 6.3.3's last step: a certificate without cRLDistributionPoints is judged by its issuer's CRLs as by a point
    /// named by its issuer (and issuerAltName) - a CRL whose issuing distribution point names the issuer's DN covers
    /// it, one naming another point does not.
    /// </summary>
    [Fact]
    public void JudgesByTheIssuersOwnNameWithoutDistributionPoints()
    {
        using var h = new Hierarchy();
        byte[] named = Crl(h.Ca, extensions: [Idp(fullName: [Gn.Directory("CN=Revocation CA")])]);
        byte[] other = Crl(h.Ca, extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/other.crl")])]);
        Assert.True(h.Judge([named, h.RootCrl()]).Status == 0);
        Verdict v = h.Judge([other, h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, v.ToString());
    }

    /// <summary>
    /// nameRelativeToCRLIssuer (4.2.1.13): a point's RDN completes the CRL issuer's name - the CRL's issuing
    /// distribution point meets it written whole (a directoryName) or relative too; another RDN does not.
    /// </summary>
    [Fact]
    public void CompletesRelativeNamesUnderTheCrlIssuer()
    {
        using var h = new Hierarchy(leafExtensions: [DistributionPoints(new Point(Relative: "CN=Partition 7"))]);
        // (.NET's string form names the RDNs from the last: the CA's name, Partition 7's RDN after it)
        byte[] whole = Crl(h.Ca, extensions: [Idp(fullName: [Gn.Directory("CN=Partition 7, CN=Revocation CA")])]);
        byte[] relative = Crl(h.Ca, extensions: [Idp(relative: "CN=Partition 7")]);
        byte[] another = Crl(h.Ca, extensions: [Idp(relative: "CN=Partition 8")]);
        Assert.True(h.Judge([whole, h.RootCrl()]).Status == 0, "whole");
        Assert.True(h.Judge([relative, h.RootCrl()]).Status == 0, "relative");
        Verdict v = h.Judge([another, h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, v.ToString());
    }

    // ---- indirect CRLs (6.3.3 (b)(1), 5.3.3) ------------------------------------------------------------

    /// <summary>
    /// An indirect CRL: the leaf's point names the root as its cRLIssuer; the root's indirect CRL lists the leaf
    /// under a certificateIssuer of the CA's name - REVOKED, the root's key (the path's anchor) verifying it; an entry
    /// naming no certificate issuer is the root's own. Without indirectCRL the CRL does not serve the point; a
    /// cRLIssuer that is neither a CA of the path nor the anchor cannot be authenticated (WHY_ISSUER).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.3.3-p25", "RFC5280-8-p16#2", "RFC10007-3-3.1", "RFC10007-4-3.1")]
    public void AuthenticatesIndirectCrlsOfThePath()
    {
        Gn[] root = [Gn.Directory("CN=Revocation Root")];
        using var h = new Hierarchy(leafExtensions: [DistributionPoints(new Point(CrlIssuer: root))]);
        byte[] listing = Crl(h.Root, [Entry([0x01]), Entry(h.Leaf, 1, [CertificateIssuer([Gn.Directory("CN=Revocation CA")])])],
            extensions: [Idp(indirect: true)]);
        Verdict revoked = h.Judge([listing], EndEntity);
        Assert.True(revoked is { Status: -1, Error: Revoked, Index: 0, Reason: 1 }, revoked.ToString());
        byte[] clean = Crl(h.Root, [Entry(h.Leaf, 1)], extensions: [Idp(indirect: true)]);
        Assert.True(h.Judge([clean], EndEntity).Status == 0, "an entry naming no certificate issuer is the CRL issuer's");
        byte[] direct = Crl(h.Root, extensions: [Idp(onlyUser: true)]);
        Verdict notIndirect = h.Judge([direct], EndEntity);
        Assert.True(notIndirect is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, notIndirect.ToString());
        using var outsider = new Hierarchy(leafExtensions: [DistributionPoints(new Point(CrlIssuer: [Gn.Directory("CN=Outside Signer")]))]);
        Verdict unknown = outsider.Judge([outsider.RootCrl()], EndEntity);
        Assert.True(unknown is { Status: -1, Error: Unknown, Index: 0, Reason: WhyIssuer }, unknown.ToString());
    }

    // ---- delta CRLs (6.3.3 (c), (h), (i); 5.2.4) --------------------------------------------------------

    /// <summary>
    /// A current delta CRL of the complete CRL's scope is searched first: a revocation since the base revokes; a hold
    /// on the base released by the delta (removeFromCRL) is no revocation (6.3.3 (k)); a delta that cannot update the
    /// base - its base number above the complete CRL's, its own number not above it, stale, of another scope or
    /// authority key, signed by another key - is passed over, the complete CRL's answer standing.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5.2.4-p23#1", "RFC5280-5.2.4-p7", "RFC5280-5.2.4-p4#4")]
    public void AppliesDeltaCrls()
    {
        using var h = new Hierarchy();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] base10 = Crl(h.Ca, number: 10);
        byte[] held10 = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 10);
        byte[] revokedSince = Crl(h.Ca, [Entry(h.Leaf, 1)], number: 11, extensions: [Delta(10)]);
        byte[] released = Crl(h.Ca, [Entry(h.Leaf, 8)], number: 11, extensions: [Delta(10)]);
        Verdict r = h.Judge([base10, revokedSince, h.RootCrl()]);
        Assert.True(r is { Status: -1, Error: Revoked, Index: 0, Reason: 1 }, r.ToString());
        Assert.True(h.Judge([held10, released, h.RootCrl()]).Status == 0, "released from hold");
        Verdict held = h.Judge([held10, h.RootCrl()]);
        Assert.True(held is { Status: -1, Error: Revoked, Reason: 6 }, held.ToString());
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[][] unusable =
        [
            Crl(h.Ca, [Entry(h.Leaf, 1)], number: 12, extensions: [Delta(11)]),
            Crl(h.Ca, [Entry(h.Leaf, 1)], number: 10, extensions: [Delta(9)]),
            Crl(h.Ca, [Entry(h.Leaf, 1)], number: 11, extensions: [Delta(10)], thisUpdate: now.AddDays(-9), nextUpdate: now.AddDays(-1)),
            Crl(h.Ca, [Entry(h.Leaf, 1)], number: 11, extensions: [Delta(10), Idp(onlyUser: true)]),
            Crl(h.Ca, [Entry(h.Leaf, 1)], number: 11, extensions: [Delta(10)], aki: false),
            Crl(h.Ca, [Entry(h.Leaf, 1)], number: 11, extensions: [Delta(10)], key: other),
        ];
        string[] why = ["base above the complete's", "not after the complete", "stale", "another scope", "another authority key",
            "another key"];
        for (int i = 0; i < unusable.Length; i++)
        {
            Verdict v = h.Judge([base10, unusable[i], h.RootCrl()]);
            Assert.True(v.Status == 0, $"{why[i]}: {v}");
        }
    }

    /// <summary>Of two current deltas of one scope, the latest thisUpdate is the current one (5.2.4: SHOULD) - the
    /// earlier one's hold is released by the later one's removeFromCRL; and a newest delta its key did not sign gives
    /// way to the next newest.</summary>
    [Fact]
    [Requirement("RFC5280-5.2.4-p23#3")]
    public void TakesTheLatestDelta()
    {
        using var h = new Hierarchy();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] base10 = Crl(h.Ca, number: 10);
        byte[] earlier = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 11, extensions: [Delta(10)], thisUpdate: now.AddDays(-2));
        byte[] later = Crl(h.Ca, [Entry(h.Leaf, 8)], number: 12, extensions: [Delta(10)], thisUpdate: now.AddDays(-1));
        Assert.True(h.Judge([base10, later, earlier, h.RootCrl()]).Status == 0, "the later delta releases the hold");
        Verdict v = h.Judge([base10, earlier, h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Revoked, Reason: 6 }, v.ToString());
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] forged = Crl(h.Ca, [Entry(h.Leaf, 8)], number: 13, extensions: [Delta(10)], thisUpdate: now, key: other);
        Verdict f = h.Judge([base10, earlier, forged, h.RootCrl()]);
        Assert.True(f is { Status: -1, Error: Revoked, Reason: 6 }, f.ToString());
    }

    // ---- many CRLs of one issuer: the answer whatever the order they were added in -----------------------

    /// <summary>
    /// Every complete CRL of the issuer is searched for the certificate before any says UNREVOKED: a newer current CRL's
    /// revocation stands though an older current CRL listing nothing was added after it (a cache refilled, or an older
    /// CRL an attacker replays while it is still current), and a stale CRL's revocation stands beside a current CRL that
    /// no longer lists the certificate - in either order of adding.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.3-p1")]
    public void FindsAListingWhateverOrderTheCrlsWereAddedIn()
    {
        using var h = new Hierarchy();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] older = Crl(h.Ca, number: 1, thisUpdate: now.AddDays(-2));
        byte[] newer = Crl(h.Ca, [Entry(h.Leaf, 1)], number: 2, thisUpdate: now.AddDays(-1));
        foreach (byte[][] crls in new[] { new[] { older, newer }, new[] { newer, older } })
        {
            Verdict v = h.Judge([.. crls, h.RootCrl()]);
            Assert.True(v is { Status: -1, Error: Revoked, Index: 0, Reason: 1 }, v.ToString());
        }

        byte[] stale = Crl(h.Ca, [Entry(h.Leaf, 3)], number: 1, thisUpdate: now.AddDays(-30), nextUpdate: now.AddDays(-1));
        byte[] current = Crl(h.Ca, number: 2, thisUpdate: now.AddDays(-1));
        foreach (byte[][] crls in new[] { new[] { stale, current }, new[] { current, stale } })
        {
            Verdict v = h.Judge([.. crls, h.RootCrl()]);
            Assert.True(v is { Status: -1, Error: Revoked, Index: 0, Reason: 3 }, v.ToString());
        }
    }

    /// <summary>
    /// A hold is the newest current CRL's word: of two current CRLs of the scope, the later thisUpdate decides - put on
    /// hold since the older one, REVOKED (certificateHold); released since the older one listed it, valid - in either
    /// order of adding (OpenSSL's get_crl_sk takes the newest so).
    /// </summary>
    [Fact]
    public void TakesTheNewestCurrentCrlsHold()
    {
        using var h = new Hierarchy();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] olderClear = Crl(h.Ca, number: 1, thisUpdate: now.AddDays(-2));
        byte[] newerHold = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 2, thisUpdate: now.AddDays(-1));
        byte[] olderHold = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 1, thisUpdate: now.AddDays(-2));
        byte[] newerClear = Crl(h.Ca, number: 2, thisUpdate: now.AddDays(-1));
        foreach (bool newerFirst in new[] { true, false })
        {
            byte[][] held = newerFirst ? [newerHold, olderClear] : [olderClear, newerHold];
            Verdict v = h.Judge([.. held, h.RootCrl()]);
            Assert.True(v is { Status: -1, Error: Revoked, Index: 0, Reason: 6 }, $"newer added first {newerFirst}: {v}");
            byte[][] released = newerFirst ? [newerClear, olderHold] : [olderHold, newerClear];
            Verdict r = h.Judge([.. released, h.RootCrl()]);
            Assert.True(r.Status == 0, $"newer added first {newerFirst}: {r}");
        }
    }

    /// <summary>
    /// A newest current CRL that cannot answer gives way to the next newest: forged (its issuer's key did not sign it) or
    /// of another scope, the older genuine CRL's hold answers - whichever was added last; and of two of one thisUpdate,
    /// the one added last answers first.
    /// </summary>
    [Fact]
    public void FallsBackToTheNextNewestCrl()
    {
        using var h = new Hierarchy();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] genuine = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 1, thisUpdate: now.AddDays(-2));
        byte[] forged = Crl(h.Ca, number: 2, thisUpdate: now.AddDays(-1), key: other);
        byte[] otherScope = Crl(h.Ca, number: 3, thisUpdate: now.AddHours(-1), extensions: [Idp(onlyCa: true)]);
        foreach (byte[][] crls in new[] { new[] { genuine, forged, otherScope }, new[] { otherScope, forged, genuine } })
        {
            Verdict v = h.Judge([.. crls, h.RootCrl()]);
            Assert.True(v is { Status: -1, Error: Revoked, Index: 0, Reason: 6 }, v.ToString());
        }

        byte[] tieHold = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 4, thisUpdate: now.AddDays(-1));
        byte[] tieClear = Crl(h.Ca, number: 5, thisUpdate: now.AddDays(-1));
        Verdict last = h.Judge([tieClear, tieHold, h.RootCrl()]);
        Assert.True(last is { Status: -1, Error: Revoked, Reason: 6 }, last.ToString());
        Assert.True(h.Judge([tieHold, tieClear, h.RootCrl()]).Status == 0, "the clear one added last");
    }

    /// <summary>
    /// (M3 step 7d) httpasm_revocation.more_crls: two stores searched as one whose more_crls CRLs were all added after
    /// its crls ones - of two current CRLs of one thisUpdate, more_crls's answers first, wherever the two stores' rooms
    /// lie (more_crls's above crls's, then below: the walk ranks a record by its store before its address, an address
    /// alone would rank by where the allocator put the rooms); a hold there revokes, a clear there clears. Every other
    /// revocation case runs split between the stores too (Pki.Validate's differential).
    /// </summary>
    [Fact]
    public void CountsTheSecondStoresCrlsAsAddedLast()
    {
        Platform.RequireLinuxX64();
        using var h = new Hierarchy();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] tieHold = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 4, thisUpdate: now.AddDays(-1));
        byte[] tieClear = Crl(h.Ca, number: 5, thisUpdate: now.AddDays(-1));
        byte[] root = h.RootCrl();
        foreach (bool moreAbove in new[] { true, false })
        {
            Verdict cleared = JudgeInTwo(h, [tieHold, root], [tieClear], moreAbove);
            Assert.True(cleared.Status == 0, $"more_crls above crls: {moreAbove}: {cleared}");
            Verdict held = JudgeInTwo(h, [tieClear, root], [tieHold], moreAbove);
            Assert.True(held is { Status: -1, Error: Revoked, Index: 0, Reason: 6 }, $"more_crls above crls: {moreAbove}: {held}");
        }
    }

    /// <summary>Judges the hierarchy's path with its CRLs in two stores whose rooms are the two halves of one block -
    /// more_crls's the upper half or the lower - the stores put into the revocation block by its Block hook.</summary>
    /// <param name="h">The hierarchy.</param>
    /// <param name="crls">crls's CRLs, added in order.</param>
    /// <param name="more">more_crls's CRLs, added in order.</param>
    /// <param name="moreAbove">Whether more_crls's room is the upper half.</param>
    /// <returns>The verdict.</returns>
    private static unsafe Verdict JudgeInTwo(Hierarchy h, byte[][] crls, byte[][] more, bool moreAbove)
    {
        const int Room = 256 << 10;
        byte* block = (byte*)NativeMemory.AlignedAlloc(2 * Room, 64);
        var stores = (CrlStore*)NativeMemory.AllocZeroed((nuint)(2 * sizeof(CrlStore)));
        try
        {
            Assert.Equal(0, Native.CrlStoreInit(&stores[0], moreAbove ? block : block + Room, Room));
            Assert.Equal(0, Native.CrlStoreInit(&stores[1], moreAbove ? block + Room : block, Room));
            foreach ((byte[][] list, int store) in new[] { (crls, 0), (more, 1) })
            {
                foreach (byte[] crl in list)
                {
                    fixed (byte* d = crl)
                    {
                        Assert.Equal(1, Native.CrlStoreAdd(&stores[store], d, (nuint)crl.Length));
                    }
                }
            }

            // (an integer captured, the pointers made inside: a lambda takes no pointer-typed local)
            nint both = (nint)stores;
            return Pki.Validate(h.Root.Der, [h.Leaf.Der, h.Ca.Der], revocation: new RevocationSpec([],
                Block: (ref Revocation r) => { r.Crls = (CrlStore*)both; r.MoreCrls = (CrlStore*)both + 1; }));
        }
        finally
        {
            NativeMemory.Free(stores);
            NativeMemory.AlignedFree(block);
        }
    }

    /// <summary>A complete CRL is never taken for a delta (5.2.4: a delta carries deltaCRLIndicator): of two complete CRLs
    /// whose numbers disagree with their times, the later thisUpdate answers alone - the other's hold updates nothing,
    /// though its number is above.</summary>
    [Fact]
    public void TakesNoCompleteCrlForADelta()
    {
        using var h = new Hierarchy();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] newer = Crl(h.Ca, number: 1, thisUpdate: now.AddDays(-1));
        byte[] higher = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 2, thisUpdate: now.AddDays(-2));
        Assert.True(h.Judge([higher, newer, h.RootCrl()]).Status == 0, "the newer added last");
        Assert.True(h.Judge([newer, higher, h.RootCrl()]).Status == 0, "the newer added first");
    }

    /// <summary>
    /// A CRL whose reasons an earlier point covered adds nothing (6.3.3 (e)) - neither its refusal (under
    /// HTTPASM_PATH_STRICT, a profile-breaking one) nor its freshness (a stale one) is why the status is undetermined:
    /// the reasons no CRL covers are (WHY_SCOPE).
    /// </summary>
    [Fact]
    public void KeepsNoReasonOfCrlsCoveringNothingNew()
    {
        int first = KeyCompromise | CaCompromise;
        using Cert root = Pki.Root("CN=Covered Root", Pki.SubjectKeyId([3, 3]));
        using Cert ca = root.Issue("CN=Covered CA", [.. Pki.CaExtensions(), Pki.SubjectKeyId([4, 4]), Pki.AuthorityKeyId([3, 3])]);
        using Cert leaf = ca.IssueLeaf("CN=Covered Leaf", Pki.AuthorityKeyId([4, 4]), DistributionPoints(
            new Point(FullName: [Gn.Uri("http://crl.example.com/a.crl")], Reasons: first),
            new Point(FullName: [Gn.Uri("http://crl.example.com/b.crl")], Reasons: first)));
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] a = Crl(ca, extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/a.crl")])]);
        byte[] bare = Crl(ca, number: 2, aki: false, extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/b.crl")])]);
        byte[] stale = Crl(ca, number: 3, extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/b.crl")])],
            thisUpdate: now.AddDays(-9), nextUpdate: now.AddDays(-1));
        Verdict v = Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: 16, revocation: new RevocationSpec([a, bare, stale, Crl(root)]));
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, v.ToString());
    }

    // ---- the profile, algorithms, the anchor as given --------------------------------------------------

    /// <summary>A CRL that breaks a tolerable MUST of RFC 5280 5 (no authorityKeyIdentifier: 5.2.1) is consulted,
    /// but not under HTTPASM_PATH_STRICT: WHY_PROFILE.</summary>
    [Fact]
    [Requirement("RFC5280-5.2.1-p2#1")]
    public void PassesOverProfileBreakingCrlsUnderStrict()
    {
        using Cert root = Pki.Root("CN=Strict Root", Pki.SubjectKeyId([9, 9, 9, 9]));
        using Cert ca = root.Issue("CN=Strict CA", [.. Pki.CaExtensions(), Pki.SubjectKeyId([1, 2, 3, 4]), Pki.AuthorityKeyId([9, 9, 9, 9])]);
        using Cert leaf = ca.IssueLeaf("CN=Strict Leaf", Pki.AuthorityKeyId([1, 2, 3, 4]));
        byte[] noAki = Crl(ca, aki: false);
        byte[] rootCrl = Crl(root);
        Verdict loose = Pki.Validate(root.Der, [leaf.Der, ca.Der], revocation: new RevocationSpec([noAki, rootCrl]));
        Assert.True(loose.Status == 0, loose.ToString());
        Verdict strict = Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: 16, revocation: new RevocationSpec([noAki, rootCrl]));
        Assert.True(strict is { Status: -1, Error: Unknown, Index: 0, Reason: WhyProfile }, strict.ToString());
    }

    /// <summary>A CRL signed under SHA-1 is not verified (RFC 9155's refusal, certsig.asm's -4): WHY_ALGORITHM.</summary>
    [Fact]
    public void RefusesSha1SignedCrls()
    {
        using var h = new Hierarchy();
        byte[] ecdsaSha1 = [0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
        byte[] crl = CrlFactory.Make(new CrlShape
        {
            Issuer = h.Ca.Name.RawData,
            Entries = null,
            Extensions = [AuthorityKeyId(KeyId(h.Ca)), CrlNumber(1)],
            ThisUpdate = ThisUpdate,
            NextUpdate = NextUpdate,
            Algorithm = ecdsaSha1,
            Hash = HashAlgorithmName.SHA1,
            Key = h.Ca.Key,
        });
        Verdict v = h.Judge([crl, h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyAlgorithm }, v.ToString());
    }

    /// <summary>
    /// A CRL's signature is verified over the digest the store made when it added the CRL (7a's lever: no validation
    /// hashes the list again): the CA's CRLs under ecdsa-with-SHA256, -SHA384 and -SHA512 each validate, and their
    /// forged twins (another key) are WHY_SIGNATURE; and the digest is what is verified - one octet of the record's
    /// digest changed after the add, the CA's authentic CRL fails its signature (WHY_SIGNATURE) while the root's
    /// untouched CRL still serves the CA.
    /// </summary>
    [Fact]
    public void VerifiesEachCrlByTheDigestMadeWhenAdded()
    {
        using var h = new Hierarchy();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        foreach (HashAlgorithmName hash in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            byte[] algorithm = X509SignatureGenerator.CreateForECDsa(h.Ca.Key).GetSignatureAlgorithmIdentifier(hash);
            byte[] Signed(ECDsa key) => CrlFactory.Make(new CrlShape
            {
                Issuer = h.Ca.Name.RawData,
                Entries = null,
                Extensions = [AuthorityKeyId(KeyId(h.Ca)), CrlNumber(1)],
                ThisUpdate = ThisUpdate,
                NextUpdate = NextUpdate,
                Algorithm = algorithm,
                Hash = hash,
                Key = key,
            });
            Verdict v = h.Judge([Signed(h.Ca.Key), h.RootCrl()]);
            Assert.True(v.Status == 0, $"{hash.Name}: {v}");
            Verdict forged = h.Judge([Signed(other), h.RootCrl()]);
            Assert.True(forged is { Status: -1, Error: Unknown, Index: 0, Reason: WhySignature }, $"{hash.Name}: {forged}");
        }

        // the digest is what is verified: one octet of the CA's CRL's (record 0) changed after the add
        static unsafe void Spoil(NativeCrlStore store)
        {
            CrlRecord* record = Native.CrlStoreRecord(store.Store, 0);
            Assert.Equal(3u, record->DigestHash);
            record->Digest[0] ^= 1;
        }

        Verdict spoiled = Pki.Validate(h.Root.Der, [h.Leaf.Der, h.Ca.Der], revocation: new RevocationSpec([Crl(h.Ca), h.RootCrl()], Tamper: Spoil));
        Assert.True(spoiled is { Status: -1, Error: Unknown, Index: 0, Reason: WhySignature }, spoiled.ToString());
    }

    /// <summary>An anchor taken as given (HTTPASM_PATH_ANCHOR_AS_GIVEN) is its name and key alone: RFC 10007's keyUsage
    /// is not judged on it - a root without keyUsage signs the CA's CRL then, and not otherwise.</summary>
    [Fact]
    public void JudgesNoKeyUsageOnAnAnchorAsGiven()
    {
        using Cert root = Pki.SelfSigned("CN=Bare Root", [Pki.BasicConstraints(true)]);
        using Cert ca = root.IssueCa("CN=Bare CA");
        using Cert leaf = ca.IssueLeaf("CN=Bare Leaf");
        byte[][] crls = [Crl(ca), Crl(root)];
        Verdict judged = Pki.Validate(root.Der, [leaf.Der, ca.Der], revocation: new RevocationSpec(crls));
        Assert.True(judged is { Status: -1, Error: Unknown, Index: 1, Reason: WhyKeyUsage }, judged.ToString());
        Verdict given = Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: 8, revocation: new RevocationSpec(crls));
        Assert.True(given.Status == 0, given.ToString());
    }

    // ---- path building ---------------------------------------------------------------------------------

    /// <summary>
    /// Path building takes revocation as part of each path's validity: with two CAs of one name and key (a reissued
    /// intermediate), the revoked one is passed over for the other; with both revoked, REVOKED - the reason carried
    /// through httpasm_chain_verify's answer.
    /// </summary>
    [Fact]
    public void BuildsAroundARevokedIntermediate()
    {
        using Cert root = Pki.Root("CN=Building Root");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert caOld = root.Issue("CN=Building CA", Pki.CaExtensions(), key: key);
        using Cert caNew = root.Issue("CN=Building CA", Pki.CaExtensions(), key: key);
        using Cert leaf = caOld.IssueLeaf("CN=Building Leaf");
        byte[] caCrl = Crl(caOld);
        byte[] oneRevoked = Crl(root, [Entry(caOld, 5)]);
        Built built = Pki.Build([root.Der], [leaf.Der, caOld.Der, caNew.Der], revocation: new RevocationSpec([caCrl, oneRevoked]));
        Assert.True(built.Status == 0 && built.Path == "0 2", built.ToString());
        byte[] bothRevoked = Crl(root, [Entry(caOld, 5), Entry(caNew, 3)], number: 2);
        Built none = Pki.Build([root.Der], [leaf.Der, caOld.Der, caNew.Der], revocation: new RevocationSpec([caCrl, bothRevoked]));
        Assert.True(none is { Status: -1, Error: Revoked }, none.ToString());
        Assert.True(none.Reason is 5 or 3, none.ToString());
    }

    /// <summary>A GeneralName from a test's short form: "uri:", "dn:", "dns:", "mail:", "ip:", "oid:", and
    /// "other:TYPE|VALUE" (an otherName of a UTF8String).</summary>
    /// <param name="text">The form and the name.</param>
    /// <returns>The name.</returns>
    /// <exception cref="ArgumentException">A form this helper does not know.</exception>
    private static Gn Name(string text) => text.Split(':', 2) switch
    {
        ["uri", string v] => Gn.Uri(v),
        ["dn", string v] => Gn.Directory(v),
        ["dns", string v] => Gn.Dns(v),
        ["mail", string v] => Gn.Email(v),
        ["ip", string v] => Gn.Ip(v),
        ["oid", string v] => Gn.Registered(v),
        ["other", string v] => Gn.Other(v.Split('|')[0], v.Split('|')[1]),
        _ => throw new ArgumentException($"no such name form: {text}", nameof(text)),
    };

    // ---- the fuzzer's seeds ----------------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes tests/fuzz/revocation.c's seeds into the folder HTTPASM_REVOCATION_SEEDS names - run by name
    /// only (explicit). Each seed: an options octet (bit 0 END_ENTITY, bit 1 SOFT, bit 2 ANCHOR_AS_GIVEN, bit 3 STRICT,
    /// bits 4-7 the CRLs' count), then items (2 octets of length, then a TBSCertificate or a TBSCertList): the anchor,
    /// the path (the end entity first), the CRLs last - every item carrying or signed for the harness's fixed Ed25519
    /// key (RFC 8032's seed 01 02 ... 20), which signs them all. Direct CRLs, listings, holds, partitions by reasons and
    /// distribution point, a delta, an indirect CRL, a relative name, a stale CRL, a CRL STRICT passes over. The items
    /// are the same on every run: writing the seeds again changes no committed one.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_REVOCATION_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public unsafe void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_REVOCATION_SEEDS")
            ?? throw new InvalidOperationException("HTTPASM_REVOCATION_SEEDS: the seeds' folder");
        Directory.CreateDirectory(folder);
        byte[] publicKey = new byte[32], seed = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
        fixed (byte* pub = publicKey, s = seed)
        {
            Native.Ed25519PublicKey(pub, s);
        }

        byte[] ed25519 = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
        int n = 0;
        void Seed(int options, int crls, params byte[][] items) => File.WriteAllBytes(Path.Combine(folder, $"seed-{n++:D3}"),
            [(byte)(options | (crls << 4)), .. items.SelectMany(t => (byte[])[(byte)(t.Length >> 8), (byte)t.Length, .. t])]);
        byte[] Tbs(string subject, string issuer, params X509Extension[] extensions) => PathTests.FuzzTbs(publicKey, subject, issuer, extensions);
        byte[] Serial(string subject, string issuer) =>
            Pki.Der(w => w.WriteInteger(BitConverter.ToInt32(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(subject + "|" + issuer))) & 0x7FFFFFFF))[2..];
        byte[] CrlTbs(string issuer, IReadOnlyList<CrlEntrySpec>? entries = null, long number = 1, DateTimeOffset? thisUpdate = null,
            DateTimeOffset? nextUpdate = null, IReadOnlyList<CertificateFactory.Extension>? more = null, bool aki = true) =>
            CrlFactory.Tbs(new CrlShape
            {
                Algorithm = ed25519,
                Issuer = new X500DistinguishedName(issuer).RawData,
                ThisUpdate = thisUpdate ?? ThisUpdate,
                NextUpdate = nextUpdate ?? NextUpdate,
                Entries = entries is { Count: > 0 } ? entries : null,
                Extensions = [.. aki ? [AuthorityKeyId([1, 2, 3, 4])] : Array.Empty<CertificateFactory.Extension>(), CrlNumber(number),
                    .. more ?? []],
            });
        X509Extension[] ca = Pki.CaExtensions();
        byte[] root = Tbs("CN=Fuzz Root", "CN=Fuzz Root", ca);
        byte[] leaf = Tbs("CN=leaf", "CN=Fuzz Root");
        byte[] leafSerial = Serial("CN=leaf", "CN=Fuzz Root");
        // direct: clean, revoked, on hold, released (removeFromCRL in a complete CRL)
        Seed(0, 1, root, leaf, CrlTbs("CN=Fuzz Root"));
        Seed(0, 1, root, leaf, CrlTbs("CN=Fuzz Root", [Entry(leafSerial, 1), Entry([0x05], 4)]));
        Seed(0, 1, root, leaf, CrlTbs("CN=Fuzz Root", [Entry(leafSerial, 6)]));
        Seed(2, 1, root, leaf, CrlTbs("CN=Fuzz Root", [Entry(leafSerial, 8)]));
        // a CA between: its CRL and the root's (a CA-only scope)
        byte[] caLeaf = Tbs("CN=leaf", "CN=CA");
        byte[] caCert = Tbs("CN=CA", "CN=Fuzz Root", ca);
        Seed(0, 2, root, caLeaf, caCert, CrlTbs("CN=CA"), CrlTbs("CN=Fuzz Root", more: [Idp(onlyCa: true)]));
        Seed(1, 1, root, caLeaf, caCert, CrlTbs("CN=CA", [Entry(Serial("CN=leaf", "CN=CA"), 2)], more: [Idp(onlyUser: true)]));
        // partitions: two points of the leaf by reasons and URI, the two CRLs naming them
        int first = KeyCompromise | CaCompromise, rest = AllReasons & ~first;
        byte[] parted = Tbs("CN=leaf", "CN=Fuzz Root", DistributionPoints(
            new Point(FullName: [Gn.Uri("http://crl.example.com/keys.crl")], Reasons: first),
            new Point(FullName: [Gn.Uri("http://crl.example.com/rest.crl")], Reasons: rest)));
        Seed(0, 2, root, parted, CrlTbs("CN=Fuzz Root", more: [Idp(fullName: [Gn.Uri("HTTP://crl.example.com/keys.crl")], reasons: first)]),
            CrlTbs("CN=Fuzz Root", number: 2, more: [Idp(fullName: [Gn.Uri("http://CRL.example.com/rest.crl")], reasons: rest)]));
        // a delta over its base, a hold released
        Seed(0, 2, root, leaf, CrlTbs("CN=Fuzz Root", [Entry(leafSerial, 6)], number: 10),
            CrlTbs("CN=Fuzz Root", [Entry(leafSerial, 8), Entry([0x07], 1)], number: 11, more: [Delta(10)]));
        // an indirect CRL of the root for the CA's leaf
        byte[] indirectLeaf = Tbs("CN=leaf", "CN=CA", DistributionPoints(new Point(CrlIssuer: [Gn.Directory("CN=Fuzz Root")])));
        Seed(1, 1, root, indirectLeaf, caCert, CrlTbs("CN=Fuzz Root",
            [Entry([0x01]), Entry(Serial("CN=leaf", "CN=CA"), 1, [CertificateIssuer([Gn.Directory("CN=CA")])])], more: [Idp(indirect: true)]));
        // a relative name, completed under the CRL issuer
        byte[] relativeLeaf = Tbs("CN=leaf", "CN=Fuzz Root", DistributionPoints(new Point(Relative: "CN=Partition 7")));
        Seed(0, 1, root, relativeLeaf, CrlTbs("CN=Fuzz Root", more: [Idp(relative: "CN=Partition 7")]));
        // stale (soft and hard), and a CRL without authorityKeyIdentifier under STRICT
        Seed(0, 1, root, leaf, CrlTbs("CN=Fuzz Root", thisUpdate: ThisUpdate.AddDays(-60), nextUpdate: ThisUpdate.AddDays(-1)));
        Seed(2, 1, root, leaf, CrlTbs("CN=Fuzz Root", thisUpdate: ThisUpdate.AddDays(-60), nextUpdate: ThisUpdate.AddDays(-1)));
        Seed(8, 1, root, leaf, CrlTbs("CN=Fuzz Root", aki: false));
        // no CRL of the issuer: another name's
        Seed(0, 1, root, leaf, CrlTbs("CN=Somebody Else"));
    }

    // ---- the reason undetermined: the most specific kept ----------------------------------------------

    /// <summary>
    /// The reason an undetermined status answers is the most specific any CRL was passed over for - the highest WHY_*
    /// value, whatever order the CRLs are met in: a CRL its issuer's key did not sign (WHY_SIGNATURE) outranks the early,
    /// stale and out-of-scope CRLs beside it, and an algorithm the library does not verify (WHY_ALGORITHM) does not lower
    /// it either. The forged CRL lists the certificate, so the listing's search meets it - and its signature - before
    /// the early and stale ones (added before it), whose lower reasons then leave the kept one as it is.
    /// </summary>
    [Fact]
    public void AnswersTheMostSpecificReason()
    {
        using var h = new Hierarchy();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] ecdsaSha1 = [0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
        byte[] sha1 = CrlFactory.Make(new CrlShape
        {
            Issuer = h.Ca.Name.RawData,
            Entries = null,
            Extensions = [AuthorityKeyId(KeyId(h.Ca)), CrlNumber(9)],
            ThisUpdate = ThisUpdate,
            NextUpdate = NextUpdate,
            Algorithm = ecdsaSha1,
            Hash = HashAlgorithmName.SHA1,
            Key = h.Ca.Key,
        });
        byte[][] crls =
        [
            sha1,
            Crl(h.Ca, number: 2, extensions: [Idp(onlyCa: true)]),                                  // scope
            Crl(h.Ca, number: 3, thisUpdate: now.AddDays(-9), nextUpdate: now.AddDays(-1)),        // stale
            Crl(h.Ca, number: 4, thisUpdate: now.AddDays(1), nextUpdate: now.AddDays(9)),          // early
            Crl(h.Ca, [Entry(h.Leaf, 1)], number: 5, key: other),                                   // signature (listing it)
            h.RootCrl(),
        ];
        Verdict v = h.Judge(crls);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhySignature }, v.ToString());
    }

    /// <summary>The reason kept when a point's CRL issuer cannot be authenticated (WHY_ISSUER), or its issuer's
    /// certificate is not certified for CRLs (WHY_KEY_USAGE), after a more specific one: still the more specific.</summary>
    [Fact]
    public void KeepsTheReasonAcrossPoints()
    {
        using Cert root = Pki.Root("CN=Points Root");
        using Cert ca = root.Issue("CN=Points CA", [Pki.BasicConstraints(true), Pki.KeyUsage(X509KeyUsageFlags.KeyCertSign)]);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // the first point: the root's indirect CRL, its signature not the root's (WHY_SIGNATURE); the second: a signer
        // outside the path (WHY_ISSUER, lower); then the issuer's own CRLs, its keyUsage without cRLSign (WHY_KEY_USAGE)
        using Cert leaf = ca.IssueLeaf("CN=Points Leaf", DistributionPoints(
            new Point(CrlIssuer: [Gn.Directory("CN=Points Root")]),
            new Point(CrlIssuer: [Gn.Directory("CN=Somebody Outside")])));
        byte[] forged = Crl(root, extensions: [Idp(indirect: true)], key: other);
        Verdict v = Pki.Validate(root.Der, [leaf.Der, ca.Der], revocation: new RevocationSpec([forged, Crl(ca)], EndEntity));
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhySignature }, v.ToString());
    }

    /// <summary>A second CRL whose signature fails after a first one's keeps the first's reason (WHY_ALGORITHM after
    /// WHY_SIGNATURE stays WHY_SIGNATURE: the higher value).</summary>
    [Fact]
    public void KeepsTheSignatureReasonOverTheAlgorithms()
    {
        using var h = new Hierarchy();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] ecdsaSha1 = [0x30, 0x09, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
        byte[] sha1 = CrlFactory.Make(new CrlShape
        {
            Issuer = h.Ca.Name.RawData,
            Extensions = [AuthorityKeyId(KeyId(h.Ca)), CrlNumber(2)],
            ThisUpdate = ThisUpdate,
            NextUpdate = NextUpdate,
            Entries = null,
            Algorithm = ecdsaSha1,
            Hash = HashAlgorithmName.SHA1,
            Key = h.Ca.Key,
        });
        Verdict v = h.Judge([sha1, Crl(h.Ca, key: other), h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhySignature }, v.ToString());
        Verdict w = h.Judge([Crl(h.Ca, key: other), Crl(h.Ca, number: 3, key: other), h.RootCrl()]);
        Assert.True(w is { Status: -1, Error: Unknown, Index: 0, Reason: WhySignature }, w.ToString());
    }

    /// <summary>A CRL whose reasons are covered already adds nothing (6.3.3 (e)): a second CRL of the same partition
    /// is passed over, the status still undetermined for the reasons no CRL covers (WHY_SCOPE).</summary>
    [Fact]
    public void PassesOverCrlsOfReasonsCoveredAlready()
    {
        int first = KeyCompromise | CaCompromise;
        using var h = new Hierarchy(leafExtensions: [DistributionPoints(
            new Point(FullName: [Gn.Uri("http://crl.example.com/keys.crl")], Reasons: first),
            new Point(FullName: [Gn.Uri("http://crl.example.com/rest.crl")], Reasons: AllReasons & ~first))]);
        byte[] a = Crl(h.Ca, extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/keys.crl")], reasons: first)]);
        // the second of the same partition is signed by another key: passed over before its signature is checked, it
        // leaves the reason the scope's (checked, it would have said WHY_SIGNATURE)
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] b = Crl(h.Ca, number: 2, extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/keys.crl")], reasons: KeyCompromise)],
            key: other);
        Verdict v = h.Judge([b, a, h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, v.ToString());
    }

    /// <summary>
    /// A point's own reasons limit what its CRLs cover (6.3.3 (d)(3)): a point of keyCompromise alone served by a CRL
    /// of every reason covers keyCompromise alone - the other reasons undetermined (WHY_SCOPE); and a CRL whose
    /// issuing distribution point names no point but onlySomeReasons, covering some reasons for every point, leaves the
    /// rest uncovered with no CRL passed over - still WHY_SCOPE, the answer's floor when reasons were covered.
    /// </summary>
    [Fact]
    public void LimitsCoverageToThePointsReasons()
    {
        using var h = new Hierarchy(leafExtensions: [DistributionPoints(new Point(FullName: [Gn.Uri("http://crl.example.com/keys.crl")],
            Reasons: KeyCompromise))]);
        byte[] every = Crl(h.Ca, extensions: [Idp(fullName: [Gn.Uri("http://crl.example.com/keys.crl")])]);
        Verdict v = h.Judge([every, h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, v.ToString());
        using var plain = new Hierarchy();
        byte[] some = Crl(plain.Ca, extensions: [Idp(reasons: KeyCompromise | CaCompromise)]);
        Verdict w = plain.Judge([some, plain.RootCrl()]);
        Assert.True(w is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, w.ToString());
    }

    // ---- issuers: v1, CAs above, names the library cannot index ----------------------------------------

    /// <summary>RFC 10007 judges a v3 CRL issuer certificate alone: a v1 anchor (no extensions to carry keyUsage)
    /// signs the CRL of its leaf, and the path validates.</summary>
    [Fact]
    [Requirement("RFC10007-4-5.1")]
    public void JudgesNoKeyUsageOnVersionOneIssuers()
    {
        using Cert root = V1Root("CN=Version One Root");
        using Cert leaf = root.IssueLeaf("CN=Version One Leaf");
        Verdict v = Pki.Validate(root.Der, [leaf.Der], revocation: new RevocationSpec([Crl(root)]));
        Assert.True(v.Status == 0, v.ToString());
        Verdict revoked = Pki.Validate(root.Der, [leaf.Der], revocation: new RevocationSpec([Crl(root, [Entry(leaf, 1)])]));
        Assert.True(revoked is { Status: -1, Error: Revoked, Index: 0, Reason: 1 }, revoked.ToString());
    }

    /// <summary>
    /// An indirect CRL's issuer may be any CA of the path above the certificate: the certificate's own issuer (its key
    /// the working key) or a CA further up (its key read again into the third key slot) - each authenticates its
    /// indirect CRL, keyUsage cRLSign judged on its own certificate.
    /// </summary>
    [Fact]
    public void AuthenticatesIndirectCrlsOfEveryCaAbove()
    {
        using Cert root = Pki.Root("CN=Indirect Root");
        using Cert ca1 = root.IssueCa("CN=Indirect CA 1");
        using Cert ca2 = ca1.IssueCa("CN=Indirect CA 2");
        foreach (Cert signer in new[] { ca1, ca2 })
        {
            using Cert leaf = ca2.IssueLeaf("CN=Indirect Leaf", DistributionPoints(new Point(CrlIssuer: [Gn.Directory(signer.Name.Name)])));
            byte[] listing = Crl(signer, [Entry(leaf, 3, [CertificateIssuer([Gn.Directory("CN=Indirect CA 2")])])],
                extensions: [Idp(indirect: true)]);
            Verdict v = Pki.Validate(root.Der, [leaf.Der, ca2.Der, ca1.Der], revocation: new RevocationSpec([listing], EndEntity));
            Assert.True(v is { Status: -1, Error: Revoked, Index: 0, Reason: 3 }, $"{signer.Name.Name}: {v}");
            byte[] clean = Crl(signer, [Entry(new byte[] { 0x01 }, 3, [CertificateIssuer([Gn.Directory("CN=Indirect CA 2")])])],
                extensions: [Idp(indirect: true)]);
            Verdict c = Pki.Validate(root.Der, [leaf.Der, ca2.Der, ca1.Der], revocation: new RevocationSpec([clean], EndEntity));
            Assert.True(c.Status == 0, $"{signer.Name.Name}: {c}");
        }
    }

    /// <summary>
    /// A point naming no distributionPoint but a cRLIssuer: the CRL's issuing distribution point must meet the
    /// cRLIssuer's names (6.3.3 (b)(2)(i)); a cRLIssuer's name of another form than directoryName names no CRL
    /// issuer and is passed over for the next.
    /// </summary>
    [Fact]
    public void MeetsCrlIssuerNamesWithoutAPointName()
    {
        Gn[] issuer = [Gn.Uri("http://not-a-name.example.com/"), Gn.Directory("CN=Revocation Root")];
        using var h = new Hierarchy(leafExtensions: [DistributionPoints(new Point(CrlIssuer: issuer))]);
        byte[] named = Crl(h.Root, extensions: [Idp(fullName: [Gn.Directory("CN=Revocation Root")], indirect: true)]);
        Assert.True(h.Judge([named], EndEntity).Status == 0);
        byte[] other = Crl(h.Root, extensions: [Idp(fullName: [Gn.Directory("CN=Another Point")], indirect: true)]);
        Verdict v = h.Judge([other], EndEntity);
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, v.ToString());
    }

    /// <summary>6.3.3's last step names the point by the certificate's issuer and its issuerAltName: a CRL whose
    /// issuing distribution point names a URI of the certificate's issuerAltName covers it.</summary>
    [Fact]
    public void MeetsTheIssuersAlternativeNames()
    {
        var issuerAltName = new X509Extension("2.5.29.18", Pki.Der(w =>
        {
            w.PushSequence();
            Gn.Uri("http://ca.example.com/").Write(w);
            w.PopSequence();
        }), false);
        using var h = new Hierarchy(leafExtensions: [issuerAltName]);
        byte[] crl = Crl(h.Ca, extensions: [Idp(fullName: [Gn.Uri("HTTP://CA.EXAMPLE.COM/")])]);
        Assert.True(h.Judge([crl, h.RootCrl()]).Status == 0);
    }

    /// <summary>An issuer whose canonical form cannot be made (65 RDNs: past the 64 httpasm_name_canonical takes) has
    /// no CRL in any store (add refuses such a CRL): its certificates' status is undetermined, WHY_NONE - and as a
    /// cRLIssuer it names no CRL either.</summary>
    [Fact]
    public void FindsNoCrlForAnIssuerOfNoCanonicalForm()
    {
        string deep = string.Join(", ", Enumerable.Range(0, 65).Select(i => $"OU=u{i}"));
        using Cert root = Pki.Root("CN=Deep Root");
        using Cert ca = root.IssueCa(deep);
        using Cert leaf = ca.IssueLeaf("CN=Deep Leaf", DistributionPoints(new Point(CrlIssuer: [Gn.Directory(deep)])));
        Verdict v = Pki.Validate(root.Der, [leaf.Der, ca.Der], revocation: new RevocationSpec([Crl(root)], EndEntity));
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyNone }, v.ToString());
    }

    // ---- names of every form, and completed names past their limits -------------------------------------

    /// <summary>
    /// The other forms' comparisons: iPAddress, registeredID and otherName by their octets (otherName's type too); an
    /// rfc822Name of a host alone without regard to case; URIs without an authority, with an authority to their end,
    /// to a query or a fragment, an IP literal left open; names of different lengths never.
    /// </summary>
    /// <param name="point">The certificate's point name (<see cref="Name"/>'s forms, and "ip:", "oid:", "other:").</param>
    /// <param name="idp">The CRL's issuing distribution point name.</param>
    /// <param name="meets">Whether they meet.</param>
    [Theory]
    [InlineData("ip:192.0.2.1", "ip:192.0.2.1", true)]
    [InlineData("ip:192.0.2.1", "ip:192.0.2.2", false)]
    [InlineData("oid:1.2.3.4", "oid:1.2.3.4", true)]
    [InlineData("oid:1.2.3.4", "oid:1.2.3.5", false)]
    [InlineData("other:1.3.6.1.5.5.7.8.9|crl@example.com", "other:1.3.6.1.5.5.7.8.9|crl@example.com", true)]
    [InlineData("other:1.3.6.1.5.5.7.8.9|crl@example.com", "other:1.3.6.1.4.1.55555.1|crl@example.com", false)]
    [InlineData("other:1.3.6.1.5.5.7.8.9|crl@example.com", "other:1.3.6.1.5.5.7.8.9|crl@example.org", false)]
    [InlineData("mail:Example.COM", "mail:example.com", true)]
    [InlineData("dns:crl.example.com", "dns:crl.example.co", false)]
    [InlineData("uri:http://crl.example.com/a", "uri:http://crl.example.com/ab", false)]
    [InlineData("uri:x:y", "uri:X:y", true)]
    [InlineData("uri:x:/y", "uri:X:/y", true)]
    [InlineData("uri:http://CRL.example.com", "uri:http://crl.example.com", true)]
    [InlineData("uri:http://CRL.example.com?q=A", "uri:http://crl.example.com?q=A", true)]
    [InlineData("uri:http://CRL.example.com?q=A", "uri:http://crl.example.com?q=a", false)]
    [InlineData("uri:http://CRL.example.com#F", "uri:http://crl.example.com#F", true)]
    [InlineData("uri:http://[2001:DB8::1", "uri:http://[2001:db8::1", true)]
    [InlineData("uri:http://user@", "uri:HTTP://user@", true)]
    public void MeetsNamesOfEveryForm(string point, string idp, bool meets) => MeetsPointNamesByRfc5280Seven(point, idp, meets);

    /// <summary>
    /// nameRelativeToCRLIssuer completed under names of every length DER writes: an issuer name past 127 octets
    /// (a long-form length), an RDN past 127 and past 255 octets (two- and three-octet lengths: a multi-valued RDN)
    /// - each meeting the same name written whole - and a completion past 8 KiB, which meets nothing (WHY_SCOPE).
    /// </summary>
    /// <param name="issuerRdns">The CA's name: this many RDNs of about 60 octets.</param>
    /// <param name="rdnValues">The point's RDN: this many attribute values of about 60 octets (in DER's order).</param>
    /// <param name="meets">Whether it meets (false: past 8 KiB).</param>
    [Theory]
    [InlineData(1, 1, true)]
    [InlineData(4, 1, true)]
    [InlineData(1, 3, true)]
    [InlineData(1, 5, true)]
    [InlineData(1, 160, false)]
    public void CompletesNamesOfEveryLength(int issuerRdns, int rdnValues, bool meets)
    {
        string caName = string.Join(", ", Enumerable.Range(0, issuerRdns).Select(i => $"OU=c{i:D3}{new string('c', 50)}"));
        string rdn = string.Join("+", Enumerable.Range(0, rdnValues).Select(i => $"OU=r{i:D3}{new string('r', 50)}"));
        using Cert root = Pki.Root("CN=Length Root");
        using Cert ca = root.IssueCa(caName);
        using Cert leaf = ca.IssueLeaf("CN=Length Leaf", DistributionPoints(new Point(Relative: rdn)));
        byte[] relative = Crl(ca, extensions: [Idp(relative: rdn)]);
        byte[] whole = Crl(ca, number: 2, extensions: [Idp(fullName: [Gn.Directory($"{rdn}, {caName}")])]);
        foreach (byte[] crl in new[] { relative, whole })
        {
            Verdict v = Pki.Validate(root.Der, [leaf.Der, ca.Der], revocation: new RevocationSpec([crl], EndEntity));
            if (meets)
            {
                Assert.True(v.Status == 0, v.ToString());
            }
            else
            {
                Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhyScope }, v.ToString());
            }
        }
    }

    // ---- deltas: numbers, scopes, ties, STRICT ------------------------------------------------------------

    /// <summary>
    /// CRL numbers compare as numbers (5.2.4 (c), (d)): leading zero octets aside (DER's one before a high bit), the
    /// longer is the larger - a complete CRL of 255 is updated by a delta of 256 on base 255 and of 0x8000 on base
    /// 128; one of an equal number is no update; a complete v1 CRL (no number) takes no delta at all.
    /// </summary>
    [Fact]
    public void ComparesCrlNumbersAsNumbers()
    {
        using var h = new Hierarchy();
        byte[] complete255 = Crl(h.Ca, number: 255);
        Verdict a = h.Judge([complete255, Crl(h.Ca, [Entry(h.Leaf, 1)], number: 256, extensions: [Delta(255)]), h.RootCrl()]);
        Assert.True(a is { Status: -1, Error: Revoked, Reason: 1 }, a.ToString());
        Verdict b = h.Judge([Crl(h.Ca, number: 0x80), Crl(h.Ca, [Entry(h.Leaf, 2)], number: 0x8000, extensions: [Delta(0x80)]), h.RootCrl()]);
        Assert.True(b is { Status: -1, Error: Revoked, Reason: 2 }, b.ToString());
        Assert.True(h.Judge([complete255, Crl(h.Ca, [Entry(h.Leaf, 1)], number: 255, extensions: [Delta(254)]), h.RootCrl()]).Status == 0,
            "a delta of the complete CRL's own number");
        Assert.True(h.Judge([complete255, Crl(h.Ca, [Entry(h.Leaf, 1)], number: 0x1_0000, extensions: [Delta(0x1_0000)]), h.RootCrl()]).Status == 0,
            "a delta whose base is above the complete CRL's number");
        byte[] v1 = CrlFactory.Make(new CrlShape { Issuer = h.Ca.Name.RawData, Version = null, Key = h.Ca.Key, Entries = null,
            ThisUpdate = ThisUpdate, NextUpdate = NextUpdate });
        Assert.True(h.Judge([v1, Crl(h.Ca, [Entry(h.Leaf, 1)], number: 2, extensions: [Delta(0)]), h.RootCrl()]).Status == 0,
            "a v1 complete CRL takes no delta");
        // nor one of its very scope - a delta without authorityKeyIdentifier either, as the v1 CRL has none: its missing
        // number alone keeps the delta out (base 0 would otherwise meet it)
        Assert.True(h.Judge([v1, Crl(h.Ca, [Entry(h.Leaf, 1)], number: 2, extensions: [Delta(0)], aki: false), h.RootCrl()]).Status == 0,
            "a v1 complete CRL takes no delta of its scope");
    }

    /// <summary>
    /// A delta's scope is its complete CRL's (5.2.4 (b)): issuing distribution points of the same fields in both - the
    /// delta applies; another BOOLEAN, other reasons, another name form or name - it does not; and the authority key
    /// identifiers alike - another authorityCertIssuer or serial and it does not.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-5-p7#2", "RFC5280-5.2.4-p4#1", "RFC5280-5.2.4-p4#2", "RFC5280-5.2.4-p4#3", "RFC5280-5.2.6-p3")]
    public void HoldsDeltasToTheCompleteCrlsScope()
    {
        int first = KeyCompromise | CaCompromise;
        using var h = new Hierarchy(leafExtensions: [DistributionPoints(new Point(FullName: [Gn.Uri("http://crl.example.com/a.crl")]))]);
        CertificateFactory.Extension Scope(bool onlyUser = true, int? reasons = null, string uri = "http://crl.example.com/a.crl", string? relative = null) =>
            relative is null ? Idp(fullName: [Gn.Uri(uri)], onlyUser: onlyUser, reasons: reasons) : Idp(relative: relative, onlyUser: onlyUser, reasons: reasons);
        byte[] complete = Crl(h.Ca, number: 10, extensions: [Scope()]);
        byte[] Delta11(CertificateFactory.Extension scope) => Crl(h.Ca, [Entry(h.Leaf, 1)], number: 11, extensions: [Delta(10), scope]);
        Verdict same = h.Judge([complete, Delta11(Scope()), h.RootCrl()]);
        Assert.True(same is { Status: -1, Error: Revoked, Reason: 1 }, same.ToString());
        foreach (CertificateFactory.Extension other in new[]
        {
            Scope(onlyUser: false), Scope(reasons: first), Scope(uri: "http://crl.example.com/b.crl"), Scope(relative: "CN=x"),
        })
        {
            Verdict v = h.Judge([complete, Delta11(other), h.RootCrl()]);
            Assert.True(v.Status == 0, v.ToString());
        }

        // an issuing distribution point in the complete CRL alone: no update of it
        byte[] noScope = Crl(h.Ca, [Entry(h.Leaf, 1)], number: 11, extensions: [Delta(10)]);
        Assert.True(h.Judge([complete, noScope, h.RootCrl()]).Status == 0, "a delta without the complete CRL's IDP");

        byte[] Aki(byte[] keyId, Gn? certIssuer, byte[]? serial) => Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteOctetString(keyId, new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0));
            if (certIssuer is { } gn)
            {
                var tag = new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 1, true);
                w.PushSequence(tag);
                gn.Write(w);
                w.PopSequence(tag);
                w.WriteInteger(serial!, new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 2));
            }

            w.PopSequence();
        });
        byte[] id = KeyId(h.Ca);
        byte[] full = Crl(h.Ca, number: 10, aki: false, extensions: [new("2.5.29.35", false, Aki(id, Gn.Directory("CN=Revocation Root"), [0x05]))]);
        byte[] DeltaAki(byte[] aki) => Crl(h.Ca, [Entry(h.Leaf, 1)], number: 11, aki: false, extensions: [new("2.5.29.35", false, aki), Delta(10)]);
        Verdict alike = h.Judge([full, DeltaAki(Aki(id, Gn.Directory("CN=Revocation Root"), [0x05])), h.RootCrl()]);
        Assert.True(alike is { Status: -1, Error: Revoked }, alike.ToString());
        Assert.True(h.Judge([full, DeltaAki(Aki(id, Gn.Directory("CN=Another Root"), [0x05])), h.RootCrl()]).Status == 0, "another authorityCertIssuer");
        Assert.True(h.Judge([full, DeltaAki(Aki(id, Gn.Directory("CN=Revocation Root"), [0x06])), h.RootCrl()]).Status == 0, "another serial");
        Assert.True(h.Judge([full, DeltaAki(Aki([.. id, 0x00], null, null)), h.RootCrl()]).Status == 0, "another key identifier");
    }

    /// <summary>
    /// Which delta is current: one whose thisUpdate is after the time is not yet (passed over); of two of the same
    /// thisUpdate, the one added later (the store's newest) is taken, and when its key is not the complete CRL's the
    /// other one is - and under HTTPASM_PATH_STRICT a delta that breaks the profile is no candidate.
    /// </summary>
    [Fact]
    public void ChoosesTheCurrentDelta()
    {
        using var h = new Hierarchy();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] complete = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 10);
        byte[] early = Crl(h.Ca, [Entry(h.Leaf, 8)], number: 12, extensions: [Delta(10)], thisUpdate: now.AddDays(1), nextUpdate: now.AddDays(9));
        Verdict e = h.Judge([complete, early, h.RootCrl()]);
        Assert.True(e is { Status: -1, Error: Revoked, Reason: 6 }, e.ToString());
        DateTimeOffset at = now.AddDays(-1);
        byte[] releases = Crl(h.Ca, [Entry(h.Leaf, 8)], number: 11, extensions: [Delta(10)], thisUpdate: at);
        byte[] keeps = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 11, extensions: [Delta(10)], thisUpdate: at, nextUpdate: NextUpdate.AddDays(1));
        Assert.True(h.Judge([complete, keeps, releases, h.RootCrl()]).Status == 0, "the later added of a tie: released");
        Verdict tie = h.Judge([complete, releases, keeps, h.RootCrl()]);
        Assert.True(tie is { Status: -1, Error: Revoked, Reason: 6 }, tie.ToString());
        byte[] forgedTie = Crl(h.Ca, [Entry(h.Leaf, 6)], number: 11, extensions: [Delta(10)], thisUpdate: at, key: other);
        Assert.True(h.Judge([complete, releases, forgedTie, h.RootCrl()]).Status == 0, "a forged newest gives way to its tie");
        Assert.True(h.Judge([complete, early, releases, h.RootCrl()]).Status == 0, "an early delta is no candidate, a current one is");
        // STRICT: a delta without authorityKeyIdentifier is no candidate (the complete CRL's hold stands)
        using Cert root = Pki.Root("CN=Strict Delta Root", Pki.SubjectKeyId([7, 7]));
        using Cert ca = root.Issue("CN=Strict Delta CA", [.. Pki.CaExtensions(), Pki.SubjectKeyId([8, 8]), Pki.AuthorityKeyId([7, 7])]);
        using Cert leaf = ca.IssueLeaf("CN=Strict Delta Leaf", Pki.AuthorityKeyId([8, 8]));
        byte[] held = Crl(ca, [Entry(leaf, 6)], number: 10);
        byte[] bare = Crl(ca, [Entry(leaf, 8)], number: 11, extensions: [Delta(10)], aki: false);
        Verdict strict = Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: 16, revocation: new RevocationSpec([held, bare, Crl(root)]));
        Assert.True(strict is { Status: -1, Error: Revoked, Reason: 6 }, strict.ToString());
        byte[] good = Crl(ca, [Entry(leaf, 8)], number: 11, extensions: [Delta(10)]);
        Verdict conforming = Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: 16, revocation: new RevocationSpec([held, good, Crl(root)]));
        Assert.True(conforming.Status == 0, conforming.ToString());
        // a delta of the complete CRL's very scope (its authority key identifier too) that breaks the profile otherwise -
        // its deltaCRLIndicator not critical (5.2.4: MUST be): STRICT alone keeps it out, and without STRICT it releases
        byte[] lax = Crl(ca, [Entry(leaf, 8)], number: 11, extensions: [Delta(10, critical: false)]);
        Verdict laxStrict = Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: 16, revocation: new RevocationSpec([held, lax, Crl(root)]));
        Assert.True(laxStrict is { Status: -1, Error: Revoked, Reason: 6 }, laxStrict.ToString());
        Verdict laxLoose = Pki.Validate(root.Der, [leaf.Der, ca.Der], revocation: new RevocationSpec([held, lax, Crl(root)]));
        Assert.True(laxLoose.Status == 0, laxLoose.ToString());
    }

    /// <summary>A v1 self-signed certificate (no extensions): .NET's CertificateRequest writes v3 alone, so the TBS is
    /// written here and signed with ecdsa-with-SHA256.</summary>
    /// <param name="subject">Its name (also its issuer).</param>
    /// <returns>The certificate, with its key.</returns>
    private static Cert V1Root(string subject)
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var name = new X500DistinguishedName(subject);
        byte[] algorithm = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
        byte[] tbs = Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteInteger(0x77);
            w.WriteEncodedValue(algorithm);
            w.WriteEncodedValue(name.RawData);
            w.PushSequence();
            w.WriteUtcTime(Pki.From);
            w.WriteUtcTime(Pki.To);
            w.PopSequence();
            w.WriteEncodedValue(name.RawData);
            w.WriteEncodedValue(key.ExportSubjectPublicKeyInfo());
            w.PopSequence();
        });
        byte[] signature = key.SignData(tbs, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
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

    /// <summary>Under HTTPASM_PATH_STRICT a profile-breaking CRL met after a CRL its issuer's key did not sign keeps the
    /// more specific reason (WHY_SIGNATURE, above WHY_PROFILE).</summary>
    [Fact]
    public void KeepsTheReasonOverTheProfile()
    {
        using Cert root = Pki.Root("CN=Kept Root", Pki.SubjectKeyId([5, 5]));
        using Cert ca = root.Issue("CN=Kept CA", [.. Pki.CaExtensions(), Pki.SubjectKeyId([6, 6]), Pki.AuthorityKeyId([5, 5])]);
        using Cert leaf = ca.IssueLeaf("CN=Kept Leaf", Pki.AuthorityKeyId([6, 6]));
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] bare = Crl(ca, aki: false);                                  // met second: PROFILE
        byte[] forged = Crl(ca, number: 2, key: other);                     // met first: SIGNATURE
        Verdict v = Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: 16, revocation: new RevocationSpec([bare, forged, Crl(root)]));
        Assert.True(v is { Status: -1, Error: Unknown, Index: 0, Reason: WhySignature }, v.ToString());
    }

    /// <summary>
    /// After the newest candidate delta fails its signature, a delta newer than it - passed over the first time for
    /// another scope - is not taken up again: the candidates of the next round are older than the one tried, and the
    /// older genuine delta answers.
    /// </summary>
    [Fact]
    public void SearchesOlderDeltasAfterAForgedOne()
    {
        using var h = new Hierarchy();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        byte[] complete = Crl(h.Ca, number: 10);
        byte[] newestOtherScope = Crl(h.Ca, number: 13, extensions: [Delta(10), Idp(onlyUser: true)], thisUpdate: now.AddHours(-1));
        byte[] forged = Crl(h.Ca, number: 12, extensions: [Delta(10)], thisUpdate: now.AddHours(-2), key: other);
        byte[] genuine = Crl(h.Ca, [Entry(h.Leaf, 9)], number: 11, extensions: [Delta(10)], thisUpdate: now.AddHours(-3));
        Verdict v = h.Judge([complete, genuine, forged, newestOtherScope, h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Revoked, Index: 0, Reason: 9 }, v.ToString());
    }

    /// <summary>A CRL number of zero (its contents a single zero octet) compares as zero: a delta on base 0 updates a
    /// complete CRL of number 0.</summary>
    [Fact]
    public void ComparesZeroCrlNumbers()
    {
        using var h = new Hierarchy();
        Verdict v = h.Judge([Crl(h.Ca, number: 0), Crl(h.Ca, [Entry(h.Leaf, 1)], number: 1, extensions: [Delta(0)]), h.RootCrl()]);
        Assert.True(v is { Status: -1, Error: Revoked, Reason: 1 }, v.ToString());
    }

    /// <summary>An indirect CRL whose issuer is the anchor taken as given (HTTPASM_PATH_ANCHOR_AS_GIVEN): its key
    /// verifies the CRL, and no keyUsage is judged - a bare root without keyUsage then serves the point.</summary>
    [Fact]
    public void TakesIndirectCrlsOfAnAnchorAsGiven()
    {
        using Cert root = Pki.SelfSigned("CN=Given Root", [Pki.BasicConstraints(true)]);
        using Cert ca = root.IssueCa("CN=Given CA");
        using Cert leaf = ca.IssueLeaf("CN=Given Leaf", DistributionPoints(new Point(CrlIssuer: [Gn.Directory("CN=Given Root")])));
        byte[] listing = Crl(root, [Entry(leaf, 5, [CertificateIssuer([Gn.Directory("CN=Given CA")])])], extensions: [Idp(indirect: true)]);
        Verdict given = Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: 8, revocation: new RevocationSpec([listing], EndEntity));
        Assert.True(given is { Status: -1, Error: Revoked, Index: 0, Reason: 5 }, given.ToString());
        Verdict judged = Pki.Validate(root.Der, [leaf.Der, ca.Der], revocation: new RevocationSpec([listing], EndEntity));
        Assert.True(judged is { Status: -1, Error: Unknown, Index: 0, Reason: WhyKeyUsage }, judged.ToString());
    }

    /// <summary>
    /// Not a test: writes the benchmarks' revocation fixtures (benchmarks/bench's rivals/crl_* rows and the revocation
    /// rows of path_validate and chain_verify, BENCH_REVOCATION_DIR) into the folder HTTPASM_REVOCATION_FIXTURES names -
    /// tests/HttpAsm.Tests/data/revocation, committed - run by name only (explicit): a P-256 root, CA and leaf as a web
    /// PKI's (key identifiers, basicConstraints, keyUsage with cRLSign for the CAs, the leaf's serverAuth and
    /// subjectAltName, a CRL distribution point each), the root's CRL for the CA (three entries of other serials) and the
    /// CA's CRL for the leaf: 10,000 entries of 16-octet serials in revocation order (a CA's natural order, which the
    /// store sorts), a reasonCode on every third, the leaf not among them; both with their authority key identifier and
    /// number, valid 2026 to 2126. Files: root.der, ca.der, leaf.der, root.crl, ca.crl. The fixtures are checked before
    /// the test ends: the path validates at 2026-06-01 with both CRLs consulted (bench.c's rows abort otherwise).
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_REVOCATION_FIXTURES is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheBenchmarksCrls()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_REVOCATION_FIXTURES")
            ?? throw new InvalidOperationException("HTTPASM_REVOCATION_FIXTURES: the fixtures' folder");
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
        using Cert root = Pki.SelfSigned("CN=Revocation Bench Root, O=HttpAsm", [Pki.BasicConstraints(true), caUsage, Pki.SubjectKeyId(rootId)],
            from, to, rootKey);
        using Cert ca = root.Issue("CN=Revocation Bench CA, O=HttpAsm", [Pki.BasicConstraints(true, 0), caUsage, Pki.SubjectKeyId(caId),
            Pki.AuthorityKeyId(rootId), DistributionPoints(new Point(FullName: [Gn.Uri("http://crl.example.com/root.crl")]))], from, to, caKey);
        using Cert leaf = ca.Issue("CN=www.example.com", [Pki.BasicConstraints(false), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature),
            Pki.ExtendedKeyUsage("1.3.6.1.5.5.7.3.1"), Pki.SubjectAltName(Gn.Dns("www.example.com")), Pki.AuthorityKeyId(caId),
            DistributionPoints(new Point(FullName: [Gn.Uri("http://crl.example.com/ca.crl")]))], from, to, leafKey);
        // a fixed seed: the committed CRL is the same on every run (a bench's case never changes under it)
        var random = new Random(7);
        var entries = new List<CrlEntrySpec>(10_000);
        for (int i = 0; i < 10_000; i++)
        {
            byte[] serial = new byte[16];
            random.NextBytes(serial);
            serial[0] = (byte)((serial[0] & 0x3F) | 0x40);           // positive, sixteen octets (DER's fewest)
            entries.Add(Entry(serial, i % 3 == 0 ? 1 + (i % 5) : null, on: from.AddMinutes(i)));
        }

        byte[] caCrl = Crl(ca, entries, number: 42, thisUpdate: from, nextUpdate: to);
        byte[] rootCrl = Crl(root, [Entry(new byte[] { 0x11, 0x22 }), Entry(new byte[] { 0x33, 0x44 }), Entry(new byte[] { 0x55, 0x66 })],
            number: 7, thisUpdate: from, nextUpdate: to);
        File.WriteAllBytes(Path.Combine(folder, "root.der"), root.Der);
        File.WriteAllBytes(Path.Combine(folder, "ca.der"), ca.Der);
        File.WriteAllBytes(Path.Combine(folder, "leaf.der"), leaf.Der);
        File.WriteAllBytes(Path.Combine(folder, "root.crl"), rootCrl);
        File.WriteAllBytes(Path.Combine(folder, "ca.crl"), caCrl);
        Verdict v = Pki.Validate(root.Der, [leaf.Der, ca.Der], time: new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds(),
            purpose: 1u << 1, revocation: new RevocationSpec([rootCrl, caCrl]));
        Assert.True(v.Status == 0, v.ToString());
    }
}
