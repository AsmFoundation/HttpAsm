using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Path validation (M3 step 6c, asn1/path.asm): RFC 5280 6.1 over a path from a trust anchor,
/// with RFC 9618's policy graph - each rule of 6.1.3-6.1.5 held on paths built to pass or break
/// it (<see cref="Pki"/> issues them), the error and the certificate it names checked, and the
/// rules beyond 6.1 validators practice (the anchor's own constraints, a CA's extKeyUsage, a
/// certificate twice). The certificates are P-256 ECDSA unless a test says otherwise: the
/// signatures' algorithms are 6a's (CertificateVerifyTests).
/// </summary>
public sealed unsafe class PathTests
{
    // HTTPASM_PATH_ERROR_* (httpasm.h)
    private const int None = 0;
    private const int Malformed = 1;
    private const int Unsigned = 2;
    private const int Algorithm = 3;
    private const int Signature = 4;
    private const int KeyError = 5;
    private const int NotYetValid = 6;
    private const int Expired = 7;
    private const int Issuer = 8;
    private const int NotCa = 9;
    private const int PathLength = 10;
    private const int KeyUsageError = 11;
    private const int NameError = 12;
    private const int NameForm = 13;
    private const int Critical = 15;
    private const int Purpose = 16;
    private const int Length = 17;
    private const int Work = 18;
    private const int Duplicate = 19;

    // HTTPASM_PATH_* flags and HTTPASM_EKU_* purposes
    private const uint AnchorAsGiven = 8;
    private const uint ServerAuth = 1u << 1;

    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private const string AnyEkuOid = "2.5.29.37.0";

    // ---- the structures and the room ----------------------------------------------------------------

    /// <summary>The three structures are the sizes the header gives them, in .NET's copies too
    /// (httpasm_struct_size 61, 62, 63; ChainTests checks 64, step 6d's, and the table's end); the
    /// work room is httpasm.h's 73,024 octets and 512 a certificate, and SIZE_MAX past
    /// HTTPASM_PATH_MAX.</summary>
    [Fact]
    public void SizesItsStructuresAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(48u, Native.StructSize(61));
        Assert.Equal((uint)Unsafe.SizeOf<PathOptions>(), Native.StructSize(61));
        Assert.Equal(16u, Native.StructSize(62));
        Assert.Equal((uint)Unsafe.SizeOf<PathPolicy>(), Native.StructSize(62));
        Assert.Equal(32u, Native.StructSize(63));
        Assert.Equal((uint)Unsafe.SizeOf<PathResult>(), Native.StructSize(63));
        Assert.Equal((nuint)73_024, Native.PathWork(0));
        Assert.Equal((nuint)74_560, Native.PathWork(3));
        Assert.Equal((nuint)(73_024 + 32 * 512), Native.PathWork(32));
        Assert.Equal(nuint.MaxValue, Native.PathWork(33));
    }

    // ---- valid paths ---------------------------------------------------------------------------------

    /// <summary>
    /// Paths of every common length validate: a leaf the anchor issued (one certificate), a leaf
    /// under an intermediate, and a leaf under three intermediates - the answer 0, the error 0,
    /// the index -1, and (no certificate asserting a policy, any-policy asked) an empty policy set.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1-p1#1", "RFC5280-6.1.3-p2", "RFC5280-6.1-p5")]
    public void ValidatesPathsOfEveryLength()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Path Tests");
        using Cert leaf = root.IssueLeaf("CN=leaf");
        Assert.Equal(new Verdict(0, None, -1, [], false), Pki.Validate(root, leaf), VerdictComparer.Instance);

        using Cert ca = root.IssueCa("CN=CA 1");
        using Cert leaf2 = ca.IssueLeaf("CN=leaf 2");
        Assert.Equal(new Verdict(0, None, -1, [], false), Pki.Validate(root, leaf2, ca), VerdictComparer.Instance);

        using Cert ca2 = ca.IssueCa("CN=CA 2");
        using Cert ca3 = ca2.IssueCa("CN=CA 3");
        using Cert leaf4 = ca3.IssueLeaf("CN=leaf 4");
        Assert.Equal(new Verdict(0, None, -1, [], false), Pki.Validate(root, leaf4, ca3, ca2, ca), VerdictComparer.Instance);

        // another anchor of another key validates nothing of this one's (6.1-p5: anchors chosen per path)
        using Cert other = Pki.Root("CN=Root, O=Path Tests");
        Assert.Equal((-1, Signature, 0), Short(Pki.Validate(other, leaf)));
    }

    // ---- what the caller owes ------------------------------------------------------------------------

    /// <summary>
    /// The caller's mistakes answer -2 with nothing read (result's error HTTPASM_PATH_ERROR_WORK):
    /// a work room one octet short, a NULL work room, anchor, certificates, lengths or options, and
    /// a user-initial-policy-set that holds anything but OBJECT IDENTIFIERs; a NULL result answers
    /// -2 too. A path of no certificate, or of more than HTTPASM_PATH_MAX, is the path's own
    /// failure: -1 with HTTPASM_PATH_ERROR_LENGTH - judged before the arguments, since an empty
    /// path's arrays may be NULL.
    /// </summary>
    [Fact]
    public void RefusesWhatTheCallerOwes()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert leaf = root.IssueLeaf("CN=leaf");
        Assert.Equal((-2, Work, -1), Short(Pki.Validate(root.Der, [leaf.Der], workSize: Native.PathWork(1) - 1)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [leaf.Der], workSize: Native.PathWork(1))));
        Assert.Equal((-1, Length, -1), Short(Pki.Validate(root.Der, [])));
        Assert.Equal((-1, Length, -1), Short(Pki.Validate(root.Der, [.. Enumerable.Repeat(leaf.Der, 33)])));

        // NULL arguments, called directly
        PathResult result;
        PathOptions options = new() { Time = Pki.Now };
        byte* der = stackalloc byte[1];
        byte** list = &der;
        nuint length = 1;
        byte* work = stackalloc byte[16];
        var anchor = (TrustAnchor*)work;
        Assert.Equal(-2, Native.PathValidate(null, anchor, list, &length, 1, &options, work, 16));
        Assert.Equal(-2, Native.PathValidate(&result, null, list, &length, 1, &options, work, Native.PathWork(1)));
        Assert.Equal(Work, result.Error);
        Assert.Equal(-2, Native.PathValidate(&result, anchor, null, &length, 1, &options, work, Native.PathWork(1)));
        Assert.Equal(-2, Native.PathValidate(&result, anchor, list, null, 1, &options, work, Native.PathWork(1)));
        Assert.Equal(-2, Native.PathValidate(&result, anchor, list, &length, 1, null, work, Native.PathWork(1)));
        Assert.Equal(-2, Native.PathValidate(&result, anchor, list, &length, 1, &options, null, Native.PathWork(1)));
        // the length is judged first: an empty path's arrays may be NULL, and it is still the path's failure
        Assert.Equal(-1, Native.PathValidate(&result, null, null, null, 0, null, null, 0));
        Assert.Equal((Length, -1), (result.Error, result.Index));

        // a user-initial-policy-set of something else than OBJECT IDENTIFIERs, or octets promised at NULL
        void* room = NativeMemory.Alloc(Native.PathWork(1));
        try
        {
            byte[] integer = [0x02, 0x01, 0x05];
            fixed (byte* p = integer)
            {
                options.Policies = p;
                options.PoliciesLength = 3;
                Assert.Equal(-2, Native.PathValidate(&result, anchor, list, &length, 1, &options, room, Native.PathWork(1)));
                options.PoliciesLength = 2;                         // a cut element
                Assert.Equal(-2, Native.PathValidate(&result, anchor, list, &length, 1, &options, room, Native.PathWork(1)));
                options.Policies = null;
                options.PoliciesLength = 3;
                Assert.Equal(-2, Native.PathValidate(&result, anchor, list, &length, 1, &options, room, Native.PathWork(1)));
                Assert.Equal(Work, result.Error);
            }
        }
        finally
        {
            NativeMemory.Free(room);
        }
    }

    // ---- chaining: names, signatures, the certificates themselves ----------------------------------------

    /// <summary>
    /// Each certificate chains to the one above it: its issuer name that certificate's subject by
    /// RFC 5280 7.1's comparison (another string type and case match, another name does not:
    /// HTTPASM_PATH_ERROR_ISSUER), its signature made by that certificate's key (a key of the
    /// same name that did not sign: _SIGNATURE). A certificate that does not read is _MALFORMED,
    /// an RFC 9925 unsigned certificate _UNSIGNED (9925 4: never in a path) - each named by its
    /// index.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1.3-p2")]
    public void ChainsNamesAndSignatures()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Path Tests");
        using Cert ca = root.IssueCa("CN=CA");

        // the issuer name: the same name in another case and string type matches (7.1)
        using Cert caseLeaf = ca.Issue("CN=leaf", [], issuerName: new X500DistinguishedName("CN=ca"));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, caseLeaf, ca)));
        using Cert strangerLeaf = ca.Issue("CN=leaf", [], issuerName: new X500DistinguishedName("CN=Another CA"));
        Assert.Equal((-1, Issuer, 0), Short(Pki.Validate(root, strangerLeaf, ca)));
        using Cert strangerCa = root.Issue("CN=CA", Pki.CaExtensions(), issuerName: new X500DistinguishedName("CN=Not the root"));
        using Cert underStranger = strangerCa.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Issuer, 1), Short(Pki.Validate(root, underStranger, strangerCa)));

        // the signature: a twin of the CA (same name, another key) signed the leaf
        using Cert twin = root.IssueCa("CN=CA");
        using Cert twinLeaf = twin.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Signature, 0), Short(Pki.Validate(root, twinLeaf, ca)));
        // a bit flipped in the leaf's signature
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        byte[] broken = (byte[])leaf.Der.Clone();
        broken[^5] ^= 1;
        Assert.Equal((-1, Signature, 0), Short(Pki.Validate(root.Der, [broken, ca.Der])));

        // a certificate that does not read, at either place
        Assert.Equal((-1, Malformed, 0), Short(Pki.Validate(root.Der, [leaf.Der[..^1], ca.Der])));
        Assert.Equal((-1, Malformed, 1), Short(Pki.Validate(root.Der, [leaf.Der, [0x30, 0x00]])));

        // an RFC 9925 unsigned certificate (its issuer the CA's name)
        Assert.Equal((-1, Unsigned, 0), Short(Pki.Validate(root.Der, [UnsignedUnder("CN=CA", "CN=leaf"), ca.Der])));
    }

    // ---- validity ------------------------------------------------------------------------------------

    /// <summary>
    /// The time must lie within every certificate's validity, both bounds included (6.1.3
    /// (a)(2)): a second before a notBefore is HTTPASM_PATH_ERROR_NOT_YET_VALID, a second after a
    /// notAfter _EXPIRED, each named by its certificate's index - the anchor's own validity
    /// too (index count), unless HTTPASM_PATH_ANCHOR_AS_GIVEN reads the anchor as its name and key.
    /// A validation in the past or the future is the time given (6.1-p4).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1.3-p2", "RFC5280-6.1-p4")]
    public void HoldsEveryValidity()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        var start = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);
        var end = new DateTimeOffset(2026, 9, 1, 0, 0, 0, TimeSpan.Zero);
        using Cert ca = root.Issue("CN=CA", Pki.CaExtensions(), from: start, to: end);
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        byte[][] path = [leaf.Der, ca.Der];
        long s = start.ToUnixTimeSeconds(), e = end.ToUnixTimeSeconds();
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, path, time: s)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, path, time: e)));
        Assert.Equal((-1, NotYetValid, 1), Short(Pki.Validate(root.Der, path, time: s - 1)));
        Assert.Equal((-1, Expired, 1), Short(Pki.Validate(root.Der, path, time: e + 1)));

        // the leaf's own, then the anchor's (index count), and the anchor as given
        long leafEnd = Pki.To.ToUnixTimeSeconds();
        using Cert late = root.Issue("CN=late leaf", [], from: Pki.To.AddDays(-1), to: Pki.To.AddYears(1));
        Assert.Equal((-1, NotYetValid, 0), Short(Pki.Validate(root.Der, [late.Der])));
        Assert.Equal((-1, Expired, 1), Short(Pki.Validate(root.Der, [late.Der], time: leafEnd + 1)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [late.Der], time: leafEnd + 1, flags: AnchorAsGiven)));
        Assert.Equal((-1, NotYetValid, 1), Short(Pki.Validate(root.Der, [late.Der], time: Pki.From.ToUnixTimeSeconds() - 1)));
    }

    // ---- CAs, path length, keyUsage --------------------------------------------------------------------

    /// <summary>
    /// A certificate that issues another must be a CA (6.1.4 (k)): a v3 certificate whose
    /// basicConstraints says cA - without the extension, or with cA FALSE, it is
    /// HTTPASM_PATH_ERROR_NOT_CA; a v1 certificate too (RFC5280-6.1.4-p28: no out-of-band means
    /// here). The end entity need not be one. The anchor, when its certificate carries
    /// basicConstraints, must say cA (index count) - unless the anchor is given as its name and key.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1.3-p2", "RFC5280-6.1.4-p28", "RFC5280-6.2-p2#1", "RFC5280-4.2.1.9-p2#2")]
    public void RequiresCasToBeCas()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert noConstraints = root.Issue("CN=no constraints", [Pki.KeyUsage(X509KeyUsageFlags.KeyCertSign)]);
        using Cert notCa = root.Issue("CN=not a CA", [Pki.BasicConstraints(false), Pki.KeyUsage(X509KeyUsageFlags.KeyCertSign)]);
        foreach (Cert issuer in new[] { noConstraints, notCa })
        {
            using Cert leaf = issuer.IssueLeaf("CN=leaf");
            Assert.Equal((-1, NotCa, 1), Short(Pki.Validate(root, leaf, issuer)));
            Assert.Equal((0, None, -1), Short(Pki.Validate(root, issuer)));      // as an end entity: fine
        }

        // a v1 intermediate (no extensions at all), signed by the root
        using ECDsa v1Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] v1 = Version1("CN=Root", "CN=v1 CA", v1Key, root.Key);
        using var v1Cert = new Cert(v1, v1Key, new X500DistinguishedName("CN=v1 CA"));
        using Cert underV1 = v1Cert.IssueLeaf("CN=leaf");
        Assert.Equal((-1, NotCa, 1), Short(Pki.Validate(root.Der, [underV1.Der, v1])));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [v1])));

        // an anchor whose basicConstraints says cA FALSE
        using Cert falseRoot = SelfSigned("CN=Leaf root", [Pki.BasicConstraints(false)]);
        using Cert underFalse = falseRoot.IssueLeaf("CN=leaf");
        Assert.Equal((-1, NotCa, 1), Short(Pki.Validate(falseRoot, underFalse)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(falseRoot.Der, [underFalse.Der], flags: AnchorAsGiven)));
    }

    /// <summary>
    /// pathLenConstraint (6.1.4 (l), (m)): a CA with pathLenConstraint 0 issues end entities but
    /// no CA below it that issues further (HTTPASM_PATH_ERROR_PATH_LENGTH, named by the CA that is
    /// one too many); 1 allows one more; self-issued CAs are not counted; the anchor's own
    /// pathLenConstraint counts from the anchor (unless given as name and key).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1.3-p2", "RFC5280-6.2-p2#2", "RFC5280-6.2-p2#3")]
    public void CountsPathLengths()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert zero = root.Issue("CN=zero", Pki.CaExtensions(0));
        using Cert below = zero.IssueCa("CN=below");
        using Cert leaf = below.IssueLeaf("CN=leaf");
        using Cert direct = zero.IssueLeaf("CN=direct");
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, direct, zero)));
        Assert.Equal((-1, PathLength, 1), Short(Pki.Validate(root, leaf, below, zero)));

        using Cert one = root.Issue("CN=one", Pki.CaExtensions(1));
        using Cert oneBelow = one.IssueCa("CN=below one");
        using Cert oneLeaf = oneBelow.IssueLeaf("CN=leaf");
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, oneLeaf, oneBelow, one)));
        using Cert twoBelow = oneBelow.IssueCa("CN=two below");
        using Cert deepLeaf = twoBelow.IssueLeaf("CN=leaf");
        Assert.Equal((-1, PathLength, 1), Short(Pki.Validate(root, deepLeaf, twoBelow, oneBelow, one)));

        // a self-issued CA under the zero CA (its subject its issuer: a key rollover's) is not counted
        using Cert rollover = zero.Issue("CN=zero", Pki.CaExtensions());
        using Cert rolloverLeaf = rollover.IssueLeaf("CN=leaf");
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, rolloverLeaf, rollover, zero)));

        // the anchor's pathLenConstraint 0: no intermediate below it, unless the anchor is given as its name and key
        using Cert zeroRoot = SelfSigned("CN=Zero root", Pki.CaExtensions(0));
        using Cert zeroRootCa = zeroRoot.IssueCa("CN=CA");
        using Cert zeroRootLeaf = zeroRootCa.IssueLeaf("CN=leaf");
        Assert.Equal((-1, PathLength, 1), Short(Pki.Validate(zeroRoot, zeroRootLeaf, zeroRootCa)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(zeroRoot.Der, [zeroRootLeaf.Der, zeroRootCa.Der], flags: AnchorAsGiven)));
    }

    /// <summary>
    /// A CA with keyUsage must have keyCertSign (6.1.4 (n)): a CA's keyUsage of digitalSignature
    /// alone is HTTPASM_PATH_ERROR_KEY_USAGE (its index); without keyUsage there is no such
    /// rule; the anchor's keyUsage too (index count), unless given as name and key.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1.3-p2", "RFC5280-6.2-p2#1", "RFC5280-4.2.1.3-p15#1")]
    public void RequiresKeyCertSign()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert signs = root.Issue("CN=signs", [Pki.BasicConstraints(true), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature)]);
        using Cert leaf = signs.IssueLeaf("CN=leaf");
        Assert.Equal((-1, KeyUsageError, 1), Short(Pki.Validate(root, leaf, signs)));
        using Cert noUsage = root.Issue("CN=no usage", [Pki.BasicConstraints(true)]);
        using Cert leaf2 = noUsage.IssueLeaf("CN=leaf");
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, leaf2, noUsage)));

        using Cert signingRoot = SelfSigned("CN=Signing root", [Pki.BasicConstraints(true), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature)]);
        using Cert underIt = signingRoot.IssueLeaf("CN=leaf");
        Assert.Equal((-1, KeyUsageError, 1), Short(Pki.Validate(signingRoot, underIt)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(signingRoot.Der, [underIt.Der], flags: AnchorAsGiven)));
    }

    /// <summary>
    /// A critical extension the library does not process refuses its certificate (RFC 5280 4.2,
    /// 6.1.4 (o), 6.1.5 (f): HTTPASM_PATH_ERROR_CRITICAL) - in the end entity, an intermediate, or
    /// the anchor (unless given as name and key); the same extension not critical is ignored.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1-p2#2", "RFC5280-6.1.3-p2")]
    public void RefusesUnknownCriticalExtensions()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert ca = root.IssueCa("CN=CA");
        using Cert critical = ca.IssueLeaf("CN=leaf", Pki.Unknown(true));
        using Cert quiet = ca.IssueLeaf("CN=leaf", Pki.Unknown(false));
        Assert.Equal((-1, Critical, 0), Short(Pki.Validate(root, critical, ca)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, quiet, ca)));

        using Cert criticalCa = root.IssueCa("CN=CA", Pki.Unknown(true));
        using Cert leaf = criticalCa.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Critical, 1), Short(Pki.Validate(root, leaf, criticalCa)));

        using Cert criticalRoot = Pki.Root("CN=Critical root", Pki.Unknown(true));
        using Cert underIt = criticalRoot.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Critical, 1), Short(Pki.Validate(criticalRoot, underIt)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(criticalRoot.Der, [underIt.Der], flags: AnchorAsGiven)));
    }

    /// <summary>
    /// The purpose asked (an HTTPASM_EKU_* bit) of the end entity's extKeyUsage: serverAuth asked
    /// of a leaf for clientAuth alone is HTTPASM_PATH_ERROR_PURPOSE (index 0); serverAuth among
    /// its purposes, anyExtendedKeyUsage, or no extKeyUsage pass; no purpose asked, anything
    /// passes. A CA's extKeyUsage restricts the paths below it the same way (the chaining every
    /// validator practices, RFC 5280 6.2's augmentation), and so does the anchor's (index count)
    /// unless it is given as name and key.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1-p14", "RFC5280-6.2-p2#4", "RFC5280-4.2-p1#3", "RFC5280-4.2.1.12-p7#1")]
    public void ChecksThePurpose()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert ca = root.IssueCa("CN=CA");
        using Cert client = ca.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ClientAuthOid));
        using Cert both = ca.IssueLeaf("CN=both", Pki.ExtendedKeyUsage(ClientAuthOid, ServerAuthOid));
        using Cert any = ca.IssueLeaf("CN=any", Pki.ExtendedKeyUsage(AnyEkuOid));
        using Cert none = ca.IssueLeaf("CN=none");
        Assert.Equal((-1, Purpose, 0), Short(Pki.Validate(root.Der, [client.Der, ca.Der], purpose: ServerAuth)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [client.Der, ca.Der])));
        foreach (Cert leaf in new[] { both, any, none })
        {
            Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [leaf.Der, ca.Der], purpose: ServerAuth)));
        }

        // a CA for clientAuth alone, and its leaf for serverAuth
        using Cert clientCa = root.IssueCa("CN=Client CA", Pki.ExtendedKeyUsage(ClientAuthOid));
        using Cert serverLeaf = clientCa.IssueLeaf("CN=server", Pki.ExtendedKeyUsage(ServerAuthOid));
        Assert.Equal((-1, Purpose, 1), Short(Pki.Validate(root.Der, [serverLeaf.Der, clientCa.Der], purpose: ServerAuth)));
        using Cert anyCa = root.IssueCa("CN=Any CA", Pki.ExtendedKeyUsage(AnyEkuOid));
        using Cert serverLeaf2 = anyCa.IssueLeaf("CN=server", Pki.ExtendedKeyUsage(ServerAuthOid));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [serverLeaf2.Der, anyCa.Der], purpose: ServerAuth)));

        // the anchor's own
        using Cert clientRoot = Pki.Root("CN=Client root", Pki.ExtendedKeyUsage(ClientAuthOid));
        using Cert underIt = clientRoot.IssueLeaf("CN=server", Pki.ExtendedKeyUsage(ServerAuthOid));
        Assert.Equal((-1, Purpose, 1), Short(Pki.Validate(clientRoot.Der, [underIt.Der], purpose: ServerAuth)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(clientRoot.Der, [underIt.Der], purpose: ServerAuth, flags: AnchorAsGiven)));
    }

    /// <summary>
    /// A certificate MUST NOT appear more than once in a path (6.1): the same octets twice -
    /// a CA repeated, or the leaf twice - is HTTPASM_PATH_ERROR_DUPLICATE, named by the later one
    /// (before anything is read or verified).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1-p12")]
    public void RefusesACertificateTwice()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert ca = root.IssueCa("CN=CA");
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Duplicate, 2), Short(Pki.Validate(root.Der, [leaf.Der, ca.Der, ca.Der])));
        Assert.Equal((-1, Duplicate, 1), Short(Pki.Validate(root.Der, [leaf.Der, leaf.Der, ca.Der])));
        Assert.Equal((-1, Duplicate, 2), Short(Pki.Validate(root.Der, [leaf.Der, ca.Der, leaf.Der])));
        // two of no octets are no twins (no certificate at all): their read refuses the first one met
        Assert.Equal((-1, Malformed, 1), Short(Pki.Validate(root.Der, [[], []])));
    }

    /// <summary>
    /// The anchor's constraints apply only where its certificate has them: a v3 root without
    /// basicConstraints or keyUsage, one whose pathLenConstraint is longer than the path, one with
    /// an extKeyUsage when no purpose is asked - each validates.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.2-p2#1")]
    public void AppliesTheAnchorsConstraintsOnlyWhereItHasThem()
    {
        Platform.RequireLinuxX64();
        using Cert bare = SelfSigned("CN=Bare root", []);
        using Cert loose = SelfSigned("CN=Loose root", Pki.CaExtensions(5));
        using Cert eku = Pki.Root("CN=EKU root", Pki.ExtendedKeyUsage(ClientAuthOid));
        foreach (Cert root in new[] { bare, loose, eku })
        {
            using Cert ca = root.IssueCa("CN=CA");
            using Cert leaf = ca.IssueLeaf("CN=leaf");
            Assert.Equal((0, None, -1), Short(Pki.Validate(root, leaf, ca)));
        }
    }

    /// <summary>
    /// A signature under an algorithm the library does not verify - ECDSA with SHA-1 (RFC 9155,
    /// RFC 9846: SHA-1 in no role) - is HTTPASM_PATH_ERROR_ALGORITHM, not a failed signature:
    /// the key may well have made it.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1.3-p2")]
    public void RefusesSignaturesItDoesNotVerify()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // (.NET's ECDSA signature generator refuses SHA-1: the certificate is signed by hand)
        byte[] sha1 = Version1("CN=Root", "CN=leaf", key, root.Key, "1.2.840.10045.4.1", HashAlgorithmName.SHA1);
        Assert.Equal((-1, Algorithm, 0), Short(Pki.Validate(root.Der, [sha1])));
        byte[] sha256 = Version1("CN=Root", "CN=leaf", key, root.Key);
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [sha256])));
    }

    /// <summary>
    /// A CA's public key of a kind the library does not read (an ECDSA key on brainpoolP256r1)
    /// verifies nothing below it: HTTPASM_PATH_ERROR_KEY, named by the CA - found when the CA
    /// would become the working key (6.1.4 (d)), after its own checks passed. As an end entity
    /// (M3 6g) its key is read too - what the path's user verifies with (a TLS peer's
    /// CertificateVerify) - and refused the same way, named by the end entity, after the rest of
    /// its checks passed.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1.3-p2")]
    public void RefusesACaKeyItCannotRead()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert ca = root.Issue("CN=Brainpool CA", Pki.CaExtensions(), key: ECDsa.Create(ECCurve.NamedCurves.brainpoolP256r1));
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        Assert.Equal((-1, KeyError, 1), Short(Pki.Validate(root, leaf, ca)));
        Assert.Equal((-1, KeyError, 0), Short(Pki.Validate(root, ca)));   // as an end entity: its key read, refused
    }

    /// <summary>
    /// Constraints looser than the state change nothing (6.1.4 (i), (j), (m): only a smaller
    /// value replaces a variable): requireExplicitPolicy, inhibitPolicyMapping, inhibitAnyPolicy and
    /// pathLenConstraint of 5 in a CA of a two-certificate path, its anyPolicy still carrying the
    /// end entity's policy.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.11-p4#1")]
    public void IgnoresConstraintsLooserThanTheState()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert ca = root.Issue("CN=Loose CA",
            [.. Pki.CaExtensions(5), Pki.Policies(Pki.AnyPolicy), Pki.PolicyConstraints(5, 5), Pki.InhibitAnyPolicy(5)]);
        using Cert leaf = ca.IssueLeaf("CN=leaf", Pki.Policies(P1));
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);
    }

    // ---- name constraints ----------------------------------------------------------------------------

    /// <summary>
    /// dNSName constraints (4.2.1.10): a base admits itself and the names below it on a label
    /// boundary ("xexample.com" is not below "example.com"), ASCII case ignored; a base with a
    /// leading "." only the names below it (not even a name equal to it, ".example.com" itself: a
    /// mutation that took names of its length surfaced that case); a base of no octets every name; a wildcard's '*' is
    /// a label like another. Outside every permitted base, or inside an excluded one, is
    /// HTTPASM_PATH_ERROR_NAME, named by the certificate that carries the name; a certificate
    /// without a dNSName is not held to dNSName constraints; every name counts (one outside of
    /// two refuses).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p1#1", "RFC5280-4.2.1.10-p1#2", "RFC5280-6.1.2-p11", "RFC5280-4.2.1.10-p4#2",
        "RFC5280-4.2.1.6-p11", "RFC5280-7.2-p7#2", "RFC9549-2.3-3.3#2", "RFC5280-A.2-p53#2")]
    public void HoldsDnsNamesToTheirSubtrees()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        (string Base, string Name, bool In)[] cases =
        [
            ("example.com", "example.com", true), ("example.com", "www.example.com", true), ("example.com", "a.b.EXAMPLE.Com", true),
            ("example.com", "xexample.com", false), ("example.com", "example.org", false), ("example.com", "com", false),
            (".example.com", "example.com", false), (".example.com", "www.example.com", true), (".example.com", ".example.com", false),
            ("", "anything.test", true),
            ("example.com", "*.example.com", true), ("www.example.com", "example.com", false),
        ];
        foreach ((string b, string name, bool admitted) in cases)
        {
            var expected = admitted ? (0, None, -1) : (-1, NameError, 0);
            Assert.True(expected == Constrained(root, Pki.NameConstraints([Gn.Dns(b)]), "CN=leaf", Pki.SubjectAltName(Gn.Dns(name))),
                $"base \"{b}\", name \"{name}\"");
        }

        // excluded inside permitted; two names of which one is out; no dNSName at all
        X509Extension both = Pki.NameConstraints([Gn.Dns("example.com")], [Gn.Dns("bad.example.com")]);
        Assert.Equal((-1, NameError, 0), Constrained(root, both, "CN=leaf", Pki.SubjectAltName(Gn.Dns("x.bad.example.com"))));
        Assert.Equal((0, None, -1), Constrained(root, both, "CN=leaf", Pki.SubjectAltName(Gn.Dns("good.example.com"))));
        Assert.Equal((-1, NameError, 0),
            Constrained(root, both, "CN=leaf", Pki.SubjectAltName(Gn.Dns("good.example.com"), Gn.Dns("evil.test"))));
        Assert.Equal((0, None, -1), Constrained(root, both, "CN=leaf", Pki.SubjectAltName(Gn.Email("a@evil.test"))));
        Assert.Equal((0, None, -1), Constrained(root, both, "CN=evil.test"));        // a CN is no dNSName (4.2.1.10)
    }

    /// <summary>
    /// A wildcard dNSName is held to the excluded names it may stand for (x509-limbo's
    /// CVE-2025-61727 case; Go's fix - RFC 5280 and RFC 9525 together leave it open, and the
    /// defensive reading refuses): "*.example.com" may be "bar.example.com" (RFC 9525 6.3: one
    /// label), so an excluded base "bar.example.com" - one label more than the wildcard's rest,
    /// in any case, of a one-octet label too, "example.com" under "*.com" - refuses it as if the
    /// name were that name. A base two labels below, below a leading dot, elsewhere, or not on a
    /// label boundary does not; the plain rule still refuses a wildcard inside an excluded base,
    /// and one outside every permitted base (a permitted "bar.example.com" does not admit
    /// "*.example.com": the wildcard may stand for names outside it). A name that is no wildcard
    /// ("foo.example.com", and "q.b.example.com" beside an excluded "a.b.example.com" - its
    /// octets past the first two are that base's tail, so only the "*." check keeps it from
    /// being read as "*.b.example.com") is held by the plain rule alone; one that is no name at
    /// all ("f*.example.com": a "*" inside a label) is refused under any dNSName constraint (M3
    /// 6g: no subtree can say where it lies).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p1#2", "RFC5280-A.2-p53#1")]
    public void HoldsWildcardsToTheExcludedNamesTheyMayStandFor()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        (string Excluded, string Name, bool Refused)[] cases =
        [
            ("bar.example.com", "*.example.com", true), ("BAR.Example.COM", "*.example.com", true), ("b.example.com", "*.example.com", true),
            ("example.com", "*.com", true),
            ("x.bar.example.com", "*.example.com", false), (".bar.example.com", "*.example.com", false),
            ("bar.other.com", "*.example.com", false), ("barexample.com", "*.example.com", false),
            ("example.com", "*.example.com", true), ("bar.example.com", "*.bar.example.com", true),
            ("foo.example.com", "f*.example.com", true), ("bar.example.com", "foo.example.com", false),
            ("com", "*.example.com", true), ("bar.exampla.com", "*.example.com", false), ("example.com", "x", false),
            ("a.b.example.com", "q.b.example.com", false),
        ];
        foreach ((string b, string name, bool refused) in cases)
        {
            var expected = refused ? (-1, NameError, 0) : (0, None, -1);
            Assert.True(expected == Constrained(root, Pki.NameConstraints(null, [Gn.Dns(b)]), "CN=leaf", Pki.SubjectAltName(Gn.Dns(name))),
                $"excluded \"{b}\", name \"{name}\"");
        }

        Assert.Equal((-1, NameError, 0),
            Constrained(root, Pki.NameConstraints([Gn.Dns("bar.example.com")]), "CN=leaf", Pki.SubjectAltName(Gn.Dns("*.example.com"))));
        Assert.Equal((0, None, -1),
            Constrained(root, Pki.NameConstraints([Gn.Dns("example.com")]), "CN=leaf", Pki.SubjectAltName(Gn.Dns("*.example.com"))));
    }

    /// <summary>
    /// rfc822Name constraints (4.2.1.10): a base with an '@' is one mailbox (its local part the
    /// same octets, its host ignoring case), a host's base the mailboxes at that host, a leading
    /// "." the mailboxes in the domains below; a name without '@' is no mailbox and lies in no
    /// base. Without a subjectAltName the subject's emailAddress attributes are the rfc822Names
    /// held (4.2.1.10's MUST); with one, they are not.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p7", "RFC5280-4.2.1.10-p9", "RFC5280-4.2.1.10-p4#2", "RFC9549-2.2-3", "RFC9549-2.2-5")]
    public void HoldsMailboxesToTheirSubtrees()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        (string Base, string Name, bool In)[] cases =
        [
            ("example.com", "user@example.com", true), ("example.com", "user@EXAMPLE.COM", true),
            ("example.com", "user@sub.example.com", false), ("example.com", "user", false),
            (".example.com", "user@sub.example.com", true), (".example.com", "user@example.com", false),
            ("boss@example.com", "boss@example.com", true), ("boss@example.com", "boss@Example.COM", true),
            ("boss@example.com", "Boss@example.com", false), ("boss@example.com", "other@example.com", false),
            ("", "anyone@anywhere.test", true), ("example.com", "\"odd@local\"@example.com", true),
        ];
        foreach ((string b, string name, bool admitted) in cases)
        {
            var expected = admitted ? (0, None, -1) : (-1, NameError, 0);
            Assert.True(expected == Constrained(root, Pki.NameConstraints([Gn.Email(b)]), "CN=leaf", Pki.SubjectAltName(Gn.Email(name))),
                $"base \"{b}\", name \"{name}\"");
        }

        // the subject's emailAddress, without a subjectAltName - and ignored with one
        X509Extension mail = Pki.NameConstraints([Gn.Email("example.com")]);
        Assert.Equal((-1, NameError, 0), Constrained(root, mail, "E=user@other.test, CN=leaf"));
        Assert.Equal((0, None, -1), Constrained(root, mail, "E=user@example.com, CN=leaf"));
        Assert.Equal((0, None, -1), Constrained(root, mail, "E=user@other.test, CN=leaf", Pki.SubjectAltName(Gn.Dns("leaf.test"))));
    }

    /// <summary>
    /// uniformResourceIdentifier constraints (4.2.1.10): the URI's host is held - its scheme,
    /// userinfo, port, path, query and fragment left out - a base naming that host alone, a
    /// leading "." the hosts below it, ASCII case ignored. Under URI constraints, permitted or
    /// excluded, a URI whose host is no domain name - no authority ("urn:..."), an IP literal, an
    /// IPv4 address - refuses its certificate (4.2.1.10's MUST): no base could say where it lies.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p6#1", "RFC5280-4.2.1.10-p6#2", "RFC5280-4.2.1.10-p6#3", "RFC5280-4.2.1.10-p6#4")]
    public void HoldsUriHostsToTheirSubtrees()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        (string Base, string Name, bool In)[] cases =
        [
            ("example.com", "https://example.com/path", true), ("example.com", "https://user@EXAMPLE.com:8443/x?q#f", true),
            ("example.com", "ldap://example.com", true), ("example.com", "https://www.example.com/", false),
            (".example.com", "https://www.example.com", true), (".example.com", "https://example.com", false),
            ("", "https://anything.test/", true), ("example.com", "https://example.com.evil.test/", false),
        ];
        foreach ((string b, string name, bool admitted) in cases)
        {
            var expected = admitted ? (0, None, -1) : (-1, NameError, 0);
            Assert.True(expected == Constrained(root, Pki.NameConstraints([Gn.Uri(b)]), "CN=leaf", Pki.SubjectAltName(Gn.Uri(name))),
                $"base \"{b}\", name \"{name}\"");
        }

        // no domain host: refused under permitted and under excluded constraints alike
        X509Extension excludedOnly = Pki.NameConstraints(null, [Gn.Uri("other.test")]);
        Assert.Equal((0, None, -1), Constrained(root, excludedOnly, "CN=leaf", Pki.SubjectAltName(Gn.Uri("https://example.com/"))));
        foreach (string hostless in new[] { "urn:isbn:0451450523", "https://[2001:db8::1]/", "https://192.0.2.1/", "https:///path", "mailto:a@b.test" })
        {
            Assert.True((-1, NameError, 0) == Constrained(root, excludedOnly, "CN=leaf", Pki.SubjectAltName(Gn.Uri(hostless))), hostless);
            Assert.True((-1, NameError, 0) ==
                Constrained(root, Pki.NameConstraints([Gn.Uri("")]), "CN=leaf", Pki.SubjectAltName(Gn.Uri(hostless))), hostless);
        }
    }

    /// <summary>
    /// iPAddress constraints (4.2.1.10): a base is an address and a mask (8 octets for IPv4, 32
    /// for IPv6, RFC 4632's CIDR), admitting the addresses that agree with it under the mask; an
    /// address of the other family lies in no base (so under IPv4 bases alone an IPv6 address is
    /// outside); /0 admits its family whole; an excluded range inside a permitted one is out.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p12#1", "RFC5280-4.2.1.10-p12#2", "RFC5280-4.2.1.10-p12#3", "RFC5280-4.2.1.10-p4#2")]
    public void HoldsAddressesToTheirSubtrees()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        (string Base, string Name, bool In)[] cases =
        [
            ("192.0.2.0/24", "192.0.2.77", true), ("192.0.2.0/24", "192.0.3.1", false), ("192.0.2.0/24", "2001:db8::1", false),
            ("192.0.2.0/23", "192.0.3.1", true), ("0.0.0.0/0", "203.0.113.9", true), ("192.0.2.1/32", "192.0.2.1", true),
            ("192.0.2.1/32", "192.0.2.2", false), ("2001:db8::/32", "2001:db8::1", true), ("2001:db8::/32", "2001:db9::1", false),
            ("::/0", "2001:db8::1", true), ("::/0", "192.0.2.1", false),
        ];
        foreach ((string b, string name, bool admitted) in cases)
        {
            var expected = admitted ? (0, None, -1) : (-1, NameError, 0);
            Assert.True(expected == Constrained(root, Pki.NameConstraints([Gn.Ip(b)]), "CN=leaf", Pki.SubjectAltName(Gn.Ip(name))),
                $"base {b}, name {name}");
        }

        X509Extension ranges = Pki.NameConstraints([Gn.Ip("192.0.2.0/24")], [Gn.Ip("192.0.2.128/25")]);
        Assert.Equal((-1, NameError, 0), Constrained(root, ranges, "CN=leaf", Pki.SubjectAltName(Gn.Ip("192.0.2.200"))));
        Assert.Equal((0, None, -1), Constrained(root, ranges, "CN=leaf", Pki.SubjectAltName(Gn.Ip("192.0.2.10"))));
    }

    /// <summary>
    /// directoryName constraints (4.2.1.10, which every application MUST process): a base's RDNs
    /// must begin the name's, compared by RFC 5280 7.1 (another case or string type matches),
    /// held on a non-empty subject and every directoryName of subjectAltName; an empty subject is
    /// not held; an excluded base refuses what lies under it.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p4#1", "RFC5280-4.2.1.10-p10#1", "RFC5280-4.2.1.10-p11#1", "RFC5280-4.2.1.10-p11#2")]
    public void HoldsDirectoryNamesToTheirSubtrees()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        X509Extension example = Pki.NameConstraints([Gn.Directory("O=Example, C=US")]);
        (string Subject, bool In)[] subjects =
        [
            ("CN=leaf, O=Example, C=US", true), ("CN=leaf, O=EXAMPLE, C=us", true), ("O=Example, C=US", true),
            ("CN=leaf, OU=Unit, O=Example, C=US", true), ("CN=leaf, O=Other, C=US", false), ("CN=leaf, C=US", false),
            ("C=US", false), ("CN=leaf, O=Example, C=DE", false),
        ];
        foreach ((string subject, bool admitted) in subjects)
        {
            var expected = admitted ? (0, None, -1) : (-1, NameError, 0);
            Assert.True(expected == Constrained(root, example, subject), subject);
        }

        // a subjectAltName's directoryName, an empty subject, an excluded base
        Assert.Equal((-1, NameError, 0),
            Constrained(root, example, "CN=leaf, O=Example, C=US", Pki.SubjectAltName(Gn.Directory("CN=x, O=Other, C=US"))));
        Assert.Equal((0, None, -1), Constrained(root, example, "", Pki.SubjectAltName(Gn.Dns("leaf.test"))));
        X509Extension excluded = Pki.NameConstraints(null, [Gn.Directory("OU=Bad, O=Example, C=US")]);
        Assert.Equal((-1, NameError, 0), Constrained(root, excluded, "CN=x, OU=Bad, O=Example, C=US"));
        Assert.Equal((0, None, -1), Constrained(root, excluded, "CN=x, OU=Good, O=Example, C=US"));
    }

    /// <summary>
    /// A name of a form a CA constrains that the library cannot compare refuses the path
    /// (HTTPASM_PATH_ERROR_NAME_FORM: 4.2.1.10 has the application process the constraint or
    /// reject the certificate): registeredID, x400Address, and an otherName under otherName
    /// constraints - RFC 9598's SmtpUTF8Mailbox among them. (M3 step 10a: an SmtpUTF8Mailbox under
    /// rfc822Name constraints is compared now, by its domain: <see cref="HoldsSmtpUtf8MailboxesToRfc822Constraints"/>.)
    /// A name of such a form under constraints of other forms alone is not held.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p4#3", "RFC5280-4.2.1.10-p10#2", "RFC5280-4.2-p1#1")]
    public void RefusesFormsItCannotCompare()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        const string Smtp = "1.3.6.1.5.5.7.8.9", Upn = "1.3.6.1.4.1.311.20.2.3";
        Assert.Equal((-1, NameForm, 0),
            Constrained(root, Pki.NameConstraints([Gn.Registered("1.2.3.4")]), "CN=leaf", Pki.SubjectAltName(Gn.Registered("1.2.3.5"))));
        Assert.Equal((-1, NameForm, 0),
            Constrained(root, Pki.NameConstraints(null, [Gn.X400()]), "CN=leaf", Pki.SubjectAltName(Gn.X400())));
        Assert.Equal((-1, NameForm, 0),
            Constrained(root, Pki.NameConstraints([Gn.Other(Upn, "a")]), "CN=leaf", Pki.SubjectAltName(Gn.Other(Upn, "b"))));
        Assert.Equal((-1, NameForm, 0), Constrained(root, Pki.NameConstraints([Gn.Other(Smtp, "user@example.com")]), "CN=leaf",
            Pki.SubjectAltName(Gn.Other(Smtp, "user@example.com"))));
        // forms not constrained: not held
        Assert.Equal((0, None, -1), Constrained(root, Pki.NameConstraints([Gn.Email("example.com")]), "CN=leaf",
            Pki.SubjectAltName(Gn.Other(Upn, "user@example.com"), Gn.Registered("1.2.3.4"))));
        Assert.Equal((0, None, -1), Constrained(root, Pki.NameConstraints([Gn.Dns("example.com")]), "CN=leaf",
            Pki.SubjectAltName(Gn.Other(Smtp, "user@elsewhere.test"), Gn.Dns("example.com"))));
    }

    /// <summary>
    /// (M3 step 10a) RFC 9598 6: an SmtpUTF8Mailbox is held to the rfc822Name constraints by its domain - the octets
    /// after its last '@', its UTF-8 local part no part of it. A host base admits that domain alone (ASCII case
    /// ignored), a base from "." the domains below it, a mailbox base its domain (the local part stripped, as 9598's
    /// setup strips both sides'), a base of no octets every mailbox; an excluded base refuses what it admits. No
    /// character is a wildcard: a "*" base admits only "*". A mailbox the comparison cannot place - no '@', or a
    /// domain that is no A-label or NR-LDH name (a U-label, which 9598 3 forbids there) - refuses the path
    /// (HTTPASM_PATH_ERROR_NAME), as an rfc822Name that is no mailbox does; under constraints of no form it has, it is
    /// not held.
    /// </summary>
    [Fact]
    [Requirement("RFC9598-6-3#1", "RFC9598-6-3#2", "RFC9598-5-10#1")]
    public void HoldsSmtpUtf8MailboxesToRfc822Constraints()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        const string Smtp = "1.3.6.1.5.5.7.8.9";
        (string Base, bool Excluded, string Mailbox, bool Valid)[] cases =
        [
            ("example.com", false, "ü@example.com", true),
            ("example.com", false, "ü@EXAMPLE.Com", true),
            ("EXAMPLE.com", false, "ü@example.com", true),
            ("example.com", false, "ü@mail.example.com", false),
            ("example.com", false, "ü@elsewhere.test", false),
            (".example.com", false, "ü@mail.example.com", true),
            (".example.com", false, "ü@a.b.EXAMPLE.com", true),
            (".example.com", false, "ü@example.com", false),
            (".example.com", false, "ü@badexample.com", false),
            ("user@example.com", false, "ü@example.com", true),
            ("user@example.com", false, "ü@other.test", false),
            ("user@", false, "ü@example.com", false),
            ("", false, "ü@anything.test", true),
            ("*.example.com", false, "ü@a.example.com", false),
            ("example.com", true, "ü@example.com", false),
            ("example.com", true, "ü@other.test", true),
            (".example.com", true, "ü@mail.example.com", false),
            (".example.com", true, "ü@example.com", true),
            (".com", false, "ü@xn--exmple-cua.com", true),
            (".com", false, "ü@exämple.com", false),
            (".com", false, "üexample.com", false),
            (".com", false, "@example.com", false),
            (".com", false, "ü@", false),
            (".com", false, "ü@[192.0.2.1]", false),
            (".com", false, "ü@*.example.com", false),
        ];
        foreach ((string b, bool excluded, string mailbox, bool valid) in cases)
        {
            X509Extension constraints = excluded ? Pki.NameConstraints(null, [Gn.Email(b)]) : Pki.NameConstraints([Gn.Email(b)]);
            var expected = valid ? (0, None, -1) : (-1, NameError, 0);
            Assert.True(expected == Constrained(root, constraints, "CN=leaf", Pki.SubjectAltName(Gn.Other(Smtp, mailbox))),
                $"{(excluded ? "excluded" : "permitted")} \"{b}\" against \"{mailbox}\"");
        }

        // beside an rfc822Name the same constraints hold both: one outside fails the path
        Assert.Equal((-1, NameError, 0), Constrained(root, Pki.NameConstraints([Gn.Email("example.com")]), "CN=leaf",
            Pki.SubjectAltName(Gn.Email("user@example.com"), Gn.Other(Smtp, "ü@other.test"))));
        Assert.Equal((0, None, -1), Constrained(root, Pki.NameConstraints([Gn.Email("example.com")]), "CN=leaf",
            Pki.SubjectAltName(Gn.Email("user@example.com"), Gn.Other(Smtp, "ü@example.com"))));
    }

    /// <summary>
    /// Every CA's constraints hold below it (RFC 5280's permitted_subtrees as an intersection,
    /// excluded_subtrees as a union, over the path): an end entity under two constrained CAs must
    /// lie in both; a CA's own names are held to the constraints above it (named by its index);
    /// the anchor's constraints are the first (6.1.1 (h)'s initial subtrees) unless the anchor is
    /// given as its name and key; a self-issued intermediate's names are not held (6.1.3 (b)),
    /// but its constraints are.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1.1-p14", "RFC5280-6.1.2-p11", "RFC5280-4.2.1.10-p1#1", "RFC5280-6.2-p2#1")]
    public void HoldsEveryCasConstraintsBelowIt()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root", Pki.NameConstraints([Gn.Dns("example.com")]));
        using Cert ca = root.IssueCa("CN=CA", Pki.NameConstraints([Gn.Dns("sub.example.com")]));
        using Cert inBoth = ca.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns("x.sub.example.com")));
        using Cert rootsOnly = ca.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns("x.example.com")));
        using Cert neither = ca.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns("x.other.test")));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, inBoth, ca)));
        Assert.Equal((-1, NameError, 0), Short(Pki.Validate(root, rootsOnly, ca)));
        Assert.Equal((-1, NameError, 0), Short(Pki.Validate(root, neither, ca)));

        // a CA's own name outside the anchor's subtrees; the anchor as given
        using Cert strayCa = root.IssueCa("CN=Stray", Pki.SubjectAltName(Gn.Dns("ca.other.test")));
        using Cert underStray = strayCa.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns("x.example.com")));
        Assert.Equal((-1, NameError, 1), Short(Pki.Validate(root, underStray, strayCa)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, [underStray.Der, strayCa.Der], flags: AnchorAsGiven)));

        // a self-issued CA (its subject the CA's) whose own name lies outside: not held; its constraints are
        using Cert selfIssued = ca.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.SubjectAltName(Gn.Dns("ca.other.test")),
            Pki.NameConstraints(null, [Gn.Dns("no.sub.example.com")])]);
        using Cert fine = selfIssued.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns("yes.sub.example.com")));
        using Cert barred = selfIssued.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns("x.no.sub.example.com")));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, fine, selfIssued, ca)));
        Assert.Equal((-1, NameError, 0), Short(Pki.Validate(root, barred, selfIssued, ca)));
    }

    /// <summary>
    /// The comparisons of names with bases are bounded over the path (2^20, httpasm.h): a CA of
    /// 1,100 dNSName bases and a leaf of 1,000 names that each lie in the last base alone would make
    /// 1,100,000 comparisons - HTTPASM_PATH_ERROR_WORK, since 6g before any of them is made (the
    /// leaf's 1,002 names times the 1,100 subtrees charged first, as OpenSSL charges them) - where
    /// 900 names (990,000 comparisons, 992,200 pairs charged) still pass, so a hostile pair of
    /// certificates cannot make the work quadratic without bound.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1-p14")]
    public void BoundsTheComparisons()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        Gn[] bases = [.. Enumerable.Range(0, 1100).Select(i => Gn.Dns($"n{i}.test"))];
        using Cert ca = root.IssueCa("CN=CA", Pki.NameConstraints(bases));
        using Cert many = ca.IssueLeaf("CN=leaf", Pki.SubjectAltName([.. Enumerable.Range(0, 1000).Select(i => Gn.Dns($"x{i}.n1099.test"))]));
        using Cert fewer = ca.IssueLeaf("CN=leaf", Pki.SubjectAltName([.. Enumerable.Range(0, 900).Select(i => Gn.Dns($"x{i}.n1099.test"))]));
        Assert.Equal((-1, Work, 0), Short(Pki.Validate(root, many, ca)));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, fewer, ca)));
    }

    /// <summary>
    /// The comparisons at their edges: a name or a directoryName base past what a canonical form
    /// holds (65 RDNs: httpasm_name_canonical's bound), a permitted base or an excluded one, cannot
    /// be compared - HTTPASM_PATH_ERROR_WORK, never a guess; an emailAddress that is not an IA5String (PKCS #9's type) is no mailbox to
    /// hold; a subjectAltName's directoryName inside the subtree passes; bases of other forms in a
    /// list are passed over; an empty directoryName base admits every name; names whose canonical
    /// forms need one and two length octets compare alike; a base in capitals matches; a mailbox
    /// whose host is another length is another host; URIs that never reach a host (no ':', nothing
    /// after it, one '/') are refused under URI constraints, while a query or fragment right after
    /// the host ends it; and the comparison bound holds over excluded subtrees too.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.10-p11#2", "RFC5280-4.2.1.10-p6#4", "RFC5280-4.2.1.10-p9")]
    public void ComparesNamesAtTheirEdges()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        X509Extension anyDirectory = Pki.NameConstraints([Gn.Directory("")]);
        Assert.Equal((-1, Work, 0), ConstrainedNamed(root, anyDirectory, new X500DistinguishedName(ManyRdns(65))));
        Assert.Equal((0, None, -1), ConstrainedNamed(root, anyDirectory, new X500DistinguishedName(ManyRdns(64))));
        Assert.Equal((-1, Work, 0), Constrained(root, Pki.NameConstraints([new Gn(4, ManyRdns(65))]), "CN=leaf"));
        Assert.Equal((-1, Work, 0), Constrained(root, Pki.NameConstraints(null, [new Gn(4, ManyRdns(65))]), "CN=leaf"));  // (excluded alike)
        Assert.Equal((-1, Work, 0), Constrained(root, Pki.NameConstraints([Gn.Directory("O=Example")]), "O=Example",
            Pki.SubjectAltName(new Gn(4, ManyRdns(65)))));
        Assert.Equal((0, None, -1), Constrained(root, Pki.NameConstraints([Gn.Directory("O=Example")]), "O=Example",
            Pki.SubjectAltName(Gn.Directory("CN=x, O=Example"))));

        // an emailAddress in another string type: no mailbox
        Assert.Equal((0, None, -1), ConstrainedNamed(root, Pki.NameConstraints([Gn.Email("example.com")]), new X500DistinguishedName(
            Pki.Der(w =>
            {
                w.PushSequence();
                w.PushSetOf();
                w.PushSequence();
                w.WriteObjectIdentifier("1.2.840.113549.1.9.1");
                w.WriteCharacterString(System.Formats.Asn1.UniversalTagNumber.UTF8String, "user@other.test");
                w.PopSequence();
                w.PopSetOf();
                w.PopSequence();
            }))));

        // bases of other forms passed over; long canonical forms; a base in capitals; a host of another length
        Assert.Equal((0, None, -1), Constrained(root, Pki.NameConstraints([Gn.Dns("example.com"), Gn.Email("example.com")]), "CN=leaf",
            Pki.SubjectAltName(Gn.Email("user@example.com"))));
        string longO = new('a', 200);
        Assert.Equal((0, None, -1), Constrained(root, Pki.NameConstraints([Gn.Directory($"O={longO}, C=US")]), $"CN=leaf, O={longO}, C=US"));
        Assert.Equal((-1, NameError, 0), Constrained(root, Pki.NameConstraints([Gn.Directory($"O={longO}, C=US")]), $"CN=leaf, O={longO}b, C=US"));
        Assert.Equal((0, None, -1), Constrained(root, Pki.NameConstraints([Gn.Dns("EXAMPLE.COM")]), "CN=leaf", Pki.SubjectAltName(Gn.Dns("www.example.com"))));
        Assert.Equal((-1, NameError, 0), Constrained(root, Pki.NameConstraints([Gn.Email("boss@example.com")]), "CN=leaf",
            Pki.SubjectAltName(Gn.Email("boss@example.co"))));

        // URIs at the edges of their syntax
        X509Extension uris = Pki.NameConstraints([Gn.Uri("example.com")]);
        foreach (string hostless in new[] { "nocolon", "x:", "https:/example.com" })
        {
            Assert.True((-1, NameError, 0) == Constrained(root, uris, "CN=leaf", Pki.SubjectAltName(Gn.Uri(hostless))), hostless);
        }

        Assert.Equal((0, None, -1), Constrained(root, uris, "CN=leaf", Pki.SubjectAltName(Gn.Uri("https://example.com?q"), Gn.Uri("https://example.com#f"))));

        // the comparison bound over excluded subtrees: 1,100 bases none of 1,000 names lies in
        // (since 6g refused before any comparison: the names times the subtrees charged first)
        Gn[] bases = [.. Enumerable.Range(0, 1100).Select(i => Gn.Dns($"n{i}.test"))];
        Assert.Equal((-1, Work, 0), Constrained(root, Pki.NameConstraints(null, bases), "CN=leaf",
            Pki.SubjectAltName([.. Enumerable.Range(0, 1000).Select(i => Gn.Dns($"x{i}.elsewhere.test"))])));
    }

    // ---- policies (RFC 9618's graph) -----------------------------------------------------------------

    /// <summary>
    /// The policy set of a path's assertions (6.1.3 (d)-(f), 6.1.5 (g) as RFC 9618 has them): no
    /// certificate with certificatePolicies leaves the graph NULL - valid, an empty set, unless
    /// initial-explicit-policy asks for one (HTTPASM_PATH_ERROR_POLICY at the first certificate
    /// whose graph is NULL); a policy asserted down the path is the set; a policy the end entity
    /// asserts that nothing above expects ends the graph; anyPolicy carries every policy down, and
    /// a path of anyPolicy alone is every policy (HTTPASM_PATH_ANY_POLICY). The output is the set
    /// alone, never a tree, and without qualifiers (9618 4.2).
    /// </summary>
    [Fact]
    [Requirement("RFC9618-4-2", "RFC9618-4.2-2#1", "RFC9618-4.2-2#2", "RFC9618-4.2-3", "RFC9618-5.6-2.2", "RFC5280-4.2.1.4-p2",
        "RFC9618-5.2-2.1.1.1", "RFC9618-5.5-2.1.1.2.4.2.2.1")]
    public void GathersThePoliciesOfAPath()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        Assert.Equal(new Verdict(0, None, -1, [], false), Policies(root, [], []), VerdictComparer.Instance);
        Assert.Equal((-1, Policy, 1), Short(Policies(root, [], [], flags: ExplicitPolicy)));
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Policies(root, [P1], [P1], flags: ExplicitPolicy), VerdictComparer.Instance);
        Assert.Equal(new Verdict(0, None, -1, [], false), Policies(root, [P1], [P2]), VerdictComparer.Instance);
        Assert.Equal((-1, Policy, 0), Short(Policies(root, [P1], [P2], flags: ExplicitPolicy)));
        Assert.Equal(new Verdict(0, None, -1, [P2], false), Policies(root, [Pki.AnyPolicy], [P2]), VerdictComparer.Instance);
        Assert.Equal(new Verdict(0, None, -1, [], true), Policies(root, [Pki.AnyPolicy], [Pki.AnyPolicy]), VerdictComparer.Instance);
        // P2 pruned (no child), P1 kept; anyPolicy in the end entity carries both down
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Policies(root, [P1, P2], [P1]), VerdictComparer.Instance);
        Assert.Equal(new Verdict(0, None, -1, [P1, P2], false), Policies(root, [P1, P2], [Pki.AnyPolicy, P1]), VerdictComparer.Instance);
        Assert.Equal(new Verdict(0, None, -1, [P1, P2], false), Policies(root, [P1, P2], [Pki.AnyPolicy]), VerdictComparer.Instance);
        // the end entity alone asserting: its policies under the anyPolicy node of depth 0
        using Cert leaf = root.IssueLeaf("CN=leaf", Pki.Policies(P1, P3));
        Assert.Equal(new Verdict(0, None, -1, [P1, P3], false), Pki.Validate(root.Der, [leaf.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);
    }

    /// <summary>
    /// user-initial-policy-set (6.1.1 (c), 9618 5.5): only its policies stay in the set; when the
    /// authority's set holds anyPolicy, each of the user's joins instead; an empty result with
    /// explicit_policy 0 is HTTPASM_PATH_ERROR_POLICY for the path as a whole (index -1); a set
    /// naming anyPolicy is any-policy.
    /// </summary>
    [Fact]
    [Requirement("RFC9618-4.2-2#2")]
    public void HoldsTheSetToTheUsersPolicies()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Policies(root, [P1, P2], [P1, P2], user: [P1]), VerdictComparer.Instance);
        Assert.Equal(new Verdict(0, None, -1, [], false), Policies(root, [P1], [P1], user: [P3]), VerdictComparer.Instance);
        Assert.Equal((-1, Policy, -1), Short(Policies(root, [P1], [P1], user: [P3], flags: ExplicitPolicy)));
        Assert.Equal(new Verdict(0, None, -1, [P2, P3], false),
            Policies(root, [Pki.AnyPolicy], [Pki.AnyPolicy], user: [P2, P3, P2]), VerdictComparer.Instance);
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Policies(root, [P1], [P1], user: [P3, Pki.AnyPolicy]), VerdictComparer.Instance);
    }

    /// <summary>
    /// Policy mappings (6.1.4 (b) as 9618 5.4 has it): a CA asserting P1 and mapping P1 to P2 lets
    /// an end entity asserting P2 hold - the set names P1, the anchor's domain; two mappings of
    /// one issuer domain both count; a CA asserting anyPolicy maps through a node of its own; under
    /// initial-policy-mapping-inhibit, or a CA's inhibitPolicyMapping of 0 above the mapping, the
    /// mapped node is deleted instead and the graph pruned. A mapping from or to anyPolicy is
    /// malformed (4.2.1.5: the extension's reader refuses it).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1-p2#1", "RFC5280-4.2.1.11-p4#2", "RFC5280-4.2.1.11-p4#3", "RFC5280-4.2.1.5-p3#2", "RFC5280-4.2.1.5-p5#1")]
    public void FollowsPolicyMappings()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert mapper = root.IssueCa("CN=Mapper", Pki.Policies(P1), Pki.PolicyMappings((P1, P2)));
        using Cert leaf = mapper.IssueLeaf("CN=leaf", Pki.Policies(P2));
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Pki.Validate(root.Der, [leaf.Der, mapper.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);
        Assert.Equal((-1, Policy, 0), Short(Pki.Validate(root.Der, [leaf.Der, mapper.Der], flags: ExplicitPolicy | InhibitMapping)));

        using Cert twoMaps = root.IssueCa("CN=Two maps", Pki.Policies(P1), Pki.PolicyMappings((P1, P2), (P1, P3)));
        using Cert leaf3 = twoMaps.IssueLeaf("CN=leaf", Pki.Policies(P3));
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Pki.Validate(root.Der, [leaf3.Der, twoMaps.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);

        using Cert anyMapper = root.IssueCa("CN=Any mapper", Pki.Policies(Pki.AnyPolicy), Pki.PolicyMappings((P1, P2)));
        using Cert leafUnderAny = anyMapper.IssueLeaf("CN=leaf", Pki.Policies(P2));
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Pki.Validate(root.Der, [leafUnderAny.Der, anyMapper.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);

        // inhibitPolicyMapping 0 in the CA above the mapper
        using Cert inhibitor = root.IssueCa("CN=Inhibitor", Pki.Policies(P1), Pki.PolicyConstraints(null, 0));
        using Cert mapper2 = inhibitor.IssueCa("CN=Mapper", Pki.Policies(P1), Pki.PolicyMappings((P1, P2)));
        using Cert leaf2 = mapper2.IssueLeaf("CN=leaf", Pki.Policies(P2));
        Assert.Equal((-1, Policy, 0), Short(Pki.Validate(root.Der, [leaf2.Der, mapper2.Der, inhibitor.Der], flags: ExplicitPolicy)));
        using Cert permissive = root.IssueCa("CN=Inhibitor", Pki.Policies(P1));
        using Cert mapper3 = permissive.IssueCa("CN=Mapper", Pki.Policies(P1), Pki.PolicyMappings((P1, P2)));
        using Cert leaf4 = mapper3.IssueLeaf("CN=leaf", Pki.Policies(P2));
        Assert.Equal(new Verdict(0, None, -1, [P1], false),
            Pki.Validate(root.Der, [leaf4.Der, mapper3.Der, permissive.Der], flags: ExplicitPolicy), VerdictComparer.Instance);

        // a mapping from anyPolicy
        using Cert fromAny = root.IssueCa("CN=From any", Pki.Policies(P1), Pki.PolicyMappings((Pki.AnyPolicy, P2)));
        using Cert leaf5 = fromAny.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Malformed, 1), Short(Pki.Validate(root, leaf5, fromAny)));
    }

    /// <summary>
    /// requireExplicitPolicy (6.1.4 (i), 6.1.5 (b)): 0 in a CA makes explicit_policy 0 at once, so
    /// an end entity without policies below it fails (HTTPASM_PATH_ERROR_POLICY, index 0) while one
    /// asserting the CA's policy passes; 1 lets one more certificate go first; 0 in the end entity
    /// itself takes effect in the wrap-up (the empty set fails there: index -1). A self-issued CA
    /// does not count down (6.1.4 (h)): explicit_policy reaches 0 a certificate later, so the end
    /// entity's own processing passes and the wrap-up's empty set is what fails (index -1, where a
    /// count that took the self-issued CA would fail at the end entity, index 0).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.11-p4#1", "RFC5280-4.2.1.11-p4#4")]
    public void RequiresExplicitPolicyWhereAsked()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert strict = root.IssueCa("CN=Strict", Pki.Policies(P1), Pki.PolicyConstraints(0, null));
        using Cert bare = strict.IssueLeaf("CN=leaf");
        using Cert asserting = strict.IssueLeaf("CN=leaf", Pki.Policies(P1));
        Assert.Equal((-1, Policy, 0), Short(Pki.Validate(root, bare, strict)));
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Pki.Validate(root, asserting, strict), VerdictComparer.Instance);

        // requireExplicitPolicy 1: the next CA may go without, the end entity below it may not
        using Cert oneAhead = root.IssueCa("CN=One ahead", Pki.Policies(P1), Pki.PolicyConstraints(1, null));
        using Cert plain = oneAhead.IssueCa("CN=Plain", Pki.Policies(P1));
        using Cert bareLeaf = plain.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Policy, 0), Short(Pki.Validate(root, bareLeaf, plain, oneAhead)));
        using Cert assertingLeaf = plain.IssueLeaf("CN=leaf", Pki.Policies(P1));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, assertingLeaf, plain, oneAhead)));
        // a self-issued CA between: not counted, so the end entity's (f) passes on explicit_policy 1
        // and the wrap-up's empty set fails the path as a whole
        using Cert rolled = oneAhead.Issue("CN=One ahead", [.. Pki.CaExtensions(), Pki.Policies(P1)]);
        using Cert bareAfterRoll = rolled.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Policy, -1), Short(Pki.Validate(root, bareAfterRoll, rolled, oneAhead)));
        using Cert assertingAfterRoll = rolled.IssueLeaf("CN=leaf", Pki.Policies(P1));
        Assert.Equal((0, None, -1), Short(Pki.Validate(root, assertingAfterRoll, rolled, oneAhead)));

        // the end entity's own requireExplicitPolicy 0: the wrap-up's set must not be empty
        using Cert noPolicyCa = root.IssueCa("CN=No policy CA");
        using Cert selfStrict = noPolicyCa.IssueLeaf("CN=leaf", Pki.PolicyConstraints(0, null));
        Assert.Equal((-1, Policy, -1), Short(Pki.Validate(root, selfStrict, noPolicyCa)));
    }

    /// <summary>
    /// inhibitAnyPolicy (6.1.3 (d)(2), 6.1.4 (j)): a CA's 0 stops anyPolicy from carrying policies
    /// down in the certificates below it (initial-any-policy-inhibit does the same from the
    /// start), except in a self-issued CA; without it, anyPolicy carries the end entity's policy
    /// through.
    /// </summary>
    [Fact]
    [Requirement("RFC9618-6.1-1")]
    public void InhibitsAnyPolicyWhereAsked()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert open = root.IssueCa("CN=Open", Pki.Policies(Pki.AnyPolicy));
        using Cert below = open.IssueCa("CN=Below", Pki.Policies(Pki.AnyPolicy));
        using Cert leaf = below.IssueLeaf("CN=leaf", Pki.Policies(P1));
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Pki.Validate(root.Der, [leaf.Der, below.Der, open.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);
        Assert.Equal((-1, Policy, 2), Short(Pki.Validate(root.Der, [leaf.Der, below.Der, open.Der], flags: ExplicitPolicy | InhibitAnyPolicyFlag)));

        using Cert closing = root.IssueCa("CN=Closing", Pki.Policies(Pki.AnyPolicy), Pki.InhibitAnyPolicy(0));
        using Cert under = closing.IssueCa("CN=Below", Pki.Policies(Pki.AnyPolicy));
        using Cert leaf2 = under.IssueLeaf("CN=leaf", Pki.Policies(P1));
        Assert.Equal((-1, Policy, 1), Short(Pki.Validate(root.Der, [leaf2.Der, under.Der, closing.Der], flags: ExplicitPolicy)));
        Assert.Equal(new Verdict(0, None, -1, [], false), Pki.Validate(root.Der, [leaf2.Der, under.Der, closing.Der]), VerdictComparer.Instance);

        // a self-issued CA keeps anyPolicy alive below an inhibitor
        using Cert rollover = closing.Issue("CN=Closing", [.. Pki.CaExtensions(), Pki.Policies(Pki.AnyPolicy)]);
        using Cert leaf3 = rollover.IssueLeaf("CN=leaf", Pki.Policies(P1));
        Assert.Equal(new Verdict(0, None, -1, [P1], false), Pki.Validate(root.Der, [leaf3.Der, rollover.Der, closing.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);
    }

    /// <summary>
    /// The graph's other turns, each with its set: a mapped node is asked for a policy its
    /// mappings do not give (the end entity's then has no parent); a mapped node's mappings of
    /// other issuer domains are passed over; nodes deleted by an inhibited mapping are passed over
    /// by the next depth's matching, by the pruning and by anyPolicy's carrying down (and a second
    /// mapping of the deleted issuer domain finds nothing to delete); a node whose only sibling
    /// below came through the anyPolicy node is pruned; the end entity's anyPolicy under
    /// initial-any-policy-inhibit carries nothing; anyPolicy carries a mapped node's subject
    /// domains down; a mapping of a policy with neither a node nor an anyPolicy node maps nothing,
    /// and under inhibition deletes nothing; a set of anyPolicy alone satisfies
    /// initial-explicit-policy; and a user-initial-policy-set too long for the set's entries is
    /// HTTPASM_PATH_ERROR_WORK.
    /// </summary>
    [Fact]
    [Requirement("RFC9618-4-2", "RFC5280-6.1-p2#1")]
    public void WalksEveryTurnOfTheGraph()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        const string P4 = "1.3.6.1.4.1.55555.10.4", P5 = "1.3.6.1.4.1.55555.10.5", P7 = "1.3.6.1.4.1.55555.10.7",
            P8 = "1.3.6.1.4.1.55555.10.8", P9 = "1.3.6.1.4.1.55555.10.9";

        // a mapped node asked for a policy it does not map to
        using Cert mapper = root.IssueCa("CN=Mapper", Pki.Policies(P1), Pki.PolicyMappings((P1, P2)));
        using Cert p3Leaf = mapper.IssueLeaf("CN=leaf", Pki.Policies(P3));
        Assert.Equal((-1, Policy, 0), Short(Pki.Validate(root.Der, [p3Leaf.Der, mapper.Der], flags: ExplicitPolicy)));

        // mappings of two issuer domains: P3's node expects P4, P1's scan passes over P3's mapping
        using Cert twoDomains = root.IssueCa("CN=Two domains", Pki.Policies(P1, P3), Pki.PolicyMappings((P1, P2), (P3, P4)));
        using Cert p4Leaf = twoDomains.IssueLeaf("CN=leaf", Pki.Policies(P4));
        Assert.Equal(new Verdict(0, None, -1, [P3], false), Pki.Validate(root.Der, [p4Leaf.Der, twoDomains.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);

        // an inhibited mapping deletes P1 (its second mapping finds it deleted); P3 lives on
        using Cert deleting = root.IssueCa("CN=Deleting", Pki.Policies(P1, P3), Pki.PolicyMappings((P1, P2), (P1, P5)));
        using Cert matching = deleting.IssueLeaf("CN=leaf", Pki.Policies(P3, P2));
        using Cert carried = deleting.IssueLeaf("CN=leaf", Pki.Policies(Pki.AnyPolicy));
        Assert.Equal(new Verdict(0, None, -1, [P3], false),
            Pki.Validate(root.Der, [matching.Der, deleting.Der], flags: ExplicitPolicy | InhibitMapping), VerdictComparer.Instance);
        Assert.Equal(new Verdict(0, None, -1, [P3], false),
            Pki.Validate(root.Der, [carried.Der, deleting.Der], flags: ExplicitPolicy | InhibitMapping), VerdictComparer.Instance);

        // P1's only possible child came through the anyPolicy node: P1 pruned, P2 the set
        Assert.Equal(new Verdict(0, None, -1, [P2], false), Policies(root, [Pki.AnyPolicy, P1], [P2], flags: ExplicitPolicy),
            VerdictComparer.Instance);
        // the end entity's anyPolicy under initial-any-policy-inhibit
        Assert.Equal((-1, Policy, 0), Short(Policies(root, [P1], [Pki.AnyPolicy], flags: ExplicitPolicy | InhibitAnyPolicyFlag)));

        // anyPolicy carrying a mapped node's subject domains (and passing over another domain's mapping)
        using Cert spreading = root.IssueCa("CN=Spreading", Pki.Policies(P1, P7), Pki.PolicyMappings((P1, P2), (P7, P8), (P1, P3)));
        using Cert anyLeaf = spreading.IssueLeaf("CN=leaf", Pki.Policies(Pki.AnyPolicy));
        Assert.Equal(new Verdict(0, None, -1, [P1, P7], false), Pki.Validate(root.Der, [anyLeaf.Der, spreading.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);

        // a mapping of a policy without a node or an anyPolicy node: nothing mapped, nothing deleted
        using Cert idle = root.IssueCa("CN=Idle mapper", Pki.Policies(P3), Pki.PolicyMappings((P9, P2)));
        using Cert idleLeaf = idle.IssueLeaf("CN=leaf", Pki.Policies(P3));
        Assert.Equal(new Verdict(0, None, -1, [P3], false), Pki.Validate(root.Der, [idleLeaf.Der, idle.Der], flags: ExplicitPolicy),
            VerdictComparer.Instance);
        Assert.Equal(new Verdict(0, None, -1, [P3], false),
            Pki.Validate(root.Der, [idleLeaf.Der, idle.Der], flags: ExplicitPolicy | InhibitMapping), VerdictComparer.Instance);

        // anyPolicy alone satisfies initial-explicit-policy; a user set too long for the entries
        Assert.Equal(new Verdict(0, None, -1, [], true), Policies(root, [Pki.AnyPolicy], [Pki.AnyPolicy], flags: ExplicitPolicy),
            VerdictComparer.Instance);
        string[] tooMany = [.. Enumerable.Range(0, 1025).Select(i => $"1.3.6.1.4.1.55555.30.{i}")];
        Assert.Equal((-1, Work, -1), Short(Policies(root, [Pki.AnyPolicy], [Pki.AnyPolicy], user: tooMany)));
    }

    /// <summary>
    /// The graph's bound holds wherever the graph grows: while anyPolicy carries policies down
    /// (15 CAs of 64 policies, then an end entity asserting anyPolicy alone: 961 + 64 nodes) -
    /// through plain nodes, and through mapped ones (the 15th CA mapping each of its policies to
    /// a new one) - and while a mapping makes nodes through the anyPolicy node (14 CAs asserting
    /// anyPolicy and 63 policies, then one asserting anyPolicy with 64 mappings of new issuer
    /// domains: 961 + 64): HTTPASM_PATH_ERROR_WORK named by the certificate whose processing passed it.
    /// </summary>
    [Fact]
    [Requirement("RFC9618-5.6-2.3")]
    public void BoundsTheGraphWhereverItGrows()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        string[] many = [.. Enumerable.Range(0, 64).Select(i => $"1.3.6.1.4.1.55555.20.{i}")];
        string[] anyAnd63 = [Pki.AnyPolicy, .. many.Take(63)];
        var chain = new List<Cert>();
        try
        {
            // carrying down, through plain nodes and through mapped ones
            Cert issuer = root;
            for (int i = 0; i < 14; i++)
            {
                issuer = issuer.IssueCa($"CN=CA {i}", Pki.Policies(many));
                chain.Add(issuer);
            }

            using Cert plain = issuer.IssueCa("CN=CA 14", Pki.Policies(many));
            using Cert mapper = issuer.IssueCa("CN=CA 14", Pki.Policies(many), Pki.PolicyMappings([.. many.Select(p => (p, p + ".1"))]));
            foreach (Cert last in new[] { plain, mapper })
            {
                using Cert anyEnd = last.IssueCa("CN=Any end", Pki.Policies(Pki.AnyPolicy));
                byte[][] carrying = [anyEnd.Der, last.Der, .. Enumerable.Range(0, 14).Reverse().Select(i => chain[i].Der)];
                Assert.Equal((-1, Work, 0), Short(Pki.Validate(root.Der, carrying, flags: ExplicitPolicy)));
            }

            // mapping through the anyPolicy node
            var anyChain = new List<Cert>();
            try
            {
                issuer = root;
                for (int i = 0; i < 14; i++)
                {
                    issuer = issuer.IssueCa($"CN=Any CA {i}", Pki.Policies(anyAnd63));
                    anyChain.Add(issuer);
                }

                (string, string)[] fresh = [.. Enumerable.Range(0, 64).Select(i => ($"1.3.6.1.4.1.55555.40.{i}", $"1.3.6.1.4.1.55555.41.{i}"))];
                using Cert mapping = issuer.IssueCa("CN=Mapping CA", Pki.Policies(Pki.AnyPolicy), Pki.PolicyMappings(fresh));
                using Cert leaf = mapping.IssueLeaf("CN=leaf");
                byte[][] mapped = [leaf.Der, mapping.Der, .. Enumerable.Range(0, 14).Reverse().Select(i => anyChain[i].Der)];
                Assert.Equal((-1, Work, 1), Short(Pki.Validate(root.Der, mapped, flags: ExplicitPolicy)));
            }
            finally
            {
                foreach (Cert c in anyChain)
                {
                    c.Dispose();
                }
            }
        }
        finally
        {
            foreach (Cert c in chain)
            {
                c.Dispose();
            }
        }
    }

    /// <summary>
    /// The graph's size is bounded (HTTPASM_PATH_POLICY_NODES, RFC 9618 6.3's limit on a graph
    /// already linear): CAs each asserting the same 64 policies make 64 nodes a depth - 16 of them
    /// need 1 + 16 x 64 = 1,025 nodes, one past the bound (HTTPASM_PATH_ERROR_WORK, at the 16th),
    /// where 15 (961) pass.
    /// </summary>
    [Fact]
    [Requirement("RFC9618-5.6-2.3")]
    public void BoundsThePolicyGraph()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        string[] many = [.. Enumerable.Range(0, 64).Select(i => $"1.3.6.1.4.1.55555.20.{i}")];
        var chain = new List<Cert>();
        try
        {
            Cert issuer = root;
            for (int i = 0; i < 17; i++)
            {
                issuer = issuer.IssueCa($"CN=CA {i}", Pki.Policies(many));
                chain.Add(issuer);
            }

            byte[][] Path(int cas) => [.. Enumerable.Range(0, cas).Reverse().Select(i => chain[i].Der)];
            Assert.Equal((0, None, -1), Short(Pki.Validate(root.Der, Path(15), flags: ExplicitPolicy)));
            Assert.Equal((-1, Work, 0), Short(Pki.Validate(root.Der, Path(16), flags: ExplicitPolicy)));
            Assert.Equal((-1, Work, 1), Short(Pki.Validate(root.Der, Path(17), flags: ExplicitPolicy)));
        }
        finally
        {
            foreach (Cert c in chain)
            {
                c.Dispose();
            }
        }
    }

    // ---- the fuzzer's seeds -----------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes tests/fuzz/path.c's seeds into the folder HTTPASM_PATH_SEEDS names, run by
    /// name only (explicit). Each seed is the fuzzer's framing - an options octet, then each
    /// TBSCertificate after two octets of its length, the anchor's first and the path's from the end
    /// entity - every TBSCertificate carrying the harness's fixed Ed25519 key (RFC 8032's seed 01 02
    /// ... 20), which signs them all: chains under each rule of RFC 5280 6.1 - name constraints of
    /// every form with names of every form, policies with mappings and the three constraints, path
    /// lengths, purposes, self-issued CAs, an unknown critical extension, an emailAddress subject;
    /// and (6g) the anchor's own certificate at the top of a path and as a chain of one, whose
    /// signature path validation passes over (the comparison is a string instruction libFuzzer
    /// cannot see, so a seed reaches it). The TBSCertificates are the same on every run: writing
    /// the seeds again changes no committed one.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_PATH_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_PATH_SEEDS") ?? throw new InvalidOperationException("HTTPASM_PATH_SEEDS: the seeds' folder");
        Directory.CreateDirectory(folder);
        byte[] publicKey = new byte[32], seed = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
        fixed (byte* pub = publicKey, s = seed)
        {
            Native.Ed25519PublicKey(pub, s);
        }

        int n = 0;
        void Seed(byte options, params byte[][] tbs) =>
            File.WriteAllBytes(Path.Combine(folder, $"seed-{n++:D3}"), [options, .. tbs.SelectMany(t => (byte[])[(byte)(t.Length >> 8), (byte)t.Length, .. t])]);
        byte[] Tbs(string subject, string issuer, params X509Extension[] extensions) => FuzzTbs(publicKey, subject, issuer, extensions);
        X509Extension[] ca = Pki.CaExtensions();
        byte[] root = Tbs("CN=Fuzz Root", "CN=Fuzz Root", ca);

        Seed(0x00, root, Tbs("CN=leaf", "CN=Fuzz Root"));
        Seed(0x10, root, Tbs("CN=leaf", "CN=CA", Pki.SubjectAltName(Gn.Dns("www.example.com"), Gn.Email("a@example.com")),
                Pki.ExtendedKeyUsage(ServerAuthOid)),
            Tbs("CN=CA", "CN=Fuzz Root", [.. ca, Pki.NameConstraints([Gn.Dns("example.com")], [Gn.Email("bad.example.com")])]));
        Seed(0x41, root, Tbs("CN=leaf", "CN=CA", Pki.Policies(P2)),
            Tbs("CN=CA", "CN=Fuzz Root", [.. ca, Pki.Policies(P1), Pki.PolicyMappings((P1, P2)), Pki.PolicyConstraints(1, 2)]));
        Seed(0x00, Tbs("CN=Fuzz Root", "CN=Fuzz Root", [.. ca, Pki.NameConstraints(
                [Gn.Dns("example.com"), Gn.Email(".example.com"), Gn.Uri("example.com"), Gn.Ip("192.0.2.0/24"), Gn.Directory("O=Example")],
                [Gn.Dns("bad.example.com"), Gn.Ip("2001:db8::/32")])]),
            Tbs("O=Example", "CN=CA", Pki.SubjectAltName(Gn.Dns("x.example.com"), Gn.Email("a@b.example.com"), Gn.Uri("https://example.com/"),
                Gn.Ip("192.0.2.9"), Gn.Directory("CN=x, O=Example"), Gn.Registered("1.2.3.4"), Gn.Other("1.3.6.1.5.5.7.8.9", "a@example.com"))),
            Tbs("CN=CA", "CN=Fuzz Root", ca));
        Seed(0x00, root, Tbs("CN=leaf", "CN=CA 2"), Tbs("CN=CA 2", "CN=CA", ca), Tbs("CN=CA", "CN=Fuzz Root", Pki.CaExtensions(0)));
        Seed(0x10, root, Tbs("CN=leaf", "CN=CA", Pki.ExtendedKeyUsage(ServerAuthOid)), Tbs("CN=CA", "CN=Fuzz Root", [.. ca, Pki.ExtendedKeyUsage(ClientAuthOid)]));
        Seed(0x01, root, Tbs("CN=leaf", "CN=CA 2", Pki.Policies(P1)), Tbs("CN=CA 2", "CN=CA", [.. ca, Pki.Policies(Pki.AnyPolicy)]),
            Tbs("CN=CA", "CN=Fuzz Root", [.. ca, Pki.Policies(Pki.AnyPolicy), Pki.InhibitAnyPolicy(0)]));
        Seed(0x05, root, Tbs("CN=leaf", "CN=CA", Pki.Policies(P1)), Tbs("CN=CA", "CN=CA", [.. ca, Pki.Policies(Pki.AnyPolicy)]),
            Tbs("CN=CA", "CN=Fuzz Root", [.. ca, Pki.Policies(Pki.AnyPolicy, P1), Pki.InhibitAnyPolicy(0)]));
        Seed(0x08, Tbs("CN=Fuzz Root", "CN=Fuzz Root", [.. ca, Pki.Unknown(true)]), Tbs("CN=leaf", "CN=CA", Pki.Unknown(false)),
            Tbs("CN=CA", "CN=Fuzz Root", [.. ca, Pki.Unknown(true)]));
        Seed(0x20, Tbs("CN=Fuzz Root", "CN=Fuzz Root", [.. Pki.CaExtensions(3), Pki.ExtendedKeyUsage(ClientAuthOid)]),
            Tbs("E=user@example.com, CN=leaf", "CN=CA"), Tbs("CN=CA", "CN=Fuzz Root", [.. ca, Pki.NameConstraints([Gn.Email("example.com")])]));
        Seed(0x83, root, Tbs("CN=leaf", "CN=CA 3", Pki.Policies(P3)),
            Tbs("CN=CA 3", "CN=CA 2", [.. ca, Pki.Policies(P2, P3), Pki.PolicyMappings((P2, P3))]),
            Tbs("CN=CA 2", "CN=CA", [.. ca, Pki.Policies(Pki.AnyPolicy), Pki.PolicyMappings((P1, P2))]),
            Tbs("CN=CA", "CN=Fuzz Root", [.. ca, Pki.Policies(P1, Pki.AnyPolicy)]));
        Seed(0x00, root, Tbs("CN=leaf", "CN=Fuzz Root", Pki.Policies(P1, P2, P3)));
        // (6g) the anchor's own certificate at the top of the path, its signature unverified (one key
        // signs every item, deterministically, so the same TBS is the same DER): above an end entity,
        // and alone - the chain of one
        Seed(0x00, root, Tbs("CN=leaf", "CN=Fuzz Root"), root);
        Seed(0x00, root, root);
    }

    /// <summary>
    /// Not a test: writes the benchmarks' chains (benchmarks/bench's rivals/path_validate, BENCH_PATH_DIR) into the
    /// folder HTTPASM_PATH_CHAINS names - tests/HttpAsm.Tests/data/path, committed - run by name only (explicit):
    /// an ECDSA chain (a P-384 root signing a P-256 CA with SHA-384, the CA a P-256 leaf with SHA-256) and an RSA
    /// chain (a 4096-bit root over 2048-bit ones, PKCS #1 v1.5 with SHA-256), as a web PKI's: the root's
    /// basicConstraints, keyUsage and key identifier; the CA's pathLenConstraint 0, keyUsage, extKeyUsage
    /// (serverAuth, clientAuth), CA/Browser Forum's domain-validated policy, both key identifiers, AIA (caIssuers,
    /// OCSP) and CRL distribution point; the leaf's the same with cA FALSE, serverAuth alone and two DNS names.
    /// Valid 2026 to 2126, so the benchmark's time (2026-06-01) lies inside them for a century. Each file the DER of
    /// one certificate: PREFIX-root.der, PREFIX-ca.der, PREFIX-leaf.der.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_PATH_CHAINS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheBenchmarksChains()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_PATH_CHAINS") ?? throw new InvalidOperationException("HTTPASM_PATH_CHAINS: the chains' folder");
        Directory.CreateDirectory(folder);
        var from = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var to = new DateTimeOffset(2126, 1, 1, 0, 0, 0, TimeSpan.Zero);
        const string DomainValidated = "2.23.140.1.2.1";

        void Chain(string prefix, AsymmetricAlgorithm rootKey, AsymmetricAlgorithm caKey, AsymmetricAlgorithm leafKey, HashAlgorithmName rootHash)
        {
            CertificateRequest Request(string subject, AsymmetricAlgorithm key, HashAlgorithmName hash) => key switch
            {
                ECDsa ec => new CertificateRequest(subject, ec, hash),
                RSA rsa => new CertificateRequest(subject, rsa, hash, RSASignaturePadding.Pkcs1),
                _ => throw new InvalidOperationException("a key of another kind"),
            };
            X509SignatureGenerator Signer(AsymmetricAlgorithm key) => key switch
            {
                ECDsa ec => X509SignatureGenerator.CreateForECDsa(ec),
                RSA rsa => X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1),
                _ => throw new InvalidOperationException("a key of another kind"),
            };
            X509Extension[] Pkix(string host) =>
            [
                new X509AuthorityInformationAccessExtension([$"http://ocsp.{host}"], [$"http://{host}/ca.crt"]),
                CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([$"http://{host}/ca.crl"]),
            ];

            var rootName = new X500DistinguishedName($"CN=HttpAsm Bench {prefix} Root, O=HttpAsm, C=US");
            var caName = new X500DistinguishedName($"CN=HttpAsm Bench {prefix} CA, O=HttpAsm, C=US");
            CertificateRequest root = Request(rootName.Name, rootKey, rootHash);
            var rootSki = new X509SubjectKeyIdentifierExtension(root.PublicKey, false);
            root.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            root.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            root.CertificateExtensions.Add(rootSki);
            using X509Certificate2 rootCert = root.Create(rootName, Signer(rootKey), from, to, [0x01]);

            CertificateRequest ca = Request(caName.Name, caKey, rootHash);
            var caSki = new X509SubjectKeyIdentifierExtension(ca.PublicKey, false);
            ca.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            ca.CertificateExtensions.Add(new X509KeyUsageExtension(
                X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            ca.CertificateExtensions.Add(Pki.ExtendedKeyUsage("1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2"));
            ca.CertificateExtensions.Add(Pki.Policies(DomainValidated));
            ca.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(rootSki));
            ca.CertificateExtensions.Add(caSki);
            foreach (X509Extension e in Pkix("root.example"))
            {
                ca.CertificateExtensions.Add(e);
            }

            using X509Certificate2 caCert = ca.Create(rootName, Signer(rootKey), from, to, [0x02]);

            CertificateRequest leaf = Request("CN=example.com", leafKey, HashAlgorithmName.SHA256);
            leaf.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leaf.CertificateExtensions.Add(new X509KeyUsageExtension(leafKey is RSA
                ? X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment
                : X509KeyUsageFlags.DigitalSignature, true));
            leaf.CertificateExtensions.Add(Pki.ExtendedKeyUsage("1.3.6.1.5.5.7.3.1"));
            leaf.CertificateExtensions.Add(Pki.SubjectAltName(Gn.Dns("example.com"), Gn.Dns("www.example.com")));
            leaf.CertificateExtensions.Add(Pki.Policies(DomainValidated));
            leaf.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(caSki));
            leaf.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leaf.PublicKey, false));
            foreach (X509Extension e in Pkix("ca.example"))
            {
                leaf.CertificateExtensions.Add(e);
            }

            // the CA signs with SHA-256 (its key's own size for P-256, and RSA's usual)
            using X509Certificate2 leafCert = leaf.Create(caName, Signer(caKey), from, to, [0x03]);
            File.WriteAllBytes(Path.Combine(folder, $"{prefix}-root.der"), rootCert.RawData);
            File.WriteAllBytes(Path.Combine(folder, $"{prefix}-ca.der"), caCert.RawData);
            File.WriteAllBytes(Path.Combine(folder, $"{prefix}-leaf.der"), leafCert.RawData);
        }

        using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384), p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256),
            leafEc = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Chain("ecdsa", p384, p256, leafEc, HashAlgorithmName.SHA384);
        using RSA rsa4096 = RSA.Create(4096), rsa2048 = RSA.Create(2048), leafRsa = RSA.Create(2048);
        Chain("rsa", rsa4096, rsa2048, leafRsa, HashAlgorithmName.SHA256);
    }

    /// <summary>
    /// The benchmarks' chains (data/path, <see cref="WritesTheBenchmarksChains"/>) validate - each leaf from its
    /// root, serverAuth asked, at the benchmark's time - so a regenerated fixture that broke would fail here, not
    /// abort a benchmark run. Their policy set is CA/Browser Forum's domain-validated policy.
    /// </summary>
    [Fact]
    public void ValidatesTheBenchmarksChains()
    {
        Platform.RequireLinuxX64();
        string folder = Path.Combine(AppContext.BaseDirectory, "data", "path");
        foreach (string prefix in new[] { "ecdsa", "rsa" })
        {
            byte[] Part(string part) => File.ReadAllBytes(Path.Combine(folder, $"{prefix}-{part}.der"));
            Verdict v = Pki.Validate(Part("root"), [Part("leaf"), Part("ca")], time: 1780272000, purpose: ServerAuth);
            Assert.True(v.Status == 0 && v.Policies.SequenceEqual(["2.23.140.1.2.1"]), $"{prefix}: {v}");
        }
    }

    /// <summary>A TBSCertificate for the path fuzzer (and the chain fuzzer's, ChainTests): version 3, a serial,
    /// Ed25519 in its signature field and key, the default validity unless others are given, the names and
    /// extensions given.</summary>
    /// <param name="publicKey">The Ed25519 public key (the harness's fixed key).</param>
    /// <param name="subject">Its subject.</param>
    /// <param name="issuer">Its issuer.</param>
    /// <param name="extensions">Its extensions (none: no [3]).</param>
    /// <param name="from">Its notBefore (default <see cref="Pki.From"/>: the seeds written before it was a parameter
    /// stay the same octets).</param>
    /// <param name="to">Its notAfter (default <see cref="Pki.To"/>).</param>
    /// <returns>The TBSCertificate's DER.</returns>
    internal static byte[] FuzzTbs(byte[] publicKey, string subject, string issuer, X509Extension[] extensions,
        DateTimeOffset? from = null, DateTimeOffset? to = null) => Pki.Der(w =>
    {
        w.PushSequence();
        var version = new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, isConstructed: true);
        w.PushSequence(version);
        w.WriteInteger(2);
        w.PopSequence(version);
        // a serial of the subject and issuer, the same on every run (string.GetHashCode is randomized per process)
        w.WriteInteger(BitConverter.ToInt32(SHA256.HashData(Encoding.UTF8.GetBytes(subject + "|" + issuer))) & 0x7FFFFFFF);
        w.PushSequence();
        w.WriteObjectIdentifier("1.3.101.112");
        w.PopSequence();
        w.WriteEncodedValue(new X500DistinguishedName(issuer).RawData);
        w.PushSequence();
        w.WriteUtcTime(from ?? Pki.From);
        w.WriteUtcTime(to ?? Pki.To);
        w.PopSequence();
        w.WriteEncodedValue(new X500DistinguishedName(subject).RawData);
        w.PushSequence();
        w.PushSequence();
        w.WriteObjectIdentifier("1.3.101.112");
        w.PopSequence();
        w.WriteBitString(publicKey);
        w.PopSequence();
        if (extensions.Length != 0)
        {
            var explicit3 = new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 3, isConstructed: true);
            w.PushSequence(explicit3);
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
            w.PopSequence(explicit3);
        }

        w.PopSequence();
    });

    // ---- helpers -------------------------------------------------------------------------------------

    private const string P1 = "1.3.6.1.4.1.55555.10.1";
    private const string P2 = "1.3.6.1.4.1.55555.10.2";
    private const string P3 = "1.3.6.1.4.1.55555.10.3";
    private const uint ExplicitPolicy = 1;
    private const uint InhibitMapping = 2;
    private const uint InhibitAnyPolicyFlag = 4;
    private const int Policy = 14;

    /// <summary>A CA asserting caPolicies (none: no certificatePolicies) under root and a leaf asserting leafPolicies,
    /// validated.</summary>
    /// <param name="root">The anchor.</param>
    /// <param name="caPolicies">The CA's policies.</param>
    /// <param name="leafPolicies">The leaf's policies.</param>
    /// <param name="flags">HTTPASM_PATH_* flags.</param>
    /// <param name="user">user-initial-policy-set, or null for any-policy.</param>
    /// <returns>The verdict.</returns>
    private static Verdict Policies(Cert root, string[] caPolicies, string[] leafPolicies, uint flags = 0, string[]? user = null)
    {
        using Cert ca = root.IssueCa("CN=CA", caPolicies.Length == 0 ? [] : [Pki.Policies(caPolicies)]);
        using Cert leaf = ca.IssueLeaf("CN=leaf", leafPolicies.Length == 0 ? [] : [Pki.Policies(leafPolicies)]);
        return Pki.Validate(root.Der, [leaf.Der, ca.Der], flags: flags, userPolicies: user);
    }

    /// <summary>A leaf of a subject given as a distinguished name (raw octets allowed), under a constrained CA: the short
    /// verdict.</summary>
    /// <param name="root">The anchor.</param>
    /// <param name="nameConstraints">The CA's nameConstraints extension.</param>
    /// <param name="subject">The leaf's subject.</param>
    /// <returns>Status, error and index.</returns>
    private static (int Status, int Error, int Index) ConstrainedNamed(Cert root, X509Extension nameConstraints, X500DistinguishedName subject)
    {
        using Cert ca = root.IssueCa("CN=Constrained CA", nameConstraints);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        using X509Certificate2 leaf = request.Create(ca.Name, X509SignatureGenerator.CreateForECDsa(ca.Key), Pki.From, Pki.To, [0x6E, 0x01]);
        return Short(Pki.Validate(root.Der, [leaf.RawData, ca.Der]));
    }

    /// <summary>A Name of count RDNs, each one OU attribute ("u0", "u1", ...).</summary>
    /// <param name="count">The RDNs.</param>
    /// <returns>Its DER.</returns>
    private static byte[] ManyRdns(int count) => Pki.Der(w =>
    {
        w.PushSequence();
        for (int i = 0; i < count; i++)
        {
            w.PushSetOf();
            w.PushSequence();
            w.WriteObjectIdentifier("2.5.4.11");
            w.WriteCharacterString(System.Formats.Asn1.UniversalTagNumber.UTF8String, $"u{i}");
            w.PopSequence();
            w.PopSetOf();
        }

        w.PopSequence();
    });

    /// <summary>A leaf under a CA (under root) whose name constraints are given, validated: the short verdict.</summary>
    /// <param name="root">The anchor.</param>
    /// <param name="nameConstraints">The CA's nameConstraints extension.</param>
    /// <param name="subject">The leaf's subject.</param>
    /// <param name="leafExtensions">The leaf's extensions.</param>
    /// <returns>Status, error and index.</returns>
    private static (int Status, int Error, int Index) Constrained(Cert root, X509Extension nameConstraints, string subject,
        params X509Extension[] leafExtensions)
    {
        using Cert ca = root.IssueCa("CN=Constrained CA", nameConstraints);
        using Cert leaf = ca.Issue(subject, leafExtensions);
        return Short(Pki.Validate(root, leaf, ca));
    }

    /// <summary>A verdict's status, error and index: what most checks compare.</summary>
    /// <param name="v">The verdict.</param>
    /// <returns>The three.</returns>
    private static (int Status, int Error, int Index) Short(Verdict v) => (v.Status, v.Error, v.Index);

    /// <summary>A self-signed certificate with exactly the extensions given (a root that breaks a rule).</summary>
    /// <param name="subject">Its name.</param>
    /// <param name="extensions">Its extensions.</param>
    /// <returns>The certificate, with its key.</returns>
    private static Cert SelfSigned(string subject, X509Extension[] extensions)
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var name = new X500DistinguishedName(subject);
        var request = new CertificateRequest(name, key, HashAlgorithmName.SHA256);
        foreach (X509Extension extension in extensions)
        {
            request.CertificateExtensions.Add(extension);
        }

        using X509Certificate2 made = request.Create(name, X509SignatureGenerator.CreateForECDsa(key), Pki.From, Pki.To, [0x7E, 0x01]);
        return new Cert(made.RawData, key, name);
    }

    /// <summary>A version 1 certificate (no version field, no extensions) signed with ECDSA by hand, under
    /// ecdsa-with-SHA256 unless another algorithm and hash are given.</summary>
    /// <param name="issuer">Its issuer name.</param>
    /// <param name="subject">Its subject.</param>
    /// <param name="key">Its key.</param>
    /// <param name="issuerKey">The key that signs it.</param>
    /// <param name="algorithmOid">The signature algorithm's OID (both AlgorithmIdentifiers).</param>
    /// <param name="hash">The hash the signature is made over (default SHA-256).</param>
    /// <returns>Its DER.</returns>
    internal static byte[] Version1(string issuer, string subject, ECDsa key, ECDsa issuerKey, string algorithmOid = "1.2.840.10045.4.3.2",
        HashAlgorithmName? hash = null)
    {
        byte[] algorithm = Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteObjectIdentifier(algorithmOid);
            w.PopSequence();
        });
        byte[] tbs = Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteInteger(0x1234);
            w.WriteEncodedValue(algorithm);
            w.WriteEncodedValue(new X500DistinguishedName(issuer).RawData);
            w.PushSequence();
            w.WriteUtcTime(Pki.From);
            w.WriteUtcTime(Pki.To);
            w.PopSequence();
            w.WriteEncodedValue(new X500DistinguishedName(subject).RawData);
            w.WriteEncodedValue(key.ExportSubjectPublicKeyInfo());
            w.PopSequence();
        });
        byte[] signature = issuerKey.SignData(tbs, hash ?? HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteEncodedValue(tbs);
            w.WriteEncodedValue(algorithm);
            w.WriteBitString(signature);
            w.PopSequence();
        });
    }

    /// <summary>An RFC 9925 unsigned certificate: id-alg-unsigned in both algorithm fields, no parameters, an empty
    /// signature.</summary>
    /// <param name="issuer">Its issuer name.</param>
    /// <param name="subject">Its subject.</param>
    /// <returns>Its DER.</returns>
    internal static byte[] UnsignedUnder(string issuer, string subject)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] unsigned = Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteObjectIdentifier("1.3.6.1.5.5.7.6.36");
            w.PopSequence();
        });
        byte[] tbs = Pki.Der(w =>
        {
            w.PushSequence();
            var version = new System.Formats.Asn1.Asn1Tag(System.Formats.Asn1.TagClass.ContextSpecific, 0, isConstructed: true);
            w.PushSequence(version);
            w.WriteInteger(2);
            w.PopSequence(version);
            w.WriteInteger(5);
            w.WriteEncodedValue(unsigned);
            w.WriteEncodedValue(new X500DistinguishedName(issuer).RawData);
            w.PushSequence();
            w.WriteUtcTime(Pki.From);
            w.WriteUtcTime(Pki.To);
            w.PopSequence();
            w.WriteEncodedValue(new X500DistinguishedName(subject).RawData);
            w.WriteEncodedValue(key.ExportSubjectPublicKeyInfo());
            w.PopSequence();
        });
        return Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteEncodedValue(tbs);
            w.WriteEncodedValue(unsigned);
            w.WriteBitString([]);
            w.PopSequence();
        });
    }

    /// <summary>Compares verdicts by value (their policy arrays by contents).</summary>
    private sealed class VerdictComparer : IEqualityComparer<Verdict>
    {
        /// <summary>The one instance.</summary>
        public static readonly VerdictComparer Instance = new();

        /// <summary>Whether two verdicts say the same.</summary>
        /// <param name="x">One.</param>
        /// <param name="y">The other.</param>
        /// <returns>True when status, error, index, flag and set agree.</returns>
        public bool Equals(Verdict? x, Verdict? y) =>
            x is not null && y is not null && x.Status == y.Status && x.Error == y.Error && x.Index == y.Index &&
            x.AnyPolicy == y.AnyPolicy && x.Policies.SequenceEqual(y.Policies);

        /// <summary>A hash of the scalar parts.</summary>
        /// <param name="obj">The verdict.</param>
        /// <returns>The hash.</returns>
        public int GetHashCode(Verdict obj) => HashCode.Combine(obj.Status, obj.Error, obj.Index);
    }
}
