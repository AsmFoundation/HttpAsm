using System.Formats.Asn1;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// Path building (M3 step 6d, asn1/chain.asm): from a certificate_list as TLS delivers it - the
/// end entity first, the rest in any order, extraneous certificates among them - to a trust
/// store's anchor, each prospective path validated by step 6c's validator. Each rule of the
/// search is held on lists built to need it: every order, cross-certificates that need
/// backtracking, RFC 4158 3.5's sorting (key identifiers, validity, ability to issue - proven by
/// how many validations a search makes before its answer), loops by name and key (RFC 4158 5.2),
/// the end entity trusted as itself, extraneous certificates, the answer's verdict when no path
/// is valid, and both bounds exactly at and one past their limits. The certificates are P-256
/// ECDSA (<see cref="Pki"/> issues them).
/// </summary>
public sealed unsafe class ChainTests
{
    // HTTPASM_PATH_ERROR_* (httpasm.h)
    private const int None = 0;
    private const int Malformed = 1;
    private const int Unsigned = 2;
    private const int Signature = 4;
    private const int NotYetValid = 6;
    private const int Expired = 7;
    private const int NotCa = 9;
    private const int KeyUsageError = 11;
    private const int NameError = 12;
    private const int Policy = 14;
    private const int Critical = 15;
    private const int Purpose = 16;
    private const int Length = 17;
    private const int Work = 18;
    private const int Untrusted = 20;

    // HTTPASM_PATH_* flags and HTTPASM_EKU_* purposes
    private const uint ExplicitPolicy = 1;
    private const uint AnchorAsGiven = 8;
    private const uint ServerAuth = 1u << 1;
    private const uint ClientAuth = 1u << 2;

    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private const string AnyEkuOid = "2.5.29.37.0";
    private const string P1 = "1.3.6.1.4.1.55555.10.1";
    private const string P2 = "1.3.6.1.4.1.55555.10.2";

    /// <summary>A year before the default validity, for certificates that have expired by <see cref="Pki.Now"/>.</summary>
    private static readonly DateTimeOffset LastYear = new(2025, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>The end of that year: such certificates' notAfter.</summary>
    private static readonly DateTimeOffset LastYearEnd = new(2025, 12, 31, 0, 0, 0, TimeSpan.Zero);

    // ---- the structures and the room ----------------------------------------------------------------

    /// <summary>The answer is the 64 octets the header gives it, in .NET's copy too (httpasm_struct_size 64), and
    /// the table goes on with step 7a's four (65-68: CrlStoreTests holds them), step 7b's three (69-71: OcspTests
    /// holds them) and step 7d's (72: UrlTests; 73-74 and the table's end: FetchTests); the work room is httpasm.h's 74,240 octets and 1,664 a certificate up to
    /// HTTPASM_PATH_MAX, 512 a certificate past it (the longest path stays 32), and SIZE_MAX past
    /// HTTPASM_CHAIN_MAX (64).</summary>
    [Fact]
    public void SizesItsStructuresAsTheHeaderSays()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(64u, Native.StructSize(64));
        Assert.Equal((uint)Unsafe.SizeOf<ChainResult>(), Native.StructSize(64));
        for (nuint n = 0; n <= 32; n++)
        {
            Assert.Equal(74_240 + 1_664 * n, Native.ChainWork(n));
        }

        for (nuint n = 33; n <= 64; n++)
        {
            Assert.Equal(111_104 + 512 * n, Native.ChainWork(n));
        }

        Assert.Equal((nuint)143_872, Native.ChainWork(64));
        Assert.Equal(nuint.MaxValue, Native.ChainWork(65));
        Assert.Equal(nuint.MaxValue, Native.ChainWork(nuint.MaxValue));
    }

    // ---- what the caller owes ------------------------------------------------------------------------

    /// <summary>
    /// The caller's mistakes answer -2 with nothing read (the verdict HTTPASM_PATH_ERROR_WORK, the
    /// rest of the answer zeros): a room one octet short, a NULL store, certificates, lengths,
    /// options or room, a user-initial-policy-set of anything but OBJECT IDENTIFIERs (judged before
    /// the search, so a search that would validate nothing answers the same); a NULL result -2
    /// too. A list of no certificate or of more than HTTPASM_CHAIN_MAX is the list's own failure:
    /// -1 with HTTPASM_PATH_ERROR_LENGTH, judged before the arguments.
    /// </summary>
    [Fact]
    public void RefusesWhatTheCallerOwes()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root");
        using Cert leaf = root.IssueLeaf("CN=leaf");
        Assert.Equal((-2, Work, -1), Short(Pki.Build([root.Der], [leaf.Der], workSize: Native.ChainWork(1) - 1)));
        Assert.Equal((0, None, -1), Short(Pki.Build([root.Der], [leaf.Der], workSize: Native.ChainWork(1))));
        Assert.Equal((-1, Length, -1), Short(Pki.Build([root.Der], [])));
        Assert.Equal((-1, Length, -1), Short(Pki.Build([root.Der], [.. Enumerable.Repeat(leaf.Der, 65)])));
        Assert.Equal((0, None, -1), Short(Pki.Build([root.Der], [.. Enumerable.Repeat(leaf.Der, 64)])));
        Assert.Equal((0, None, -1), Short(Pki.Build([root.Der], [.. Enumerable.Repeat(leaf.Der, 33)])));

        // NULL arguments, called directly; the answer is zeroed but for its verdict
        ChainResult result;
        PathOptions options = new() { Time = Pki.Now };
        byte* der = stackalloc byte[1];
        byte** list = &der;
        nuint length = 1;
        TrustStore store = default;
        nuint room = Native.ChainWork(1);
        void* work = NativeMemory.Alloc(room);
        try
        {
            Assert.Equal(-2, Native.ChainVerify(null, &store, list, &length, 1, &options, work, room));
            Fill(&result);
            Assert.Equal(-2, Native.ChainVerify(&result, null, list, &length, 1, &options, work, room));
            Assert.True(result.Path.Error == Work && result.Path.Index == -1 && result.Path.Policies == null && result.Anchor == null
                && result.Order == null && result.Length == 0 && result.Validations == 0, "the answer to -2 is zeros and WORK");
            Assert.Equal(-2, Native.ChainVerify(&result, &store, null, &length, 1, &options, work, room));
            Assert.Equal(-2, Native.ChainVerify(&result, &store, list, null, 1, &options, work, room));
            Assert.Equal(-2, Native.ChainVerify(&result, &store, list, &length, 1, null, work, room));
            Assert.Equal(-2, Native.ChainVerify(&result, &store, list, &length, 1, &options, null, room));
            Assert.Equal(-2, Native.ChainVerify(&result, &store, list, &length, 1, &options, work, room - 1));
            Assert.Equal(Work, result.Path.Error);
            // the length is judged first: an empty list's arrays may be NULL, and it is still the list's failure
            Fill(&result);
            Assert.Equal(-1, Native.ChainVerify(&result, null, null, null, 0, null, null, 0));
            Assert.True(result.Path.Error == Length && result.Path.Index == -1 && result.Anchor == null && result.Validations == 0);
            Assert.Equal(-1, Native.ChainVerify(&result, null, null, null, 65, null, null, 0));
            Assert.Equal((Length, -1), (result.Path.Error, result.Path.Index));
        }
        finally
        {
            NativeMemory.Free(work);
        }

        // a user-initial-policy-set of something else than OBJECT IDENTIFIERs - a search with no
        // anchor at all, which validates nothing, still refuses it
        using Cert stranger = Pki.Root("CN=Stranger");
        Assert.Equal((-1, Untrusted, 0), Short(Pki.Build([stranger.Der], [leaf.Der], userPolicies: [P1])));
        Assert.Equal((-2, Work, -1), Short(BuildWithPolicies([stranger.Der], [leaf.Der], [0x02, 0x01, 0x05], 3)));
        Assert.Equal((-2, Work, -1), Short(BuildWithPolicies([stranger.Der], [leaf.Der], [0x02, 0x01, 0x05], 2)));     // a cut element
        Assert.Equal((-2, Work, -1), Short(BuildWithPolicies([stranger.Der], [leaf.Der], null, 3)));                   // octets at NULL
        Assert.Equal((-2, Work, -1), Short(BuildWithPolicies([root.Der], [leaf.Der], [0x06, 0x01, 0x2A, 0x05, 0x00], 5)));
        Assert.Equal((0, None, -1), Short(BuildWithPolicies([root.Der], [leaf.Der], [0x06, 0x01, 0x2A, 0x06, 0x01, 0x2B], 6)));
        Assert.Equal((0, None, -1), Short(BuildWithPolicies([root.Der], [leaf.Der], null, 0)));                        // any-policy
    }

    // ---- the order of a certificate_list -------------------------------------------------------------

    /// <summary>
    /// A path is found whatever the order of the certificates after the end entity (RFC 9846
    /// 4.5.1: extraneous certificates and arbitrary orderings): every permutation of two CAs, the
    /// root itself and a stranger's CA gives the path end entity, CA 2, CA 1 - at the indices they
    /// arrived at - ending at the store's root after one validation (the received root is never
    /// taken: the store's anchor of its name comes first). Repeats are passed over; the first
    /// certificate is the end entity, whatever it is (6e checks it is the peer's).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1-8#1", "RFC9846-4.5.1-8#2")]
    public void BuildsPathsReceivedInAnyOrder()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert ca1 = root.IssueCa("CN=CA 1");
        using Cert ca2 = ca1.IssueCa("CN=CA 2");
        using Cert leaf = ca2.IssueLeaf("CN=leaf");
        using Cert otherRoot = Pki.Root("CN=Other Root");
        using Cert other = otherRoot.IssueCa("CN=Other CA");
        Cert[] tail = [ca1, ca2, root, other];
        int permutations = 0;
        foreach (int[] order in Permutations(tail.Length))
        {
            Cert[] received = [leaf, .. order.Select(i => tail[i])];
            Built b = Pki.Build([root], received);
            int At(Cert c) => Array.IndexOf(received, c);
            Assert.True(b.Status == 0 && b.Path == $"0 {At(ca2)} {At(ca1)}" && b.Anchor == 0 && b.Validations == 1,
                $"[{string.Join(' ', order)}]: {b}");
            permutations++;
        }

        Assert.Equal(24, permutations);

        // repeats of the end entity, of each CA, of a CA's repeat
        Built repeated = Pki.Build([root], leaf, ca2, ca1, ca2, ca1, leaf, ca1);
        Assert.Equal((0, "0 1 2", 1), (repeated.Status, repeated.Path, repeated.Validations));

        // the first certificate is the end entity: a CA first makes the CA's path, the leaf extraneous
        Built caFirst = Pki.Build([root], ca2, leaf, ca1);
        Assert.Equal((0, "0 2", 0), (caFirst.Status, caFirst.Path, caFirst.Anchor));
    }

    /// <summary>
    /// Paths of one certificate (the anchor issued the end entity) to HTTPASM_PATH_MAX (31 CAs and
    /// the end entity, received shuffled): each found with one validation, its order the CAs from
    /// the end entity's issuer up. A list may hold more (HTTPASM_CHAIN_MAX), a path not: 33 CAs make
    /// a path of 34, which is cut at 32 - LENGTH, no validation - unless a shorter way exists: CA 3
    /// cross-certified by the root ends a path of 32 there (whichever of the two CA 3s comes first,
    /// the one under CA 2 cut above it).
    /// </summary>
    [Fact]
    public void BuildsPathsOfEveryLength()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert direct = root.IssueLeaf("CN=leaf");
        Built one = Pki.Build([root], direct);
        Assert.Equal((0, "0", 0, 1), (one.Status, one.Path, one.Anchor, one.Validations));

        var cas = new List<Cert>();
        try
        {
            for (int i = 0; i < 33; i++)
            {
                cas.Add((i == 0 ? root : cas[i - 1]).IssueCa($"CN=CA {i + 1}"));
            }

            // the longest path: 31 CAs under the end entity
            using Cert leaf = cas[30].IssueLeaf("CN=leaf");
            Cert[] shuffled = [.. cas.Take(31).OrderBy(c => c.Der[^1]).ThenBy(c => c.Name.Name, StringComparer.Ordinal)];
            Cert[] received = [leaf, .. shuffled];
            Built b = Pki.Build([root], received);
            string expected = "0 " + string.Join(' ', Enumerable.Range(0, 31).Reverse().Select(i => Array.IndexOf(received, cas[i])));
            Assert.True(b.Status == 0 && b.Path == expected && b.Validations == 1, b.ToString());

            // a path of 34: cut
            using Cert deepLeaf = cas[32].IssueLeaf("CN=leaf");
            Cert[] deep = [deepLeaf, .. cas.AsEnumerable().Reverse()];
            Assert.Equal((-1, Length, -1, 0), Full(Pki.Build([root], deep)));

            // a shorter way: CA 3 cross-certified by the root, after its namesake or before it
            using Cert shortcut = root.Issue("CN=CA 3", Pki.CaExtensions(), key: cas[2].Key);
            foreach (Cert[] list in new[] { (Cert[])[.. deep, shortcut], [deepLeaf, shortcut, .. cas.AsEnumerable().Reverse()] })
            {
                Built cut = Pki.Build([root], list);
                string path = "0 " + string.Join(' ', Enumerable.Range(3, 30).Reverse().Select(i => Array.IndexOf(list, cas[i])))
                    + " " + Array.IndexOf(list, shortcut);
                Assert.True(cut.Status == 0 && cut.Path == path && cut.Validations == 1, cut.ToString());
            }
        }
        finally
        {
            cas.ForEach(c => c.Dispose());
        }
    }

    // ---- no path: the answer --------------------------------------------------------------------------

    /// <summary>
    /// When no path reaches an anchor, the answer is HTTPASM_PATH_ERROR_UNTRUSTED naming the
    /// certificate whose issuer was found nowhere at the deepest place the search reached - the
    /// end entity whose CA was not sent, the CA whose root the store lacks, the deeper of two dead
    /// branches whatever their order, the first of two at one depth - and no validation is made.
    /// </summary>
    [Fact]
    public void AnswersUntrustedWhereNoIssuerIsFound()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert ca = root.IssueCa("CN=CA");
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        using Cert otherRoot = Pki.Root("CN=Other Root");
        Assert.Equal((-1, Untrusted, 0, 0), Full(Pki.Build([root], leaf)));
        Assert.Equal((-1, Untrusted, 1, 0), Full(Pki.Build([otherRoot], leaf, ca)));
        Assert.Equal((-1, Untrusted, 2, 0), Full(Pki.Build([otherRoot], leaf, otherRoot, ca)));

        // two branches: CA A under a CA "Mid" whose issuer is nowhere, CA B whose issuer is nowhere
        using Cert signer = Pki.Root("CN=Signer");
        using Cert mid = signer.Issue("CN=Mid", Pki.CaExtensions(), issuerName: new X500DistinguishedName("CN=Gone"));
        using Cert caA = signer.Issue("CN=CA", Pki.CaExtensions(), issuerName: new X500DistinguishedName("CN=Mid"));
        using Cert caB = signer.Issue("CN=CA", Pki.CaExtensions(), issuerName: new X500DistinguishedName("CN=Lost"));
        using Cert caC = signer.Issue("CN=CA", Pki.CaExtensions(), issuerName: new X500DistinguishedName("CN=Lost 2"));
        Assert.Equal((-1, Untrusted, 3, 0), Full(Pki.Build([root], leaf, caB, caA, mid)));
        Assert.Equal((-1, Untrusted, 2, 0), Full(Pki.Build([root], leaf, caA, mid, caB)));
        Assert.Equal((-1, Untrusted, 1, 0), Full(Pki.Build([root], leaf, caB, caC)));
        Assert.Equal((-1, Untrusted, 1, 0), Full(Pki.Build([root], leaf, caC, caB)));
    }

    /// <summary>
    /// (M3 step 7d) A -1 whose verdict a path that reached an anchor gave carries that path - result.anchor, order and
    /// length, as a valid path's are carried - so that whoever acts on the verdict names a certificate's issuer
    /// without searching again: the next index up, or the anchor past the path's end (an OCSP request for a CA's
    /// status needs its issuer's name and key). The first such path's, not a later one's: received with a dead branch
    /// and another anchor, the path to the anchor the verdict came from. A -1 that no path reaching an anchor gave
    /// (UNTRUSTED, a cut) and a -2 carry none - Pki.Build asserts that shape on every answer.
    /// </summary>
    [Fact]
    public void AnswersThePathItsVerdictConcerns()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert otherRoot = Pki.Root("CN=Other Root");
        using Cert caExpired = root.Issue("CN=CA", Pki.CaExtensions(), from: LastYear, to: LastYearEnd);
        using Cert underExpired = caExpired.IssueLeaf("CN=leaf");
        // the CA's verdict (index 2: its received place): its issuer is past the path's end, the anchor
        Built ca = Pki.Build([root], underExpired, otherRoot, caExpired);
        Assert.True(ca is { Status: -1, Error: Expired, Index: 2, KeptPath: "0 2", KeptAnchor: 0, Path: "", Anchor: -1 }, ca.ToString());

        using Cert goodCa = root.IssueCa("CN=CA");
        using Cert leafExpired = goodCa.Issue("CN=leaf", [], from: LastYear, to: LastYearEnd);
        // the end entity's (index 0): its issuer is the next up, received index 1
        Built leaf = Pki.Build([root], leafExpired, goodCa);
        Assert.True(leaf is { Status: -1, Error: Expired, Index: 0, KeptPath: "0 1", KeptAnchor: 0 }, leaf.ToString());

        // the second of two anchors given, the path to it
        Built second = Pki.Build([otherRoot.Der, root.Der], [leafExpired.Der, goodCa.Der]);
        Assert.True(second is { Status: -1, Index: 0, KeptPath: "0 1", KeptAnchor: 1 }, second.ToString());

        // no anchor reached: nothing kept
        using Cert stranger = otherRoot.IssueLeaf("CN=stray");
        Built untrusted = Pki.Build([root], stranger);
        Assert.True(untrusted is { Status: -1, Error: Untrusted, KeptPath: "", KeptAnchor: -1 }, untrusted.ToString());
    }

    /// <summary>
    /// When paths reach anchors but none is valid, the answer is the first such path's error -
    /// its candidates sorted first, the most plausible - with its index in certificate_list's terms:
    /// a CA's validity (its received index, not its place in the path), the anchor's own (the
    /// received count), the end entity's, the path's as a whole (-1). It stands over a dead branch
    /// (UNTRUSTED), and over later paths' errors.
    /// </summary>
    [Fact]
    public void AnswersWithTheFirstAnchorReachingPathsError()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert otherRoot = Pki.Root("CN=Other Root");
        using Cert caExpired = root.Issue("CN=CA", Pki.CaExtensions(), from: LastYear, to: LastYearEnd);
        using Cert underExpired = caExpired.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Expired, 2, 1), Full(Pki.Build([root], underExpired, otherRoot, caExpired)));

        using Cert rootExpired = Pki.SelfSigned("CN=Old Root", Pki.CaExtensions(), from: LastYear, to: LastYearEnd);
        using Cert caOld = rootExpired.IssueCa("CN=CA");
        using Cert underOld = caOld.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Expired, 2, 1), Full(Pki.Build([rootExpired], underOld, caOld)));
        Assert.Equal((-1, Expired, 3, 1), Full(Pki.Build([rootExpired], underOld, otherRoot, caOld)));     // the count, not the path's

        using Cert ca = root.IssueCa("CN=CA");
        using Cert leafExpired = ca.Issue("CN=leaf", [], from: LastYear, to: LastYearEnd);
        Assert.Equal((-1, Expired, 0, 1), Full(Pki.Build([root], leafExpired, ca)));
        using Cert leafRequiring = ca.IssueLeaf("CN=leaf", Pki.PolicyConstraints(0, null));
        Assert.Equal((-1, Policy, -1, 1), Full(Pki.Build([root], leafRequiring, ca)));

        // an anchor-reaching path's error stands over a dead branch, in either order
        using Cert signer = Pki.Root("CN=Signer");
        using Cert stray = signer.Issue("CN=leaf", [], issuerName: new X500DistinguishedName("CN=CA"));
        using Cert dead = signer.Issue("CN=CA", Pki.CaExtensions(), issuerName: new X500DistinguishedName("CN=Nowhere"));
        Assert.Equal((-1, Signature, 0, 1), Full(Pki.Build([root], stray, dead, ca)));
        Assert.Equal((-1, Signature, 0, 1), Full(Pki.Build([root], stray, ca, dead)));

        // the first anchor-reaching path's error, not a later one's: CA P did not sign the leaf
        // (SIGNATURE), CA Q did but excludes its name (NAME)
        using ECDsa q = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert caQ = root.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.NameConstraints(null, [Gn.Directory("CN=leaf")])], key: q);
        using Cert leafQ = caQ.IssueLeaf("CN=leaf");
        using Cert caP = root.IssueCa("CN=CA");
        Assert.Equal((-1, Signature, 0, 2), Full(Pki.Build([root], leafQ, caP, caQ)));
        Assert.Equal((-1, NameError, 0, 2), Full(Pki.Build([root], leafQ, caQ, caP)));
    }

    // ---- backtracking ---------------------------------------------------------------------------------

    /// <summary>
    /// A path that fails sends the search back to the next candidate: a CA cross-certified by an
    /// expired root and a valid one is found under the valid one whichever comes first (two
    /// validations, or one). Let's Encrypt's shape (2021): a leaf under R3 under ISRG Root X1,
    /// sent with X1's cross-certificate from DST Root CA X3 - the store's X1 ends the path at R3
    /// (the cross-certificate is never taken), a store of only the expired DST root answers
    /// EXPIRED for the anchor, and a valid DST root takes the cross-certificate's path.
    /// </summary>
    [Fact]
    public void BacktracksToAPathThatIsValid()
    {
        Platform.RequireLinuxX64();
        using Cert rootA = Pki.SelfSigned("CN=Root A", Pki.CaExtensions(), from: LastYear, to: LastYearEnd);
        using Cert rootB = Pki.Root("CN=Root B");
        using ECDsa k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert caByA = rootA.Issue("CN=CA", Pki.CaExtensions(), key: k);
        using Cert caByB = rootB.Issue("CN=CA", Pki.CaExtensions(), key: k);
        using Cert leaf = caByB.IssueLeaf("CN=leaf");
        Built first = Pki.Build([rootA, rootB], leaf, caByA, caByB);
        Assert.Equal((0, "0 2", 1, 2), (first.Status, first.Path, first.Anchor, first.Validations));
        Built second = Pki.Build([rootA, rootB], leaf, caByB, caByA);
        Assert.Equal((0, "0 1", 1, 1), (second.Status, second.Path, second.Anchor, second.Validations));

        using Cert dst = Pki.SelfSigned("CN=DST Root CA X3, O=Digital Signature Trust Co.", Pki.CaExtensions(), from: LastYear, to: LastYearEnd);
        using Cert x1 = Pki.Root("CN=ISRG Root X1, O=Internet Security Research Group, C=US");
        using Cert x1Cross = dst.Issue(x1.Name.Name, Pki.CaExtensions(), key: x1.Key);
        using Cert r3 = x1.IssueCa("CN=R3, O=Lets Encrypt, C=US");
        using Cert site = r3.IssueLeaf("CN=example.org");
        Built withX1 = Pki.Build([x1, dst], site, r3, x1Cross);
        Assert.Equal((0, "0 1", 0, 1), (withX1.Status, withX1.Path, withX1.Anchor, withX1.Validations));
        Assert.Equal((-1, Expired, 3, 1), Full(Pki.Build([dst], site, r3, x1Cross)));
        using Cert dstValid = Pki.Root("CN=DST Root CA X3, O=Digital Signature Trust Co.");
        using Cert x1CrossValid = dstValid.Issue(x1.Name.Name, Pki.CaExtensions(), key: x1.Key);
        Built viaCross = Pki.Build([dstValid], site, r3, x1CrossValid);
        Assert.Equal((0, "0 1 2", 0, 1), (viaCross.Status, viaCross.Path, viaCross.Anchor, viaCross.Validations));
    }

    // ---- RFC 4158 3.5's sorting ------------------------------------------------------------------------

    /// <summary>
    /// Received candidates sort by key identifiers (RFC 4158 3.5.12): the leaf's
    /// authorityKeyIdentifier equal to a CA's subjectKeyIdentifier first - even a CA that lies
    /// (its key did not sign: one failed validation) - then a CA without one, then CAs whose
    /// identifier differs in its octets or its length, which are still tried (identifiers never
    /// rule out). Without the leaf's identifier the list's order stands.
    /// </summary>
    [Fact]
    public void SortsReceivedCandidatesByKeyIdentifiers()
    {
        Platform.RequireLinuxX64();
        byte[] idS = [.. Enumerable.Repeat((byte)0x11, 20)], idO = [.. Enumerable.Repeat((byte)0x22, 20)], idShort = [0x33, 0x33, 0x33, 0x33];
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using ECDsa s = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert none = root.Issue("CN=CA", Pki.CaExtensions(), key: s);
        using Cert other = root.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.SubjectKeyId(idO)], key: s);
        using Cert shorter = root.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.SubjectKeyId(idShort)], key: s);
        using Cert liar = root.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.SubjectKeyId(idS)]);
        using Cert leaf = none.IssueLeaf("CN=leaf", Pki.AuthorityKeyId(idS));
        Built sorted = Pki.Build([root], leaf, other, none, liar);
        Assert.Equal((0, "0 2", 2), (sorted.Status, sorted.Path, sorted.Validations));
        Built differing = Pki.Build([root], leaf, other, liar);
        Assert.Equal((0, "0 1", 2), (differing.Status, differing.Path, differing.Validations));
        Built shorterLast = Pki.Build([root], leaf, shorter, liar);
        Assert.Equal((0, "0 1", 2), (shorterLast.Status, shorterLast.Path, shorterLast.Validations));
        using Cert plain = none.IssueLeaf("CN=leaf");
        Built unsorted = Pki.Build([root], plain, other, none, liar);
        Assert.Equal((0, "0 1", 1), (unsorted.Status, unsorted.Path, unsorted.Validations));
    }

    /// <summary>
    /// The store's anchors of one name sort by key identifiers too: two roots of one name, the CA
    /// under the one added first. The store walks its bucket from the anchor added last, so without
    /// the CA's authorityKeyIdentifier the other root is tried first (a failed signature, two
    /// validations); with it the right root comes first (one).
    /// </summary>
    [Fact]
    public void SortsAnchorsByKeyIdentifiers()
    {
        Platform.RequireLinuxX64();
        byte[] idA = [.. Enumerable.Repeat((byte)0xA0, 20)], idB = [.. Enumerable.Repeat((byte)0xB0, 20)];
        using Cert twinA = Pki.Root("CN=Twin Root", Pki.SubjectKeyId(idA));
        using Cert twinB = Pki.Root("CN=Twin Root", Pki.SubjectKeyId(idB));
        using Cert ca = twinB.IssueCa("CN=CA");
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        Built walked = Pki.Build([twinB, twinA], leaf, ca);
        Assert.Equal((0, "0 1", 0, 2), (walked.Status, walked.Path, walked.Anchor, walked.Validations));
        using Cert caAki = twinB.IssueCa("CN=CA", Pki.AuthorityKeyId(idB));
        using Cert leafAki = caAki.IssueLeaf("CN=leaf");
        Built sorted = Pki.Build([twinB, twinA], leafAki, caAki);
        Assert.Equal((0, "0 1", 0, 1), (sorted.Status, sorted.Path, sorted.Anchor, sorted.Validations));
    }

    /// <summary>
    /// Candidates whose validity holds the time sort before those whose does not (RFC 4158
    /// 3.5.4), both bounds included as validation includes them - a CA valid from the very second
    /// comes before one valid from the next, one valid to the very second before one that ended a
    /// second before - and an expired root of a name before a renewed one of the same key. A
    /// candidate outside its validity is still tried when it is all there is: its error is the
    /// answer.
    /// </summary>
    [Fact]
    public void SortsCandidatesByValidity()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using ECDsa s = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert caOld = root.Issue("CN=CA", Pki.CaExtensions(), from: LastYear, to: LastYearEnd, key: s);
        using Cert caFuture = root.Issue("CN=CA", Pki.CaExtensions(), from: new DateTimeOffset(2026, 7, 1, 0, 0, 0, TimeSpan.Zero), key: s);
        using Cert caNew = root.Issue("CN=CA", Pki.CaExtensions(), key: s);
        using Cert leaf = caNew.IssueLeaf("CN=leaf");
        Built sorted = Pki.Build([root], leaf, caOld, caFuture, caNew);
        Assert.Equal((0, "0 3", 1), (sorted.Status, sorted.Path, sorted.Validations));
        Assert.Equal((-1, Expired, 1, 2), Full(Pki.Build([root], leaf, caOld, caFuture)));
        Assert.Equal((-1, NotYetValid, 1, 2), Full(Pki.Build([root], leaf, caFuture, caOld)));

        // the bounds, to the second: valid from now and to now, against a second later and earlier
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        using Cert fromNow = root.Issue("CN=CA", Pki.CaExtensions(), from: now, key: s);
        using Cert fromLater = root.Issue("CN=CA", Pki.CaExtensions(), from: now.AddSeconds(1), key: s);
        using Cert toNow = root.Issue("CN=CA", Pki.CaExtensions(), to: now, key: s);
        using Cert toEarlier = root.Issue("CN=CA", Pki.CaExtensions(), to: now.AddSeconds(-1), key: s);
        Assert.Equal((0, "0 2", 1), Found(Pki.Build([root], leaf, fromLater, fromNow)));
        Assert.Equal((0, "0 2", 1), Found(Pki.Build([root], leaf, toEarlier, toNow)));

        // anchors: an expired root and its renewal (one name, one key), the expired one added last
        using ECDsa r = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert rootNew = Pki.SelfSigned("CN=Renewed Root", Pki.CaExtensions(), key: r);
        using Cert rootOld = Pki.SelfSigned("CN=Renewed Root", Pki.CaExtensions(), from: LastYear, to: LastYearEnd, key: r);
        using Cert caR = rootNew.IssueCa("CN=CA");
        using Cert leafR = caR.IssueLeaf("CN=leaf");
        Built renewed = Pki.Build([rootNew, rootOld], leafR, caR);
        Assert.Equal((0, "0 1", 0, 1), (renewed.Status, renewed.Path, renewed.Anchor, renewed.Validations));
    }

    /// <summary>
    /// Candidates that cannot issue sort last (RFC 4158 3.5.1, 3.5.3, and what else a validation
    /// asks of an issuer): a CA certificate whose basicConstraints says no cA, one without
    /// basicConstraints, one whose keyUsage lacks keyCertSign, one with an unknown critical
    /// extension, one whose extKeyUsage lacks the purpose asked, a version 1 certificate - each
    /// placed before the good CA, which is still found first; alone, each is tried and its
    /// validation's error is the answer. A purpose not asked, or anyExtendedKeyUsage, keeps a CA
    /// able. Anchors: one with basicConstraints' cA FALSE, keyUsage without keyCertSign, an unknown
    /// critical extension or another purpose sorts after the good root - unless anchors are taken
    /// as given, when none fails and the store's order stands - while an anchor without
    /// basicConstraints at all stays able.
    /// </summary>
    [Fact]
    public void SortsCandidatesThatCannotIssueLast()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using ECDsa s = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert notCa = root.Issue("CN=CA", [Pki.BasicConstraints(false), Pki.KeyUsage(X509KeyUsageFlags.KeyCertSign)], key: s);
        using Cert noBc = root.Issue("CN=CA", [Pki.KeyUsage(X509KeyUsageFlags.KeyCertSign)], key: s);
        using Cert noCertSign = root.Issue("CN=CA", [Pki.BasicConstraints(true), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature)], key: s);
        using Cert critical = root.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.Unknown(true)], key: s);
        using Cert wrongPurpose = root.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.ExtendedKeyUsage(ClientAuthOid)], key: s);
        using Cert anyPurpose = root.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.ExtendedKeyUsage(AnyEkuOid)], key: s);
        byte[] v1 = PathTests.Version1(root.Name.Name, "CN=CA", s, root.Key);
        using Cert good = root.Issue("CN=CA", Pki.CaExtensions(), key: s);
        using Cert leaf = good.IssueLeaf("CN=leaf");
        byte[][] all = [leaf.Der, notCa.Der, noBc.Der, noCertSign.Der, critical.Der, wrongPurpose.Der, v1, good.Der];
        Built sorted = Pki.Build([root.Der], all, purpose: ServerAuth);
        Assert.Equal((0, "0 7", 1), Found(sorted));
        Assert.Equal((-1, NotCa, 1, 1), Full(Pki.Build([root], leaf, notCa)));
        Assert.Equal((-1, NotCa, 1, 1), Full(Pki.Build([root], leaf, noBc)));
        Assert.Equal((-1, KeyUsageError, 1, 1), Full(Pki.Build([root], leaf, noCertSign)));
        Assert.Equal((-1, Critical, 1, 1), Full(Pki.Build([root], leaf, critical)));
        Assert.Equal((-1, Purpose, 1, 1), Full(Pki.Build([root.Der], [leaf.Der, wrongPurpose.Der], purpose: ServerAuth)));
        Assert.Equal((-1, NotCa, 1, 1), Full(Pki.Build([root.Der], [leaf.Der, v1])));
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root.Der], [leaf.Der, wrongPurpose.Der, good.Der])));         // no purpose asked
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root.Der], [leaf.Der, anyPurpose.Der, good.Der], purpose: ServerAuth)));

        // anchors of one name and one key
        using ECDsa r = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert rootGood = Pki.SelfSigned("CN=Anchor", Pki.CaExtensions(), key: r);
        using Cert rootNotCa = Pki.SelfSigned("CN=Anchor", [Pki.BasicConstraints(false)], key: r);
        using Cert rootNoSign = Pki.SelfSigned("CN=Anchor", [Pki.BasicConstraints(true), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature)], key: r);
        using Cert rootCritical = Pki.SelfSigned("CN=Anchor", [.. Pki.CaExtensions(), Pki.Unknown(true)], key: r);
        using Cert rootClient = Pki.SelfSigned("CN=Anchor", [.. Pki.CaExtensions(), Pki.ExtendedKeyUsage(ClientAuthOid)], key: r);
        using Cert rootBare = Pki.SelfSigned("CN=Anchor", [], key: r);
        using Cert caR = rootGood.IssueCa("CN=CA");
        using Cert leafR = caR.IssueLeaf("CN=leaf");
        byte[][] anchors = [rootGood.Der, rootNotCa.Der, rootNoSign.Der, rootCritical.Der, rootClient.Der];
        Built anchorsSorted = Pki.Build(anchors, [leafR.Der, caR.Der], purpose: ServerAuth);
        Assert.Equal((0, "0 1", 0, 1), (anchorsSorted.Status, anchorsSorted.Path, anchorsSorted.Anchor, anchorsSorted.Validations));
        // as given, none fails: the walk's order stands, the last added first
        Built asGiven = Pki.Build(anchors, [leafR.Der, caR.Der], flags: AnchorAsGiven, purpose: ServerAuth);
        Assert.Equal((0, "0 1", 4, 1), (asGiven.Status, asGiven.Path, asGiven.Anchor, asGiven.Validations));
        // an anchor without basicConstraints is able (path.asm's rule): the walk's order stands
        Built bare = Pki.Build([rootGood.Der, rootBare.Der], [leafR.Der, caR.Der]);
        Assert.Equal((0, "0 1", 1, 1), (bare.Status, bare.Path, bare.Anchor, bare.Validations));
        // alone, an anchor that cannot issue is tried: its error, at the anchor's index
        Assert.Equal((-1, NotCa, 2, 1), Full(Pki.Build([rootNotCa], leafR, caR)));
    }

    // ---- loops -----------------------------------------------------------------------------------------

    /// <summary>
    /// A subject, subjectAltName and key appear once in a path (RFC 4158 5.2; RFC 5280 6.1's
    /// certificate never twice): two CAs certifying each other end in a dead branch (UNTRUSTED,
    /// naming the second), and a CA of the first one's name and key under the root - in the same
    /// name in another case, or with spaces RFC 4518 ignores - is refused inside that loop but
    /// found as the first one's alternative. Repeats of a certificate are passed over. A received
    /// variant of the store's root (its name and key) is a loop with the root itself: after the
    /// root's own failure no second validation is made through it.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-6.1-p12")]
    public void RefusesLoops()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using ECDsa a = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa b = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // issuers of a name and a key only (Issue signs with their key under their name); they share the keys
        // above, whose second disposal is a no-op
        using var issuerA = new Cert([], a, new X500DistinguishedName("CN=A"));
        using var issuerB = new Cert([], b, new X500DistinguishedName("CN=B"));
        using Cert aByB = issuerB.Issue("CN=A", Pki.CaExtensions(), key: a);
        using Cert bByA = issuerA.Issue("CN=B", Pki.CaExtensions(), key: b);
        using Cert leaf = issuerA.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Untrusted, 2, 0), Full(Pki.Build([root], leaf, aByB, bByA)));

        using Cert aByR = root.Issue("CN=a", Pki.CaExtensions(), key: a);
        Assert.Equal((0, "0 3", 1), Found(Pki.Build([root], leaf, aByB, bByA, aByR)));
        byte[] spaced = Pki.Der(w =>
        {
            w.PushSequence();
            w.PushSetOf();
            w.PushSequence();
            w.WriteObjectIdentifier("2.5.4.3");
            w.WriteCharacterString(UniversalTagNumber.UTF8String, "  A  ");
            w.PopSequence();
            w.PopSetOf();
            w.PopSequence();
        });
        using Cert aSpaced = root.Issue("CN=A", Pki.CaExtensions(), key: a, subjectName: new X500DistinguishedName(spaced));
        Assert.Equal((0, "0 3", 1), Found(Pki.Build([root], leaf, aByB, bByA, aSpaced)));

        // repeats: of a CA that leads to the path, and of one whose path fails - tried once, not three times
        using Cert ca = root.IssueCa("CN=CA");
        using Cert under = ca.IssueLeaf("CN=leaf");
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root], under, ca, ca, ca)));
        using Cert stranger = Pki.Root("CN=Stranger");
        using Cert strayLeaf = stranger.Issue("CN=leaf", [], issuerName: new X500DistinguishedName("CN=CA"));
        Assert.Equal((-1, Signature, 0, 1), Full(Pki.Build([root], strayLeaf, ca, ca, ca)));

        // the store's root expired, a valid variant of it received: one validation, the root's error
        using ECDsa rk = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert rootOld = Pki.SelfSigned("CN=Variant Root", Pki.CaExtensions(), from: LastYear, to: LastYearEnd, key: rk);
        using Cert variant = Pki.SelfSigned("CN=Variant Root", Pki.CaExtensions(), key: rk);
        using Cert caV = rootOld.IssueCa("CN=CA");
        using Cert leafV = caV.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Expired, 3, 1), Full(Pki.Build([rootOld], leafV, caV, variant)));
    }

    /// <summary>
    /// The loop check compares a candidate with each certificate of the path field by field - the
    /// public key (of another length, of other octets), subjectAltName's names (none against some,
    /// another of one length, the same), the subject - and a candidate equal in some fields but
    /// not all is no loop: a P-384 CA over a P-256 end entity, and CAs sharing the end entity's
    /// key but not its names, each chain.
    /// </summary>
    [Fact]
    public void ComparesNamesAndKeysFieldByField()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using Cert ca384 = root.Issue("CN=CA", Pki.CaExtensions(), key: p384);
        using Cert under384 = ca384.IssueLeaf("CN=leaf");
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root], under384, ca384)));

        // one key, the end entity's and the CA's: the end entity signed by it under the CA's name
        using ECDsa k = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var asCa = new Cert([], k, new X500DistinguishedName("CN=CA"));
        using Cert leaf = asCa.Issue("CN=leaf", [Pki.SubjectAltName(Gn.Dns("a.example"))], key: k);
        using Cert caNoNames = root.Issue("CN=CA", Pki.CaExtensions(), key: k);
        using Cert caOtherNames = root.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.SubjectAltName(Gn.Dns("b.example"))], key: k);
        using Cert caSameNames = root.Issue("CN=CA", [.. Pki.CaExtensions(), Pki.SubjectAltName(Gn.Dns("a.example"))], key: k);
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root], leaf, caNoNames)));
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root], leaf, caOtherNames)));
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root], leaf, caSameNames)));

        // a CA's self-issued certificate (its name and key) naming itself otherwise in subjectAltName: the pair
        // RFC 4158 counts takes those names in, so the CA above it is no loop - the path goes through both
        using ECDsa ck = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var self = new Cert([], ck, new X500DistinguishedName("CN=Renamed CA"));
        using Cert selfIssued = self.Issue("CN=Renamed CA", [.. Pki.CaExtensions(), Pki.SubjectAltName(Gn.Dns("old.example"))], key: ck);
        using Cert renamed = root.Issue("CN=Renamed CA", [.. Pki.CaExtensions(), Pki.SubjectAltName(Gn.Dns("new.example"))], key: ck);
        using Cert under = self.IssueLeaf("CN=leaf");
        Assert.Equal((0, "0 1 2", 1), Found(Pki.Build([root], under, selfIssued, renamed)));
    }

    /// <summary>A store whose init refused its room (all zeros: no buckets) holds no anchor: every search over it
    /// finds none, and answers UNTRUSTED.</summary>
    [Fact]
    public void SearchesAStoreThatHoldsNothing()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert leaf = root.IssueLeaf("CN=leaf");
        byte* tiny = stackalloc byte[16];
        TrustStore store;
        Assert.Equal(-1, Native.TrustStoreInit(&store, tiny, 16));
        nuint size = Native.ChainWork(1);
        void* work = NativeMemory.Alloc(size);
        try
        {
            fixed (byte* der = leaf.Der)
            {
                byte* list = der;
                nuint length = (nuint)leaf.Der.Length;
                var options = new PathOptions { Time = Pki.Now };
                ChainResult result;
                Assert.Equal(-1, Native.ChainVerify(&result, &store, &list, &length, 1, &options, work, size));
                Assert.Equal((Untrusted, 0, 0u), (result.Path.Error, result.Path.Index, result.Validations));
            }
        }
        finally
        {
            NativeMemory.Free(work);
        }
    }

    // ---- the end entity trusted as itself ---------------------------------------------------------------

    /// <summary>
    /// A self-signed end entity the store holds is a path of itself (OpenSSL's and Go's chain of
    /// one), checked as an end entity, never as a CA: valid though it says cA FALSE; its own
    /// validity and purpose still hold (index 0, not the anchor's). The store's variant of it (its
    /// name and key, other octets) is a loop, not the end entity: UNTRUSTED. A root sent as the
    /// end entity is the same case; an intermediate the store holds ends a path at once; an end
    /// entity the store holds that is not self-issued is no anchor of itself.
    /// </summary>
    [Fact]
    public void TrustsTheEndEntityAsItself()
    {
        Platform.RequireLinuxX64();
        X509Extension[] leafExtensions =
            [Pki.BasicConstraints(false), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature), Pki.ExtendedKeyUsage(ServerAuthOid)];
        using Cert self = Pki.SelfSigned("CN=self.example", leafExtensions);
        Built trusted = Pki.Build([self.Der], [self.Der], purpose: ServerAuth);
        Assert.Equal((0, None, -1, "0", 0, 1), (trusted.Status, trusted.Error, trusted.Index, trusted.Path, trusted.Anchor, trusted.Validations));
        long later = Pki.To.AddDays(1).ToUnixTimeSeconds();
        Assert.Equal((-1, Expired, 0, 1), Full(Pki.Build([self.Der], [self.Der], time: later, purpose: ServerAuth)));
        Assert.Equal((-1, Purpose, 0, 1), Full(Pki.Build([self.Der], [self.Der], purpose: ClientAuth)));
        using Cert selfVariant = Pki.SelfSigned("CN=self.example", leafExtensions, from: Pki.From.AddDays(1), key: self.Key);
        Assert.Equal((-1, Untrusted, 0, 0), Full(Pki.Build([selfVariant], self)));

        // an anchor of the end entity's own name and of its DER's very length, but another key: its octets differ,
        // so it is an anchor like any (validated as one: its key did not sign). ECDSA signatures (and serials) vary in
        // length, so the two are a pair of one length taken from a pool of anchors as they are made - of the few
        // lengths there are, a pair turns up within a handful (the pigeonhole). Making anchors until one matched a
        // first anchor's length failed once in a full run (v2 on epoll, 2026-12-03): 200 tries were not enough when
        // that first anchor's length was a rare one.
        var pool = new List<Cert>();
        Cert? sameName = null, twin = null;
        try
        {
            for (int i = 0; i < 64 && twin is null; i++)
            {
                Cert candidate = Pki.SelfSigned("CN=Same Length", Pki.CaExtensions());
                sameName = pool.FirstOrDefault(p => p.Der.Length == candidate.Der.Length);
                if (sameName is null)
                {
                    pool.Add(candidate);
                }
                else
                {
                    twin = candidate;
                }
            }

            Assert.NotNull(twin);
            Assert.Equal((-1, Signature, 0, 1), Full(Pki.Build([twin], sameName!)));
        }
        finally
        {
            // (sameName is one of the pool's)
            foreach (Cert c in pool)
            {
                c.Dispose();
            }

            twin?.Dispose();
        }

        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        Assert.Equal((0, "0", 1), Found(Pki.Build([root], root)));
        using Cert ca = root.IssueCa("CN=CA");
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        Built intermediate = Pki.Build([ca], leaf, ca);
        Assert.Equal((0, "0", 0, 1), (intermediate.Status, intermediate.Path, intermediate.Anchor, intermediate.Validations));
        Assert.Equal((-1, Untrusted, 0, 0), Full(Pki.Build([leaf], leaf)));
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([leaf, root], leaf, ca)));
    }

    /// <summary>
    /// The end entity trusted as itself is the anchor's own certificate, whose signature begins the
    /// path: it is not verified (RFC 9846 4.5.1.2 - certificates that are trust anchors are not
    /// validated as part of the chain and may be signed with any algorithm; OpenSSL and Go never
    /// check it). Found by the
    /// system bundle's roots (6g): three of Ubuntu's are self-signed under SHA-1, which a
    /// certificate of a path is refused for. The same self-signed certificate under ecdsa-with-SHA1
    /// or under an algorithm no one knows (its signature's octets left as they were) is trusted as
    /// itself all the same; a variant of it (the same name and key, other octets, SHA-1 too) is no
    /// anchor of itself. Path validation's own rule underneath: a root a caller put above its path,
    /// octet for octet the anchor's DER, is passed over by the signature check alone (the end
    /// entity below still verified by its key), while the same root re-encoded under SHA-1 above
    /// the original anchor is a certificate of the path like any: ALGORITHM, at its index.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.5.1.2-7#2", "RFC9846-4.3.3-8")]
    public void TakesTheAnchorsOwnCertificateUnverified()
    {
        Platform.RequireLinuxX64();
        byte[] sha1 = Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteObjectIdentifier("1.2.840.10045.4.1");   // ecdsa-with-SHA1
            w.PopSequence();
        });
        byte[] unknown = Pki.Der(w =>
        {
            w.PushSequence();
            w.WriteObjectIdentifier("1.3.6.1.4.1.55555.9");   // no algorithm at all
            w.PopSequence();
        });
        X509Extension[] leafExtensions =
            [Pki.BasicConstraints(false), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature), Pki.ExtendedKeyUsage(ServerAuthOid)];
        using Cert self = Pki.SelfSigned("CN=self.example", leafExtensions);
        byte[] selfSha1 = Pki.WithAlgorithm(self.Der, sha1), selfUnknown = Pki.WithAlgorithm(self.Der, unknown);
        Assert.Equal((0, "0", 1), Found(Pki.Build([selfSha1], [selfSha1], purpose: ServerAuth)));
        Assert.Equal((0, "0", 1), Found(Pki.Build([selfUnknown], [selfUnknown], purpose: ServerAuth)));
        // (its other checks stay: a day past its notAfter it is EXPIRED, as the unaltered one is)
        long later = Pki.To.AddDays(1).ToUnixTimeSeconds();
        Assert.Equal((-1, Expired, 0, 1), Full(Pki.Build([selfSha1], [selfSha1], time: later, purpose: ServerAuth)));
        // the variant: same name and key, other octets - a loop through the store's anchor, no path
        using Cert variant = Pki.SelfSigned("CN=self.example", leafExtensions, from: Pki.From.AddDays(1), key: self.Key);
        Assert.Equal((-1, Untrusted, 0, 0), Full(Pki.Build([selfSha1], [Pki.WithAlgorithm(variant.Der, sha1)], purpose: ServerAuth)));

        using Cert root = Pki.Root("CN=Root, O=Unverified Anchor");
        using Cert leaf = root.IssueLeaf("CN=leaf");
        byte[] rootSha1 = Pki.WithAlgorithm(root.Der, sha1);
        Verdict above = Pki.Validate(rootSha1, [leaf.Der, rootSha1]);
        Assert.True(above.Status == 0, $"the anchor's own DER above the path: {above}");
        Verdict other = Pki.Validate(root.Der, [leaf.Der, rootSha1]);
        Assert.Equal((-1, 3, 1), (other.Status, other.Error, other.Index));    // ALGORITHM: not the anchor's octets
        // and below the top the anchor's DER is no exemption: under a CA of the root's own name (a
        // key rollover, self-issued, so the names chain), the anchor's DER again - verified by the
        // rollover's key, under SHA-1: ALGORITHM at the end entity
        using Cert rollover = root.IssueCa("CN=Root, O=Unverified Anchor");
        Verdict below = Pki.Validate(rootSha1, [rootSha1, rollover.Der]);
        Assert.Equal((-1, 3, 0), (below.Status, below.Error, below.Index));
    }

    // ---- extraneous certificates -------------------------------------------------------------------------

    /// <summary>
    /// Certificates after the first that cannot be in any path are extraneous: octets that are no
    /// certificate, none at all, an RFC 9925 unsigned certificate, one whose extensions break -
    /// each of the CA's name - are passed over, the path found through the good CA. The end
    /// entity's own failure is the answer, with no validation: MALFORMED (cut, empty, garbage,
    /// broken extensions), UNSIGNED.
    /// </summary>
    [Fact]
    public void PassesOverExtraneousCertificates()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert ca = root.IssueCa("CN=CA");
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        byte[] garbage = [0x30, 0x03, 0x02, 0x01, 0x00];
        byte[] unsigned = PathTests.UnsignedUnder(root.Name.Name, "CN=CA");
        var brokenBasicConstraints = new X509Extension(new Oid("2.5.29.19"), [0x30, 0x03, 0x01, 0x01], true);
        using Cert broken = root.Issue("CN=CA", [brokenBasicConstraints]);
        Built b = Pki.Build([root.Der], [leaf.Der, garbage, [], unsigned, broken.Der, ca.Der]);
        Assert.Equal((0, "0 5", 1), Found(b));
        Assert.Equal((0, "0 3", 1), Found(Pki.Build([root.Der], [leaf.Der, [], [], ca.Der])));      // two of no octets alike
        Assert.Equal((-1, Untrusted, 0, 0), Full(Pki.Build([root.Der], [leaf.Der, garbage, unsigned, broken.Der])));

        Assert.Equal((-1, Malformed, 0, 0), Full(Pki.Build([root.Der], [garbage, ca.Der])));
        Assert.Equal((-1, Malformed, 0, 0), Full(Pki.Build([root.Der], [[], ca.Der])));
        Assert.Equal((-1, Malformed, 0, 0), Full(Pki.Build([root.Der], [leaf.Der[..^1], ca.Der])));
        Assert.Equal((-1, Unsigned, 0, 0), Full(Pki.Build([root.Der], [PathTests.UnsignedUnder("CN=CA", "CN=leaf"), ca.Der])));
        using Cert brokenLeaf = ca.Issue("CN=leaf", [brokenBasicConstraints]);
        Assert.Equal((-1, Malformed, 0, 0), Full(Pki.Build([root], brokenLeaf, ca)));
    }

    // ---- names --------------------------------------------------------------------------------------------

    /// <summary>
    /// Issuers are found by RFC 5280 7.1's comparison, as validation chains them: the leaf's
    /// issuer in another case finds the CA, the CA's issuer in another case the store's root; a
    /// name too long to compare (a canonical form past 8 KiB) finds nothing (UNTRUSTED), while an
    /// end entity whose own subject is that long still chains - its issuer fits.
    /// </summary>
    [Fact]
    public void FindsIssuersByTheirNames()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert ca = root.Issue("CN=CA, O=Chain", Pki.CaExtensions(), issuerName: new X500DistinguishedName("CN=ROOT, O=CHAIN TESTS"));
        using Cert leaf = ca.Issue("CN=leaf", [], issuerName: new X500DistinguishedName("CN=ca, O=chain"));
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root], leaf, ca)));
        using Cert elsewhere = ca.Issue("CN=leaf", [], issuerName: new X500DistinguishedName("CN=CA 2, O=Chain"));
        Assert.Equal((-1, Untrusted, 0, 0), Full(Pki.Build([root], elsewhere, ca)));

        string huge = "CN=" + new string('x', 9000);
        using Cert longIssuer = ca.Issue("CN=leaf", [], issuerName: new X500DistinguishedName(huge));
        Assert.Equal((-1, Untrusted, 0, 0), Full(Pki.Build([root], longIssuer, ca)));
        using Cert longSubject = ca.Issue(huge, []);
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root], longSubject, ca)));
        // such an end entity whose key its CA shares: the CA is no loop with it (no candidate's subject is that
        // long, so the loop check passes the end entity over without comparing names)
        using ECDsa shared = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using Cert sharingCa = root.Issue("CN=CA, O=Chain", Pki.CaExtensions(), key: shared);
        using var asCa = new Cert([], shared, new X500DistinguishedName("CN=CA, O=Chain"));
        using Cert longShared = asCa.Issue(huge, [], key: shared);
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([root], longShared, sharingCa)));
        // a CA of that long a name is no one's issuer: its children find nothing
        using Cert longCa = root.Issue(huge, Pki.CaExtensions());
        using Cert underLong = longCa.IssueLeaf("CN=leaf");
        Assert.Equal((-1, Untrusted, 0, 0), Full(Pki.Build([root], underLong, longCa)));
    }

    // ---- the options ----------------------------------------------------------------------------------------

    /// <summary>
    /// Each validation takes the caller's options: the purpose, the user-initial-policy-set and
    /// initial-explicit-policy (the found path's policy set is the answer's), the time, and the
    /// anchor taken as given.
    /// </summary>
    [Fact]
    public void ValidatesUnderTheOptionsGiven()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert ca = root.IssueCa("CN=CA", Pki.Policies(P1));
        using Cert client = ca.IssueLeaf("CN=leaf", Pki.ExtendedKeyUsage(ClientAuthOid), Pki.Policies(P1));
        Assert.Equal((-1, Purpose, 0, 1), Full(Pki.Build([root.Der], [client.Der, ca.Der], purpose: ServerAuth)));
        Built policies = Pki.Build([root.Der], [client.Der, ca.Der], userPolicies: [P1]);
        Assert.True(policies.Status == 0 && policies.Policies.SequenceEqual([P1]) && !policies.AnyPolicy, policies.ToString());
        Assert.Equal((-1, Policy, -1, 1), Full(Pki.Build([root.Der], [client.Der, ca.Der], flags: ExplicitPolicy, userPolicies: [P2])));
        long before = Pki.From.AddDays(-1).ToUnixTimeSeconds();
        Assert.Equal((-1, NotYetValid, 2, 1), Full(Pki.Build([root.Der], [client.Der, ca.Der], time: before)));

        using Cert notCa = Pki.SelfSigned("CN=Not a CA", [Pki.BasicConstraints(false)]);
        using Cert caN = notCa.IssueCa("CN=CA");
        using Cert leafN = caN.IssueLeaf("CN=leaf");
        Assert.Equal((-1, NotCa, 2, 1), Full(Pki.Build([notCa], leafN, caN)));
        Assert.Equal((0, "0 1", 1), Found(Pki.Build([notCa.Der], [leafN.Der, caN.Der], flags: AnchorAsGiven)));
    }

    // ---- the bounds -----------------------------------------------------------------------------------------

    /// <summary>
    /// The signatures' bound, to the certificate: 2 x 4 x 4 candidates under one root make 32
    /// paths of 4 certificates - 128, HTTPASM_CHAIN_SIGNATURES - and the only valid one, last,
    /// is still found (32 validations); with one more first candidate the valid path lies past
    /// the bound: WORK, after the 32 validations the bound allows.
    /// </summary>
    [Fact]
    public void BoundsTheSignaturesValidated()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert signer = Pki.Root("CN=Signer");
        using Cert real3 = root.IssueCa("CN=L3");
        using Cert real2 = real3.IssueCa("CN=L2");
        using Cert real1 = real2.IssueCa("CN=L1");
        using Cert leaf = real1.IssueLeaf("CN=leaf");
        var fakes = new List<Cert>();
        try
        {
            Cert Fake(string subject, string issuer)
            {
                Cert c = signer.Issue(subject, Pki.CaExtensions(), issuerName: new X500DistinguishedName(issuer));
                fakes.Add(c);
                return c;
            }

            Cert[] level1 = [Fake("CN=L1", "CN=L2"), real1];
            Cert[] level2 = [Fake("CN=L2", "CN=L3"), Fake("CN=L2", "CN=L3"), Fake("CN=L2", "CN=L3"), real2];
            Cert[] level3 = [Fake("CN=L3", "CN=Root, O=Chain Tests"), Fake("CN=L3", "CN=Root, O=Chain Tests"),
                Fake("CN=L3", "CN=Root, O=Chain Tests"), real3];
            Built atBound = Pki.Build([root], [leaf, .. level1, .. level2, .. level3]);
            Assert.Equal((0, "0 2 6 10", 32), Found(atBound));

            Cert[] wider = [Fake("CN=L1", "CN=L2"), .. level1];
            Assert.Equal((-1, Work, -1, 32), Full(Pki.Build([root], [leaf, .. wider, .. level2, .. level3])));
        }
        finally
        {
            fakes.ForEach(c => c.Dispose());
        }
    }

    /// <summary>
    /// The steps' bound, to the step: under the end entity, a dead CA whose subtree - nine levels
    /// of two CAs each, none reaching an anchor - takes 1,023 steps, then the CA the root issued:
    /// the 1,024th step, HTTPASM_CHAIN_STEPS, and the path is found. One dead CA more before it,
    /// and that CA would be the 1,025th: WORK, with no validation made.
    /// </summary>
    [Fact]
    public void BoundsTheStepsTaken()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert signer = Pki.Root("CN=Signer");
        using Cert real = root.IssueCa("CN=L1");
        using Cert leaf = real.IssueLeaf("CN=leaf");
        var made = new List<Cert>();
        try
        {
            Cert Dead(string subject, string issuer)
            {
                Cert c = signer.Issue(subject, Pki.CaExtensions(), issuerName: new X500DistinguishedName(issuer));
                made.Add(c);
                return c;
            }

            Cert x = Dead("CN=L1", "CN=X1");
            Cert y = Dead("CN=L1", "CN=Nowhere");
            var tree = new List<Cert>();
            for (int level = 1; level <= 9; level++)
            {
                string issuer = level == 9 ? "CN=Nowhere" : $"CN=X{level + 1}";
                tree.Add(Dead($"CN=X{level}", issuer));
                tree.Add(Dead($"CN=X{level}", issuer));
            }

            Assert.Equal((0, "0 2", 1), Found(Pki.Build([root], [leaf, x, real, .. tree])));
            Assert.Equal((-1, Work, -1, 0), Full(Pki.Build([root], [leaf, x, y, real, .. tree])));
        }
        finally
        {
            made.ForEach(c => c.Dispose());
        }
    }

    /// <summary>
    /// The store's anchors of one name are walked in chunks of HTTPASM_CHAIN_MAX (64), none lost:
    /// seventy roots of one name, the end entity under the one added first (walked last; a path of
    /// one certificate, so each validation costs one signature of the 128). Without key
    /// identifiers every root is tried, the right one at the 70th validation; with the end
    /// entity's authorityKeyIdentifier the second chunk sorts it first - the 65th.
    /// </summary>
    [Fact]
    public void WalksEveryAnchorOfOneName()
    {
        Platform.RequireLinuxX64();
        var roots = new List<Cert>();
        try
        {
            for (int i = 0; i < 70; i++)
            {
                roots.Add(Pki.Root("CN=Many Root", Pki.SubjectKeyId([.. Enumerable.Repeat((byte)(i + 1), 20)])));
            }

            using Cert leaf = roots[0].IssueLeaf("CN=leaf");
            Built walked = Pki.Build([.. roots], leaf);
            Assert.Equal((0, "0", 0, 70), (walked.Status, walked.Path, walked.Anchor, walked.Validations));
            using Cert leafAki = roots[0].IssueLeaf("CN=leaf", Pki.AuthorityKeyId([.. Enumerable.Repeat((byte)1, 20)]));
            Built sorted = Pki.Build([.. roots], leafAki);
            Assert.Equal((0, "0", 0, 65), (sorted.Status, sorted.Path, sorted.Anchor, sorted.Validations));
        }
        finally
        {
            roots.ForEach(c => c.Dispose());
        }
    }

    // ---- the room and threads ----------------------------------------------------------------------------

    /// <summary>The room may lie at any alignment: at each of 64 offsets the same path, in a room of exactly
    /// httpasm_chain_work's size.</summary>
    [Fact]
    public void TakesARoomAtAnyAlignment()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert ca = root.IssueCa("CN=CA");
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        for (int offset = 0; offset < 64; offset++)
        {
            Built b = Pki.Build([root.Der], [leaf.Der, ca.Der], offset: offset);
            Assert.True(b.Status == 0 && b.Path == "0 1", $"offset {offset}: {b}");
        }
    }

    /// <summary>One store searched from eight threads at once, each with its own room, 200 times each: every search
    /// finds the path (the store is only read).</summary>
    [Fact]
    public void SearchesOneStoreFromManyThreads()
    {
        Platform.RequireLinuxX64();
        using Cert root = Pki.Root("CN=Root, O=Chain Tests");
        using Cert twin = Pki.Root("CN=Root, O=Chain Tests");
        using Cert ca = root.IssueCa("CN=CA");
        using Cert leaf = ca.IssueLeaf("CN=leaf");
        nuint storeRoom = Native.TrustStoreRoom(2, (nuint)(root.Der.Length + twin.Der.Length));
        void* room = NativeMemory.Alloc(storeRoom);
        var store = (TrustStore*)NativeMemory.Alloc((nuint)sizeof(TrustStore));
        byte* leafCopy = (byte*)NativeMemory.Alloc((nuint)leaf.Der.Length);
        byte* caCopy = (byte*)NativeMemory.Alloc((nuint)ca.Der.Length);
        try
        {
            Assert.Equal(0, Native.TrustStoreInit(store, room, storeRoom));
            fixed (byte* r = root.Der, t = twin.Der)
            {
                Assert.Equal(1, Native.TrustStoreAdd(store, r, (nuint)root.Der.Length));
                Assert.Equal(1, Native.TrustStoreAdd(store, t, (nuint)twin.Der.Length));
            }

            leaf.Der.CopyTo(new Span<byte>(leafCopy, leaf.Der.Length));
            ca.Der.CopyTo(new Span<byte>(caCopy, ca.Der.Length));
            nint storeAddress = (nint)store, leafAddress = (nint)leafCopy, caAddress = (nint)caCopy;
            int failures = 0;
            Parallel.For(0, 8, new ParallelOptions { MaxDegreeOfParallelism = 8 }, _ =>
            {
                nuint size = Native.ChainWork(2);
                void* work = NativeMemory.Alloc(size);
                byte** certificates = stackalloc byte*[2];
                nuint* lengths = stackalloc nuint[2];
                certificates[0] = (byte*)leafAddress;
                certificates[1] = (byte*)caAddress;
                lengths[0] = (nuint)leaf.Der.Length;
                lengths[1] = (nuint)ca.Der.Length;
                var options = new PathOptions { Time = Pki.Now };
                try
                {
                    for (int i = 0; i < 200; i++)
                    {
                        ChainResult result;
                        int status = Native.ChainVerify(&result, (TrustStore*)storeAddress, certificates, lengths, 2, &options, work, size);
                        if (status != 0 || result.Length != 2 || result.Order[0] != 0 || result.Order[1] != 1)
                        {
                            Interlocked.Increment(ref failures);
                        }
                    }
                }
                finally
                {
                    NativeMemory.Free(work);
                }
            });
            Assert.Equal(0, failures);
        }
        finally
        {
            NativeMemory.Free(caCopy);
            NativeMemory.Free(leafCopy);
            NativeMemory.Free(store);
            NativeMemory.Free(room);
        }
    }

    // ---- the fuzzer's seeds --------------------------------------------------------------------------------

    /// <summary>
    /// Not a test: writes tests/fuzz/chain.c's seeds into the folder HTTPASM_CHAIN_SEEDS names
    /// (tests/fuzz/seeds/chain), run by name only (explicit). Each seed is an options octet, an
    /// anchors octet (low two bits + 1: the anchors), then TBSCertificates (2 octets of length
    /// each) under the harness's fixed Ed25519 key: the anchors first, then the certificate_list.
    /// Lists in every shape the search meets: in order and out of it with extras and repeats, the
    /// root sent, cross-certificates under two anchors, a loop, the end entity trusted as itself,
    /// no issuer, key identifiers, validity variants, a fan of one name, constraints and policies.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_CHAIN_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_CHAIN_SEEDS") ?? throw new InvalidOperationException("HTTPASM_CHAIN_SEEDS: the seeds' folder");
        Directory.CreateDirectory(folder);
        byte[] publicKey = new byte[32], seed = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
        fixed (byte* pub = publicKey, s = seed)
        {
            Native.Ed25519PublicKey(pub, s);
        }

        int n = 0;
        void Seed(byte options, int anchors, params byte[][] tbs) =>
            File.WriteAllBytes(Path.Combine(folder, $"seed-{n++:D3}"),
                [options, (byte)(anchors - 1), .. tbs.SelectMany(t => (byte[])[(byte)(t.Length >> 8), (byte)t.Length, .. t])]);
        byte[] Tbs(string subject, string issuer, params X509Extension[] extensions) => PathTests.FuzzTbs(publicKey, subject, issuer, extensions);
        X509Extension[] ca = Pki.CaExtensions();
        byte[] root = Tbs("CN=Fuzz Root", "CN=Fuzz Root", ca);
        byte[] ca1 = Tbs("CN=CA 1", "CN=Fuzz Root", ca);
        byte[] ca2 = Tbs("CN=CA 2", "CN=CA 1", ca);
        byte[] leaf = Tbs("CN=leaf", "CN=CA 2", Pki.ExtendedKeyUsage(ServerAuthOid));

        Seed(0x00, 1, root, leaf, ca2, ca1);                                                     // in order
        Seed(0x10, 1, root, leaf, Tbs("CN=Other", "CN=Other Root", ca), ca1, root, ca2, ca1);   // out of order, extras, repeats
        Seed(0x00, 2, Tbs("CN=Root A", "CN=Root A", ca), Tbs("CN=Root B", "CN=Root B", ca),     // cross-certificates
            Tbs("CN=leaf", "CN=CA"), Tbs("CN=CA", "CN=Root A", [.. ca, Pki.Unknown(true)]), Tbs("CN=CA", "CN=Root B", ca));
        Seed(0x00, 1, root, Tbs("CN=leaf", "CN=A"), Tbs("CN=A", "CN=B", ca), Tbs("CN=B", "CN=A", ca), Tbs("CN=a", "CN=Fuzz Root", ca));
        byte[] self = Tbs("CN=self.example", "CN=self.example", Pki.BasicConstraints(false), Pki.ExtendedKeyUsage(ServerAuthOid));
        Seed(0x10, 1, self, self);                                                               // the end entity trusted as itself
        Seed(0x00, 1, root, Tbs("CN=leaf", "CN=Missing"), ca1);                                  // no issuer
        Seed(0x00, 2, Tbs("CN=Twin", "CN=Twin", [.. ca, Pki.SubjectKeyId([1, 2, 3, 4])]), Tbs("CN=Twin", "CN=Twin", [.. ca, Pki.SubjectKeyId([5, 6, 7, 8])]),
            Tbs("CN=leaf", "CN=CA", Pki.AuthorityKeyId([9, 9])), Tbs("CN=CA", "CN=Twin", [.. ca, Pki.SubjectKeyId([9, 9]), Pki.AuthorityKeyId([5, 6, 7, 8])]),
            Tbs("CN=CA", "CN=Twin", [.. ca, Pki.SubjectKeyId([1, 1])]));                         // key identifiers
        Seed(0x80, 1, root, Tbs("CN=leaf", "CN=CA"),                                             // validity variants (a year later)
            PathTests.FuzzTbs(publicKey, "CN=CA", "CN=Fuzz Root", ca, LastYear, LastYearEnd),
            PathTests.FuzzTbs(publicKey, "CN=CA", "CN=Fuzz Root", [.. ca, Pki.Unknown(false)], Pki.From, Pki.To.AddYears(2)));
        Seed(0x00, 1, [root, Tbs("CN=leaf", "CN=F1"),                                           // a fan of one name, two levels
            .. Enumerable.Range(0, 6).Select(i => Tbs("CN=F1", "CN=F2", [.. ca, Pki.SubjectKeyId([(byte)i])])),
            .. Enumerable.Range(0, 6).Select(i => Tbs("CN=F2", "CN=Fuzz Root", [.. ca, Pki.SubjectKeyId([(byte)(16 + i)])]))]);
        Seed(0x41, 1, root, Tbs("CN=leaf", "CN=CA", Pki.Policies(P2), Pki.SubjectAltName(Gn.Dns("www.example.com"))),
            Tbs("CN=CA", "CN=Fuzz Root", [.. ca, Pki.Policies(P1), Pki.PolicyMappings((P1, P2)),
                Pki.NameConstraints([Gn.Dns("example.com")])]));                                 // constraints and policies
        Seed(0x08, 4, Tbs("CN=Fuzz Root", "CN=Fuzz Root", [Pki.BasicConstraints(false)]), root,
            Tbs("CN=Fuzz Root", "CN=Fuzz Root", [.. ca, Pki.Unknown(true)]), Tbs("CN=Other Root", "CN=Other Root", ca),
            leaf, ca2, ca1);                                                                     // four anchors, one as given
    }

    // ---- helpers ---------------------------------------------------------------------------------------------

    /// <summary>An answer's status, error and index: what the caller-owes checks compare.</summary>
    /// <param name="b">The answer.</param>
    /// <returns>The three.</returns>
    private static (int Status, int Error, int Index) Short(Built b) => (b.Status, b.Error, b.Index);

    /// <summary>A refusal's status, error, index and validations: what the no-path checks compare.</summary>
    /// <param name="b">The answer.</param>
    /// <returns>The four.</returns>
    private static (int Status, int Error, int Index, int Validations) Full(Built b) => (b.Status, b.Error, b.Index, b.Validations);

    /// <summary>A found path's status, order and validations: what the sorting checks compare.</summary>
    /// <param name="b">The answer.</param>
    /// <returns>The three.</returns>
    private static (int Status, string Path, int Validations) Found(Built b) => (b.Status, b.Path, b.Validations);

    /// <summary>Every permutation of 0 .. n - 1, in lexicographic order.</summary>
    /// <param name="n">The elements.</param>
    /// <returns>The permutations.</returns>
    private static IEnumerable<int[]> Permutations(int n)
    {
        if (n == 0)
        {
            yield return [];
            yield break;
        }

        for (int first = 0; first < n; first++)
        {
            foreach (int[] rest in Permutations(n - 1))
            {
                yield return [first, .. rest.Select(r => r >= first ? r + 1 : r)];
            }
        }
    }

    /// <summary>Fills an answer with 0xA5 octets, so a check of what the library wrote cannot pass by what was
    /// there.</summary>
    /// <param name="result">The answer.</param>
    private static void Fill(ChainResult* result) => new Span<byte>(result, sizeof(ChainResult)).Fill(0xA5);

    /// <summary>
    /// A search with a user-initial-policy-set of raw octets (any DER, or none at a NULL pointer with a length), called
    /// directly: the anchors in a store of their own, the list copied, a room of httpasm_chain_work's size.
    /// </summary>
    /// <param name="anchors">The store's certificates.</param>
    /// <param name="received">The certificate_list.</param>
    /// <param name="policies">The set's octets, or null for a NULL pointer.</param>
    /// <param name="length">The length passed (may promise more than given, or octets at NULL).</param>
    /// <returns>The answer.</returns>
    private static Built BuildWithPolicies(byte[][] anchors, byte[][] received, byte[]? policies, nuint length)
    {
        nuint storeRoom = Native.TrustStoreRoom((nuint)anchors.Length, (nuint)anchors.Sum(a => a.Length));
        void* room = NativeMemory.Alloc(storeRoom);
        nuint size = Native.ChainWork((nuint)received.Length);
        void* work = NativeMemory.Alloc(size);
        var copies = new byte*[received.Length];
        var lengths = new nuint[received.Length];
        try
        {
            TrustStore store;
            Assert.Equal(0, Native.TrustStoreInit(&store, room, storeRoom));
            foreach (byte[] anchor in anchors)
            {
                fixed (byte* a = anchor)
                {
                    Assert.Equal(1, Native.TrustStoreAdd(&store, a, (nuint)anchor.Length));
                }
            }

            for (int i = 0; i < received.Length; i++)
            {
                copies[i] = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, received[i].Length));
                received[i].CopyTo(new Span<byte>(copies[i], received[i].Length));
                lengths[i] = (nuint)received[i].Length;
            }

            fixed (byte** certificates = copies)
            fixed (nuint* sizes = lengths)
            fixed (byte* p = policies)
            {
                var options = new PathOptions { Time = Pki.Now, Policies = policies is null ? null : p, PoliciesLength = length };
                ChainResult result;
                Fill(&result);
                int status = Native.ChainVerify(&result, &store, certificates, sizes, (nuint)received.Length, &options, work, size);
                return new Built(status, result.Path.Error, result.Path.Index, [], -1, (int)result.Validations, [], false);
            }
        }
        finally
        {
            foreach (byte* copy in copies)
            {
                NativeMemory.Free(copy);
            }

            NativeMemory.Free(work);
            NativeMemory.Free(room);
        }
    }
}
