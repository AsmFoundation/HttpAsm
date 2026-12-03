using System.Formats.Asn1;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A test PKI for path validation (M3 step 6c) and path building (6d): certificates issued by
/// .NET's <see cref="CertificateRequest"/> with whatever extension a rule needs - .NET's own types
/// where it has them, raw DER built here where it has none (name constraints, certificate
/// policies, policy mappings, policy constraints, inhibitAnyPolicy, subjectAltName names of every
/// form, extensions no one knows) - and the library's validator run over a path from an anchor
/// in a trust store, its verdict returned as plain values.
/// </summary>
/// <remarks>
/// Every certificate is valid from <see cref="From"/> to <see cref="To"/> unless a test asks for
/// other times, and <see cref="Now"/> lies between them, so a test that does not care about time
/// never meets it. Keys are P-256 (the fastest to make and sign with); a test that needs RSA, or a
/// key of its own, passes one.
/// </remarks>
internal static class Pki
{
    /// <summary>The start of every certificate's validity unless a test gives another.</summary>
    internal static readonly DateTimeOffset From = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>Its end.</summary>
    internal static readonly DateTimeOffset To = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>A time inside every default validity: what a validation is asked unless a test gives another.</summary>
    internal static readonly long Now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();

    /// <summary>anyPolicy (2.5.29.32.0), as certificatePolicies, mappings and the result name it.</summary>
    internal const string AnyPolicy = "2.5.29.32.0";

    /// <summary>The serial numbers handed out: each certificate its own, so no two are the same octets by accident.</summary>
    private static long serials = 0x1000;

    /// <summary>
    /// A self-signed CA: basicConstraints cA (critical), keyUsage keyCertSign and cRLSign, and the
    /// extensions given after them.
    /// </summary>
    /// <param name="subject">Its name (also its issuer).</param>
    /// <param name="extensions">More extensions (none by default).</param>
    /// <returns>The root, with its key (dispose it).</returns>
    internal static Cert Root(string subject, params X509Extension[] extensions) => RootOn(ECCurve.NamedCurves.nistP256, subject, extensions);

    /// <summary>
    /// A self-signed CA on a curve of the caller's: as <see cref="Root"/>, its key on that curve. The certificates it
    /// signs carry ecdsa-with-SHA256 under that key whatever their own keys are - a P-384 root over P-256 keys is a key
    /// for one signature algorithm signed with another (RFC 9846 4.5.1.3-6).
    /// </summary>
    /// <param name="curve">The key's curve.</param>
    /// <param name="subject">Its name (also its issuer).</param>
    /// <param name="extensions">More extensions (none by default).</param>
    /// <returns>The root, with its key (dispose it).</returns>
    internal static Cert RootOn(ECCurve curve, string subject, params X509Extension[] extensions)
    {
        ECDsa key = ECDsa.Create(curve);
        var name = new X500DistinguishedName(subject);
        byte[] der = Make(name, key, name, key, [.. CaExtensions(), .. extensions], From, To);
        return new Cert(der, key, name);
    }

    /// <summary>
    /// A certificate re-encoded under another signature AlgorithmIdentifier - written in both places it stands, the
    /// TBSCertificate's signature and the Certificate's signatureAlgorithm (RFC 5280 4.1.1.2: the same), the signature
    /// value kept as it was: a certificate that reads, whose signature no verifier can take for that algorithm (MD5's
    /// and SHA-1's are refused before any arithmetic). For the refusals of algorithms .NET will not sign with.
    /// </summary>
    /// <param name="der">The certificate.</param>
    /// <param name="algorithm">The AlgorithmIdentifier's DER.</param>
    /// <returns>The re-encoded certificate.</returns>
    /// <exception cref="AsnContentException">The certificate does not read as one.</exception>
    internal static byte[] WithAlgorithm(byte[] der, byte[] algorithm)
    {
        AsnReader certificate = new AsnReader(der, AsnEncodingRules.DER).ReadSequence();
        AsnReader tbs = certificate.ReadSequence();
        var w = new AsnWriter(AsnEncodingRules.DER);
        w.PushSequence();                                   // Certificate
        w.PushSequence();                                   // TBSCertificate
        if (tbs.PeekTag().HasSameClassAndValue(new Asn1Tag(TagClass.ContextSpecific, 0)))
        {
            w.WriteEncodedValue(tbs.ReadEncodedValue().Span);   // version [0]
        }

        w.WriteEncodedValue(tbs.ReadEncodedValue().Span);   // serialNumber
        tbs.ReadEncodedValue();                             // signature: replaced
        w.WriteEncodedValue(algorithm);
        while (tbs.HasData)
        {
            w.WriteEncodedValue(tbs.ReadEncodedValue().Span);   // issuer .. extensions, as they were
        }

        w.PopSequence();
        certificate.ReadEncodedValue();                     // signatureAlgorithm: replaced
        w.WriteEncodedValue(algorithm);
        w.WriteEncodedValue(certificate.ReadEncodedValue().Span);  // signatureValue
        w.PopSequence();
        return w.Encode();
    }

    /// <summary>
    /// A certificate signed by an issuer's key under the issuer's name (or another name, to break
    /// the chain on purpose), with exactly the extensions given.
    /// </summary>
    /// <param name="issuer">The issuer.</param>
    /// <param name="subject">The new certificate's name.</param>
    /// <param name="extensions">Its extensions, in order.</param>
    /// <param name="from">Its notBefore (default <see cref="From"/>).</param>
    /// <param name="to">Its notAfter (default <see cref="To"/>).</param>
    /// <param name="key">Its key (default: a new P-256 key; the certificate owns it).</param>
    /// <param name="issuerName">The issuer name written (default the issuer's subject).</param>
    /// <param name="subjectName">The subject written instead of <paramref name="subject"/>'s parse (raw octets: a
    /// name .NET would not write, such as spaces RFC 4518 ignores).</param>
    /// <returns>The certificate, with its key (dispose it).</returns>
    /// <remarks>Footgun: a key passed in is the new certificate's to dispose too - two certificates of one key
    /// (cross-certificates, re-issued CAs) both dispose it, which <see cref="ECDsa"/> takes (Dispose twice is a
    /// no-op).</remarks>
    internal static Cert Issue(this Cert issuer, string subject, IEnumerable<X509Extension> extensions, DateTimeOffset? from = null,
        DateTimeOffset? to = null, ECDsa? key = null, X500DistinguishedName? issuerName = null, X500DistinguishedName? subjectName = null)
    {
        ECDsa own = key ?? ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var name = subjectName ?? new X500DistinguishedName(subject);
        byte[] der = Make(name, own, issuerName ?? issuer.Name, issuer.Key, extensions, from ?? From, to ?? To);
        return new Cert(der, own, name);
    }

    /// <summary>An intermediate CA under an issuer: <see cref="CaExtensions"/> and the extensions given after them.</summary>
    /// <param name="issuer">The issuer.</param>
    /// <param name="subject">The CA's name.</param>
    /// <param name="extensions">More extensions.</param>
    /// <returns>The CA, with its key.</returns>
    internal static Cert IssueCa(this Cert issuer, string subject, params X509Extension[] extensions) =>
        issuer.Issue(subject, [.. CaExtensions(), .. extensions]);

    /// <summary>An end entity under an issuer, with the extensions given (none: a plain v3 leaf).</summary>
    /// <param name="issuer">The issuer.</param>
    /// <param name="subject">The leaf's name.</param>
    /// <param name="extensions">Its extensions.</param>
    /// <returns>The leaf, with its key.</returns>
    internal static Cert IssueLeaf(this Cert issuer, string subject, params X509Extension[] extensions) =>
        issuer.Issue(subject, extensions);

    /// <summary>A CA's two extensions: basicConstraints cA (critical, with pathLenConstraint when given) and keyUsage
    /// keyCertSign and cRLSign (critical).</summary>
    /// <param name="pathLength">The pathLenConstraint, or null.</param>
    /// <returns>The two extensions.</returns>
    internal static X509Extension[] CaExtensions(int? pathLength = null) =>
    [
        new X509BasicConstraintsExtension(true, pathLength.HasValue, pathLength ?? 0, true),
        new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true),
    ];

    /// <summary>basicConstraints (2.5.29.19), critical.</summary>
    /// <param name="ca">cA.</param>
    /// <param name="pathLength">pathLenConstraint, or null.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension BasicConstraints(bool ca, int? pathLength = null) =>
        new X509BasicConstraintsExtension(ca, pathLength.HasValue, pathLength ?? 0, true);

    /// <summary>keyUsage (2.5.29.15), critical.</summary>
    /// <param name="flags">The bits.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension KeyUsage(X509KeyUsageFlags flags) => new X509KeyUsageExtension(flags, true);

    /// <summary>extKeyUsage (2.5.29.37), not critical.</summary>
    /// <param name="purposes">The KeyPurposeIds (1.3.6.1.5.5.7.3.1 serverAuth, .2 clientAuth, 2.5.29.37.0 any, ...).</param>
    /// <returns>The extension.</returns>
    internal static X509Extension ExtendedKeyUsage(params string[] purposes)
    {
        var oids = new OidCollection();
        foreach (string purpose in purposes)
        {
            oids.Add(new Oid(purpose));
        }

        return new X509EnhancedKeyUsageExtension(oids, false);
    }

    /// <summary>subjectAltName (2.5.29.17), not critical: the names given, in order, each any form.</summary>
    /// <param name="names">The GeneralNames.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension SubjectAltName(params Gn[] names) =>
        new(new Oid("2.5.29.17"), Der(w => GeneralNames(w, names)), false);

    /// <summary>nameConstraints (2.5.29.30), critical (4.2.1.10's MUST): GeneralSubtrees of the bases given (minimum
    /// and maximum absent, as the profile has them); null leaves a list out.</summary>
    /// <param name="permitted">The permitted subtrees' bases, or null.</param>
    /// <param name="excluded">The excluded subtrees' bases, or null.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension NameConstraints(Gn[]? permitted, Gn[]? excluded = null) =>
        new(new Oid("2.5.29.30"), Der(w =>
        {
            w.PushSequence();
            Subtrees(w, 0, permitted);
            Subtrees(w, 1, excluded);
            w.PopSequence();
        }), true);

    /// <summary>certificatePolicies (2.5.29.32), not critical: a PolicyInformation per OID, without qualifiers.</summary>
    /// <param name="policies">The policies (<see cref="AnyPolicy"/> among them as it wants).</param>
    /// <returns>The extension.</returns>
    internal static X509Extension Policies(params string[] policies) =>
        new(new Oid("2.5.29.32"), Der(w =>
        {
            w.PushSequence();
            foreach (string policy in policies)
            {
                w.PushSequence();
                w.WriteObjectIdentifier(policy);
                w.PopSequence();
            }

            w.PopSequence();
        }), false);

    /// <summary>policyMappings (2.5.29.33), critical (4.2.1.5's SHOULD): issuerDomainPolicy, subjectDomainPolicy pairs.</summary>
    /// <param name="mappings">The pairs, in order.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension PolicyMappings(params (string Issuer, string Subject)[] mappings) =>
        new(new Oid("2.5.29.33"), Der(w =>
        {
            w.PushSequence();
            foreach ((string issuer, string subject) in mappings)
            {
                w.PushSequence();
                w.WriteObjectIdentifier(issuer);
                w.WriteObjectIdentifier(subject);
                w.PopSequence();
            }

            w.PopSequence();
        }), true);

    /// <summary>policyConstraints (2.5.29.36), critical: requireExplicitPolicy [0], inhibitPolicyMapping [1].</summary>
    /// <param name="requireExplicitPolicy">SkipCerts, or null.</param>
    /// <param name="inhibitPolicyMapping">SkipCerts, or null.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension PolicyConstraints(int? requireExplicitPolicy, int? inhibitPolicyMapping) =>
        new(new Oid("2.5.29.36"), Der(w =>
        {
            w.PushSequence();
            if (requireExplicitPolicy is int require)
            {
                w.WriteInteger(require, new Asn1Tag(TagClass.ContextSpecific, 0));
            }

            if (inhibitPolicyMapping is int inhibit)
            {
                w.WriteInteger(inhibit, new Asn1Tag(TagClass.ContextSpecific, 1));
            }

            w.PopSequence();
        }), true);

    /// <summary>inhibitAnyPolicy (2.5.29.54), critical: SkipCerts.</summary>
    /// <param name="skip">SkipCerts.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension InhibitAnyPolicy(int skip) =>
        new(new Oid("2.5.29.54"), Der(w => w.WriteInteger(skip)), true);

    /// <summary>An extension no one knows (1.3.6.1.4.1.55555.1: a private arc), its value a NULL.</summary>
    /// <param name="critical">Whether it is marked critical.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension Unknown(bool critical) => new(new Oid("1.3.6.1.4.1.55555.1"), [0x05, 0x00], critical);

    /// <summary>
    /// Validates a path with the library: the anchor added to a trust store of its own, the
    /// certificates (the end entity first) copied to native memory, httpasm_path_validate run with
    /// a work room of httpasm_path_work's size (or the size given).
    /// </summary>
    /// <param name="anchor">The anchor's DER.</param>
    /// <param name="path">The certificates, the end entity first.</param>
    /// <param name="time">The validation time (default <see cref="Now"/>).</param>
    /// <param name="flags">HTTPASM_PATH_* flags.</param>
    /// <param name="purpose">An HTTPASM_EKU_* bit, or 0.</param>
    /// <param name="userPolicies">user-initial-policy-set's OIDs, or null for any-policy.</param>
    /// <param name="workSize">The work room's octets (default httpasm_path_work's).</param>
    /// <param name="depth">options.depth (M3 6g: read only with HTTPASM_PATH_DEPTH in flags).</param>
    /// <param name="revocation">(M3 7a) options.revocation: the CRLs (a store of their own), (7b) the OCSP responses
    /// (native copies of their own) and the flags, or null for
    /// none (not judged).</param>
    /// <returns>The verdict.</returns>
    /// <exception cref="InvalidOperationException">The anchor is not taken by the trust store.</exception>
    /// <remarks>(M3 7d) Every revocation case is also a differential of the two stores' walk (httpasm_revocation.more_crls):
    /// unless a <see cref="RevocationSpec.Tamper"/> or <see cref="RevocationSpec.Block"/> hook edits the one store or the
    /// block, the validation runs again with the CRLs all in more_crls, and split in their order (the first half in crls,
    /// the rest in more_crls, which the walk takes as added after) - each verdict must be the first's.</remarks>
    internal static Verdict Validate(byte[] anchor, byte[][] path, long? time = null, uint flags = 0, uint purpose = 0,
        string[]? userPolicies = null, nuint? workSize = null, uint depth = 0, RevocationSpec? revocation = null)
    {
        Verdict one = ValidateIn(anchor, path, time, flags, purpose, userPolicies, workSize, depth, revocation, StoreSplit.Crls);
        if (revocation is { NoStore: false, Tamper: null, Block: null })
        {
            foreach (StoreSplit split in new[] { StoreSplit.MoreCrls, StoreSplit.Halves })
            {
                Verdict other = ValidateIn(anchor, path, time, flags, purpose, userPolicies, workSize, depth, revocation, split);
                Assert.True(other.SameAs(one), $"the CRLs placed as {split}: {other}; in crls alone: {one}");
            }
        }

        return one;
    }

    /// <summary><see cref="Validate(byte[], byte[][], long?, uint, uint, string[], nuint?, uint, RevocationSpec?)"/>'s
    /// one validation, the CRLs placed in the two stores as split says.</summary>
    /// <param name="anchor">The anchor's DER.</param>
    /// <param name="path">The certificates, the end entity first.</param>
    /// <param name="time">The validation time (default <see cref="Now"/>).</param>
    /// <param name="flags">HTTPASM_PATH_* flags.</param>
    /// <param name="purpose">An HTTPASM_EKU_* bit, or 0.</param>
    /// <param name="userPolicies">user-initial-policy-set's OIDs, or null for any-policy.</param>
    /// <param name="workSize">The work room's octets (default httpasm_path_work's).</param>
    /// <param name="depth">options.depth.</param>
    /// <param name="revocation">options.revocation, or null.</param>
    /// <param name="split">Where the CRLs go.</param>
    /// <returns>The verdict.</returns>
    /// <exception cref="InvalidOperationException">The anchor is not taken by the trust store.</exception>
    private static unsafe Verdict ValidateIn(byte[] anchor, byte[][] path, long? time, uint flags, uint purpose,
        string[]? userPolicies, nuint? workSize, uint depth, RevocationSpec? revocation, StoreSplit split)
    {
        (byte[][] first, byte[][] second) = Split(revocation, split);
        using NativeCrlStore? crls = revocation is null || revocation.NoStore || split == StoreSplit.MoreCrls ? null : new NativeCrlStore(first);
        using NativeCrlStore? more = revocation is null || revocation.NoStore || split == StoreSplit.Crls ? null : new NativeCrlStore(second);
        if (crls is not null)
        {
            revocation!.Tamper?.Invoke(crls);
        }

        var judge = new Revocation
        {
            Crls = crls is null ? null : crls.Store,
            MoreCrls = more is null ? null : more.Store,
            Flags = revocation?.Flags ?? 0,
        };
        // (M3 7b) the OCSP responses, copied for the validation's length
        using NativeOcsp? ocsp = revocation?.Ocsp is null ? null : new NativeOcsp(revocation.Ocsp);
        ocsp?.Fill(ref judge);
        revocation?.Block?.Invoke(ref judge);
        nuint room = Native.TrustStoreRoom(1, (nuint)anchor.Length);
        void* storeRoom = NativeMemory.Alloc(room);
        TrustStore store;
        var copies = new byte*[path.Length];
        var lengths = new nuint[path.Length];
        byte[] policies = userPolicies is null ? [] : [.. userPolicies.SelectMany(p => Der(w => w.WriteObjectIdentifier(p)))];
        nuint size = workSize ?? Native.PathWork((nuint)path.Length);
        // past HTTPASM_PATH_MAX the size is SIZE_MAX, which no allocation gives: the library judges
        // the length before it looks at the room, so a token room serves
        void* work = NativeMemory.Alloc(size == 0 || size == nuint.MaxValue ? 1 : size);
        try
        {
            Assert.Equal(0, Native.TrustStoreInit(&store, storeRoom, room));
            fixed (byte* a = anchor)
            {
                if (Native.TrustStoreAdd(&store, a, (nuint)anchor.Length) != 1)
                {
                    throw new InvalidOperationException("the trust store did not take the anchor");
                }
            }

            for (int i = 0; i < path.Length; i++)
            {
                copies[i] = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, path[i].Length));
                path[i].CopyTo(new Span<byte>(copies[i], path[i].Length));
                lengths[i] = (nuint)path[i].Length;
            }

            fixed (byte** certificates = copies)
            fixed (nuint* sizes = lengths)
            fixed (byte* p = policies)
            {
                var options = new PathOptions
                {
                    Time = time ?? Now,
                    Flags = flags,
                    Purpose = purpose,
                    Policies = userPolicies is null ? null : p,
                    PoliciesLength = (nuint)policies.Length,
                    Depth = depth,
                    Revocation = revocation is null ? null : &judge,
                };
                PathResult result;
                int status = Native.PathValidate(&result, Native.TrustStoreAnchor(&store, 0), certificates, sizes, (nuint)path.Length,
                    &options, work, size);
                var set = new List<string>();
                for (int i = 0; i < result.PolicyCount; i++)
                {
                    byte[] contents = new ReadOnlySpan<byte>(result.Policies[i].Id, (int)result.Policies[i].IdLength).ToArray();
                    byte[] element = [0x06, (byte)contents.Length, .. contents];
                    set.Add(new AsnReader(element, AsnEncodingRules.DER).ReadObjectIdentifier());
                }

                return new Verdict(status, result.Error, result.Index, [.. set], (result.Flags & 1) != 0, result.Reason, result.Ocsp);
            }
        }
        finally
        {
            foreach (byte* copy in copies)
            {
                NativeMemory.Free(copy);
            }

            NativeMemory.Free(work);
            NativeMemory.Free(storeRoom);
        }
    }

    /// <summary>
    /// <see cref="Validate(byte[], byte[][], long?, uint, uint, string[], nuint?)"/> over certificates: the anchor's DER,
    /// and the path's (the end entity first).
    /// </summary>
    /// <param name="anchor">The anchor.</param>
    /// <param name="path">The path, the end entity first.</param>
    /// <returns>The verdict.</returns>
    internal static Verdict Validate(Cert anchor, params Cert[] path) => Validate(anchor.Der, [.. path.Select(c => c.Der)]);

    /// <summary>(M3 7d) A revocation spec's CRLs as two stores' contents.</summary>
    /// <param name="revocation">The spec, or null (no CRLs).</param>
    /// <param name="split">Where they go.</param>
    /// <returns>crls's CRLs and more_crls's, in the spec's order.</returns>
    private static (byte[][] First, byte[][] Second) Split(RevocationSpec? revocation, StoreSplit split)
    {
        byte[][] all = revocation?.Crls ?? [];
        return split switch
        {
            StoreSplit.Crls => (all, []),
            StoreSplit.MoreCrls => ([], all),
            _ => (all[..(all.Length / 2)], all[(all.Length / 2)..]),
        };
    }

    /// <summary>
    /// Builds a path with the library (httpasm_chain_verify, M3 step 6d): the anchors added to a
    /// trust store of their own in the order given (a store's bucket walks from the anchor added
    /// last: <see cref="Built.Anchor"/> names the one the path ends at by its DER, not by that
    /// order), the received certificates (the end entity first) copied to native memory, and a
    /// work room of httpasm_chain_work's size (or the size given) placed offset octets past a
    /// 64-aligned start - the library must take any alignment.
    /// </summary>
    /// <param name="anchors">The store's certificates (a DER the store refuses fails the test).</param>
    /// <param name="received">The certificate_list: the end entity first.</param>
    /// <param name="time">The validation time (default <see cref="Now"/>).</param>
    /// <param name="flags">HTTPASM_PATH_* flags.</param>
    /// <param name="purpose">An HTTPASM_EKU_* bit, or 0.</param>
    /// <param name="userPolicies">user-initial-policy-set's OIDs, or null for any-policy.</param>
    /// <param name="workSize">The work room's octets (default httpasm_chain_work's).</param>
    /// <param name="offset">The room's octets past a 64-aligned address (0 to 63).</param>
    /// <param name="depth">options.depth (M3 6g: read only with HTTPASM_PATH_DEPTH in flags).</param>
    /// <param name="revocation">(M3 7a) options.revocation: the CRLs (a store of their own), (7b) the OCSP responses
    /// (native copies of their own) and the flags, or null for
    /// none (not judged).</param>
    /// <returns>The answer.</returns>
    /// <exception cref="InvalidOperationException">The trust store refuses an anchor.</exception>
    /// <remarks>(M3 7d) Every revocation case is also a differential of the two stores' walk, as in <see
    /// cref="Validate(byte[], byte[][], long?, uint, uint, string[], nuint?, uint, RevocationSpec?)"/>.</remarks>
    internal static Built Build(byte[][] anchors, byte[][] received, long? time = null, uint flags = 0, uint purpose = 0,
        string[]? userPolicies = null, nuint? workSize = null, int offset = 0, uint depth = 0, RevocationSpec? revocation = null)
    {
        Built one = BuildIn(anchors, received, time, flags, purpose, userPolicies, workSize, offset, depth, revocation, StoreSplit.Crls);
        if (revocation is { NoStore: false, Tamper: null, Block: null })
        {
            foreach (StoreSplit split in new[] { StoreSplit.MoreCrls, StoreSplit.Halves })
            {
                Built other = BuildIn(anchors, received, time, flags, purpose, userPolicies, workSize, offset, depth, revocation, split);
                Assert.True(other.SameAs(one), $"the CRLs placed as {split}: {other}; in crls alone: {one}");
            }
        }

        return one;
    }

    /// <summary><see cref="Build(byte[][], byte[][], long?, uint, uint, string[], nuint?, int, uint, RevocationSpec?)"/>'s
    /// one search, the CRLs placed in the two stores as split says.</summary>
    /// <param name="anchors">The store's certificates.</param>
    /// <param name="received">The certificate_list: the end entity first.</param>
    /// <param name="time">The validation time (default <see cref="Now"/>).</param>
    /// <param name="flags">HTTPASM_PATH_* flags.</param>
    /// <param name="purpose">An HTTPASM_EKU_* bit, or 0.</param>
    /// <param name="userPolicies">user-initial-policy-set's OIDs, or null for any-policy.</param>
    /// <param name="workSize">The work room's octets (default httpasm_chain_work's).</param>
    /// <param name="offset">The room's octets past a 64-aligned address.</param>
    /// <param name="depth">options.depth.</param>
    /// <param name="revocation">options.revocation, or null.</param>
    /// <param name="split">Where the CRLs go.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="InvalidOperationException">The trust store refuses an anchor.</exception>
    private static unsafe Built BuildIn(byte[][] anchors, byte[][] received, long? time, uint flags, uint purpose,
        string[]? userPolicies, nuint? workSize, int offset, uint depth, RevocationSpec? revocation, StoreSplit split)
    {
        (byte[][] first, byte[][] second) = Split(revocation, split);
        using NativeCrlStore? crls = revocation is null || revocation.NoStore || split == StoreSplit.MoreCrls ? null : new NativeCrlStore(first);
        using NativeCrlStore? more = revocation is null || revocation.NoStore || split == StoreSplit.Crls ? null : new NativeCrlStore(second);
        if (crls is not null)
        {
            revocation!.Tamper?.Invoke(crls);
        }

        var judge = new Revocation
        {
            Crls = crls is null ? null : crls.Store,
            MoreCrls = more is null ? null : more.Store,
            Flags = revocation?.Flags ?? 0,
        };
        // (M3 7b) the OCSP responses, copied for the search's length
        using NativeOcsp? ocsp = revocation?.Ocsp is null ? null : new NativeOcsp(revocation.Ocsp);
        ocsp?.Fill(ref judge);
        revocation?.Block?.Invoke(ref judge);
        nuint room = Native.TrustStoreRoom((nuint)anchors.Length, (nuint)anchors.Sum(a => a.Length));
        void* storeRoom = NativeMemory.Alloc(room);
        TrustStore store;
        var copies = new byte*[received.Length];
        var lengths = new nuint[received.Length];
        byte[] policies = userPolicies is null ? [] : [.. userPolicies.SelectMany(p => Der(w => w.WriteObjectIdentifier(p)))];
        nuint size = workSize ?? Native.ChainWork((nuint)received.Length);
        // past HTTPASM_CHAIN_MAX the size is SIZE_MAX, which no allocation gives: the library judges
        // the length before it looks at the room, so a token room serves
        nuint allocation = size == 0 || size == nuint.MaxValue ? 1 : size;
        void* block = NativeMemory.AlignedAlloc(allocation + 64, 64);
        void* work = (byte*)block + offset;
        try
        {
            Assert.Equal(0, Native.TrustStoreInit(&store, storeRoom, room));
            foreach (byte[] anchor in anchors)
            {
                fixed (byte* a = anchor)
                {
                    if (Native.TrustStoreAdd(&store, a, (nuint)anchor.Length) < 0)
                    {
                        throw new InvalidOperationException("the trust store did not take an anchor");
                    }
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
                var options = new PathOptions
                {
                    Time = time ?? Now,
                    Flags = flags,
                    Purpose = purpose,
                    Policies = userPolicies is null ? null : p,
                    PoliciesLength = (nuint)policies.Length,
                    Depth = depth,
                    Revocation = revocation is null ? null : &judge,
                };
                ChainResult result;
                int status = Native.ChainVerify(&result, &store, certificates, sizes, (nuint)received.Length, &options, work, size);
                var set = new List<string>();
                for (int i = 0; i < result.Path.PolicyCount; i++)
                {
                    byte[] contents = new ReadOnlySpan<byte>(result.Path.Policies[i].Id, (int)result.Path.Policies[i].IdLength).ToArray();
                    byte[] element = [0x06, (byte)contents.Length, .. contents];
                    set.Add(new AsnReader(element, AsnEncodingRules.DER).ReadObjectIdentifier());
                }

                // (read out of the answer before any lambda: a local whose address was taken cannot be captured)
                int[] order = new int[result.Order is null ? 0 : (int)result.Length];
                for (int i = 0; i < order.Length; i++)
                {
                    order[i] = (int)result.Order[i];
                }

                int anchorIndex = -1;
                if (result.Anchor is not null)
                {
                    byte[] der = new ReadOnlySpan<byte>(result.Anchor->Der, (int)result.Anchor->DerLength).ToArray();
                    anchorIndex = Array.FindIndex(anchors, a => a.AsSpan().SequenceEqual(der));
                    Assert.True(anchorIndex >= 0, "the answer's anchor is none of the store's");
                }

                // the answer's pointers point where httpasm.h says: the order into the room, the
                // anchor into the store's
                if (result.Order is not null)
                {
                    Assert.True((byte*)result.Order >= (byte*)work && (byte*)result.Order + 4 * result.Length <= (byte*)work + size);
                }

                // (7d) a -1 whose verdict a path that reached an anchor gave carries that path - its anchor, order and
                // length together, the anchor among the store's -, every other refusal (-2, UNTRUSTED, a cut, the list's
                // own) none
                bool kept = status == -1 && result.Order is not null;
                if (status != 0 && !kept)
                {
                    Assert.True(result.Anchor is null && result.Order is null && result.Length == 0, "a refusal carries no path");
                }

                if (kept)
                {
                    Assert.True(result.Anchor is not null && result.Length is >= 1 and <= 32, "the verdict's path whole");
                    Assert.True(result.Path.Index >= -1 && result.Path.Index <= received.Length, "the verdict's index");
                }

                return new Built(status, result.Path.Error, result.Path.Index, status == 0 ? order : [], status == 0 ? anchorIndex : -1,
                    (int)result.Validations, [.. set], (result.Path.Flags & 1) != 0, result.Path.Reason, result.Path.Ocsp,
                    kept ? order : [], kept ? anchorIndex : -1);
            }
        }
        finally
        {
            foreach (byte* copy in copies)
            {
                NativeMemory.Free(copy);
            }

            NativeMemory.AlignedFree(block);
            NativeMemory.Free(storeRoom);
        }
    }

    /// <summary>
    /// <see cref="Build(byte[][], byte[][], long?, uint, uint, string[], nuint?, int)"/> over certificates: the
    /// anchors' DER, and the received list's (the end entity first).
    /// </summary>
    /// <param name="anchors">The store's certificates.</param>
    /// <param name="received">The certificate_list, the end entity first.</param>
    /// <returns>The answer.</returns>
    internal static Built Build(Cert[] anchors, params Cert[] received) =>
        Build([.. anchors.Select(c => c.Der)], [.. received.Select(c => c.Der)]);

    /// <summary>subjectKeyIdentifier (2.5.29.14), not critical.</summary>
    /// <param name="id">The keyIdentifier's octets.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension SubjectKeyId(byte[] id) => new X509SubjectKeyIdentifierExtension(id, false);

    /// <summary>authorityKeyIdentifier (2.5.29.35), not critical: keyIdentifier alone.</summary>
    /// <param name="id">The keyIdentifier's octets.</param>
    /// <returns>The extension.</returns>
    internal static X509Extension AuthorityKeyId(byte[] id) => X509AuthorityKeyIdentifierExtension.CreateFromSubjectKeyIdentifier(id);

    /// <summary>
    /// A self-signed certificate with exactly the extensions given, valid from and to the times
    /// given: an end entity trusted as itself, or a root that breaks a rule.
    /// </summary>
    /// <param name="subject">Its name (also its issuer).</param>
    /// <param name="extensions">Its extensions.</param>
    /// <param name="from">Its notBefore (default <see cref="From"/>).</param>
    /// <param name="to">Its notAfter (default <see cref="To"/>).</param>
    /// <param name="key">Its key (default: a new P-256 key; the certificate owns it).</param>
    /// <returns>The certificate, with its key (dispose it).</returns>
    internal static Cert SelfSigned(string subject, X509Extension[] extensions, DateTimeOffset? from = null, DateTimeOffset? to = null,
        ECDsa? key = null)
    {
        ECDsa own = key ?? ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var name = new X500DistinguishedName(subject);
        byte[] der = Make(name, own, name, own, extensions, from ?? From, to ?? To);
        return new Cert(der, own, name);
    }

    /// <summary>DER written by a delegate.</summary>
    /// <param name="write">What to write.</param>
    /// <returns>The octets.</returns>
    internal static byte[] Der(Action<AsnWriter> write)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        write(w);
        return w.Encode();
    }

    /// <summary>A certificate made by .NET: the name and key, signed by the issuer's key under the issuer's name.</summary>
    /// <param name="subject">Its name.</param>
    /// <param name="key">Its key.</param>
    /// <param name="issuer">The issuer name written.</param>
    /// <param name="issuerKey">The key that signs.</param>
    /// <param name="extensions">Its extensions.</param>
    /// <param name="from">notBefore.</param>
    /// <param name="to">notAfter.</param>
    /// <returns>Its DER.</returns>
    private static byte[] Make(X500DistinguishedName subject, ECDsa key, X500DistinguishedName issuer, ECDsa issuerKey,
        IEnumerable<X509Extension> extensions, DateTimeOffset from, DateTimeOffset to)
    {
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
        foreach (X509Extension extension in extensions)
        {
            request.CertificateExtensions.Add(extension);
        }

        byte[] serial = BitConverter.GetBytes(Interlocked.Increment(ref serials));
        Array.Reverse(serial);
        using X509Certificate2 made = request.Create(issuer, X509SignatureGenerator.CreateForECDsa(issuerKey), from, to, serial);
        return made.RawData;
    }

    /// <summary>A GeneralNames SEQUENCE.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="names">The names.</param>
    private static void GeneralNames(AsnWriter w, IEnumerable<Gn> names)
    {
        w.PushSequence();
        foreach (Gn name in names)
        {
            name.Write(w);
        }

        w.PopSequence();
    }

    /// <summary>A GeneralSubtrees list under [tag], when there are bases.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="tag">0 permitted, 1 excluded.</param>
    /// <param name="bases">The bases, or null.</param>
    private static void Subtrees(AsnWriter w, int tag, Gn[]? bases)
    {
        if (bases is null)
        {
            return;
        }

        var list = new Asn1Tag(TagClass.ContextSpecific, tag, isConstructed: true);
        w.PushSequence(list);
        foreach (Gn name in bases)
        {
            w.PushSequence();
            name.Write(w);
            w.PopSequence();
        }

        w.PopSequence(list);
    }
}

/// <summary>A certificate the test PKI made, with its key and name.</summary>
/// <param name="Der">Its DER.</param>
/// <param name="Key">Its key (the certificate's to dispose).</param>
/// <param name="Name">Its subject.</param>
internal sealed record Cert(byte[] Der, ECDsa Key, X500DistinguishedName Name) : IDisposable
{
    /// <summary>Disposes the key.</summary>
    public void Dispose() => Key.Dispose();
}

/// <summary>A path validation's answer, as plain values.</summary>
/// <param name="Status">httpasm_path_validate's return: 0, -1, -2.</param>
/// <param name="Error">result.error (HTTPASM_PATH_ERROR_*).</param>
/// <param name="Index">result.index: 0 the end entity, count the anchor, -1 the path.</param>
/// <param name="Policies">The user-constrained policy set's OIDs, dotted.</param>
/// <param name="AnyPolicy">Whether the set is every policy (HTTPASM_PATH_ANY_POLICY).</param>
/// <param name="Reason">(M3 7a) result.reason: REVOKED's CRLReason, REVOCATION_UNKNOWN's WHY_*, else 0.</param>
/// <param name="Ocsp">(M3 7c) result.ocsp: the index of the OCSP response whose word the end entity's status took, -1
/// for none (the default: a verdict written by hand for a validation without responses).</param>
internal sealed record Verdict(int Status, int Error, int Index, string[] Policies, bool AnyPolicy, uint Reason = 0, int Ocsp = -1)
{
    /// <summary>A short form for assertion messages.</summary>
    /// <returns>The status, error, index, reason and response taken, and the set.</returns>
    public override string ToString() =>
        $"status {Status}, error {Error}, index {Index}, reason {Reason}, ocsp {Ocsp}, policies [{string.Join(", ", Policies)}]{(AnyPolicy ? " + any" : "")}";

    /// <summary>Whether another verdict says the same: every field, the policy set's OIDs compared in order (a record's
    /// own equality compares arrays by reference).</summary>
    /// <param name="other">The other verdict.</param>
    /// <returns>True when they agree.</returns>
    public bool SameAs(Verdict other) =>
        this with { Policies = [] } == other with { Policies = [] } && Policies.SequenceEqual(other.Policies);
}

/// <summary>A path building's answer (httpasm_chain_verify), as plain values.</summary>
/// <param name="Status">The return: 0, -1, -2.</param>
/// <param name="Error">result.path.error (HTTPASM_PATH_ERROR_*).</param>
/// <param name="Index">result.path.index: a received certificate (0 the end entity), the received count for the anchor,
/// -1 the path.</param>
/// <param name="Order">On 0: the path as received indices, the end entity first; empty otherwise.</param>
/// <param name="Anchor">On 0: the index, among the anchors given, of the one the path ends at; -1 otherwise.</param>
/// <param name="Validations">result.validations: the paths validated.</param>
/// <param name="Policies">On 0: the user-constrained policy set's OIDs, dotted.</param>
/// <param name="AnyPolicy">Whether the set is every policy (HTTPASM_PATH_ANY_POLICY).</param>
/// <param name="Reason">(M3 7a) result.path.reason: REVOKED's CRLReason, REVOCATION_UNKNOWN's WHY_*, else 0.</param>
/// <param name="Ocsp">(M3 7c) result.path.ocsp: the valid path's end entity's deciding OCSP response, -1 for none (and
/// for a chain without a valid path).</param>
/// <param name="Kept">(M3 7d) On -1 with a path that reached an anchor: that path - the one the verdict concerns - as
/// received indices from the end entity up (result.order then); empty otherwise.</param>
/// <param name="KeptAnchor">(M3 7d) With <paramref name="Kept"/>: the index, among the anchors given, of that path's
/// anchor; -1 otherwise.</param>
internal sealed record Built(int Status, int Error, int Index, int[] Order, int Anchor, int Validations, string[] Policies, bool AnyPolicy,
    uint Reason = 0, int Ocsp = -1, int[]? Kept = null, int KeptAnchor = -1)
{
    /// <summary>(M3 7d) The verdict's path as text ("0 1"), as <see cref="Path"/> is the valid one's.</summary>
    /// <value>Empty when the answer kept none.</value>
    public string KeptPath => string.Join(' ', Kept ?? []);

    /// <summary>The path, as the received indices from the end entity up (status 0): what most checks compare.</summary>
    /// <value>"0 2 1", say; empty when no path was found.</value>
    public string Path => string.Join(' ', Order);

    /// <summary>A short form for assertion messages.</summary>
    /// <returns>The status, error and index, the path, its anchor, the validations and the set.</returns>
    public override string ToString() =>
        $"status {Status}, error {Error}, index {Index}, reason {Reason}, path [{Path}] to anchor {Anchor}, {Validations} validations, " +
        $"policies [{string.Join(", ", Policies)}]{(AnyPolicy ? " + any" : "")}" +
        (KeptAnchor >= 0 ? $", the verdict's path [{KeptPath}] to anchor {KeptAnchor}" : "");

    /// <summary>Whether another answer says the same: every field, the path and the policy set compared in order (a
    /// record's own equality compares arrays by reference).</summary>
    /// <param name="other">The other answer.</param>
    /// <returns>True when they agree.</returns>
    public bool SameAs(Built other) =>
        this with { Order = [], Policies = [], Kept = null } == other with { Order = [], Policies = [], Kept = null }
        && Order.SequenceEqual(other.Order) && Policies.SequenceEqual(other.Policies) && KeptPath == other.KeptPath;
}

/// <summary>(M3 step 7d) Where a validation's CRLs go between httpasm_revocation's two stores.</summary>
internal enum StoreSplit
{
    /// <summary>All in crls (more_crls null): the one-store walk.</summary>
    Crls,

    /// <summary>All in more_crls (crls null).</summary>
    MoreCrls,

    /// <summary>The first half (in their order) in crls, the rest in more_crls - which the walk takes as added after,
    /// so the order the one-store walk saw is kept.</summary>
    Halves,
}

/// <summary>
/// A GeneralName of any form (RFC 5280 4.2.1.6), for subjectAltName and name constraints' bases:
/// the context tag and the octets under it (IMPLICIT for the string, octet and OID forms, EXPLICIT
/// for directoryName, constructed contents for the others).
/// </summary>
/// <param name="Tag">The alternative's tag number.</param>
/// <param name="Value">The octets: a string's characters, an address, a Name's DER, an OID's contents, or the
/// constructed forms' contents.</param>
internal readonly record struct Gn(int Tag, byte[] Value)
{
    /// <summary>A dNSName.</summary>
    /// <param name="name">Its text.</param>
    /// <returns>The name.</returns>
    public static Gn Dns(string name) => new(2, Encoding.ASCII.GetBytes(name));

    /// <summary>An rfc822Name.</summary>
    /// <param name="mailbox">Its text (a mailbox, or a base's host or domain).</param>
    /// <returns>The name.</returns>
    public static Gn Email(string mailbox) => new(1, Encoding.ASCII.GetBytes(mailbox));

    /// <summary>A uniformResourceIdentifier.</summary>
    /// <param name="uri">Its text.</param>
    /// <returns>The name.</returns>
    public static Gn Uri(string uri) => new(6, Encoding.ASCII.GetBytes(uri));

    /// <summary>An iPAddress of an address (4 or 16 octets), or a base: its address and mask (CIDR notation).</summary>
    /// <param name="address">"192.0.2.1", or "192.0.2.0/24" for a base.</param>
    /// <returns>The name.</returns>
    public static Gn Ip(string address)
    {
        string[] parts = address.Split('/');
        byte[] octets = IPAddress.Parse(parts[0]).GetAddressBytes();
        if (parts.Length == 1)
        {
            return new(7, octets);
        }

        int bits = int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture);
        byte[] mask = new byte[octets.Length];
        for (int i = 0; i < bits; i++)
        {
            mask[i / 8] |= (byte)(0x80 >> (i % 8));
        }

        return new(7, [.. octets, .. mask]);
    }

    /// <summary>A directoryName.</summary>
    /// <param name="name">The distinguished name, as .NET reads one ("CN=a, O=b").</param>
    /// <returns>The name.</returns>
    public static Gn Directory(string name) => new(4, new X500DistinguishedName(name).RawData);

    /// <summary>A registeredID.</summary>
    /// <param name="oid">The OBJECT IDENTIFIER.</param>
    /// <returns>The name.</returns>
    public static Gn Registered(string oid) => new(8, Pki.Der(w => w.WriteObjectIdentifier(oid))[2..]);

    /// <summary>An otherName: { type-id, [0] EXPLICIT a UTF8String }.</summary>
    /// <param name="type">type-id (1.3.6.1.5.5.7.8.9: SmtpUTF8Mailbox).</param>
    /// <param name="value">The value's text.</param>
    /// <returns>The name.</returns>
    public static Gn Other(string type, string value) => new(0, Pki.Der(w =>
    {
        w.WriteObjectIdentifier(type);
        var explicit0 = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
        w.PushSequence(explicit0);
        w.WriteCharacterString(UniversalTagNumber.UTF8String, value);
        w.PopSequence(explicit0);
    }));

    /// <summary>An x400Address: an ORAddress's shape (an empty built-in-standard-attributes SEQUENCE).</summary>
    /// <returns>The name.</returns>
    public static Gn X400() => new(3, [0x30, 0x00]);

    /// <summary>Writes the name under its tag.</summary>
    /// <param name="w">The writer.</param>
    public void Write(AsnWriter w)
    {
        switch (Tag)
        {
            case 4:
                var explicit4 = new Asn1Tag(TagClass.ContextSpecific, 4, isConstructed: true);
                w.PushSequence(explicit4);
                w.WriteEncodedValue(Value);
                w.PopSequence(explicit4);
                break;
            case 0 or 3 or 5:
                // the contents are elements one after another (otherName's type-id and value):
                // WriteEncodedValue takes one element at a time
                var constructed = new Asn1Tag(TagClass.ContextSpecific, Tag, isConstructed: true);
                w.PushSequence(constructed);
                var reader = new AsnReader(Value, AsnEncodingRules.DER);
                while (reader.HasData)
                {
                    w.WriteEncodedValue(reader.ReadEncodedValue().Span);
                }

                w.PopSequence(constructed);
                break;
            default:
                w.WriteOctetString(Value, new Asn1Tag(TagClass.ContextSpecific, Tag));
                break;
        }
    }
}
