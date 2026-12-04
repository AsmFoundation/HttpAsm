using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Public servers' chains (M3 step 6g): twenty certificate_lists captured from public HTTPS servers
/// exactly as they sent them (data/chains, by OpenSSL 3.5.9's s_client with SNI: Google's and
/// Cloudflare's under ECDSA and RSA, GitHub's, Let's Encrypt's, Wikipedia's, Mozilla's, Microsoft's,
/// Apple's, Amazon's, DigiCert's, GlobalSign's, Sectigo's, SSL.com's, Go Daddy's, IdenTrust's,
/// Cisco's, the BBC's, GOV.UK's), each beside the anchors Ubuntu 24.04's bundle holds for its
/// issuers - fourteen roots of the Web PKI between them. They carry what CAs really issue and the
/// other tests' generated chains only imitate: cross-signed roots sent along (Google's and
/// Cloudflare's lists end in a GTS root signed by GlobalSign Root CA, which the bundle no longer
/// holds), certificate policies with qualifiers, AIA, CRL distribution points, SCT lists, RSA keys
/// of 2,048 to 4,096 bits and ECDSA keys on P-256 and P-384. Each is validated as a TLS client
/// validates it (httpasm_chain_verify for serverAuth at the time it was captured, then
/// httpasm_identity_dns), under the default rules and under RFC 5280's profile
/// (HTTPASM_PATH_STRICT): a strictness that refused a production chain would be one no client could
/// turn on. data/chains/chains.tsv records OpenSSL 3.5.9's verify under -x509_strict, at the same
/// time for the same name: it takes every one, and so must the library.
/// </summary>
public sealed unsafe class PublicChainTests
{
    /// <summary>HTTPASM_EKU_SERVER_AUTH: a TLS client's purpose.</summary>
    private const uint ServerAuth = 1u << 1;

    /// <summary>HTTPASM_PATH_STRICT: RFC 5280's profile.</summary>
    private const uint Strict = 16;

    /// <summary>HTTPASM_PATH_DEPTH: options.depth bounds the intermediates.</summary>
    private const uint Depth = 32;

    /// <summary>HTTPASM_PATH_ERROR_EXPIRED.</summary>
    private const int Expired = 7;

    /// <summary>HTTPASM_PATH_ERROR_LENGTH.</summary>
    private const int Length = 17;

    /// <summary>HTTPASM_PATH_ERROR_UNTRUSTED.</summary>
    private const int Untrusted = 20;

    /// <summary>The fixtures' names, as data/chains/chains.tsv lists them.</summary>
    /// <returns>One row per chain.</returns>
    public static TheoryData<string> EachChain() => [.. Rows().Keys];

    /// <summary>
    /// One public chain, as its server sent it: a path from its end entity to one of the store's
    /// anchors (the first certificate the end entity, wherever the others sit), valid at the time it
    /// was captured, for serverAuth, under the default rules and under HTTPASM_PATH_STRICT alike (the
    /// same path: the profile only refuses), its end entity naming the host and no unrelated name;
    /// HTTPASM_PATH_DEPTH at exactly its intermediates taken and one fewer refused (LENGTH for the
    /// path, index -1); a second past the end entity's notAfter, EXPIRED at the end entity; a store
    /// holding none of its anchors, UNTRUSTED; and its intermediates received in the reverse order,
    /// the same path built.
    /// </summary>
    /// <param name="name">The fixture (data/chains/NAME.chain.pem and NAME.anchors.pem).</param>
    [Theory]
    [MemberData(nameof(EachChain))]
    public void ValidatesWhatTheServerSent(string name)
    {
        Platform.RequireLinuxX64();
        (string host, long captured, string openssl) = Rows()[name];
        Assert.Equal("OK", openssl);        // the fixture is one OpenSSL takes: a refusal below is the library's alone
        byte[][] anchors = Blocks($"{name}.anchors.pem"), list = Blocks($"{name}.chain.pem");

        Built built = Pki.Build(anchors, list, captured, 0, ServerAuth);
        Assert.True(built.Status == 0, $"{name}: {built}");
        Assert.Equal(0, built.Order[0]);
        Built strict = Pki.Build(anchors, list, captured, Strict, ServerAuth);
        Assert.True(strict.Status == 0, $"{name} under RFC 5280's profile: {strict}");
        Assert.Equal(built.Path, strict.Path);
        Assert.Equal(built.Anchor, strict.Anchor);

        Assert.Equal(1, Names(list[0], host));
        Assert.Equal(0, Names(list[0], "unrelated.example"));

        // the path's intermediates: every certificate of it but the end entity (none of these
        // chains carries a self-issued one, which the bound would not count)
        uint intermediates = (uint)(built.Order.Length - 1);
        Built bounded = Pki.Build(anchors, list, captured, Strict | Depth, ServerAuth, depth: intermediates);
        Assert.True(bounded.Status == 0, $"{name} with depth {intermediates}: {bounded}");
        if (intermediates > 0)
        {
            Built tooDeep = Pki.Build(anchors, list, captured, Strict | Depth, ServerAuth, depth: intermediates - 1);
            Assert.True(tooDeep.Status != 0 && tooDeep.Error == Length && tooDeep.Index == -1, $"{name} with depth {intermediates - 1}: {tooDeep}");
        }

        using (X509Certificate2 leaf = X509CertificateLoader.LoadCertificate(list[0]))
        {
            long after = new DateTimeOffset(leaf.NotAfter.ToUniversalTime()).ToUnixTimeSeconds() + 1;
            Built late = Pki.Build(anchors, list, after, 0, ServerAuth);
            Assert.True(late.Status != 0 && late.Error == Expired && late.Index == 0, $"{name} past its notAfter: {late}");
        }

        // a store of none of its anchors: the benchmarks' ECDSA root (data/path), which issued
        // nothing here
        byte[] stranger = File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "data", "path", "ecdsa-root.der"));
        Built unanchored = Pki.Build([stranger], list, captured, 0, ServerAuth);
        Assert.True(unanchored.Status != 0 && unanchored.Error == Untrusted, $"{name} without its anchors: {unanchored}");

        // the intermediates in the reverse order (the end entity stays first, as TLS 1.3 fixes it):
        // the search finds the same path, its indices the reversed list's
        byte[][] reversed = [list[0], .. list.Skip(1).Reverse()];
        Built again = Pki.Build(anchors, reversed, captured, Strict, ServerAuth);
        Assert.True(again.Status == 0, $"{name} reversed: {again}");
        Assert.Equal(built.Order.Select(i => i == 0 ? 0 : list.Length - i), again.Order);
    }

    /// <summary>
    /// Every root of the system's bundle (/etc/ssl/certs/ca-certificates.crt: Debian's, Ubuntu's,
    /// CI's runners'), each received alone and trusted as itself - the chain of one a server whose
    /// certificate is a store's own root sends, OpenSSL's and Go's case too - validated a day after
    /// its notBefore for serverAuth: the default rules take every one (a root is a well-formed
    /// certificate under every key the library takes: RSA of 2,048 to 4,096 bits, ECDSA on P-256 and
    /// P-384), its self-signature unverified as an anchor's own - this test found that three of
    /// Ubuntu 24.04's 112 (ACCVRAIZ1, Certum Trusted Network CA, TWCA Root Certification Authority),
    /// self-signed under SHA-1, were refused (ALGORITHM) until path validation stopped verifying
    /// that signature (RFC 9846 4.5.1.2). Under HTTPASM_PATH_STRICT the root stands in the path as an
    /// end entity, held to the whole profile - its serialNumber and key identifiers too, which as an
    /// anchor it is not held to (6.1.1 (d)) - so a root that breaks a MUST of a conforming CA is
    /// refused there, and only with PROFILE: never for its key, its time or its signature. The
    /// refused ones are written to the test's output (they depend on the bundle's version: on Ubuntu
    /// 24.04's, seven - Go Daddy's, Starfield's and Starfield Services' G2 roots, SECOM's RootCA2 and
    /// HARICA's two 2015 roots, whose serialNumber is 0, and TWCA Global Root CA, which has no
    /// subjectKeyIdentifier); more than a tenth of the bundle refused would be a profile no client
    /// could turn on, and fails.
    /// </summary>
    [Fact]
    public void ValidatesEachRootOfTheSystemBundleAsItself()
    {
        Platform.RequireLinuxX64();
        const string Bundle = "/etc/ssl/certs/ca-certificates.crt";
        if (!File.Exists(Bundle))
        {
            string reason = $"{Bundle} is not here (a container without ca-certificates)";
            if (Environment.GetEnvironmentVariable("HTTPASM_REQUIRE_VECTORS") == "1")
            {
                Assert.Fail(reason);
            }

            Assert.Skip(reason);
        }

        var roots = new X509Certificate2Collection();
        roots.ImportFromPemFile(Bundle);
        var problems = new List<string>();
        var strictRefusals = new List<string>();
        try
        {
            Assert.True(roots.Count > 50, $"{Bundle}: {roots.Count} certificates - not a distribution's bundle");
            foreach (X509Certificate2 root in roots)
            {
                long time = new DateTimeOffset(root.NotBefore.ToUniversalTime()).ToUnixTimeSeconds() + 86_400;
                Built plain = Pki.Build([root.RawData], [root.RawData], time, 0, ServerAuth);
                if (plain.Status != 0)
                {
                    problems.Add($"{root.Subject}: {plain}");
                }

                Built strict = Pki.Build([root.RawData], [root.RawData], time, Strict, ServerAuth);
                if (strict.Status != 0)
                {
                    // (21: HTTPASM_PATH_ERROR_PROFILE, of the one certificate of the path)
                    if (strict.Error != 21 || strict.Index != 0)
                    {
                        problems.Add($"{root.Subject} under RFC 5280's profile: {strict} - a refusal that is not the profile's");
                    }

                    strictRefusals.Add(root.Subject);
                }
            }

            Assert.True(problems.Count == 0, $"{roots.Count} roots, {problems.Count} problems:\n" + string.Join('\n', problems));
            TestContext.Current.TestOutputHelper?.WriteLine(
                $"{roots.Count} roots taken; under HTTPASM_PATH_STRICT {strictRefusals.Count} refused: {string.Join("; ", strictRefusals)}");
            Assert.True(strictRefusals.Count < roots.Count / 10, $"under RFC 5280's profile {strictRefusals.Count} of {roots.Count} roots refused");
        }
        finally
        {
            foreach (X509Certificate2 root in roots)
            {
                root.Dispose();
            }
        }
    }

    /// <summary>
    /// data/chains/chains.tsv: "name TAB host TAB captured (seconds since 1970) TAB OpenSSL 3.5.9's
    /// verdict" per line ("#" comments left out).
    /// </summary>
    /// <returns>The rows by name.</returns>
    /// <exception cref="InvalidDataException">A line without its four fields, or a name twice.</exception>
    internal static Dictionary<string, (string Host, long Captured, string OpenSsl)> Rows()
    {
        var rows = new Dictionary<string, (string, long, string)>(StringComparer.Ordinal);
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "data", "chains", "chains.tsv")))
        {
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] fields = line.Split('\t');
            if (fields.Length != 4 || !long.TryParse(fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out long captured)
                || !rows.TryAdd(fields[0], (fields[1], captured, fields[3])))
            {
                throw new InvalidDataException($"chains.tsv: a line that is not \"name TAB host TAB captured TAB verdict\", or a name twice: {line}");
            }
        }

        return rows;
    }

    /// <summary>A fixture's PEM certificates, in the file's order (a list's order is the server's).</summary>
    /// <param name="file">The file under data/chains.</param>
    /// <returns>Each certificate's DER.</returns>
    /// <exception cref="InvalidDataException">The file holds no certificate.</exception>
    internal static byte[][] Blocks(string file)
    {
        const string Begin = "-----BEGIN CERTIFICATE-----", End = "-----END CERTIFICATE-----";
        string text = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "data", "chains", file));
        var blocks = new List<byte[]>();
        for (int at = text.IndexOf(Begin, StringComparison.Ordinal); at >= 0; at = text.IndexOf(Begin, at + 1, StringComparison.Ordinal))
        {
            int end = text.IndexOf(End, at, StringComparison.Ordinal);
            string base64 = string.Concat(text.AsSpan(at + Begin.Length, end - at - Begin.Length).ToString().Where(ch => !char.IsWhiteSpace(ch)));
            blocks.Add(Convert.FromBase64String(base64));
        }

        return blocks.Count > 0 ? [.. blocks] : throw new InvalidDataException($"{file}: no certificate");
    }

    /// <summary>
    /// httpasm_identity_dns over an end entity's subjectAltName (the extensions point into the DER,
    /// so both are used while it is pinned).
    /// </summary>
    /// <param name="leaf">The end entity's DER.</param>
    /// <param name="host">The reference identity, a DNS name.</param>
    /// <returns>1 when it names the host, 0 when not, -1 for a reference that is no name.</returns>
    private static int Names(byte[] leaf, string host)
    {
        byte[] name = Encoding.ASCII.GetBytes(host);
        fixed (byte* der = leaf)
        fixed (byte* n = name)
        {
            Certificate certificate;
            X509Extensions extensions;
            Assert.Equal(0, Native.CertificateRead(&certificate, der, (nuint)leaf.Length));
            Assert.Equal(0, Native.CertificateExtensions(&extensions, &certificate));
            return Native.IdentityDns(&extensions, n, (nuint)name.Length);
        }
    }
}
