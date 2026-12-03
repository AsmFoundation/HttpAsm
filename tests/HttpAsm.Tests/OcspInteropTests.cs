using System.Formats.Asn1;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;
using static HttpAsm.Tests.Ocsps;

namespace HttpAsm.Tests;

/// <summary>
/// OCSP against OpenSSL's own (M3 step 7b): the request httpasm_ocsp_request_write makes is the one `openssl ocsp
/// -reqout` makes, octet for octet; OpenSSL's responder (`openssl ocsp -index`), answering that very request, gives
/// responses path validation takes as it says - good, revoked with its reason, unknown - signed by the CA itself (byName,
/// and byKey with -resp_key_id) or by a delegated responder OpenSSL carries in certs. The PATH's openssl (the WSL
/// image's 3.0) unless HTTPASM_OPENSSL35 names another.
/// </summary>
public sealed unsafe class OcspInteropTests
{
    /// <summary>The openssl binary: HTTPASM_OPENSSL35's when set, else the PATH's.</summary>
    /// <returns>Its path or name.</returns>
    private static string OpenSsl() => Environment.GetEnvironmentVariable("HTTPASM_OPENSSL35") is { Length: > 0 } path ? path : "openssl";

    /// <summary>A root, a CA and a leaf valid around the present (OpenSSL's responder dates its answers now), their
    /// files written for openssl in a directory of their own.</summary>
    private sealed class Pki3 : IDisposable
    {
        /// <summary>Makes the three and writes ca.pem, ca.key, leaf.pem, root.pem.</summary>
        public Pki3()
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            Root = Pki.SelfSigned("CN=OCSP Interop Root", Pki.CaExtensions(), now.AddDays(-2), now.AddDays(60));
            Ca = Root.Issue("CN=OCSP Interop CA", Pki.CaExtensions(), now.AddDays(-2), now.AddDays(60));
            Leaf = Ca.Issue("CN=OCSP Interop Leaf", [], now.AddDays(-2), now.AddDays(60));
            Directory = Path.Combine(Path.GetTempPath(), "httpasm-ocsp-" + Guid.NewGuid().ToString("N"));
            System.IO.Directory.CreateDirectory(Directory);
            Write("root.pem", Pem(Root.Der));
            Write("ca.pem", Pem(Ca.Der));
            Write("ca.key", Ca.Key.ExportPkcs8PrivateKeyPem());
            Write("leaf.pem", Pem(Leaf.Der));
        }

        /// <summary>The root: the anchor.</summary>
        public Cert Root { get; }

        /// <summary>The CA (OpenSSL's -CA and, unless delegated, its signer).</summary>
        public Cert Ca { get; }

        /// <summary>The leaf asked about.</summary>
        public Cert Leaf { get; }

        /// <summary>The files' directory.</summary>
        public string Directory { get; }

        /// <summary>A certificate's PEM.</summary>
        /// <param name="der">Its DER.</param>
        /// <returns>The PEM text.</returns>
        public static string Pem(byte[] der) => PemEncoding.WriteString("CERTIFICATE", der) + "\n";

        /// <summary>Writes a file into the directory.</summary>
        /// <param name="name">Its name.</param>
        /// <param name="text">Its text.</param>
        public void Write(string name, string text) => File.WriteAllText(Path.Combine(Directory, name), text);

        /// <summary>Runs openssl in the directory and asserts it succeeded.</summary>
        /// <param name="arguments">Its arguments.</param>
        /// <returns>Its standard output and error.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">It failed.</exception>
        public string Run(string arguments)
        {
            (int exit, string output, string error) = TlsOpenSslCliTests.Run(OpenSsl(), arguments, Directory);
            Assert.True(exit == 0, $"openssl {arguments}: {output}{error}");
            return output + error;
        }

        /// <summary>The CA database line OpenSSL's responder reads for the leaf: V (valid) or R (revoked, with the
        /// reason's name), its expiry, its serial in hex, its subject.</summary>
        /// <param name="revoked">The revocation reason's name ("keyCompromise", ...), or null for valid.</param>
        /// <returns>The line.</returns>
        public string IndexLine(string? revoked)
        {
            string serial = Convert.ToHexString(Revocations.SerialOf(Leaf.Der));
            string expiry = DateTimeOffset.UtcNow.AddDays(60).ToString("yyMMddHHmmss") + "Z";
            string revocation = revoked is null ? "" : DateTimeOffset.UtcNow.AddDays(-1).ToString("yyMMddHHmmss") + "Z," + revoked;
            return $"{(revoked is null ? "V" : "R")}\t{expiry}\t{revocation}\t{serial}\tunknown\t/CN=OCSP Interop Leaf\n";
        }

        /// <summary>Removes the directory and the keys.</summary>
        public void Dispose()
        {
            System.IO.Directory.Delete(Directory, recursive: true);
            Leaf.Dispose();
            Ca.Dispose();
            Root.Dispose();
        }
    }

    /// <summary>httpasm_ocsp_request_write for the leaf under the CA.</summary>
    /// <param name="p">The PKI.</param>
    /// <param name="hash">HTTPASM_HASH_*.</param>
    /// <param name="nonce">The nonce, or null.</param>
    /// <returns>The request's DER.</returns>
    private static byte[] OurRequest(Pki3 p, uint hash, byte[]? nonce)
    {
        byte* leaf = (byte*)NativeMemory.Alloc((nuint)p.Leaf.Der.Length);
        byte* ca = (byte*)NativeMemory.Alloc((nuint)p.Ca.Der.Length);
        byte* output = (byte*)NativeMemory.Alloc(1024);
        try
        {
            p.Leaf.Der.CopyTo(new Span<byte>(leaf, p.Leaf.Der.Length));
            p.Ca.Der.CopyTo(new Span<byte>(ca, p.Ca.Der.Length));
            Certificate l, c;
            Assert.Equal(0, Native.CertificateRead(&l, leaf, (nuint)p.Leaf.Der.Length));
            Assert.Equal(0, Native.CertificateRead(&c, ca, (nuint)p.Ca.Der.Length));
            long n;
            fixed (byte* nn = nonce)
            {
                n = Native.OcspRequestWrite(output, 1024, &l, &c, hash, nn, (nuint)(nonce?.Length ?? 0));
            }

            Assert.True(n > 0, $"request_write {n}");
            return new ReadOnlySpan<byte>(output, (int)n).ToArray();
        }
        finally
        {
            NativeMemory.Free(leaf);
            NativeMemory.Free(ca);
            NativeMemory.Free(output);
        }
    }

    /// <summary>A request's nonce (requestExtensions' id-pkix-ocsp-nonce, the OCTET STRING inside extnValue), or null.</summary>
    /// <param name="request">The OCSPRequest's DER.</param>
    /// <returns>The nonce's octets.</returns>
    private static byte[]? NonceOf(byte[] request)
    {
        AsnReader tbs = new AsnReader(request, AsnEncodingRules.DER).ReadSequence().ReadSequence();
        tbs.ReadSequence();                                         // requestList
        if (!tbs.HasData)
        {
            return null;
        }

        AsnReader extensions = tbs.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 2)).ReadSequence();
        while (extensions.HasData)
        {
            AsnReader e = extensions.ReadSequence();
            if (e.ReadObjectIdentifier() == NonceOid)
            {
                return new AsnReader(e.ReadOctetString(), AsnEncodingRules.DER).ReadOctetString();
            }
        }

        return null;
    }

    /// <summary>
    /// OpenSSL's request (`openssl ocsp -issuer -cert -reqout`) is httpasm_ocsp_request_write's octet for octet: under
    /// SHA-256 and SHA-1 without a nonce, and with OpenSSL's own random nonce, which ours then carries too - the same
    /// CertID (OpenSSL's NULL parameters, the issuer field's and the key bits' hashes, the serial), the same structure.
    /// </summary>
    /// <param name="digest">openssl's digest option.</param>
    /// <param name="hash">HTTPASM_HASH_*.</param>
    [Theory]
    [InlineData("-sha256", 3u)]
    [InlineData("-sha1", 1u)]
    [Requirement("RFC9919-3.1.1-3", "RFC9919-3.1.1-4", "RFC6960-4.1.1-p3#1")]
    public void WritesTheRequestOpenSslWrites(string digest, uint hash)
    {
        Platform.RequireLinuxX64();
        using var p = new Pki3();
        // (openssl takes the digest before -cert: it applies to the certificates named after it)
        p.Run($"ocsp -issuer ca.pem {digest} -cert leaf.pem -no_nonce -reqout plain.der");
        Assert.Equal(File.ReadAllBytes(Path.Combine(p.Directory, "plain.der")), OurRequest(p, hash, null));
        p.Run($"ocsp -issuer ca.pem {digest} -cert leaf.pem -nonce -reqout nonce.der");
        byte[] theirs = File.ReadAllBytes(Path.Combine(p.Directory, "nonce.der"));
        byte[]? nonce = NonceOf(theirs);
        Assert.NotNull(nonce);
        Assert.Equal(theirs, OurRequest(p, hash, nonce));
        // and OpenSSL reads ours back: its text names the serial
        File.WriteAllBytes(Path.Combine(p.Directory, "ours.der"), OurRequest(p, hash, RandomNumberGenerator.GetBytes(32)));
        string text = p.Run("ocsp -reqin ours.der -req_text");
        Assert.Contains(Convert.ToHexString(Revocations.SerialOf(p.Leaf.Der)), text.Replace(":", "").ToUpperInvariant());
    }

    /// <summary>Asks OpenSSL's responder our request and validates the path [leaf, ca] under the root with its answer
    /// (and the root's good response for the CA, our factory's).</summary>
    /// <param name="p">The PKI (its index.txt written).</param>
    /// <param name="responderArguments">The responder's signer arguments.</param>
    /// <returns>The verdict, and the response read.</returns>
    private static (Verdict Verdict, byte[] Response) AskOpenSsl(Pki3 p, string responderArguments)
    {
        File.WriteAllBytes(Path.Combine(p.Directory, "req.der"), OurRequest(p, HashSha256, RandomNumberGenerator.GetBytes(32)));
        p.Run($"ocsp -index index.txt -CA ca.pem {responderArguments} -reqin req.der -respout resp.der -ndays 7");
        byte[] response = File.ReadAllBytes(Path.Combine(p.Directory, "resp.der"));
        byte[] caGood = OcspFactory.Make(Shape(p.Root, Single(p.Ca, p.Root) with
        {
            ThisUpdate = DateTimeOffset.UtcNow.AddDays(-1),
            NextUpdate = DateTimeOffset.UtcNow.AddDays(7),
        }));
        long time = DateTimeOffset.UtcNow.AddSeconds(60).ToUnixTimeSeconds();
        Verdict v = Pki.Validate(p.Root.Der, [p.Leaf.Der, p.Ca.Der], time,
            revocation: new RevocationSpec([], NoStore: true, Ocsp: [caGood, response]));
        return (v, response);
    }

    /// <summary>
    /// OpenSSL's responder, signing with the CA's own key: a leaf its database holds valid is good (the path valid), one
    /// it holds revoked is REVOKED with the reason, one it does not hold is unknown (WHY_UNKNOWN) - whether OpenSSL names
    /// itself byName (its default) or byKey (-resp_key_id), its nonce echoed (and not looked at).
    /// </summary>
    /// <param name="byKey">Whether OpenSSL names its responder byKey.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC6960-2.2-p1", "RFC9919-3.2.1-5#2", "RFC9919-3.2.2-4#1", "RFC9919-3.2.2-4#2", "RFC9919-5-4")]
    public void JudgesByOpenSslsResponder(bool byKey)
    {
        Platform.RequireLinuxX64();
        using var p = new Pki3();
        string signer = "-rsigner ca.pem -rkey ca.key" + (byKey ? " -resp_key_id" : "");
        p.Write("index.txt", p.IndexLine(null));
        (Verdict good, byte[] response) = AskOpenSsl(p, signer);
        Assert.True(good.Status == 0, good.ToString());
        fixed (byte* r = response)
        {
            OcspResponse read;
            Assert.Equal(0, Native.OcspResponseRead(&read, r, (nuint)response.Length));
            Assert.Equal(byKey ? 2u : 1u, read.ResponderKind);
            Assert.Equal(1u, read.Flags);                           // its nonce echoed: read, not judged
        }

        p.Write("index.txt", p.IndexLine("keyCompromise"));
        Verdict revoked = AskOpenSsl(p, signer).Verdict;
        Assert.True(revoked is { Status: -1, Error: Revocations.Revoked, Index: 0, Reason: 1 }, revoked.ToString());
        p.Write("index.txt", "");
        Verdict unknown = AskOpenSsl(p, signer).Verdict;
        Assert.True(unknown is { Status: -1, Error: Revocations.Unknown, Index: 0, Reason: WhyUnknown }, unknown.ToString());
    }

    /// <summary>
    /// OpenSSL's responder signing as a delegated responder (a certificate the CA issued for id-kp-OCSPSigning, with
    /// nocheck), carried in the response's certs as OpenSSL carries it: its good is taken; without the extended key usage
    /// the same response is refused (WHY_ISSUER).
    /// </summary>
    [Fact]
    [Requirement("RFC6960-4.2.2.2-p4#1", "RFC9919-3.2.2-2")]
    public void JudgesByOpenSslsDelegatedResponder()
    {
        Platform.RequireLinuxX64();
        using var p = new Pki3();
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using Cert responder = Responder(p.Ca, from: now.AddDays(-2), to: now.AddDays(60));
        using Cert plain = Responder(p.Ca, "CN=Plain Responder", signing: false, from: now.AddDays(-2), to: now.AddDays(60));
        p.Write("responder.pem", Pki3.Pem(responder.Der));
        p.Write("responder.key", responder.Key.ExportPkcs8PrivateKeyPem());
        p.Write("plain.pem", Pki3.Pem(plain.Der));
        p.Write("plain.key", plain.Key.ExportPkcs8PrivateKeyPem());
        p.Write("index.txt", p.IndexLine(null));
        Verdict taken = AskOpenSsl(p, "-rsigner responder.pem -rkey responder.key").Verdict;
        Assert.True(taken.Status == 0, taken.ToString());
        Verdict refused = AskOpenSsl(p, "-rsigner plain.pem -rkey plain.key").Verdict;
        Assert.True(refused is { Status: -1, Error: Revocations.Unknown, Index: 0, Reason: Revocations.WhyIssuer }, refused.ToString());
    }
}
