using System.Formats.Asn1;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) httpasm_tls_server_end_point: "tls-server-end-point" (RFC 5929 4), the certificate's hash by its own signature's algorithm. Every
/// algorithm the RFC gives a rule for, each it gives none for, certificates that are none, and .NET's own channel binding as the judge.
/// </summary>
public sealed class EndPointTests
{
    /// <summary>A "signer" that puts any algorithm into a certificate, and octets that are no signature: nothing here verifies one.</summary>
    /// <param name="algorithm">The AlgorithmIdentifier's DER.</param>
    private sealed class Says(byte[] algorithm) : X509SignatureGenerator
    {
        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always: the request brings its own key.</exception>
        protected override System.Security.Cryptography.X509Certificates.PublicKey BuildPublicKey() => throw new NotSupportedException();

        /// <summary>The algorithm it was made with.</summary>
        /// <param name="hashAlgorithm">Not read.</param>
        /// <returns>Its DER.</returns>
        public override byte[] GetSignatureAlgorithmIdentifier(HashAlgorithmName hashAlgorithm) => algorithm;

        /// <summary>No signature.</summary>
        /// <param name="data">Not read.</param>
        /// <param name="hashAlgorithm">Not read.</param>
        /// <returns>32 octets.</returns>
        public override byte[] SignData(byte[] data, HashAlgorithmName hashAlgorithm) => [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
    }

    /// <summary>What a certificate's end point is by RFC 5929 4.1, as .NET names the algorithm: MD5's and SHA-1's replaced by SHA-256, none for one without
    /// a hash of its own.</summary>
    /// <param name="der">The certificate.</param>
    /// <returns>The hash, or no octets.</returns>
    /// <remarks>RSASSA-PSS, whose hash is in its parameters, is not told here.</remarks>
    internal static byte[] Of(byte[] der)
    {
        using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(der);
        return certificate.SignatureAlgorithm.Value switch
        {
            "1.2.840.113549.1.1.4" or "1.2.840.113549.1.1.5" or "1.2.840.10045.4.1" or "1.2.840.10040.4.3" => SHA256.HashData(der),
            "1.2.840.113549.1.1.11" or "1.2.840.10045.4.3.2" => SHA256.HashData(der),
            "1.2.840.113549.1.1.12" or "1.2.840.10045.4.3.3" => SHA384.HashData(der),
            "1.2.840.113549.1.1.13" or "1.2.840.10045.4.3.4" => SHA512.HashData(der),
            _ => [],
        };
    }

    /// <summary>The library's answer, and that it wrote nothing beside it.</summary>
    /// <param name="certificate">The octets given.</param>
    /// <returns>The hash, or no octets for 0.</returns>
    private static unsafe byte[] Ask(ReadOnlySpan<byte> certificate)
    {
        byte[] room = new byte[96];
        Array.Fill(room, (byte)0xA5);
        int answer;
        using (var guarded = new GuardedBuffer())                                       // (an octet read past the certificate's end ends the process)
        fixed (byte* r = room)
        {
            answer = Native.TlsServerEndPoint(guarded.AtPageEnd(certificate), (nuint)certificate.Length, r);
        }

        Assert.Contains(answer, new[] { 0, 32, 48, 64 });
        Assert.All(room[answer..], b => Assert.Equal(0xA5, b));
        return room[..answer];
    }

    /// <summary>A certificate whose two AlgorithmIdentifiers are these octets.</summary>
    /// <param name="algorithm">The DER.</param>
    /// <returns>The certificate's DER.</returns>
    private static byte[] Signed(byte[] algorithm)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=end.test", key, HashAlgorithmName.SHA256);
        using X509Certificate2 made = request.Create(new X500DistinguishedName("CN=issuer.test"), new Says(algorithm), Pki.From, Pki.From.AddYears(20), [7]);
        return made.RawData;
    }

    /// <summary>
    /// Each algorithm of the kinds certificates are signed with: the hash of the whole certificate by its own hash; by SHA-256 where that is MD5 or
    /// SHA-1 (RFC 5929 4.1's rule); none for one that hashes nothing first (Ed25519, Ed448), for one with two hashes, and for one this library has no
    /// hash for.
    /// </summary>
    /// <param name="what">The algorithm, for the reader.</param>
    /// <param name="algorithm">Its AlgorithmIdentifier's DER, hex.</param>
    /// <param name="octets">The hash's octets; 0: none.</param>
    [Theory]
    [InlineData("md5WithRSAEncryption", "300D06092A864886F70D0101040500", 32)]
    [InlineData("sha1WithRSAEncryption", "300D06092A864886F70D0101050500", 32)]
    [InlineData("sha1WithRSAEncryption, no parameters", "300B06092A864886F70D010105", 32)]
    [InlineData("ecdsa-with-SHA1", "300906072A8648CE3D0401", 32)]
    [InlineData("id-dsa-with-sha1", "300906072A8648CE380403", 32)]
    [InlineData("sha256WithRSAEncryption", "300D06092A864886F70D01010B0500", 32)]
    [InlineData("sha384WithRSAEncryption", "300D06092A864886F70D01010C0500", 48)]
    [InlineData("sha512WithRSAEncryption", "300D06092A864886F70D01010D0500", 64)]
    [InlineData("ecdsa-with-SHA256", "300A06082A8648CE3D040302", 32)]
    [InlineData("ecdsa-with-SHA384", "300A06082A8648CE3D040303", 48)]
    [InlineData("ecdsa-with-SHA512", "300A06082A8648CE3D040304", 64)]
    [InlineData("RSASSA-PSS, SHA-256 throughout",
        "304106092A864886F70D01010A3034A00F300D06096086480165030402010500A11C301A06092A864886F70D010108300D06096086480165030402010500A203020120", 32)]
    [InlineData("RSASSA-PSS, SHA-384 throughout",
        "304106092A864886F70D01010A3034A00F300D06096086480165030402020500A11C301A06092A864886F70D010108300D06096086480165030402020500A203020130", 48)]
    [InlineData("RSASSA-PSS, SHA-512 throughout",
        "304106092A864886F70D01010A3034A00F300D06096086480165030402030500A11C301A06092A864886F70D010108300D06096086480165030402030500A203020140", 64)]
    [InlineData("RSASSA-PSS, SHA-256 and a mask by SHA-512",
        "304106092A864886F70D01010A3034A00F300D06096086480165030402010500A11C301A06092A864886F70D010108300D06096086480165030402030500A203020120", 0)]
    [InlineData("RSASSA-PSS, SHA-1 by default", "300D06092A864886F70D01010A3000", 0)]
    [InlineData("Ed25519", "300506032B6570", 0)]
    [InlineData("Ed448", "300506032B6571", 0)]
    [InlineData("sha224WithRSAEncryption", "300D06092A864886F70D01010E0500", 0)]
    [InlineData("ecdsa-with-SHA224", "300A06082A8648CE3D040301", 0)]
    [InlineData("sha512-256WithRSAEncryption", "300D06092A864886F70D0101100500", 0)]
    [InlineData("RSA with SHA3-256", "300D060960864801650304030E0500", 0)]
    [InlineData("rsaEncryption, no signature's", "300D06092A864886F70D0101010500", 0)]
    [InlineData("an OBJECT IDENTIFIER of one octet", "300306012A", 0)]
    [InlineData("one that begins as SHA-1's", "300C060A2A864886F70D01010501", 0)]
    public void HashesByTheSignaturesAlgorithm(string what, string algorithm, int octets)
    {
        Platform.RequireLinuxX64();
        byte[] certificate = Signed(Convert.FromHexString(algorithm));
        Assert.True(certificate.AsSpan().IndexOf(Convert.FromHexString(algorithm)) > 0, what);
        byte[] expected = octets switch
        {
            32 => SHA256.HashData(certificate),
            48 => SHA384.HashData(certificate),
            64 => SHA512.HashData(certificate),
            _ => [],
        };
        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(Ask(certificate)));
    }

    /// <summary>What is no certificate has no end point: nothing at all, one cut anywhere, one with an octet behind it, any octet changed so that it no longer
    /// reads. Nothing is written, and nothing past the octets given is read.</summary>
    [Fact]
    public unsafe void SaysNothingOfWhatIsNoCertificate()
    {
        Platform.RequireLinuxX64();
        byte[] certificate = Signed(Convert.FromHexString("300D06092A864886F70D0101050500"));
        Assert.Equal(32, Ask(certificate).Length);
        Assert.Equal(0, Native.TlsServerEndPoint(null, 0, null));
        for (int cut = 0; cut < certificate.Length; cut++)
        {
            Assert.Empty(Ask(certificate.AsSpan(0, cut)));
        }

        Assert.Empty(Ask([.. certificate, 0]));
        for (int i = 0; i < certificate.Length; i++)
        {
            byte[] changed = [.. certificate];
            changed[i] ^= 0x41;
            byte[] answer = Ask(changed);
            Assert.True(answer.Length == 0 || answer.SequenceEqual(SHA256.HashData(changed)), $"octet {i} changed");
        }
    }

    /// <summary>
    /// A certificate of which the signature's algorithm reads well, and the rest does not, has no end point either: an element behind the signature, a
    /// signature that ends inside an octet, an algorithm inside that is not the one outside (RFC 5280 4.1.1.2). The hash of octets that no handshake
    /// takes for a certificate binds nothing.
    /// </summary>
    /// <param name="wrong">What is wrong with it.</param>
    /// <param name="octets">The hash's octets; 0: none.</param>
    [Theory]
    [InlineData("nothing", 32)]
    [InlineData("an element behind the signature", 0)]
    [InlineData("a signature of 255 bits", 0)]
    [InlineData("another algorithm outside", 0)]
    public void SaysNothingWhereOnlyTheAlgorithmReads(string wrong, int octets)
    {
        Platform.RequireLinuxX64();
        AsnReader made = new AsnReader(Signed(Convert.FromHexString("300A06082A8648CE3D040302")), AsnEncodingRules.DER).ReadSequence();
        byte[] inside = made.ReadEncodedValue().ToArray(), algorithm = made.ReadEncodedValue().ToArray(), signature = made.ReadBitString(out _);
        var written = new AsnWriter(AsnEncodingRules.DER);
        using (written.PushSequence())
        {
            written.WriteEncodedValue(inside);
            written.WriteEncodedValue(wrong == "another algorithm outside" ? Convert.FromHexString("300A06082A8648CE3D040303") : algorithm);
            written.WriteBitString(signature, wrong == "a signature of 255 bits" ? 1 : 0);         // (the signature's last bit is a zero)
            if (wrong == "an element behind the signature")
            {
                written.WriteNull();
            }
        }

        byte[] certificate = written.Encode();
        Assert.Equal(Convert.ToHexString(octets == 0 ? [] : SHA256.HashData(certificate)), Convert.ToHexString(Ask(certificate)));
    }

    /// <summary>
    /// .NET's channel binding of a TLS connection, the token's part that NegotiateAuthentication takes, is "tls-server-end-point:" and these octets, for
    /// every algorithm it makes certificates with. (For RSASSA-PSS .NET has none, where RFC 5929 has one: its algorithm uses one hash.)
    /// </summary>
    /// <param name="kind">The certificate's key and hash.</param>
    [Theory]
    [InlineData("ecdsa", "SHA256")]
    [InlineData("ecdsa", "SHA384")]
    [InlineData("ecdsa", "SHA512")]
    [InlineData("rsa", "SHA256")]
    [InlineData("rsa", "SHA384")]
    [InlineData("rsa", "SHA512")]
    public async Task IsWhatDotNetBindsWith(string kind, string hash)
    {
        Platform.RequireLinuxX64();
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using RSA rsa = RSA.Create(2048);
        var name = new HashAlgorithmName(hash);
        CertificateRequest request = kind == "rsa" ? new CertificateRequest("CN=end.test", rsa, name, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=end.test", ecdsa, name);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        using var origin = new TlsOrigin(certificate, c => TlsOrigin.ReadHead(c.Stream));
        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", origin.Port, TestContext.Current.CancellationToken);
        using var stream = new SslStream(client.GetStream(), false, (_, _, _, _) => true);
        await stream.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "end.test" }, TestContext.Current.CancellationToken);
        using ChannelBinding binding = stream.TransportContext.GetChannelBinding(ChannelBindingKind.Endpoint)
            ?? throw new InvalidOperationException("no channel binding");
        byte[] theirs = new byte[binding.Size];
        Marshal.Copy(binding.DangerousGetHandle(), theirs, 0, theirs.Length);
        byte[] ours = Ask(certificate.RawData);
        Assert.Equal(Convert.ToHexString([.. "tls-server-end-point:"u8, .. ours]), Convert.ToHexString(theirs)[^(2 * (21 + ours.Length))..]);
        Assert.Equal(Of(certificate.RawData), ours);
    }
}
